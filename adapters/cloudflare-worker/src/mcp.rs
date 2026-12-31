//! Cloud MCP foundation (packet MCP-C1).
//!
//! Stateless Streamable HTTP transport at `/mcp` inside the deployed
//! Cloudflare Worker adapter, gated by `mod-mcp` and `MODULE_MCP_ENABLED`
//! (default OFF). Auth reuses the Worker's existing two-token model
//! (`ADMIN_AUTH_TOKEN` / `API_AUTH_TOKEN`) and Casbin enforcer
//! (`sweeproute_policy::admin_allowed`).
//!
//! Hand-rolled remainder: thin JSON-RPC 2.0 / MCP dispatch glue over
//! the Worker's `fetch` handler, because no maintained Rust MCP/JSON-RPC
//! server crate (`rmcp`, `rust-mcp-sdk`, `jsonrpsee`, `jsonrpc-core`)
//! can host its Tokio/hyper/socket server inside `wasm32-unknown-unknown`
//! Cloudflare Workers.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sweeproute_core::edge::{PageParams, clamp_page_limit, cursor_i64};
use sweeproute_core::{FeePolicyConfig, SUPPORTED_CHAINS};
use sweeproute_fee_terms::{UpsertPolicyReq, parse_json_body};
use worker::{Env, Method, Request, Response, Result};

use crate::ApiError;
use crate::admin::{
    AuditLogRecord, CreateOperatorReq, FactoryDeploymentRecord, OperatorRecord, clamp_audit_limit,
    validate_create_operator, validate_deployment,
};
use crate::auth::{
    AdminAuth, admin_auth_decision, bearer_authorized, is_rate_limited, presented_bearer,
    rate_limit_bucket,
};
use crate::modules::{OperatorModule, route_module};

const PROTOCOL_VERSION: &str = "2025-03-26";
const SERVER_NAME: &str = "sweeproute-cloud-mcp";

/// Shared MCP tool error vocabulary across cloud and node.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum McpErrorCode {
    Unauthenticated,
    Forbidden,
    NotFound,
    InvalidInput,
    FeatureOff,
    RegionOff,
    FeeOwed,
    CapReached,
    Conflict,
    UpstreamFailed,
    Internal,
}

impl McpErrorCode {
    #[cfg(test)]
    pub(crate) const ALL: &'static [Self] = &[
        Self::Unauthenticated,
        Self::Forbidden,
        Self::NotFound,
        Self::InvalidInput,
        Self::FeatureOff,
        Self::RegionOff,
        Self::FeeOwed,
        Self::CapReached,
        Self::Conflict,
        Self::UpstreamFailed,
        Self::Internal,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Unauthenticated => "unauthenticated",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::InvalidInput => "invalid_input",
            Self::FeatureOff => "feature_off",
            Self::RegionOff => "region_off",
            Self::FeeOwed => "fee_owed",
            Self::CapReached => "cap_reached",
            Self::Conflict => "conflict",
            Self::UpstreamFailed => "upstream_failed",
            Self::Internal => "internal",
        }
    }
}

/// Structured tool-level error returned inside MCP `tools/call` results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct McpError {
    pub(crate) code: McpErrorCode,
    pub(crate) message: String,
}

impl McpError {
    pub(crate) fn new(code: McpErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub(crate) fn to_tool_result(&self) -> Value {
        let payload = json!({
            "code": self.code.as_str(),
            "message": self.message,
        });
        json!({
            "content": [{
                "type": "text",
                "text": payload.to_string(),
            }],
            "isError": true,
        })
    }
}

/// Tool authorisation scope, mirroring the Worker's two-token model.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolScope {
    /// Requires `ADMIN_AUTH_TOKEN` and Casbin `admin_allowed(method, path)`.
    Admin {
        method: &'static str,
        path: &'static str,
    },
    /// Requires `API_AUTH_TOKEN`.
    Api,
}

/// One tool entry in the cloud MCP catalogue.
#[allow(dead_code)]
pub(crate) struct ToolSpec {
    pub(crate) name: &'static str,
    pub(crate) description: &'static str,
    pub(crate) scope: ToolScope,
    pub(crate) read_only: bool,
    pub(crate) input_schema: fn() -> Value,
}

/// Cloud MCP tool catalogue (MCP-C3: the 8 routes of the deployed Worker).
pub(crate) const TOOL_CATALOGUE: &[ToolSpec] = &[
    ToolSpec {
        name: "list_operators",
        description: "List registered operators with keyset pagination (limit and cursor).",
        scope: ToolScope::Admin {
            method: "GET",
            path: "/admin/operators",
        },
        read_only: true,
        input_schema: || {
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500 },
                    "cursor": { "type": "string" }
                },
                "additionalProperties": false
            })
        },
    },
    ToolSpec {
        name: "create_operator",
        description: "Register a new operator with a name and EVM collector address.",
        scope: ToolScope::Admin {
            method: "POST",
            path: "/admin/operators",
        },
        read_only: false,
        input_schema: || {
            json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "operatorCollector": { "type": "string" }
                },
                "required": ["name", "operatorCollector"],
                "additionalProperties": false
            })
        },
    },
    ToolSpec {
        name: "list_audit_log",
        description: "Read the fee-policy audit log with keyset pagination (limit and cursor).",
        scope: ToolScope::Admin {
            method: "GET",
            path: "/admin/audit-log",
        },
        read_only: true,
        input_schema: || {
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500 },
                    "cursor": { "type": "string" }
                },
                "additionalProperties": false
            })
        },
    },
    ToolSpec {
        name: "list_deployments",
        description: "List factory deployment records across supported chains.",
        scope: ToolScope::Admin {
            method: "GET",
            path: "/admin/deployments",
        },
        read_only: true,
        input_schema: || {
            json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            })
        },
    },
    ToolSpec {
        name: "upsert_deployment",
        description: "Create or update a factory deployment record for a supported chain.",
        scope: ToolScope::Admin {
            method: "PUT",
            path: "/admin/deployments",
        },
        read_only: false,
        input_schema: || {
            json!({
                "type": "object",
                "properties": {
                    "chainId": { "type": "integer" },
                    "factoryAddress": { "type": "string" },
                    "initCodeHash": { "type": "string" },
                    "feePolicySigner": { "type": "string" },
                    "platformCollector": { "type": "string" },
                    "deployedAt": { "type": "string" }
                },
                "required": [
                    "chainId",
                    "factoryAddress",
                    "initCodeHash",
                    "feePolicySigner",
                    "platformCollector"
                ],
                "additionalProperties": false
            })
        },
    },
    ToolSpec {
        name: "get_fee_policy",
        description: "Read the effective fee policy for (chainId, operatorCollector, optional recipient).",
        scope: ToolScope::Admin {
            method: "GET",
            path: "/admin/policies",
        },
        read_only: true,
        input_schema: || {
            json!({
                "type": "object",
                "properties": {
                    "chainId": { "type": "integer" },
                    "operatorCollector": { "type": "string" },
                    "recipient": { "type": "string" }
                },
                "required": ["chainId", "operatorCollector"],
                "additionalProperties": false
            })
        },
    },
    ToolSpec {
        name: "upsert_fee_policy",
        description: "Upsert a fee policy with epoch monotonicity, core validation, and audit logging.",
        scope: ToolScope::Admin {
            method: "PUT",
            path: "/admin/policies",
        },
        read_only: false,
        input_schema: || {
            json!({
                "type": "object",
                "properties": {
                    "policy": { "type": "object" },
                    "reason": { "type": "string" },
                    "previousDaySettledVolumeUsdMicros": { "type": "integer", "minimum": 0 }
                },
                "required": ["policy"],
                "additionalProperties": false
            })
        },
    },
    ToolSpec {
        name: "list_supported_chains",
        description: "List supported EVM chains (API bearer scope).",
        scope: ToolScope::Api,
        read_only: true,
        input_schema: || {
            json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            })
        },
    },
];

const ALLOWED_TOOL_VERBS: &[&str] = &[
    "list_",
    "get_",
    "create_",
    "set_",
    "upsert_",
    "trigger_",
    "confirm_",
    "cancel_",
    "connect_",
    "disconnect_",
    "revoke_",
    "publish_",
];

#[derive(Debug, thiserror::Error)]
pub(crate) enum CatalogueError {
    #[error("duplicate tool name: {0}")]
    DuplicateName(&'static str),
    #[error("tool name must be non-empty lower snake_case: {0}")]
    InvalidName(&'static str),
    #[error("tool name must start with a verb from the shared vocabulary: {0}")]
    MissingVerbPrefix(&'static str),
    #[error("tool description must not be empty: {0}")]
    EmptyDescription(&'static str),
    #[error("admin tool {0} must declare an /admin/ path and HTTP method")]
    InvalidAdminScope(&'static str),
    #[error("tool {0} input_schema must be a JSON object with type=object")]
    InvalidSchema(&'static str),
}

fn is_lower_snake_case(name: &str) -> bool {
    if name.is_empty() || name.starts_with('_') || name.ends_with('_') || name.contains("__") {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Fail-closed validation of the MCP tool catalogue.
pub(crate) fn validate_catalogue(tools: &[ToolSpec]) -> std::result::Result<(), CatalogueError> {
    let mut seen = BTreeSet::new();
    for tool in tools {
        if !seen.insert(tool.name) {
            return Err(CatalogueError::DuplicateName(tool.name));
        }
        if !is_lower_snake_case(tool.name) {
            return Err(CatalogueError::InvalidName(tool.name));
        }
        if !ALLOWED_TOOL_VERBS
            .iter()
            .any(|prefix| tool.name.starts_with(prefix))
        {
            return Err(CatalogueError::MissingVerbPrefix(tool.name));
        }
        if tool.description.trim().is_empty() {
            return Err(CatalogueError::EmptyDescription(tool.name));
        }
        if let ToolScope::Admin { method, path } = tool.scope
            && (method.trim().is_empty() || !path.starts_with("/admin/"))
        {
            return Err(CatalogueError::InvalidAdminScope(tool.name));
        }
        let schema = (tool.input_schema)();
        let is_object_schema = schema
            .as_object()
            .and_then(|obj| obj.get("type"))
            .and_then(Value::as_str)
            == Some("object");
        if !is_object_schema {
            return Err(CatalogueError::InvalidSchema(tool.name));
        }
    }
    Ok(())
}

/// Authenticated caller role at `/mcp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum McpCaller {
    Admin,
    Api,
}

/// Pure + Casbin MCP authentication decision.
///
/// Reuses `admin_auth_decision` and `bearer_authorized` so the 503
/// unset/non-distinct token posture and 401 refusal match HTTP routes.
pub(crate) async fn authorize_mcp_request(
    presented: &str,
    admin_secret: Option<&str>,
    api_secret: Option<&str>,
) -> std::result::Result<McpCaller, ApiError> {
    match admin_auth_decision(presented, admin_secret, api_secret) {
        AdminAuth::Authorized => {
            let identity = crate::policy::AdminIdentity {
                id: "legacy-admin".to_string(),
                named: false,
            };
            if crate::policy::admin_allowed(&identity, "POST", "/mcp").await {
                Ok(McpCaller::Admin)
            } else {
                Err(ApiError::Forbidden(
                    "admin role may not use /mcp".to_string(),
                ))
            }
        }
        AdminAuth::NotConfigured => Err(ApiError::Unavailable(
            "ADMIN_AUTH_TOKEN secret not configured (distinct from API_AUTH_TOKEN)".to_string(),
        )),
        AdminAuth::Forbidden => {
            if bearer_authorized(presented, api_secret) {
                Ok(McpCaller::Api)
            } else {
                Err(ApiError::Unauthorized("invalid bearer token".to_string()))
            }
        }
    }
}

#[allow(dead_code)]
async fn check_mcp_auth(req: &Request, env: &Env) -> std::result::Result<McpCaller, ApiError> {
    let token = presented_bearer(req);
    if is_rate_limited(env, &rate_limit_bucket(&token)).await {
        return Err(ApiError::TooManyRequests("rate limit exceeded".to_string()));
    }
    let admin = crate::config::admin_auth_token(env);
    let api = crate::config::api_auth_token(env);
    authorize_mcp_request(&token, admin.as_deref(), api.as_deref()).await
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Option<Value>,
}

/// Outcome of dispatching a single MCP JSON-RPC payload.
#[derive(Debug, PartialEq)]
pub(crate) enum McpOutcome {
    /// Standard JSON-RPC 2.0 response (HTTP 200).
    Json(Value),
    /// Notification accepted with no response body (HTTP 202).
    Accepted,
    /// Malformed HTTP/JSON-RPC request (HTTP 400).
    JsonError { status: u16, body: Value },
}

fn jsonrpc_ok(id: Value, result: Value) -> McpOutcome {
    McpOutcome::Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    }))
}

fn jsonrpc_err(id: Value, code: i64, message: impl Into<String>) -> McpOutcome {
    McpOutcome::Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        },
    }))
}

impl From<ApiError> for McpError {
    fn from(err: ApiError) -> Self {
        let code = match &err {
            ApiError::BadRequest(_) => McpErrorCode::InvalidInput,
            ApiError::Unauthorized(_) => McpErrorCode::Unauthenticated,
            ApiError::Forbidden(_) => McpErrorCode::Forbidden,
            ApiError::NotFound(_) => McpErrorCode::NotFound,
            ApiError::Conflict(_) => McpErrorCode::Conflict,
            ApiError::TooManyRequests(_) => McpErrorCode::UpstreamFailed,
            ApiError::Unavailable(_) => McpErrorCode::FeatureOff,
            ApiError::Internal(msg) => {
                worker::console_log!("mcp internal error sanitised: {msg}");
                return Self::new(McpErrorCode::Internal, "internal error");
            }
        };
        Self::new(code, err.to_string())
    }
}

fn tool_ok(value: &impl serde::Serialize) -> Value {
    let text = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [{
            "type": "text",
            "text": text,
        }],
        "isError": false,
    })
}

fn parse_tool_args<T: DeserializeOwned>(args: Option<&Value>) -> std::result::Result<T, McpError> {
    let bytes = match args {
        None => b"{}".to_vec(),
        Some(v) if v.is_object() => serde_json::to_vec(v)
            .map_err(|e| McpError::new(McpErrorCode::InvalidInput, e.to_string()))?,
        Some(_) => {
            return Err(McpError::new(
                McpErrorCode::InvalidInput,
                "arguments must be a JSON object",
            ));
        }
    };
    parse_json_body::<T>(&bytes).map_err(|e| McpError::new(McpErrorCode::InvalidInput, e.message))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PaginationArgs {
    limit: Option<i64>,
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GetFeePolicyArgs {
    chain_id: u64,
    operator_collector: String,
    #[serde(default)]
    recipient: Option<String>,
}

pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;
pub(crate) type ApiFuture<'a, T> = BoxFuture<'a, std::result::Result<T, ApiError>>;
pub(crate) type PageFuture<'a, T> = ApiFuture<'a, (Vec<T>, Option<String>)>;

/// Backend seam so MCP tool handlers call the exact same Worker
/// application functions in production and can be tested in `cargo test`
/// without a live D1 binding.
pub(crate) trait McpBackend {
    fn module_enabled(&self, module: &OperatorModule) -> bool;
    fn list_operators<'a>(&'a self, params: &'a PageParams) -> PageFuture<'a, OperatorRecord>;
    fn create_operator<'a>(
        &'a self,
        name: &'a str,
        collector: &'a str,
    ) -> ApiFuture<'a, OperatorRecord>;
    fn list_audit_log<'a>(
        &'a self,
        limit: i64,
        after: Option<i64>,
    ) -> PageFuture<'a, AuditLogRecord>;
    fn list_deployments<'a>(&'a self) -> ApiFuture<'a, Vec<FactoryDeploymentRecord>>;
    fn upsert_deployment<'a>(
        &'a self,
        rec: &'a FactoryDeploymentRecord,
    ) -> ApiFuture<'a, FactoryDeploymentRecord>;
    fn get_fee_policy<'a>(
        &'a self,
        chain_id: u64,
        operator_collector: &'a str,
        recipient: Option<&'a str>,
    ) -> ApiFuture<'a, FeePolicyConfig>;
    fn upsert_fee_policy<'a>(
        &'a self,
        req: UpsertPolicyReq,
        actor: &'a str,
    ) -> ApiFuture<'a, FeePolicyConfig>;
}

#[allow(dead_code)]
struct WorkerMcpBackend<'a> {
    env: &'a Env,
}

impl McpBackend for WorkerMcpBackend<'_> {
    fn module_enabled(&self, module: &OperatorModule) -> bool {
        crate::modules::module_enabled(self.env, module)
    }

    fn list_operators<'a>(
        &'a self,
        params: &'a PageParams,
    ) -> BoxFuture<'a, std::result::Result<(Vec<OperatorRecord>, Option<String>), ApiError>> {
        Box::pin(crate::admin::list_operators(self.env, params))
    }

    fn create_operator<'a>(
        &'a self,
        name: &'a str,
        collector: &'a str,
    ) -> BoxFuture<'a, std::result::Result<OperatorRecord, ApiError>> {
        Box::pin(crate::admin::create_operator(self.env, name, collector))
    }

    fn list_audit_log<'a>(
        &'a self,
        limit: i64,
        after: Option<i64>,
    ) -> BoxFuture<'a, std::result::Result<(Vec<AuditLogRecord>, Option<String>), ApiError>> {
        Box::pin(crate::admin::list_audit_log(self.env, limit, after))
    }

    fn list_deployments<'a>(
        &'a self,
    ) -> BoxFuture<'a, std::result::Result<Vec<FactoryDeploymentRecord>, ApiError>> {
        Box::pin(crate::admin::list_deployments(self.env))
    }

    fn upsert_deployment<'a>(
        &'a self,
        rec: &'a FactoryDeploymentRecord,
    ) -> BoxFuture<'a, std::result::Result<FactoryDeploymentRecord, ApiError>> {
        Box::pin(crate::admin::upsert_deployment(self.env, rec))
    }

    fn get_fee_policy<'a>(
        &'a self,
        chain_id: u64,
        operator_collector: &'a str,
        recipient: Option<&'a str>,
    ) -> BoxFuture<'a, std::result::Result<FeePolicyConfig, ApiError>> {
        Box::pin(crate::get_fee_policy(
            self.env,
            chain_id,
            operator_collector,
            recipient,
        ))
    }

    fn upsert_fee_policy<'a>(
        &'a self,
        req: UpsertPolicyReq,
        actor: &'a str,
    ) -> BoxFuture<'a, std::result::Result<FeePolicyConfig, ApiError>> {
        Box::pin(crate::upsert_fee_policy(self.env, req, actor))
    }
}

async fn authorize_tool_call(
    caller: McpCaller,
    tool: &ToolSpec,
    backend: &dyn McpBackend,
) -> std::result::Result<(), McpError> {
    let (route_method, route_path) = match (caller, tool.scope) {
        (McpCaller::Admin, ToolScope::Admin { method, path }) => {
            let identity = crate::policy::AdminIdentity {
                id: "legacy-admin".to_string(),
                named: false,
            };
            if !crate::policy::admin_allowed(&identity, method, path).await {
                return Err(McpError::new(
                    McpErrorCode::Forbidden,
                    "admin role may not use this tool",
                ));
            }
            (method, path)
        }
        (McpCaller::Api, ToolScope::Api) => ("GET", "/chains"),
        (McpCaller::Admin, ToolScope::Api) => {
            return Err(McpError::new(
                McpErrorCode::Forbidden,
                "api bearer token required for this tool",
            ));
        }
        (McpCaller::Api, ToolScope::Admin { .. }) => {
            return Err(McpError::new(
                McpErrorCode::Forbidden,
                "admin bearer token required for this tool",
            ));
        }
    };

    if let Some(module) = route_module(route_method, route_path)
        && !backend.module_enabled(module)
    {
        return Err(McpError::new(
            McpErrorCode::FeatureOff,
            format!("module {} is disabled", module.name),
        ));
    }

    Ok(())
}

async fn execute_tool_call(
    caller: McpCaller,
    name: &str,
    args: Option<&Value>,
    backend: &dyn McpBackend,
) -> std::result::Result<Value, McpError> {
    let Some(tool) = TOOL_CATALOGUE.iter().find(|t| t.name == name) else {
        return Err(McpError::new(
            McpErrorCode::NotFound,
            format!("unknown tool: {name}"),
        ));
    };

    authorize_tool_call(caller, tool, backend).await?;

    match tool.name {
        "list_operators" => {
            let parsed: PaginationArgs = parse_tool_args(args)?;
            let params = PageParams {
                limit: clamp_page_limit(parsed.limit, 100, 500),
                cursor: parsed.cursor,
            };
            let (list, next_cursor) = backend.list_operators(&params).await?;
            Ok(json!({ "operators": list, "nextCursor": next_cursor }))
        }
        "create_operator" => {
            let body: CreateOperatorReq = parse_tool_args(args)?;
            let (op_name, collector) =
                validate_create_operator(&body.name, &body.operator_collector)
                    .map_err(|(_, msg)| McpError::new(McpErrorCode::InvalidInput, msg))?;
            let rec = backend.create_operator(&op_name, &collector).await?;
            Ok(json!(rec))
        }
        "list_audit_log" => {
            let parsed: PaginationArgs = parse_tool_args(args)?;
            let after = match parsed.cursor.as_deref() {
                None => None,
                Some(raw) => Some(cursor_i64(raw).ok_or_else(|| {
                    McpError::new(McpErrorCode::InvalidInput, "cursor must be an integer")
                })?),
            };
            let (logs, next_cursor) = backend
                .list_audit_log(clamp_audit_limit(parsed.limit), after)
                .await?;
            Ok(json!({ "auditLogs": logs, "nextCursor": next_cursor }))
        }
        "list_deployments" => {
            let _: EmptyArgs = parse_tool_args(args)?;
            let list = backend.list_deployments().await?;
            Ok(json!({ "deployments": list }))
        }
        "upsert_deployment" => {
            let body: FactoryDeploymentRecord = parse_tool_args(args)?;
            let rec = validate_deployment(body)
                .map_err(|(_, msg)| McpError::new(McpErrorCode::InvalidInput, msg))?;
            let stored = backend.upsert_deployment(&rec).await?;
            Ok(json!({ "status": "updated", "deployment": stored }))
        }
        "get_fee_policy" => {
            let parsed: GetFeePolicyArgs = parse_tool_args(args)?;
            let policy = backend
                .get_fee_policy(
                    parsed.chain_id,
                    &parsed.operator_collector,
                    parsed.recipient.as_deref(),
                )
                .await?;
            Ok(json!({ "policy": policy }))
        }
        "upsert_fee_policy" => {
            let body: UpsertPolicyReq = parse_tool_args(args)?;
            let normalized = backend.upsert_fee_policy(body, "admin-bearer").await?;
            Ok(json!({ "status": "updated", "policy": normalized }))
        }
        "list_supported_chains" => {
            let _: EmptyArgs = parse_tool_args(args)?;
            Ok(json!(SUPPORTED_CHAINS))
        }
        _ => Err(McpError::new(
            McpErrorCode::NotFound,
            format!("unknown tool: {name}"),
        )),
    }
}

enum ParsedRequest {
    Ready {
        id: Value,
        method: String,
        params: Option<Value>,
    },
    Early(McpOutcome),
}

fn parse_mcp_request(body: &[u8]) -> ParsedRequest {
    let req: JsonRpcRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            return ParsedRequest::Early(McpOutcome::JsonError {
                status: 400,
                body: json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!("parse error: {e}"),
                    },
                }),
            });
        }
    };

    if req.jsonrpc != "2.0" {
        return ParsedRequest::Early(McpOutcome::JsonError {
            status: 400,
            body: json!({
                "jsonrpc": "2.0",
                "id": req.id.unwrap_or(Value::Null),
                "error": {
                    "code": -32600,
                    "message": "invalid jsonrpc version; expected 2.0",
                },
            }),
        });
    }

    // JSON-RPC notifications have no `id` and expect 202 Accepted.
    let Some(id) = req.id else {
        return ParsedRequest::Early(McpOutcome::Accepted);
    };

    if let Err(e) = validate_catalogue(TOOL_CATALOGUE) {
        return ParsedRequest::Early(jsonrpc_err(
            id,
            -32603,
            format!("invalid tool catalogue: {e}"),
        ));
    }

    ParsedRequest::Ready {
        id,
        method: req.method,
        params: req.params,
    }
}

fn dispatch_non_call(caller: McpCaller, id: Value, method: &str) -> McpOutcome {
    match method {
        "initialize" => jsonrpc_ok(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {},
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": env!("CARGO_PKG_VERSION"),
                },
            }),
        ),
        "ping" => jsonrpc_ok(id, json!({})),
        "tools/list" => {
            let tools: Vec<Value> = TOOL_CATALOGUE
                .iter()
                .filter(|tool| match (caller, tool.scope) {
                    (McpCaller::Admin, ToolScope::Admin { .. })
                    | (McpCaller::Api, ToolScope::Api) => true,
                    (McpCaller::Admin, ToolScope::Api)
                    | (McpCaller::Api, ToolScope::Admin { .. }) => false,
                })
                .map(|tool| {
                    json!({
                        "name": tool.name,
                        "description": tool.description,
                        "inputSchema": (tool.input_schema)(),
                        "annotations": {
                            "readOnlyHint": tool.read_only,
                        },
                    })
                })
                .collect();
            jsonrpc_ok(id, json!({ "tools": tools }))
        }
        _ => jsonrpc_err(id, -32601, format!("method not found: {method}")),
    }
}

/// Pure, stateless JSON-RPC 2.0 / MCP request dispatcher (no backend).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn handle_mcp_json(caller: McpCaller, body: &[u8]) -> McpOutcome {
    let (id, method, params) = match parse_mcp_request(body) {
        ParsedRequest::Ready { id, method, params } => (id, method, params),
        ParsedRequest::Early(outcome) => return outcome,
    };

    if method == "tools/call" {
        let Some(name) = params
            .as_ref()
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
        else {
            let err = McpError::new(
                McpErrorCode::InvalidInput,
                "tools/call requires params.name",
            );
            return jsonrpc_ok(id, err.to_tool_result());
        };
        if TOOL_CATALOGUE.iter().all(|t| t.name != name) {
            let err = McpError::new(McpErrorCode::NotFound, format!("unknown tool: {name}"));
            return jsonrpc_ok(id, err.to_tool_result());
        }
        let err = McpError::new(McpErrorCode::Internal, "mcp backend unavailable");
        return jsonrpc_ok(id, err.to_tool_result());
    }

    dispatch_non_call(caller, id, &method)
}

/// Async JSON-RPC 2.0 / MCP request dispatcher wired to a backend.
pub(crate) async fn handle_mcp_json_with_backend(
    caller: McpCaller,
    body: &[u8],
    backend: &dyn McpBackend,
) -> McpOutcome {
    let (id, method, params) = match parse_mcp_request(body) {
        ParsedRequest::Ready { id, method, params } => (id, method, params),
        ParsedRequest::Early(outcome) => return outcome,
    };

    if method == "tools/call" {
        let Some(name) = params
            .as_ref()
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
        else {
            let err = McpError::new(
                McpErrorCode::InvalidInput,
                "tools/call requires params.name",
            );
            return jsonrpc_ok(id, err.to_tool_result());
        };
        let args = params.as_ref().and_then(|p| p.get("arguments"));
        let result = match execute_tool_call(caller, name, args, backend).await {
            Ok(val) => tool_ok(&val),
            Err(err) => err.to_tool_result(),
        };
        return jsonrpc_ok(id, result);
    }

    dispatch_non_call(caller, id, &method)
}

/// Worker HTTP handler for `/mcp` (Streamable HTTP, stateless).
#[allow(dead_code)]
pub(crate) async fn handle_http(mut req: Request, env: &Env) -> Result<Response> {
    let caller = match check_mcp_auth(&req, env).await {
        Ok(c) => c,
        Err(e) => return e.into_response(env),
    };

    if req.method() != Method::Post {
        let mut resp = crate::with_security_headers(
            Response::from_json(&json!({ "error": "method not allowed; use POST /mcp" }))?
                .with_status(405),
        )?;
        resp.headers_mut().set("Allow", "POST")?;
        return Ok(resp);
    }

    let Ok(bytes) = req.bytes().await else {
        return crate::err_json(env, 400, "failed to read request body");
    };

    let backend = WorkerMcpBackend { env };
    match handle_mcp_json_with_backend(caller, &bytes, &backend).await {
        McpOutcome::Json(body) => crate::ok_json(env, &body),
        McpOutcome::Accepted => crate::with_security_headers(Response::empty()?.with_status(202)),
        McpOutcome::JsonError { status, body } => {
            crate::with_security_headers(Response::from_json(&body)?.with_status(status))
        }
    }
}
