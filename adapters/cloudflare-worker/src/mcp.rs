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

pub(crate) use crate::mcp_catalogue::{
    McpError, McpErrorCode, TOOL_CATALOGUE, ToolScope, ToolSpec, validate_catalogue,
};

const PROTOCOL_VERSION: &str = "2025-03-26";
const SERVER_NAME: &str = "sweeproute-cloud-mcp";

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

enum PreparedDispatch {
    ToolCall {
        id: Value,
        name: String,
        args: Option<Value>,
    },
    Done(McpOutcome),
}

fn prepare_mcp_dispatch(caller: McpCaller, body: &[u8]) -> PreparedDispatch {
    let (id, method, params) = match parse_mcp_request(body) {
        ParsedRequest::Ready { id, method, params } => (id, method, params),
        ParsedRequest::Early(outcome) => return PreparedDispatch::Done(outcome),
    };

    if method != "tools/call" {
        return PreparedDispatch::Done(dispatch_non_call(caller, id, &method));
    }

    let Some(name) = params
        .as_ref()
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        let err = McpError::new(
            McpErrorCode::InvalidInput,
            "tools/call requires params.name",
        );
        return PreparedDispatch::Done(jsonrpc_ok(id, err.to_tool_result()));
    };

    let args = params.and_then(|mut p| p.as_object_mut().and_then(|o| o.remove("arguments")));
    PreparedDispatch::ToolCall { id, name, args }
}

/// Pure, stateless JSON-RPC 2.0 / MCP request dispatcher (no backend).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn handle_mcp_json(caller: McpCaller, body: &[u8]) -> McpOutcome {
    let (id, name, _args) = match prepare_mcp_dispatch(caller, body) {
        PreparedDispatch::ToolCall { id, name, args } => (id, name, args),
        PreparedDispatch::Done(outcome) => return outcome,
    };
    let err = if TOOL_CATALOGUE.iter().all(|t| t.name != name) {
        McpError::new(McpErrorCode::NotFound, format!("unknown tool: {name}"))
    } else {
        McpError::new(McpErrorCode::Internal, "mcp backend unavailable")
    };
    jsonrpc_ok(id, err.to_tool_result())
}

/// Async JSON-RPC 2.0 / MCP request dispatcher wired to a backend.
pub(crate) async fn handle_mcp_json_with_backend(
    caller: McpCaller,
    body: &[u8],
    backend: &dyn McpBackend,
) -> McpOutcome {
    let (id, name, args) = match prepare_mcp_dispatch(caller, body) {
        PreparedDispatch::ToolCall { id, name, args } => (id, name, args),
        PreparedDispatch::Done(outcome) => return outcome,
    };
    let result = match execute_tool_call(caller, &name, args.as_ref(), backend).await {
        Ok(val) => tool_ok(&val),
        Err(err) => err.to_tool_result(),
    };
    jsonrpc_ok(id, result)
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
