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

use serde::Deserialize;
use serde_json::{Value, json};
use worker::{Env, Method, Request, Response, Result};

use crate::ApiError;
use crate::auth::{
    AdminAuth, admin_auth_decision, bearer_authorized, is_rate_limited, presented_bearer,
    rate_limit_bucket,
};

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

/// Empty tool catalogue for foundation packet MCP-C1.
/// Tool packets MCP-C3 and MCP-C4 populate this catalogue.
pub(crate) const TOOL_CATALOGUE: &[ToolSpec] = &[];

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
        return Err(ApiError::TooManyRequests(
            "rate limit exceeded".to_string(),
        ));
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

/// Pure, stateless JSON-RPC 2.0 / MCP request dispatcher.
pub(crate) fn handle_mcp_json(caller: McpCaller, body: &[u8]) -> McpOutcome {
    let req: JsonRpcRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            return McpOutcome::JsonError {
                status: 400,
                body: json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!("parse error: {e}"),
                    },
                }),
            };
        }
    };

    if req.jsonrpc != "2.0" {
        return McpOutcome::JsonError {
            status: 400,
            body: json!({
                "jsonrpc": "2.0",
                "id": req.id.unwrap_or(Value::Null),
                "error": {
                    "code": -32600,
                    "message": "invalid jsonrpc version; expected 2.0",
                },
            }),
        };
    }

    // JSON-RPC notifications have no `id` and expect 202 Accepted.
    let Some(id) = req.id else {
        return McpOutcome::Accepted;
    };

    if let Err(e) = validate_catalogue(TOOL_CATALOGUE) {
        return jsonrpc_err(id, -32603, format!("invalid tool catalogue: {e}"));
    }

    match req.method.as_str() {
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
        "tools/call" => {
            let Some(name) = req
                .params
                .as_ref()
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
            else {
                let err = McpError::new(McpErrorCode::InvalidInput, "tools/call requires params.name");
                return jsonrpc_ok(id, err.to_tool_result());
            };
            let Some(_tool) = TOOL_CATALOGUE.iter().find(|t| t.name == name) else {
                let err = McpError::new(McpErrorCode::NotFound, format!("unknown tool: {name}"));
                return jsonrpc_ok(id, err.to_tool_result());
            };
            let err = McpError::new(McpErrorCode::NotFound, format!("unknown tool: {name}"));
            jsonrpc_ok(id, err.to_tool_result())
        }
        _ => jsonrpc_err(id, -32601, format!("method not found: {}", req.method)),
    }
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

    let bytes = match req.bytes().await {
        Ok(b) => b,
        Err(_) => {
            return crate::err_json(env, 400, "failed to read request body");
        }
    };

    match handle_mcp_json(caller, &bytes) {
        McpOutcome::Json(body) => crate::ok_json(env, &body),
        McpOutcome::Accepted => crate::with_security_headers(Response::empty()?.with_status(202)),
        McpOutcome::JsonError { status, body } => {
            crate::with_security_headers(Response::from_json(&body)?.with_status(status))
        }
    }
}
