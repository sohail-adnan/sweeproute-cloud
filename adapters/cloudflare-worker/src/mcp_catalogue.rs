//! Cloud MCP tool catalogue, error vocabulary, and fail-closed validation.

use std::collections::BTreeSet;

use serde_json::{Value, json};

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
