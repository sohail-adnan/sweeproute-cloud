//! Cloudflare API Gateway front for the shadow control core
//! (CONTRACTS.md C27, Sohail 2026-12-27).
//!
//! The only path is merchant to operator container to Cloudflare
//! API Gateway to Cloud Control Core, and only for control,
//! config, heartbeat, and audit. Merchants never call the cloud
//! directly: there is no merchant credential type, merchant paths
//! answer 410 at the gateway, and every control route requires an
//! operator-scoped key or the admin credential. The gateway layer
//! owns operator authentication, scoped-key checks, rate limits,
//! WAF and bot rules where Cloudflare provides them, request
//! validation, and audit; the core behind it stays small.
//!
//! This module is the gateway contract as code. It is not
//! deployed; the shadow Worker and gateway provisioning are the
//! cutover slice, after shadow proof.

use crate::{RouteDecision, Scope, route};

/// One gateway route rule: exact method and path, who may call it,
/// the scope it needs, and its per-key rate limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayRule {
    pub method: &'static str,
    pub path: &'static str,
    pub caller: Caller,
    pub scope: Option<Scope>,
    pub rate_limit_per_minute: u32,
    pub max_body_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    /// Self-hosted operator container, with a scoped operator key.
    OperatorContainer,
    /// Platform admin, with the distinct admin credential.
    Admin,
    /// Public health only.
    Public,
}

pub const GATEWAY_RULES: &[GatewayRule] = &[
    GatewayRule {
        method: "GET",
        path: "/",
        caller: Caller::Public,
        scope: None,
        rate_limit_per_minute: 600,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "GET",
        path: "/health",
        caller: Caller::Public,
        scope: None,
        rate_limit_per_minute: 600,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "GET",
        path: "/operator/config",
        caller: Caller::OperatorContainer,
        scope: Some(Scope::ConfigRead),
        rate_limit_per_minute: 60,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "POST",
        path: "/operator/heartbeat",
        caller: Caller::OperatorContainer,
        scope: Some(Scope::HeartbeatWrite),
        rate_limit_per_minute: 120,
        max_body_bytes: 4_096,
    },
    GatewayRule {
        method: "POST",
        path: "/operator/catchup",
        caller: Caller::OperatorContainer,
        scope: Some(Scope::CatchupWrite),
        rate_limit_per_minute: 120,
        max_body_bytes: 65_536,
    },
    GatewayRule {
        method: "POST",
        path: "/operator/credential-health",
        caller: Caller::OperatorContainer,
        scope: Some(Scope::HeartbeatWrite),
        rate_limit_per_minute: 120,
        max_body_bytes: 4_096,
    },
    GatewayRule {
        method: "GET",
        path: "/admin/heartbeats",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 60,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "GET",
        path: "/admin/credential-health",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 60,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "POST",
        path: "/operator/heartbeat/reconcile",
        caller: Caller::OperatorContainer,
        scope: Some(Scope::HeartbeatWrite),
        rate_limit_per_minute: 120,
        max_body_bytes: 262_144,
    },
    GatewayRule {
        method: "GET",
        path: "/admin/operators",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 60,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "POST",
        path: "/admin/operators",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 30,
        max_body_bytes: 16_384,
    },
    GatewayRule {
        method: "GET",
        path: "/admin/operators/keys",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 60,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "POST",
        path: "/admin/operators/keys",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 30,
        max_body_bytes: 4_096,
    },
    GatewayRule {
        method: "DELETE",
        path: "/admin/operators/keys",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 30,
        max_body_bytes: 4_096,
    },
    GatewayRule {
        method: "POST",
        path: "/admin/signed-config",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 10,
        max_body_bytes: 65_536,
    },
    GatewayRule {
        method: "GET",
        path: "/admin/region-switches",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 60,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "PUT",
        path: "/admin/region-switches",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 30,
        max_body_bytes: 4_096,
    },
    GatewayRule {
        method: "DELETE",
        path: "/admin/region-switches",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 30,
        max_body_bytes: 4_096,
    },
    GatewayRule {
        method: "POST",
        path: "/admin/licence/revoke",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 10,
        max_body_bytes: 4_096,
    },
    GatewayRule {
        method: "GET",
        path: "/admin/licences",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 60,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "GET",
        path: "/admin/revoked-count",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 60,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "GET",
        path: "/admin/policies",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 60,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "GET",
        path: "/admin/policies/tiers",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 60,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "PUT",
        path: "/admin/policies",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 30,
        max_body_bytes: 16_384,
    },
    GatewayRule {
        method: "GET",
        path: "/admin/audit-log",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 60,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "GET",
        path: "/admin/search",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 60,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "GET",
        path: "/admin/deployments",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 60,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "PUT",
        path: "/admin/deployments",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 30,
        max_body_bytes: 16_384,
    },
    GatewayRule {
        method: "GET",
        path: "/admin",
        caller: Caller::Public,
        scope: None,
        rate_limit_per_minute: 120,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "GET",
        path: "/admin.css",
        caller: Caller::Public,
        scope: None,
        rate_limit_per_minute: 120,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "GET",
        path: "/admin.js",
        caller: Caller::Public,
        scope: None,
        rate_limit_per_minute: 120,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "POST",
        path: "/admin/policies/drafts",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 30,
        max_body_bytes: 16_384,
    },
    GatewayRule {
        method: "GET",
        path: "/admin/policies/drafts",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 60,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "POST",
        path: "/admin/policies/drafts/preview",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 30,
        max_body_bytes: 4_096,
    },
    GatewayRule {
        method: "POST",
        path: "/admin/policies/drafts/submit",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 30,
        max_body_bytes: 4_096,
    },
    GatewayRule {
        method: "POST",
        path: "/admin/policies/drafts/approve",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 30,
        max_body_bytes: 4_096,
    },
    GatewayRule {
        method: "POST",
        path: "/admin/policies/drafts/apply",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 30,
        max_body_bytes: 4_096,
    },
    GatewayRule {
        method: "POST",
        path: "/admin/approvals",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 30,
        max_body_bytes: 65_536,
    },
    GatewayRule {
        method: "GET",
        path: "/admin/approvals",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 60,
        max_body_bytes: 0,
    },
    GatewayRule {
        method: "POST",
        path: "/admin/approvals/approve",
        caller: Caller::Admin,
        scope: None,
        rate_limit_per_minute: 30,
        max_body_bytes: 4_096,
    },
];

/// Edge protections the gateway provisioning must enable where
/// Cloudflare provides them. Recorded as code so the cutover
/// slice cannot silently skip one.
pub const EDGE_PROTECTIONS: &[&str] = &[
    "waf-managed-rules",
    "bot-management",
    "rate-limit-per-key",
    "rate-limit-per-ip",
    "request-body-size-limit",
    "schema-validation",
    "audit-log-every-admin-write",
    "tls-only",
];

#[derive(Debug, PartialEq, Eq)]
pub enum GatewayDecision {
    Allow(&'static GatewayRule),
    /// Merchant path: merchants use their operator container.
    MerchantDirectDenied,
    /// Unknown or disabled-module route.
    NotFound,
    /// Body larger than the rule allows.
    TooLarge,
    /// Caller class or scope does not match the rule.
    Forbidden,
}

/// Pure gateway decision, evaluated before the core sees a
/// request. `caller` is the authenticated caller class and
/// `scopes` the scopes on the presented operator key.
pub fn decide(
    method: &str,
    path: &str,
    caller: Caller,
    scopes: &[Scope],
    body_bytes: usize,
) -> GatewayDecision {
    match route(method, path) {
        RouteDecision::MerchantTombstone => return GatewayDecision::MerchantDirectDenied,
        RouteDecision::NotFound => return GatewayDecision::NotFound,
        RouteDecision::Health | RouteDecision::Module(_) => {}
    }
    let Some(rule) = GATEWAY_RULES
        .iter()
        .find(|r| r.method == method && r.path == path)
    else {
        return GatewayDecision::NotFound;
    };
    if caller != rule.caller {
        return GatewayDecision::Forbidden;
    }
    if let Some(scope) = rule.scope {
        if !scopes.contains(&scope) {
            return GatewayDecision::Forbidden;
        }
    }
    if body_bytes > rule.max_body_bytes {
        return GatewayDecision::TooLarge;
    }
    GatewayDecision::Allow(rule)
}

/// Native Rust libraries only: every cryptographic, encoding, and
/// comparison primitive in this crate comes from a maintained
/// library, never hand-rolled code.
pub const NATIVE_LIBRARIES: &[(&str, &str)] = &[
    ("ed25519-dalek", "signed config verification"),
    ("sha2", "operator key hashing and export hash"),
    ("subtle", "constant-time key hash comparison"),
    ("hex", "hex encoding"),
    ("serde", "wire shapes"),
    ("serde_json", "canonical config bytes and export"),
    ("thiserror", "typed errors"),
    (
        "sweeproute-core",
        "shared fee math, caps, and chain registry",
    ),
];
