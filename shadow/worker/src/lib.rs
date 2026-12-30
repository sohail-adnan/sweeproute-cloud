//! Shadow Cloudflare Worker adapter for the clean SweepRoute cloud
//! control plane (CONTRACTS.md C25, C26, C27).
//!
//! Operator control only: health, operators, scoped revocable keys
//! stored as SHA-256 hashes only, signed config and licence
//! revocation, fee policy, heartbeat and catch-up audit, factory
//! deployments, and the admin panel. Merchants talk only to the
//! self-hosted operator container; merchant paths answer 410 here
//! before any authentication or database access. There is no
//! merchant route or table, no secret value stored, no master
//! wallet, and no signing key in this Worker: signed config is
//! verified against the pinned platform public key and published
//! only when that key is configured.
//!
//! This adapter is not deployed. It builds beside the live cloud
//! and is proved on a shadow Worker name before any cutover.
//! Authentication fails closed: a missing admin credential is a
//! 503, never an open door, and operator identity always comes
//! from the presented key row, never from a request body.
//! Every module is behind its own Cargo feature flag, and a
//! runtime `SHADOW_MODULE_<NAME>_ENABLED=false` variable may
//! disable a compiled module but can never enable an absent one.
//! Per-key rate limits, WAF, and bot rules belong to the
//! Cloudflare API Gateway front (C27); this Worker enforces
//! caller class, scope, and body-size limits from the same rules.

#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
#[cfg(feature = "mod-operators")]
use sweeproute_cloud_shadow::OperatorStatus;
use sweeproute_cloud_shadow::{
    AdminAuthOutcome, AdminIdentity, Identity, RouteDecision, Scope, resolve_admin_identity, route,
    sha256_hex,
};
use worker::*;

pub(crate) type ApiError = (u16, String);
pub(crate) type ApiResult<T> = std::result::Result<T, ApiError>;

/// The one clock for the shadow worker (hand-rolled list
/// row 36): unix seconds from the Worker `Date` API. Every
/// wall-clock "now" in this worker comes from here. (It cannot
/// live in the portable core crates: it needs the Worker
/// runtime.)
pub(crate) fn now_unix_seconds() -> u64 {
    (worker::Date::now().as_millis() / 1000) as u64
}

pub(crate) fn err(status: u16, message: &str) -> ApiError {
    (status, message.to_string())
}

pub(crate) fn storage_err(e: Error) -> ApiError {
    console_log!("shadow storage failure: {e}");
    err(500, "storage failure")
}

pub(crate) fn db(env: &Env) -> ApiResult<worker::d1::D1Database> {
    env.d1("DB").map_err(storage_err)
}

// ------------------------------------------------------------ pure rules

/// Who may call a route. Public is health and the static admin
/// shell only; every JSON control route needs a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerKind {
    Public,
    Admin,
    Operator,
}

/// Caller class and required operator scope for a known route.
pub fn required_caller(method: &str, path: &str) -> Option<(CallerKind, Option<Scope>)> {
    Some(match (method, path) {
        ("GET", "/health" | "/" | "/admin" | "/admin.css" | "/admin.js") => {
            (CallerKind::Public, None)
        }
        ("GET", "/operator/config") => (CallerKind::Operator, Some(Scope::ConfigRead)),
        ("POST", "/operator/heartbeat") => (CallerKind::Operator, Some(Scope::HeartbeatWrite)),
        ("POST", "/operator/credential-health") => {
            (CallerKind::Operator, Some(Scope::HeartbeatWrite))
        }
        ("POST", "/operator/catchup") => (CallerKind::Operator, Some(Scope::CatchupWrite)),
        _ if path.starts_with("/admin/") => (CallerKind::Admin, None),
        _ => return None,
    })
}

/// Body-size ceiling for a route, from the gateway rule when the
/// gateway module is compiled in, else the same ceilings by path.
pub fn max_body_bytes(method: &str, path: &str) -> usize {
    #[cfg(feature = "mod-gateway")]
    {
        if let Some(rule) = sweeproute_cloud_shadow::gateway::GATEWAY_RULES
            .iter()
            .find(|r| r.method == method && r.path == path)
        {
            return rule.max_body_bytes;
        }
    }
    match (method, path) {
        ("GET", _) => 0,
        ("POST", "/operator/catchup" | "/admin/signed-config" | "/admin/approvals") => 65_536,
        ("POST", "/admin/operators" | "/admin/policies/drafts")
        | ("PUT", "/admin/policies" | "/admin/deployments") => 16_384,
        _ => 4_096,
    }
}

/// Runtime variable that may disable one compiled module.
pub fn module_env_var(module: &str) -> String {
    format!(
        "SHADOW_MODULE_{}_ENABLED",
        module.to_ascii_uppercase().replace('-', "_")
    )
}

/// Runtime flags disable only: anything but an explicit false
/// leaves the compiled state untouched, and no value can enable
/// a module that was not compiled in.
pub fn runtime_disabled(value: Option<&str>) -> bool {
    !sweeproute_cloud_shadow::edge::env_flag_allows(value)
}

/// Decision taken before any authentication or database access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreAuth {
    Health,
    MerchantTombstone,
    NotFound,
    TooLarge,
    Module(&'static str),
}

pub fn pre_auth(method: &str, path: &str, body_bytes: usize, runtime_off: bool) -> PreAuth {
    match route(method, path) {
        RouteDecision::Health => PreAuth::Health,
        RouteDecision::MerchantTombstone => PreAuth::MerchantTombstone,
        RouteDecision::NotFound => PreAuth::NotFound,
        RouteDecision::Module(name) => {
            if runtime_off {
                PreAuth::NotFound
            } else if body_bytes > max_body_bytes(method, path) {
                PreAuth::TooLarge
            } else {
                PreAuth::Module(name)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminAuth {
    Allow,
    /// No admin credential configured: fail closed.
    NotConfigured,
    Denied,
}

/// Fail-closed admin bearer check. Comparison is constant-time
/// over SHA-256 hashes, so neither length nor prefix leaks.
pub fn admin_auth_decision(presented: Option<&str>, configured: Option<&str>) -> AdminAuth {
    let Some(configured) = configured.filter(|s| !s.is_empty()) else {
        return AdminAuth::NotConfigured;
    };
    let Some(presented) = presented.filter(|s| !s.is_empty()) else {
        return AdminAuth::Denied;
    };
    let a = sha256_hex(presented.as_bytes());
    let b = sha256_hex(configured.as_bytes());
    if a.as_bytes().ct_eq(b.as_bytes()).unwrap_u8() == 1 {
        AdminAuth::Allow
    } else {
        AdminAuth::Denied
    }
}

pub fn bearer_token(header: Option<&str>) -> Option<&str> {
    sweeproute_cloud_shadow::edge::parse_bearer(header)
}

/// Stored operator key row joined with its operator status.
/// Typed row for the single-column reads that used to
/// deserialize into a loose `serde_json::Value` and pull fields
/// out by string key (hand-rolled list row 9).
#[derive(Debug, Clone, Deserialize)]
pub struct IdRow {
    pub id: String,
}

/// Typed epoch row (row 9).
#[derive(Debug, Clone, Deserialize)]
pub struct EpochRow {
    pub epoch: u64,
}

/// Typed operator-id row (row 9).
#[derive(Debug, Clone, Deserialize)]
pub struct OperatorIdRow {
    pub operator_id: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct KeyRow {
    pub operator_id: String,
    pub key_hash: String,
    pub scopes: String,
    pub revoked: i64,
    pub status: String,
}

pub fn parse_scopes(stored: &str) -> ApiResult<Vec<Scope>> {
    serde_json::from_str::<Vec<Scope>>(stored)
        .map_err(|_| err(500, "stored key scopes are invalid"))
}

pub fn scopes_json(scopes: &[Scope]) -> ApiResult<String> {
    serde_json::to_string(scopes).map_err(|_| err(500, "scope encoding failed"))
}

/// Authenticate a presented operator secret against its stored
/// hash. The secret itself is never stored or compared directly.
pub fn operator_identity(row: &KeyRow, presented_secret_hex: &str) -> ApiResult<Identity> {
    if row.revoked != 0 {
        return Err(err(401, "operator key revoked"));
    }
    if row.status != "active" {
        return Err(err(403, "operator suspended"));
    }
    let secret =
        hex::decode(presented_secret_hex.trim()).map_err(|_| err(401, "operator key invalid"))?;
    if secret.len() < 32 {
        return Err(err(401, "operator key invalid"));
    }
    let presented = sha256_hex(&secret);
    if presented
        .as_bytes()
        .ct_eq(row.key_hash.as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(err(401, "operator key invalid"));
    }
    Ok(Identity {
        operator_id: row.operator_id.clone(),
        scopes: parse_scopes(&row.scopes)?,
    })
}

/// Platform public key for signed-config verification. Absent or
/// malformed configuration fails closed at publish time.
pub fn platform_public_key(configured: Option<&str>) -> ApiResult<[u8; 32]> {
    let configured = configured
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err(503, "platform public key not configured"))?;
    let bytes =
        hex::decode(configured).map_err(|_| err(503, "platform public key not configured"))?;
    bytes
        .try_into()
        .map_err(|_| err(503, "platform public key not configured"))
}

// ------------------------------------------------------------ responses

pub(crate) fn json_response<T: Serialize>(status: u16, value: &T) -> Result<Response> {
    let mut resp = Response::from_json(value)?.with_status(status);
    resp.headers_mut().set("Cache-Control", "no-store")?;
    for (name, value) in sweeproute_cloud_shadow::security_headers::SECURITY_HEADERS {
        resp.headers_mut().set(name, value)?;
    }
    Ok(resp)
}

pub(crate) fn error_response(status: u16, message: &str) -> Result<Response> {
    json_response(status, &serde_json::json!({ "error": message }))
}

pub(crate) fn text_response(content_type: &str, body: &str) -> Result<Response> {
    let mut resp = Response::ok(body)?;
    resp.headers_mut().set("Content-Type", content_type)?;
    resp.headers_mut().set("Cache-Control", "no-store")?;
    for (name, value) in sweeproute_cloud_shadow::security_headers::SECURITY_HEADERS {
        resp.headers_mut().set(name, value)?;
    }
    Ok(resp)
}

// ------------------------------------------------------------ fetch entry

#[cfg(target_arch = "wasm32")]
#[event(fetch)]
pub async fn main(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    match handle(req, env).await {
        Ok(resp) => Ok(resp),
        Err((status, message)) => error_response(status, &message),
    }
}

fn method_str(method: &Method) -> &'static str {
    match method {
        Method::Get => "GET",
        Method::Post => "POST",
        Method::Put => "PUT",
        Method::Delete => "DELETE",
        _ => "",
    }
}

async fn handle(mut req: Request, env: Env) -> ApiResult<Response> {
    let method = method_str(&req.method());
    let path = req.path();
    // The route table matches on the path only, so the search
    // route's `q` parameter is read from the URL here and passed
    // through dispatch to its handler.
    let query = req
        .url()
        .map(|url| {
            url.query_pairs()
                .find(|(key, _)| key == "q")
                .map(|(_, value)| value.into_owned())
                .unwrap_or_default()
        })
        .unwrap_or_default();
    let raw_query = req
        .url()
        .map(|url| url.query().unwrap_or_default().to_string())
        .unwrap_or_default();
    // Same pass-through pattern as `q`: the region-switch list
    // route takes its operatorId from the query string.
    let operator_id_query = req
        .url()
        .map(|url| {
            url.query_pairs()
                .find(|(key, _)| key == "operatorId")
                .map(|(_, value)| value.into_owned())
                .unwrap_or_default()
        })
        .unwrap_or_default();
    let declared = req
        .headers()
        .get("Content-Length")
        .map_err(storage_err)?
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let module_name = match route(method, &path) {
        RouteDecision::Module(name) => Some(name),
        _ => None,
    };
    let runtime_off = module_name.is_some_and(|name| {
        runtime_disabled(
            env.var(&module_env_var(name))
                .ok()
                .map(|v| v.to_string())
                .as_deref(),
        )
    });
    match pre_auth(method, &path, declared, runtime_off) {
        PreAuth::Health => {
            return json_response(200, &serde_json::json!({ "status": "ok" })).map_err(storage_err);
        }
        PreAuth::MerchantTombstone => {
            return Err(err(
                410,
                "merchants use their self-hosted operator container, never this cloud",
            ));
        }
        PreAuth::NotFound => return Err(err(404, "route not found")),
        PreAuth::TooLarge => return Err(err(413, "request body too large")),
        PreAuth::Module(_) => {}
    }
    let body = if method == "GET" {
        String::new()
    } else {
        let text = req.text().await.map_err(storage_err)?;
        if text.len() > max_body_bytes(method, &path) {
            return Err(err(413, "request body too large"));
        }
        text
    };
    let (caller, scope) =
        required_caller(method, &path).ok_or_else(|| err(404, "route not found"))?;
    let admin = match caller {
        CallerKind::Admin => Some(check_admin(&req, &env)?),
        _ => None,
    };
    // With mod-policy compiled in, Casbin decides admin route
    // access (named vs legacy role). Compiled out, the typed core
    // policy stands alone. Same matrix, held by tests on both
    // sides; see the shared policy crate (crates/policy) for the
    // runtime proof record.
    #[cfg(feature = "mod-policy")]
    if let Some(admin_identity) = &admin {
        let shared_admin = sweeproute_policy::AdminIdentity {
            id: admin_identity.id.clone(),
            named: admin_identity.named,
        };
        if !sweeproute_policy::admin_allowed(&shared_admin, method, &path).await {
            return Err(err(403, "admin role may not use this route"));
        }
    }
    let identity = match caller {
        CallerKind::Public => None,
        CallerKind::Admin => None,
        CallerKind::Operator => {
            let identity = check_operator(&req, &env).await?;
            if let Some(scope) = scope {
                #[cfg(not(feature = "mod-policy"))]
                identity
                    .require(scope)
                    .map_err(|_| err(403, "operator key scope missing"))?;
                #[cfg(feature = "mod-policy")]
                {
                    let _ = scope;
                    // The Casbin policy lives once in the shared
                    // sweeproute-policy crate (crates/policy); the
                    // shadow core identity is converted field by
                    // field so both workers decide identically.
                    let shared_identity = sweeproute_policy::Identity {
                        operator_id: identity.operator_id.clone(),
                        scopes: identity
                            .scopes
                            .iter()
                            .map(|s| match s {
                                Scope::ConfigRead => sweeproute_policy::Scope::ConfigRead,
                                Scope::HeartbeatWrite => sweeproute_policy::Scope::HeartbeatWrite,
                                Scope::CatchupWrite => sweeproute_policy::Scope::CatchupWrite,
                            })
                            .collect(),
                    };
                    if !sweeproute_policy::operator_allowed(&shared_identity, method, &path).await {
                        return Err(err(403, "operator key scope missing"));
                    }
                }
            }
            Some(identity)
        }
    };
    let actor = admin.as_ref().map_or("unknown", |a| a.id.as_str());
    dispatch(
        method,
        &path,
        &body,
        &env,
        identity.as_ref(),
        admin.as_ref(),
        actor,
        &query,
        &raw_query,
        &operator_id_query,
    )
    .await
}

fn check_admin(req: &Request, env: &Env) -> ApiResult<AdminIdentity> {
    let header = req.headers().get("Authorization").map_err(storage_err)?;
    let identities = env
        .secret("ADMIN_IDENTITIES_JSON")
        .ok()
        .map(|s| s.to_string());
    let legacy = env.secret("ADMIN_AUTH_TOKEN").ok().map(|s| s.to_string());
    match resolve_admin_identity(
        bearer_token(header.as_deref()),
        identities.as_deref(),
        legacy.as_deref(),
    ) {
        AdminAuthOutcome::Allow(identity) => Ok(identity),
        AdminAuthOutcome::NotConfigured => Err(err(503, "admin credential not configured")),
        AdminAuthOutcome::Denied => Err(err(401, "admin credential invalid")),
    }
}

async fn check_operator(req: &Request, env: &Env) -> ApiResult<Identity> {
    let key_id = req
        .headers()
        .get("X-Operator-Key-Id")
        .map_err(storage_err)?
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| err(401, "operator key invalid"))?;
    let header = req.headers().get("Authorization").map_err(storage_err)?;
    let presented =
        bearer_token(header.as_deref()).ok_or_else(|| err(401, "operator key invalid"))?;
    let row = db(env)?
        .prepare(
            "SELECT k.operator_id AS operator_id, k.key_hash AS key_hash, \
                    k.scopes AS scopes, k.revoked AS revoked, o.status AS status \
             FROM operator_keys k JOIN operators o ON o.id = k.operator_id \
             WHERE k.id = ?1",
        )
        .bind(&[key_id.trim().into()])
        .map_err(storage_err)?
        .first::<KeyRow>(None)
        .await
        .map_err(storage_err)?
        .ok_or_else(|| err(401, "operator key invalid"))?;
    operator_identity(&row, presented)
}

pub(crate) fn parse_body<T: for<'de> Deserialize<'de>>(body: &str) -> ApiResult<T> {
    // One parser rule for both workers (hand-rolled list row 10):
    // the live worker's parse_json_body approach — path-tracked
    // deserialization via serde_path_to_error — so a schema error
    // names the field instead of one flat message for everything.
    // A syntax error keeps the flat message.
    let value: serde_json::Value =
        serde_json::from_str(body).map_err(|_| err(400, "invalid request body"))?;
    serde_path_to_error::deserialize(value).map_err(|e| {
        let path = e.path().to_string();
        if path.is_empty() {
            err(400, "invalid request body")
        } else {
            err(400, &format!("invalid request body at {path}"))
        }
    })
}

async fn dispatch(
    method: &str,
    path: &str,
    body: &str,
    env: &Env,
    identity: Option<&Identity>,
    admin: Option<&AdminIdentity>,
    actor: &str,
    query: &str,
    raw_query: &str,
    operator_id_query: &str,
) -> ApiResult<Response> {
    let _ = (body, env, identity, query);
    match (method, path) {
        #[cfg(feature = "mod-admin-ui")]
        ("GET", "/admin") => text_response(
            "text/html; charset=utf-8",
            sweeproute_cloud_shadow::ADMIN_HTML,
        )
        .map_err(storage_err),
        #[cfg(feature = "mod-admin-ui")]
        ("GET", "/admin.css") => text_response(
            "text/css; charset=utf-8",
            sweeproute_cloud_shadow::ADMIN_CSS,
        )
        .map_err(storage_err),
        #[cfg(feature = "mod-admin-ui")]
        ("GET", "/admin.js") => text_response(
            "application/javascript; charset=utf-8",
            sweeproute_cloud_shadow::ADMIN_JS,
        )
        .map_err(storage_err),
        #[cfg(feature = "mod-operators")]
        ("GET", "/admin/operators") => list_operators(env, raw_query).await,
        #[cfg(feature = "mod-operators")]
        ("POST", "/admin/operators") => create_operator(body, env, actor).await,
        #[cfg(feature = "mod-keys")]
        ("GET", "/admin/operators/keys") => list_keys(env).await,
        #[cfg(feature = "mod-keys")]
        ("POST", "/admin/operators/keys") => issue_key(body, env, actor).await,
        #[cfg(feature = "mod-keys")]
        ("DELETE", "/admin/operators/keys") => revoke_key(body, env, actor).await,
        #[cfg(feature = "mod-signed-config")]
        ("GET", "/operator/config") => operator_config(env, identity).await,
        #[cfg(feature = "mod-signed-config")]
        ("POST", "/admin/signed-config") => publish_signed_config(body, env, actor).await,
        #[cfg(feature = "mod-signed-config")]
        ("POST", "/admin/licence/revoke") => revoke_licence(body, env, actor).await,
        #[cfg(feature = "mod-signed-config")]
        ("GET", "/admin/licences") => list_licences(env).await,
        #[cfg(feature = "mod-signed-config")]
        ("GET", "/admin/revoked-count") => revoked_count(env).await,
        #[cfg(feature = "mod-signed-config")]
        ("POST", "/admin/approvals") => create_pending_action(body, env, admin).await,
        #[cfg(feature = "mod-signed-config")]
        ("GET", "/admin/approvals") => list_pending_actions(env).await,
        #[cfg(feature = "mod-signed-config")]
        ("POST", "/admin/approvals/approve") => approve_pending_action(body, env, admin).await,
        #[cfg(feature = "mod-signed-config")]
        ("GET", "/admin/region-switches") => list_region_switches(env, operator_id_query).await,
        #[cfg(feature = "mod-signed-config")]
        ("PUT", "/admin/region-switches") => set_region_switch(body, env, actor).await,
        #[cfg(feature = "mod-signed-config")]
        ("DELETE", "/admin/region-switches") => clear_region_switch(body, env, actor).await,
        #[cfg(feature = "mod-fee-policy")]
        ("POST", "/admin/policies/drafts") => create_fee_draft(body, env, admin).await,
        #[cfg(feature = "mod-fee-policy")]
        ("GET", "/admin/policies/drafts") => list_fee_drafts(env).await,
        #[cfg(feature = "mod-fee-policy")]
        ("POST", "/admin/policies/drafts/preview") => preview_fee_draft(body, env).await,
        #[cfg(feature = "mod-fee-policy")]
        ("POST", "/admin/policies/drafts/submit") => submit_fee_draft(body, env, admin).await,
        #[cfg(feature = "mod-fee-policy")]
        ("POST", "/admin/policies/drafts/approve") => approve_fee_draft(body, env, admin).await,
        #[cfg(feature = "mod-fee-policy")]
        ("POST", "/admin/policies/drafts/apply") => apply_fee_draft(body, env, admin).await,
        #[cfg(feature = "mod-fee-policy")]
        ("GET", "/admin/policies") => list_policies(env, raw_query).await,
        #[cfg(feature = "mod-fee-policy")]
        ("GET", "/admin/policies/tiers") => list_weekly_tiers(env).await,
        #[cfg(feature = "mod-fee-policy")]
        ("PUT", "/admin/policies") => upsert_policy(body, env, actor).await,
        #[cfg(feature = "mod-fee-policy")]
        ("GET", "/admin/audit-log") => list_audit(env, raw_query).await,
        #[cfg(feature = "mod-search")]
        ("GET", "/admin/search") => search_audit(env, query).await,
        #[cfg(feature = "mod-deployments")]
        ("GET", "/admin/deployments") => list_deployments(env, raw_query).await,
        #[cfg(feature = "mod-deployments")]
        ("PUT", "/admin/deployments") => upsert_deployment(body, env, actor).await,
        #[cfg(feature = "mod-heartbeat")]
        ("GET", "/admin/heartbeats") => list_heartbeats(env).await,
        #[cfg(feature = "mod-heartbeat")]
        ("POST", "/operator/credential-health") => report_secret_health(body, env, identity).await,
        #[cfg(feature = "mod-heartbeat")]
        ("GET", "/admin/credential-health") => list_secret_health(env).await,
        #[cfg(feature = "mod-heartbeat")]
        ("POST", "/operator/heartbeat") => heartbeat(body, env, identity).await,
        #[cfg(feature = "mod-heartbeat")]
        ("POST", "/operator/catchup") => catchup(body, env, identity).await,
        _ => Err(err(404, "route not found")),
    }
}

pub(crate) fn ok<T: Serialize>(value: &T) -> ApiResult<Response> {
    json_response(200, value).map_err(storage_err)
}

/// Audit row for an admin write, batched with the write itself so
/// an admin change never lands without its audit entry. Detail
/// carries ids and epochs only, never secret material.
#[allow(dead_code)]
pub(crate) fn audit_stmt(
    database: &worker::d1::D1Database,
    actor: &str,
    action: &str,
    detail: String,
) -> ApiResult<worker::d1::D1PreparedStatement> {
    database
        .prepare("INSERT INTO fee_policy_audit_log (actor, action, detail) VALUES (?1, ?2, ?3)")
        .bind(&[actor.into(), action.into(), detail.into()])
        .map_err(storage_err)
}

mod approvals;
mod handlers;
mod lists;
mod region_switches;
mod services;
use approvals::*;
use handlers::*;
use lists::*;
use region_switches::*;
use services::*;

#[cfg(test)]
mod tests;
