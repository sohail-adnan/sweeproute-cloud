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
use sweeproute_cloud_shadow::{route, sha256_hex, Identity, RouteDecision, Scope};
use worker::*;

type ApiError = (u16, String);
type ApiResult<T> = std::result::Result<T, ApiError>;

fn err(status: u16, message: &str) -> ApiError {
    (status, message.to_string())
}

fn storage_err(e: Error) -> ApiError {
    console_log!("shadow storage failure: {e}");
    err(500, "storage failure")
}

fn db(env: &Env) -> ApiResult<worker::d1::D1Database> {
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
        ("POST", "/operator/catchup" | "/admin/signed-config") => 65_536,
        ("POST", "/admin/operators") | ("PUT", "/admin/policies" | "/admin/deployments") => 16_384,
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
    matches!(
        value.map(str::trim),
        Some(v) if v.eq_ignore_ascii_case("false") || v == "0"
    )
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
    header
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Stored operator key row joined with its operator status.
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

fn json_response<T: Serialize>(status: u16, value: &T) -> Result<Response> {
    let mut resp = Response::from_json(value)?.with_status(status);
    resp.headers_mut().set("Cache-Control", "no-store")?;
    resp.headers_mut()
        .set("X-Content-Type-Options", "nosniff")?;
    Ok(resp)
}

fn error_response(status: u16, message: &str) -> Result<Response> {
    json_response(status, &serde_json::json!({ "error": message }))
}

fn text_response(content_type: &str, body: &str) -> Result<Response> {
    let mut resp = Response::ok(body)?;
    resp.headers_mut().set("Content-Type", content_type)?;
    resp.headers_mut().set("Cache-Control", "no-store")?;
    resp.headers_mut()
        .set("X-Content-Type-Options", "nosniff")?;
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
            return json_response(200, &serde_json::json!({ "status": "ok" })).map_err(storage_err)
        }
        PreAuth::MerchantTombstone => {
            return Err(err(
                410,
                "merchants use their self-hosted operator container, never this cloud",
            ))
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
    let identity = match caller {
        CallerKind::Public => None,
        CallerKind::Admin => {
            check_admin(&req, &env)?;
            None
        }
        CallerKind::Operator => {
            let identity = check_operator(&req, &env).await?;
            if let Some(scope) = scope {
                identity
                    .require(scope)
                    .map_err(|_| err(403, "operator key scope missing"))?;
            }
            Some(identity)
        }
    };
    dispatch(method, &path, &body, &env, identity.as_ref()).await
}

fn check_admin(req: &Request, env: &Env) -> ApiResult<()> {
    let header = req.headers().get("Authorization").map_err(storage_err)?;
    let configured = env.secret("ADMIN_AUTH_TOKEN").ok().map(|s| s.to_string());
    match admin_auth_decision(bearer_token(header.as_deref()), configured.as_deref()) {
        AdminAuth::Allow => Ok(()),
        AdminAuth::NotConfigured => Err(err(503, "admin credential not configured")),
        AdminAuth::Denied => Err(err(401, "admin credential invalid")),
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

fn parse_body<T: for<'de> Deserialize<'de>>(body: &str) -> ApiResult<T> {
    serde_json::from_str(body).map_err(|_| err(400, "invalid request body"))
}

async fn dispatch(
    method: &str,
    path: &str,
    body: &str,
    env: &Env,
    identity: Option<&Identity>,
) -> ApiResult<Response> {
    let _ = (body, env, identity);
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
            "body{font-family:system-ui,sans-serif;margin:2rem}\n",
        )
        .map_err(storage_err),
        #[cfg(feature = "mod-admin-ui")]
        ("GET", "/admin.js") => text_response(
            "application/javascript; charset=utf-8",
            "// Shadow admin shell. No token is stored in this page.\n",
        )
        .map_err(storage_err),
        #[cfg(feature = "mod-operators")]
        ("GET", "/admin/operators") => list_operators(env).await,
        #[cfg(feature = "mod-operators")]
        ("POST", "/admin/operators") => create_operator(body, env).await,
        #[cfg(feature = "mod-keys")]
        ("POST", "/admin/operators/keys") => issue_key(body, env).await,
        #[cfg(feature = "mod-keys")]
        ("DELETE", "/admin/operators/keys") => revoke_key(body, env).await,
        #[cfg(feature = "mod-signed-config")]
        ("GET", "/operator/config") => operator_config(env, identity).await,
        #[cfg(feature = "mod-signed-config")]
        ("POST", "/admin/signed-config") => publish_signed_config(body, env).await,
        #[cfg(feature = "mod-signed-config")]
        ("POST", "/admin/licence/revoke") => revoke_licence(body, env).await,
        #[cfg(feature = "mod-fee-policy")]
        ("GET", "/admin/policies") => list_policies(env).await,
        #[cfg(feature = "mod-fee-policy")]
        ("PUT", "/admin/policies") => upsert_policy(body, env).await,
        #[cfg(feature = "mod-fee-policy")]
        ("GET", "/admin/audit-log") => list_audit(env).await,
        #[cfg(feature = "mod-deployments")]
        ("GET", "/admin/deployments") => list_deployments(env).await,
        #[cfg(feature = "mod-deployments")]
        ("PUT", "/admin/deployments") => upsert_deployment(body, env).await,
        #[cfg(feature = "mod-heartbeat")]
        ("POST", "/operator/heartbeat") => heartbeat(body, env, identity).await,
        #[cfg(feature = "mod-heartbeat")]
        ("POST", "/operator/catchup") => catchup(body, env, identity).await,
        _ => Err(err(404, "route not found")),
    }
}

fn ok<T: Serialize>(value: &T) -> ApiResult<Response> {
    json_response(200, value).map_err(storage_err)
}

/// Audit row for an admin write, batched with the write itself so
/// an admin change never lands without its audit entry. Detail
/// carries ids and epochs only, never secret material.
#[allow(dead_code)]
fn audit_stmt(
    database: &worker::d1::D1Database,
    action: &str,
    detail: String,
) -> ApiResult<worker::d1::D1PreparedStatement> {
    database
        .prepare("INSERT INTO fee_policy_audit_log (actor, action, detail) VALUES (?1, ?2, ?3)")
        .bind(&["admin-bearer".into(), action.into(), detail.into()])
        .map_err(storage_err)
}

// ------------------------------------------------------------ operators

#[cfg(feature = "mod-operators")]
#[derive(Deserialize)]
struct OperatorRow {
    id: String,
    name: String,
    collector: String,
    status: String,
}

#[cfg(feature = "mod-operators")]
async fn list_operators(env: &Env) -> ApiResult<Response> {
    let rows = db(env)?
        .prepare("SELECT id, name, collector, status FROM operators ORDER BY id LIMIT 100")
        .all()
        .await
        .map_err(storage_err)?
        .results::<OperatorRow>()
        .map_err(storage_err)?;
    let operators: Vec<_> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "id": r.id, "name": r.name, "collector": r.collector, "status": r.status
            })
        })
        .collect();
    ok(&serde_json::json!({ "operators": operators }))
}

#[cfg(feature = "mod-operators")]
async fn create_operator(body: &str, env: &Env) -> ApiResult<Response> {
    let operator: sweeproute_cloud_shadow::Operator = parse_body(body)?;
    if operator.id.trim().is_empty() || operator.name.trim().is_empty() {
        return Err(err(400, "operator id and name are required"));
    }
    let status = match operator.status {
        OperatorStatus::Active => "active",
        OperatorStatus::Suspended => "suspended",
    };
    let existing = db(env)?
        .prepare("SELECT id FROM operators WHERE id = ?1")
        .bind(&[operator.id.clone().into()])
        .map_err(storage_err)?
        .first::<serde_json::Value>(None)
        .await
        .map_err(storage_err)?;
    if existing.is_some() {
        return Err(err(409, "operator already exists"));
    }
    let database = db(env)?;
    let insert = database
        .prepare("INSERT INTO operators (id, name, collector, status) VALUES (?1, ?2, ?3, ?4)")
        .bind(&[
            operator.id.clone().into(),
            operator.name.clone().into(),
            operator.collector.clone().into(),
            status.into(),
        ])
        .map_err(storage_err)?;
    let audit = audit_stmt(
        &database,
        "operator.create",
        format!("operator {}", operator.id),
    )?;
    database
        .batch(vec![insert, audit])
        .await
        .map_err(storage_err)?;
    json_response(201, &operator).map_err(storage_err)
}

// ------------------------------------------------------------ keys

#[cfg(feature = "mod-keys")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IssueKey {
    key_id: String,
    operator_id: String,
    scopes: Vec<Scope>,
}

#[cfg(feature = "mod-keys")]
async fn issue_key(body: &str, env: &Env) -> ApiResult<Response> {
    let request: IssueKey = parse_body(body)?;
    if request.key_id.trim().is_empty() || request.operator_id.trim().is_empty() {
        return Err(err(400, "keyId and operatorId are required"));
    }
    if request.scopes.is_empty() {
        return Err(err(400, "at least one scope is required"));
    }
    let operator = db(env)?
        .prepare("SELECT status FROM operators WHERE id = ?1")
        .bind(&[request.operator_id.clone().into()])
        .map_err(storage_err)?
        .first::<serde_json::Value>(None)
        .await
        .map_err(storage_err)?;
    if operator.is_none() {
        return Err(err(404, "operator not found"));
    }
    let existing = db(env)?
        .prepare("SELECT id FROM operator_keys WHERE id = ?1")
        .bind(&[request.key_id.clone().into()])
        .map_err(storage_err)?
        .first::<serde_json::Value>(None)
        .await
        .map_err(storage_err)?;
    if existing.is_some() {
        return Err(err(409, "key already exists"));
    }
    // Secret material is generated here, returned once, and only
    // its SHA-256 hash is stored.
    let mut secret = [0u8; 32];
    getrandom::getrandom(&mut secret).map_err(|_| err(500, "key generation failed"))?;
    let database = db(env)?;
    let insert = database
        .prepare(
            "INSERT INTO operator_keys (id, operator_id, key_hash, scopes, revoked) \
             VALUES (?1, ?2, ?3, ?4, 0)",
        )
        .bind(&[
            request.key_id.clone().into(),
            request.operator_id.clone().into(),
            sha256_hex(&secret).into(),
            scopes_json(&request.scopes)?.into(),
        ])
        .map_err(storage_err)?;
    let audit = audit_stmt(
        &database,
        "key.issue",
        format!("key {} operator {}", request.key_id, request.operator_id),
    )?;
    database
        .batch(vec![insert, audit])
        .await
        .map_err(storage_err)?;
    json_response(
        201,
        &serde_json::json!({
            "keyId": request.key_id,
            "operatorId": request.operator_id,
            "scopes": request.scopes,
            "secretHex": hex::encode(secret),
        }),
    )
    .map_err(storage_err)
}

#[cfg(feature = "mod-keys")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RevokeKey {
    key_id: String,
}

#[cfg(feature = "mod-keys")]
async fn revoke_key(body: &str, env: &Env) -> ApiResult<Response> {
    let request: RevokeKey = parse_body(body)?;
    let database = db(env)?;
    let existing = database
        .prepare("SELECT id FROM operator_keys WHERE id = ?1")
        .bind(&[request.key_id.clone().into()])
        .map_err(storage_err)?
        .first::<serde_json::Value>(None)
        .await
        .map_err(storage_err)?;
    if existing.is_none() {
        return Err(err(404, "key not found"));
    }
    let update = database
        .prepare("UPDATE operator_keys SET revoked = 1 WHERE id = ?1")
        .bind(&[request.key_id.clone().into()])
        .map_err(storage_err)?;
    let audit = audit_stmt(&database, "key.revoke", format!("key {}", request.key_id))?;
    database
        .batch(vec![update, audit])
        .await
        .map_err(storage_err)?;
    ok(&serde_json::json!({ "status": "revoked", "keyId": request.key_id }))
}

// ------------------------------------------------------------ signed config

#[cfg(feature = "mod-signed-config")]
#[derive(Deserialize)]
struct SignedConfigRow {
    epoch: i64,
    config_json: String,
    signature_hex: String,
}

#[cfg(feature = "mod-signed-config")]
async fn operator_config(env: &Env, identity: Option<&Identity>) -> ApiResult<Response> {
    let identity = identity.ok_or_else(|| err(401, "operator key invalid"))?;
    let row = db(env)?
        .prepare(
            "SELECT epoch, config_json, signature_hex FROM signed_config_versions \
             WHERE operator_id = ?1 ORDER BY epoch DESC LIMIT 1",
        )
        .bind(&[identity.operator_id.clone().into()])
        .map_err(storage_err)?
        .first::<SignedConfigRow>(None)
        .await
        .map_err(storage_err)?
        .ok_or_else(|| err(404, "signed config not found"))?;
    let config: serde_json::Value =
        serde_json::from_str(&row.config_json).map_err(|_| err(500, "stored config invalid"))?;
    ok(&serde_json::json!({
        "epoch": row.epoch,
        "config": config,
        "signatureHex": row.signature_hex,
    }))
}

#[cfg(feature = "mod-signed-config")]
async fn publish_signed_config(body: &str, env: &Env) -> ApiResult<Response> {
    let config: sweeproute_cloud_shadow::SignedConfig = parse_body(body)?;
    // Fail closed without the pinned platform public key, and
    // verify before anything is stored. Signing stays external.
    let configured = env
        .var("PLATFORM_PUBLIC_KEY_HEX")
        .ok()
        .map(|v| v.to_string());
    let public_key = platform_public_key(configured.as_deref())?;
    let latest = db(env)?
        .prepare(
            "SELECT epoch FROM signed_config_versions WHERE operator_id = ?1 \
             ORDER BY epoch DESC LIMIT 1",
        )
        .bind(&[config.licence.operator_id.clone().into()])
        .map_err(storage_err)?
        .first::<serde_json::Value>(None)
        .await
        .map_err(storage_err)?;
    let last_epoch = latest
        .as_ref()
        .and_then(|v| v.get("epoch"))
        .and_then(serde_json::Value::as_u64);
    if last_epoch.is_some_and(|last| config.licence.epoch <= last) {
        return Err(err(409, "config epoch must increase"));
    }
    let last_epoch = last_epoch.unwrap_or(0);
    config
        .verify(&public_key, last_epoch)
        .map_err(|_| err(403, "config signature verification failed"))?;
    config
        .policy
        .validate()
        .map_err(|_| err(400, "fee policy invalid"))?;
    #[cfg(feature = "mod-fee-policy")]
    config
        .fee_schedule
        .validate()
        .map_err(|_| err(400, "fee schedule invalid"))?;
    let operator = db(env)?
        .prepare("SELECT id FROM operators WHERE id = ?1")
        .bind(&[config.licence.operator_id.clone().into()])
        .map_err(storage_err)?
        .first::<serde_json::Value>(None)
        .await
        .map_err(storage_err)?;
    if operator.is_none() {
        return Err(err(404, "operator not found"));
    }
    let config_json =
        serde_json::to_string(&config).map_err(|_| err(500, "config encoding failed"))?;
    let database = db(env)?;
    let insert_config = database
        .prepare(
            "INSERT INTO signed_config_versions (operator_id, epoch, config_json, signature_hex) \
             VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(&[
            config.licence.operator_id.clone().into(),
            (config.licence.epoch as f64).into(),
            config_json.into(),
            config.signature_hex.clone().into(),
        ])
        .map_err(storage_err)?;
    let upsert_licence = database
        .prepare(
            "INSERT INTO licence_state (operator_id, epoch, expires_at, grace_secs, revoked_at) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (operator_id) DO UPDATE SET epoch = excluded.epoch, \
               expires_at = excluded.expires_at, grace_secs = excluded.grace_secs, \
               revoked_at = excluded.revoked_at",
        )
        .bind(&[
            config.licence.operator_id.clone().into(),
            (config.licence.epoch as f64).into(),
            (config.licence.expires_at as f64).into(),
            (config.licence.grace_secs as f64).into(),
            config
                .licence
                .revoked_at
                .map(|at| (at as f64).into())
                .unwrap_or(worker::wasm_bindgen::JsValue::NULL),
        ])
        .map_err(storage_err)?;
    let audit = audit_stmt(
        &database,
        "signed-config.publish",
        format!(
            "operator {} epoch {}",
            config.licence.operator_id, config.licence.epoch
        ),
    )?;
    database
        .batch(vec![insert_config, upsert_licence, audit])
        .await
        .map_err(storage_err)?;
    json_response(
        201,
        &serde_json::json!({
            "status": "published",
            "operatorId": config.licence.operator_id,
            "epoch": config.licence.epoch,
        }),
    )
    .map_err(storage_err)
}

#[cfg(feature = "mod-signed-config")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RevokeLicence {
    operator_id: String,
    revoked_at: u64,
}

#[cfg(feature = "mod-signed-config")]
async fn revoke_licence(body: &str, env: &Env) -> ApiResult<Response> {
    let request: RevokeLicence = parse_body(body)?;
    // Records the revocation state and bumps the epoch. The next
    // externally signed config carries it to the operator, where
    // it pauses new invoices immediately; existing paid deposits
    // still settle. A cloud outage alone is never revocation.
    let database = db(env)?;
    let existing = database
        .prepare("SELECT operator_id FROM licence_state WHERE operator_id = ?1")
        .bind(&[request.operator_id.clone().into()])
        .map_err(storage_err)?
        .first::<serde_json::Value>(None)
        .await
        .map_err(storage_err)?;
    if existing.is_none() {
        return Err(err(404, "licence not found"));
    }
    let update = database
        .prepare(
            "UPDATE licence_state SET revoked_at = ?2, epoch = epoch + 1 \
             WHERE operator_id = ?1",
        )
        .bind(&[
            request.operator_id.clone().into(),
            (request.revoked_at as f64).into(),
        ])
        .map_err(storage_err)?;
    let audit = audit_stmt(
        &database,
        "licence.revoke",
        format!("operator {} at {}", request.operator_id, request.revoked_at),
    )?;
    database
        .batch(vec![update, audit])
        .await
        .map_err(storage_err)?;
    ok(&serde_json::json!({
        "status": "revoked",
        "operatorId": request.operator_id,
        "revokedAt": request.revoked_at,
    }))
}

// ------------------------------------------------------------ fee policy

#[cfg(feature = "mod-fee-policy")]
#[derive(Deserialize)]
struct PolicyRow {
    chain_id: i64,
    operator_collector: String,
    recipient: String,
    flat_fee_usd_micros: i64,
    platform_fee_bps: i64,
    operator_fee_bps: i64,
    epoch: i64,
}

#[cfg(feature = "mod-fee-policy")]
impl From<PolicyRow> for sweeproute_cloud_shadow::FeePolicy {
    fn from(r: PolicyRow) -> Self {
        Self {
            chain_id: r.chain_id as u64,
            operator_collector: r.operator_collector,
            recipient: r.recipient,
            flat_fee_usd_micros: r.flat_fee_usd_micros as u32,
            platform_fee_bps: r.platform_fee_bps as u16,
            operator_fee_bps: r.operator_fee_bps as u16,
            epoch: r.epoch as u64,
        }
    }
}

#[cfg(feature = "mod-fee-policy")]
async fn list_policies(env: &Env) -> ApiResult<Response> {
    let rows = db(env)?
        .prepare(
            "SELECT chain_id, operator_collector, recipient, flat_fee_usd_micros, \
                    platform_fee_bps, operator_fee_bps, epoch \
             FROM fee_policies ORDER BY chain_id, operator_collector, recipient LIMIT 100",
        )
        .all()
        .await
        .map_err(storage_err)?
        .results::<PolicyRow>()
        .map_err(storage_err)?;
    let policies: Vec<sweeproute_cloud_shadow::FeePolicy> =
        rows.into_iter().map(Into::into).collect();
    ok(&serde_json::json!({ "policies": policies }))
}

#[cfg(feature = "mod-fee-policy")]
async fn upsert_policy(body: &str, env: &Env) -> ApiResult<Response> {
    let policy: sweeproute_cloud_shadow::FeePolicy = parse_body(body)?;
    // Caps and chain validity come from shared core only.
    policy
        .validate()
        .map_err(|_| err(400, "fee policy invalid"))?;
    let database = db(env)?;
    let existing = database
        .prepare(
            "SELECT epoch FROM fee_policies \
             WHERE chain_id = ?1 AND lower(operator_collector) = lower(?2) \
               AND lower(recipient) = lower(?3)",
        )
        .bind(&[
            (policy.chain_id as f64).into(),
            policy.operator_collector.clone().into(),
            policy.recipient.clone().into(),
        ])
        .map_err(storage_err)?
        .first::<serde_json::Value>(None)
        .await
        .map_err(storage_err)?;
    if let Some(epoch) = existing
        .as_ref()
        .and_then(|v| v.get("epoch"))
        .and_then(serde_json::Value::as_u64)
    {
        if policy.epoch <= epoch {
            return Err(err(409, "policy epoch must increase"));
        }
    }
    let upsert = database
        .prepare(
            "INSERT INTO fee_policies (chain_id, operator_collector, recipient, \
                    flat_fee_usd_micros, platform_fee_bps, operator_fee_bps, epoch) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT (chain_id, operator_collector, recipient) DO UPDATE SET \
                    flat_fee_usd_micros = excluded.flat_fee_usd_micros, \
                    platform_fee_bps = excluded.platform_fee_bps, \
                    operator_fee_bps = excluded.operator_fee_bps, \
                    epoch = excluded.epoch",
        )
        .bind(&[
            (policy.chain_id as f64).into(),
            policy.operator_collector.clone().into(),
            policy.recipient.clone().into(),
            (policy.flat_fee_usd_micros as f64).into(),
            (policy.platform_fee_bps as f64).into(),
            (policy.operator_fee_bps as f64).into(),
            (policy.epoch as f64).into(),
        ])
        .map_err(storage_err)?;
    let audit = audit_stmt(
        &database,
        "policy.upsert",
        format!("chain {} epoch {}", policy.chain_id, policy.epoch),
    )?;
    database
        .batch(vec![upsert, audit])
        .await
        .map_err(storage_err)?;
    ok(&serde_json::json!({ "status": "updated", "policy": policy }))
}

#[cfg(feature = "mod-fee-policy")]
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct AuditRow {
    seq: i64,
    actor: String,
    action: String,
    detail: String,
}

#[cfg(feature = "mod-fee-policy")]
async fn list_audit(env: &Env) -> ApiResult<Response> {
    let rows = db(env)?
        .prepare(
            "SELECT seq, actor, action, detail FROM fee_policy_audit_log \
             ORDER BY seq DESC LIMIT 100",
        )
        .all()
        .await
        .map_err(storage_err)?
        .results::<AuditRow>()
        .map_err(storage_err)?;
    ok(&serde_json::json!({ "auditLog": rows }))
}

// ------------------------------------------------------------ deployments

#[cfg(feature = "mod-deployments")]
#[derive(Deserialize)]
struct DeploymentRow {
    chain_id: i64,
    factory: String,
    token: String,
}

#[cfg(feature = "mod-deployments")]
async fn list_deployments(env: &Env) -> ApiResult<Response> {
    let rows = db(env)?
        .prepare(
            "SELECT chain_id, factory, token FROM factory_deployments ORDER BY chain_id LIMIT 100",
        )
        .all()
        .await
        .map_err(storage_err)?
        .results::<DeploymentRow>()
        .map_err(storage_err)?;
    let deployments: Vec<_> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "chainId": r.chain_id, "factory": r.factory, "token": r.token
            })
        })
        .collect();
    ok(&serde_json::json!({ "deployments": deployments }))
}

#[cfg(feature = "mod-deployments")]
async fn upsert_deployment(body: &str, env: &Env) -> ApiResult<Response> {
    let deployment: sweeproute_cloud_shadow::Deployment = parse_body(body)?;
    if deployment.factory.trim().is_empty() || deployment.token.trim().is_empty() {
        return Err(err(400, "factory and token are required"));
    }
    let database = db(env)?;
    let upsert = database
        .prepare(
            "INSERT INTO factory_deployments (chain_id, factory, token) VALUES (?1, ?2, ?3) \
             ON CONFLICT (chain_id) DO UPDATE SET factory = excluded.factory, \
               token = excluded.token",
        )
        .bind(&[
            (deployment.chain_id as f64).into(),
            deployment.factory.clone().into(),
            deployment.token.clone().into(),
        ])
        .map_err(storage_err)?;
    let audit = audit_stmt(
        &database,
        "deployment.upsert",
        format!("chain {}", deployment.chain_id),
    )?;
    database
        .batch(vec![upsert, audit])
        .await
        .map_err(storage_err)?;
    ok(&serde_json::json!({ "status": "updated", "deployment": deployment }))
}

// ------------------------------------------------------------ heartbeat

#[cfg(feature = "mod-heartbeat")]
async fn heartbeat(body: &str, env: &Env, identity: Option<&Identity>) -> ApiResult<Response> {
    let identity = identity.ok_or_else(|| err(401, "operator key invalid"))?;
    let beat: sweeproute_cloud_shadow::Heartbeat = parse_body(body)?;
    identity
        .require_self(&beat.operator_id)
        .map_err(|_| err(403, "cross-operator access refused"))?;
    db(env)?
        .prepare(
            "INSERT INTO heartbeats (operator_id, node_version, config_epoch, \
                    licence_state, healthy, settled_count) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT (operator_id) DO UPDATE SET node_version = excluded.node_version, \
               config_epoch = excluded.config_epoch, \
               licence_state = excluded.licence_state, healthy = excluded.healthy, \
               settled_count = excluded.settled_count",
        )
        .bind(&[
            beat.operator_id.clone().into(),
            beat.node_version.clone().into(),
            (beat.config_epoch as f64).into(),
            beat.licence_state.clone().into(),
            (if beat.healthy { 1.0 } else { 0.0 }).into(),
            (beat.settled_count as f64).into(),
        ])
        .map_err(storage_err)?
        .run()
        .await
        .map_err(storage_err)?;
    ok(&serde_json::json!({ "status": "recorded", "operatorId": beat.operator_id }))
}

#[cfg(feature = "mod-heartbeat")]
async fn catchup(body: &str, env: &Env, identity: Option<&Identity>) -> ApiResult<Response> {
    let identity = identity.ok_or_else(|| err(401, "operator key invalid"))?;
    let event: sweeproute_cloud_shadow::CatchupEvent = parse_body(body)?;
    identity
        .require_self(&event.operator_id)
        .map_err(|_| err(403, "cross-operator access refused"))?;
    // Dedupe on operator plus sequence: a replay after an outage
    // applies nothing twice.
    let result = db(env)?
        .prepare(
            "INSERT OR IGNORE INTO catchup_events (operator_id, seq, kind, detail) \
             VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(&[
            event.operator_id.clone().into(),
            (event.seq as f64).into(),
            event.kind.clone().into(),
            event.detail.clone().into(),
        ])
        .map_err(storage_err)?
        .run()
        .await
        .map_err(storage_err)?;
    let applied = result
        .meta()
        .map_err(storage_err)?
        .and_then(|m| m.changes)
        .unwrap_or(0)
        > 0;
    ok(&serde_json::json!({
        "status": "recorded",
        "operatorId": event.operator_id,
        "seq": event.seq,
        "applied": applied,
    }))
}

#[cfg(test)]
mod tests;
