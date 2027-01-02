//! Operator control endpoints ported from the shadow control plane
//! (`shadow/src/lib.rs`, `shadow/worker/src/handlers.rs`,
//! `shadow/worker/src/region_switches.rs`) for MCP-C2.
//!
//! All D1 access goes through `crate::d1_store`, all config reads
//! through `crate::config`, all auth/Casbin checks through `crate::auth`
//! + `crates/policy`, and all signed-config verification and region
//! registry checks through `sweeproute_core::shared::signedconfig`.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use sweeproute_core::edge::SECONDS_PER_DAY;
use sweeproute_core::shared::signedconfig::wire::WireConfig;
use sweeproute_core::shared::signedconfig::{
    MAX_REVOCATION_GRACE_DAYS, RailRegion, RegionSwitches, verify_config,
};
use worker::{Env, Request, Response, Result, Router};

use crate::ApiError;
use crate::policy::Scope;
use crate::validation::{query_param, read_json_body};

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Serialize a value to a JSON string for storage, mapping failure to
/// the shared internal-error shape. Used by the admin handlers that
/// persist a JSON document (operator key scopes, signed configs).
pub(crate) fn serialize_json<T: serde::Serialize>(
    value: &T,
) -> std::result::Result<String, ApiError> {
    serde_json::to_string(value).map_err(|e| ApiError::Internal(e.to_string()))
}

#[cfg(feature = "mod-keys")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct IssueKeyReq {
    pub(crate) key_id: String,
    pub(crate) operator_id: String,
    pub(crate) scopes: Vec<Scope>,
}

#[cfg(feature = "mod-keys")]
pub(crate) fn validate_issue_key(req: &IssueKeyReq) -> std::result::Result<(), ApiError> {
    if req.key_id.trim().is_empty() || req.operator_id.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "keyId and operatorId are required".to_string(),
        ));
    }
    if req.scopes.is_empty() {
        return Err(ApiError::BadRequest(
            "at least one scope is required".to_string(),
        ));
    }
    Ok(())
}

#[cfg(feature = "mod-keys")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RevokeKeyReq {
    pub(crate) key_id: String,
}

#[cfg(feature = "mod-keys")]
pub(crate) fn validate_revoke_key(req: &RevokeKeyReq) -> std::result::Result<(), ApiError> {
    if req.key_id.trim().is_empty() {
        return Err(ApiError::BadRequest("keyId is required".to_string()));
    }
    Ok(())
}

pub(crate) fn validate_region_name(name: &str) -> std::result::Result<RailRegion, ApiError> {
    RailRegion::from_wire(name)
        .ok_or_else(|| ApiError::BadRequest(format!("unknown region '{name}'")))
}

pub(crate) fn stored_switches(
    rows: &[(String, bool)],
) -> std::result::Result<RegionSwitches, ApiError> {
    let mut switches = RegionSwitches::empty();
    for (name, enabled) in rows {
        let region = validate_region_name(name)?;
        if switches.cloud_value(region).is_some() {
            return Err(ApiError::BadRequest(format!(
                "duplicate stored region '{name}'"
            )));
        }
        switches = switches.with(region, *enabled);
    }
    Ok(switches)
}

pub(crate) fn region_switches_match(
    stored: &[(String, bool)],
    config: &WireConfig,
) -> std::result::Result<bool, ApiError> {
    let stored = stored_switches(stored)?;
    let core = config
        .to_signed()
        .map_err(|e| ApiError::BadRequest(format!("invalid signed config: {e}")))?;
    Ok(stored == core.region_switches)
}

pub(crate) fn platform_public_key(
    configured: Option<&str>,
) -> std::result::Result<[u8; 32], ApiError> {
    let configured = configured
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::Unavailable("platform public key not configured".to_string()))?;
    let bytes = hex::decode(configured)
        .map_err(|_| ApiError::Unavailable("platform public key not configured".to_string()))?;
    bytes
        .try_into()
        .map_err(|_| ApiError::Unavailable("platform public key not configured".to_string()))
}

/// Verify a signed config through `sweeproute-core` only; never
/// re-implement signature verification in the Worker.
pub(crate) fn verify_signed_config(
    config: &WireConfig,
    pinned_key_id: &str,
    public_key: &[u8; 32],
    last_epoch: u64,
) -> std::result::Result<(), ApiError> {
    if pinned_key_id.trim().is_empty() {
        return Err(ApiError::Unavailable(
            "platform key id not configured".to_string(),
        ));
    }
    if config.epoch <= last_epoch {
        return Err(ApiError::Conflict("config epoch must increase".to_string()));
    }
    let core = config
        .to_signed()
        .map_err(|e| ApiError::BadRequest(format!("invalid signed config: {e}")))?;
    let sig = hex::decode(&config.signature_hex)
        .map_err(|_| ApiError::Forbidden("config signature verification failed".to_string()))?;
    let public = *public_key;
    verify_config(
        &core,
        &sig,
        &|id| (id == pinned_key_id.trim()).then_some(public),
        &config.operator_id,
        last_epoch,
    )
    .map_err(|_| ApiError::Forbidden("config signature verification failed".to_string()))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RevokeLicenceReq {
    pub(crate) operator_id: String,
    pub(crate) revoked_at: u64,
    #[serde(default = "default_revocation_mode")]
    pub(crate) revocation_mode: String,
    #[serde(default)]
    pub(crate) revocation_grace_days: u32,
    #[serde(default)]
    pub(crate) confirm: Option<bool>,
}

fn default_revocation_mode() -> String {
    "immediate".to_string()
}

pub(crate) fn validate_revoke_licence(
    req: &RevokeLicenceReq,
) -> std::result::Result<u64, ApiError> {
    if req.confirm == Some(false) {
        return Err(ApiError::BadRequest(
            "revocation confirmation is required".to_string(),
        ));
    }
    if req.operator_id.trim().is_empty() {
        return Err(ApiError::BadRequest("operatorId is required".to_string()));
    }
    if req.revocation_mode != "immediate" && req.revocation_mode != "grace" {
        return Err(ApiError::BadRequest(
            "revocationMode must be immediate or grace".to_string(),
        ));
    }
    if req.revocation_grace_days > MAX_REVOCATION_GRACE_DAYS {
        return Err(ApiError::BadRequest(
            "revocation grace exceeds core limit".to_string(),
        ));
    }
    if req.revocation_mode == "immediate" && req.revocation_grace_days != 0 {
        return Err(ApiError::BadRequest(
            "immediate revocation needs zero grace days".to_string(),
        ));
    }
    if req.revocation_mode == "grace" && req.revocation_grace_days == 0 {
        return Err(ApiError::BadRequest(
            "grace revocation needs at least 1 grace day".to_string(),
        ));
    }
    if req.revoked_at == 0 {
        return Err(ApiError::BadRequest(
            "revokedAt must be non-zero".to_string(),
        ));
    }
    if req.revocation_mode == "grace" {
        u64::from(req.revocation_grace_days)
            .checked_mul(SECONDS_PER_DAY)
            .and_then(|span| req.revoked_at.checked_add(span))
            .ok_or_else(|| ApiError::BadRequest("revocation effective time overflow".to_string()))
    } else {
        Ok(req.revoked_at)
    }
}

#[cfg(feature = "mod-signed-config")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SetRegionSwitchReq {
    operator_id: String,
    region: String,
    enabled: bool,
}

#[cfg(feature = "mod-signed-config")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ClearRegionSwitchReq {
    operator_id: String,
    region: String,
}

#[cfg(feature = "mod-signed-config")]
pub(crate) async fn handle_operator_config(env: &Env, operator_id: &str) -> Result<Response> {
    match crate::d1_store::load_latest_signed_config(env, operator_id).await {
        Ok(Some(row)) => {
            let config: serde_json::Value = match serde_json::from_str(&row.config_json) {
                Ok(v) => v,
                Err(_) => {
                    return ApiError::Internal("stored config invalid".to_string())
                        .into_response(env);
                }
            };
            crate::ok_json(
                env,
                &serde_json::json!({
                    "epoch": row.epoch,
                    "config": config,
                    "signatureHex": row.signature_hex,
                }),
            )
        }
        Ok(None) => ApiError::NotFound("signed config not found".to_string()).into_response(env),
        Err(e) => e.into_response(env),
    }
}

// ------------------------------------------------ credential health ingest

/// Health status of one operator secret, as reported by the node
/// (C6 ingest port). Wire spelling matches the shadow core type
/// (`shadow/src/secret_health.rs`): lowercase, closed set.
#[cfg(feature = "mod-operator-credential-health")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum CredentialHealthStatus {
    Ok,
    Expiring,
    Expired,
    Missing,
}

#[cfg(feature = "mod-operator-credential-health")]
impl CredentialHealthStatus {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Expiring => "expiring",
            Self::Expired => "expired",
            Self::Missing => "missing",
        }
    }
}

/// One credential-health report from an operator node (C6 ingest
/// port of the shadow core's `SecretHealthReport`). Metadata only:
/// a name, a SHA-256 fingerprint, a status, and an optional expiry.
/// There is no field a secret value could occupy, and unknown
/// fields are refused, so one cannot be smuggled in either.
#[cfg(feature = "mod-operator-credential-health")]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CredentialHealthReport {
    pub(crate) operator_id: String,
    pub(crate) name: String,
    pub(crate) fingerprint: String,
    pub(crate) status: CredentialHealthStatus,
    pub(crate) expires_at: Option<u64>,
}

/// Pure validation, ported field for field from the shadow core
/// type's `validate` (`shadow/src/secret_health.rs`): non-empty
/// operator id, a bounded name over `[A-Za-z0-9._-]`, and a
/// fingerprint that is exactly one lowercase SHA-256 hex digest.
/// Every failure maps to the shadow handler's one flat 400.
#[cfg(feature = "mod-operator-credential-health")]
pub(crate) fn validate_credential_health_report(
    report: &CredentialHealthReport,
) -> std::result::Result<(), ApiError> {
    let invalid = || ApiError::BadRequest("secret health report invalid".to_string());
    if report.operator_id.trim().is_empty() {
        return Err(invalid());
    }
    if report.name.is_empty()
        || report.name.len() > 64
        || !report
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(invalid());
    }
    let fingerprint_ok = report.fingerprint.len() == 64
        && report
            .fingerprint
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c));
    if !fingerprint_ok {
        return Err(invalid());
    }
    Ok(())
}

/// Operator ingest handler for `POST /operator/credential-health`
/// (C6 port of the shadow Worker's `report_secret_health`,
/// `shadow/worker/src/services.rs`). The caller is already
/// authenticated and Casbin-authorised for the heartbeat-write
/// scope by `crate::auth::check_operator_auth` in `lib.rs`; like
/// the shadow handler, the report must also name that same
/// operator (403 on a cross-operator report, checked before
/// validation, in the shadow's order).
/// Route entry for the ingest: authenticate and Casbin-authorise
/// the scoped operator key through the one auth gateway
/// (`crate::auth`), then hand the request to the report handler.
#[cfg(feature = "mod-operator-credential-health")]
pub(crate) async fn handle_credential_health_route(
    req: &mut Request,
    env: &Env,
) -> Result<Response> {
    let identity = match crate::auth::check_operator_auth(req, env).await {
        Ok(identity) => identity,
        Err(e) => return e.into_response(env),
    };
    handle_credential_health_report(req, env, &identity).await
}

#[cfg(feature = "mod-operator-credential-health")]
pub(crate) async fn handle_credential_health_report(
    req: &mut Request,
    env: &Env,
    identity: &crate::policy::Identity,
) -> Result<Response> {
    let report: CredentialHealthReport = match read_json_body(req, env).await? {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    if report.operator_id != identity.operator_id {
        return ApiError::Forbidden("cross-operator access refused".to_string()).into_response(env);
    }
    if let Err(e) = validate_credential_health_report(&report) {
        return e.into_response(env);
    }
    let expires_at = report
        .expires_at
        .map(|v| i64::try_from(v).unwrap_or(i64::MAX));
    match crate::d1_store::upsert_credential_health(
        env,
        &report.operator_id,
        &report.name,
        &report.fingerprint,
        report.status.as_str(),
        expires_at,
        i64::try_from(crate::now_unix_seconds()).unwrap_or(i64::MAX),
    )
    .await
    {
        Ok(()) => crate::ok_json(
            env,
            &serde_json::json!({
                "status": "recorded",
                "operatorId": report.operator_id,
                "name": report.name,
            }),
        ),
        Err(e) => e.into_response(env),
    }
}

pub(crate) fn register(router: Router<()>) -> Router<()> {
    #[cfg(feature = "mod-keys")]
    let router = router
        .get_async("/admin/operators/keys", |_req, ctx| async move {
            let env = &ctx.env;
            match crate::d1_store::list_operator_keys(env).await {
                Ok(keys) => crate::ok_json(env, &serde_json::json!({ "keys": keys })),
                Err(e) => e.into_response(env),
            }
        })
        .post_async("/admin/operators/keys", |mut req, ctx| async move {
            let env = &ctx.env;
            let body: IssueKeyReq = match read_json_body(&mut req, env).await? {
                Ok(b) => b,
                Err(resp) => return Ok(resp),
            };
            if let Err(e) = validate_issue_key(&body) {
                return e.into_response(env);
            }
            let mut secret = [0u8; 32];
            if getrandom::getrandom(&mut secret).is_err() {
                return ApiError::Internal("key generation failed".to_string()).into_response(env);
            }
            let key_hash = sha256_hex(&secret);
            let scopes_json = match serialize_json(&body.scopes) {
                Ok(s) => s,
                Err(e) => return e.into_response(env),
            };
            if let Err(e) = crate::d1_store::insert_operator_key(
                env,
                &body.key_id,
                &body.operator_id,
                &key_hash,
                &scopes_json,
                "admin-bearer",
            )
            .await
            {
                return e.into_response(env);
            }
            crate::with_security_headers(
                Response::from_json(&serde_json::json!({
                    "keyId": body.key_id,
                    "operatorId": body.operator_id,
                    "scopes": body.scopes,
                    "secretHex": hex::encode(secret),
                }))?
                .with_status(201),
            )
        })
        .delete_async("/admin/operators/keys", |mut req, ctx| async move {
            let env = &ctx.env;
            let body: RevokeKeyReq = match read_json_body(&mut req, env).await? {
                Ok(b) => b,
                Err(resp) => return Ok(resp),
            };
            if let Err(e) = validate_revoke_key(&body) {
                return e.into_response(env);
            }
            match crate::d1_store::revoke_operator_key(env, &body.key_id, "admin-bearer").await {
                Ok(()) => crate::ok_json(
                    env,
                    &serde_json::json!({ "status": "revoked", "keyId": body.key_id }),
                ),
                Err(e) => e.into_response(env),
            }
        });

    #[cfg(feature = "mod-signed-config")]
    let router = router
        .post_async("/admin/signed-config", |mut req, ctx| async move {
            let env = &ctx.env;
            let config: WireConfig = match read_json_body(&mut req, env).await? {
                Ok(c) => c,
                Err(resp) => return Ok(resp),
            };
            let public_key =
                match platform_public_key(crate::config::platform_public_key_hex(env).as_deref()) {
                    Ok(k) => k,
                    Err(e) => return e.into_response(env),
                };
            let pinned_key_id = crate::config::platform_key_id(env).unwrap_or_default();
            let last_epoch =
                match crate::d1_store::load_latest_config_epoch(env, &config.operator_id).await {
                    Ok(ep) => ep,
                    Err(e) => return e.into_response(env),
                };
            if let Err(e) = verify_signed_config(&config, &pinned_key_id, &public_key, last_epoch) {
                return e.into_response(env);
            }
            let stored_rows =
                match crate::d1_store::load_region_switches(env, &config.operator_id, true).await {
                    Ok(r) => r,
                    Err(e) => return e.into_response(env),
                };
            match region_switches_match(&stored_rows, &config) {
                Ok(true) => {}
                Ok(false) | Err(_) => {
                    return ApiError::Conflict(
                        "region switch mismatch: config region switches do not match the stored region switches for this operator".to_string(),
                    )
                    .into_response(env);
                }
            }
            let config_json = match serialize_json(&config) {
                Ok(s) => s,
                Err(e) => return e.into_response(env),
            };
            if let Err(e) = crate::d1_store::insert_signed_config_version(
                env,
                &config,
                &config_json,
                "admin-bearer",
            )
            .await
            {
                return e.into_response(env);
            }
            crate::with_security_headers(
                Response::from_json(&serde_json::json!({
                    "status": "published",
                    "operatorId": config.operator_id,
                    "epoch": config.epoch,
                }))?
                .with_status(201),
            )
        })
        .post_async("/admin/licence/revoke", |mut req, ctx| async move {
            let env = &ctx.env;
            let body: RevokeLicenceReq = match read_json_body(&mut req, env).await? {
                Ok(b) => b,
                Err(resp) => return Ok(resp),
            };
            let effective_at = match validate_revoke_licence(&body) {
                Ok(t) => t,
                Err(e) => return e.into_response(env),
            };
            match crate::d1_store::revoke_operator_licence(
                env,
                &body.operator_id,
                body.revoked_at,
                &body.revocation_mode,
                body.revocation_grace_days,
                effective_at,
                "admin-bearer",
            )
            .await
            {
                Ok(new_epoch) => crate::ok_json(
                    env,
                    &serde_json::json!({
                        "status": "revoked",
                        "operatorId": body.operator_id,
                        "revocationMode": body.revocation_mode,
                        "revocationGraceDays": body.revocation_grace_days,
                        "revocationEffectiveAt": effective_at,
                        "epoch": new_epoch,
                        "scope": "new_invoices_only",
                    }),
                ),
                Err(e) => e.into_response(env),
            }
        })
        .get_async("/admin/region-switches", |req, ctx| async move {
            let env = &ctx.env;
            let url = match req.url() {
                Ok(u) => u,
                Err(e) => return ApiError::BadRequest(format!("invalid URL: {e}")).into_response(env),
            };
            let operator_id = match query_param(&url, "operatorId")
                .filter(|s| !s.trim().is_empty())
            {
                Some(id) => id,
                None => return ApiError::BadRequest("operatorId is required".to_string()).into_response(env),
            };
            match crate::d1_store::load_region_switches(env, &operator_id, true).await {
                Ok(rows) => {
                    let switches: Vec<_> = rows
                        .into_iter()
                        .map(|(region, enabled)| {
                            serde_json::json!({ "region": region, "enabled": enabled })
                        })
                        .collect();
                    crate::ok_json(
                        env,
                        &serde_json::json!({
                            "operatorId": operator_id,
                            "switches": switches,
                            "effectiveOn": "next_signed_config",
                        }),
                    )
                }
                Err(e) => e.into_response(env),
            }
        })
        .put_async("/admin/region-switches", |mut req, ctx| async move {
            let env = &ctx.env;
            let body: SetRegionSwitchReq = match read_json_body(&mut req, env).await? {
                Ok(b) => b,
                Err(resp) => return Ok(resp),
            };
            if let Err(e) = validate_region_name(&body.region) {
                return e.into_response(env);
            }
            match crate::d1_store::upsert_region_switch(
                env,
                &body.operator_id,
                &body.region,
                body.enabled,
                "admin-bearer",
                crate::now_unix_seconds(),
            )
            .await
            {
                Ok(()) => crate::ok_json(
                    env,
                    &serde_json::json!({
                        "status": "updated",
                        "operatorId": body.operator_id,
                        "region": body.region,
                        "enabled": body.enabled,
                        "effectiveOn": "next_signed_config",
                    }),
                ),
                Err(e) => e.into_response(env),
            }
        })
        .delete_async("/admin/region-switches", |mut req, ctx| async move {
            let env = &ctx.env;
            let body: ClearRegionSwitchReq = match read_json_body(&mut req, env).await? {
                Ok(b) => b,
                Err(resp) => return Ok(resp),
            };
            if let Err(e) = validate_region_name(&body.region) {
                return e.into_response(env);
            }
            match crate::d1_store::delete_region_switch(
                env,
                &body.operator_id,
                &body.region,
                "admin-bearer",
            )
            .await
            {
                Ok(()) => crate::ok_json(
                    env,
                    &serde_json::json!({
                        "status": "cleared",
                        "operatorId": body.operator_id,
                        "region": body.region,
                        "effectiveOn": "next_signed_config",
                    }),
                ),
                Err(e) => e.into_response(env),
            }
        });

    router
}
