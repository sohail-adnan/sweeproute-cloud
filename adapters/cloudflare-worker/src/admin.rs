//! Admin operators / audit-log / deployments handlers and the embedded
//! zero-storage admin UI, ported from the deleted Axum `api-http` path
//! (owner-approved Worker-only cloud, 2026-12-26; CONTRACTS.md C22.E7).
//! Authorisation is the distinct `ADMIN_AUTH_TOKEN` only, enforced in
//! `lib.rs` before dispatch (`check_admin_auth`, fail-closed); the static
//! UI shell itself carries no data and no token. No money logic lives
//! here: validation reuses shared-core address/chain primitives only.

use serde::{Deserialize, Serialize};
use sweeproute_core::evm::{format_eip55, parse_address, parse_bytes32, ZERO_ADDRESS};
use sweeproute_core::find_chain;
use worker::{Env, Request, Response, Result};

use crate::validation::{err_field_json, read_json_body};
use crate::{err_json, ok_json};

pub(crate) const ADMIN_HTML: &str = include_str!("../assets/admin.html");
pub(crate) const ADMIN_CSS: &str = include_str!("../assets/admin.css");
pub(crate) const ADMIN_JS: &str = include_str!("../assets/admin.js");

pub(crate) fn static_asset(content_type: &'static str, body: &'static str) -> Result<Response> {
    let mut resp = Response::ok(body)?;
    let headers = resp.headers_mut();
    headers.set("content-type", content_type)?;
    headers.set(
        "content-security-policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'",
    )?;
    headers.set("x-frame-options", "DENY")?;
    headers.set("x-content-type-options", "nosniff")?;
    headers.set("referrer-policy", "no-referrer")?;
    Ok(resp)
}

type FieldError = (&'static str, String);

/// Pure create-operator validation (ported Axum semantics): trimmed
/// non-empty name, valid non-zero collector, EIP-55 normalised.
pub(crate) fn validate_create_operator(
    name: &str,
    operator_collector: &str,
) -> std::result::Result<(String, String), FieldError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(("name", "name cannot be empty".to_string()));
    }
    let addr =
        parse_address(operator_collector).map_err(|e| ("operatorCollector", e.to_string()))?;
    if addr == ZERO_ADDRESS {
        return Err((
            "operatorCollector",
            "operatorCollector cannot be zero".to_string(),
        ));
    }
    Ok((trimmed.to_string(), format_eip55(&addr)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CreateOperatorReq {
    name: String,
    operator_collector: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OperatorRecord {
    id: String,
    name: String,
    operator_collector: String,
    status: String,
    policy_epoch: i64,
    created_at: String,
}

const OPERATOR_COLUMNS: &str = "id, name, operator_collector, status, policy_epoch, created_at";

pub(crate) async fn create_operator(req: &mut Request, env: &Env) -> Result<Response> {
    let body: CreateOperatorReq = match read_json_body(req, env).await? {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    let (name, collector) = match validate_create_operator(&body.name, &body.operator_collector) {
        Ok(v) => v,
        Err((field, msg)) => return err_field_json(env, field, msg),
    };
    // Deterministic id from the unique collector: no uuid dependency in
    // the Worker, and a duplicate create conflicts on the collector
    // UNIQUE constraint instead of minting a second operator.
    let id = format!(
        "op-{}",
        collector.trim_start_matches("0x").to_ascii_lowercase()
    );
    let db = env.d1("DB")?;
    let stmt = db
        .prepare(format!(
            "INSERT INTO operators (id, name, operator_collector) VALUES (?1, ?2, ?3) \
             RETURNING {OPERATOR_COLUMNS}"
        ))
        .bind(&[id.into(), name.into(), collector.into()])?;
    match stmt.first::<OperatorRecord>(None).await {
        Ok(Some(rec)) => Ok(ok_json(env, &rec)?.with_status(201)),
        Ok(None) => err_json(env, 500, "operator insert did not persist"),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("UNIQUE") || msg.contains("unique") {
                err_field_json(env, "operatorCollector", "operator already exists")
            } else {
                err_json(env, 500, "operator create failed")
            }
        }
    }
}

pub(crate) async fn list_operators(env: &Env) -> Result<Response> {
    let db = env.d1("DB")?;
    let res = db
        .prepare(format!(
            "SELECT {OPERATOR_COLUMNS} FROM operators ORDER BY created_at DESC LIMIT 500"
        ))
        .all()
        .await?;
    let operators = res.results::<OperatorRecord>()?;
    ok_json(env, &serde_json::json!({ "operators": operators }))
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuditLogRecord {
    id: i64,
    chain_id: i64,
    operator_collector: String,
    recipient: String,
    old_flat_usd_micros: Option<i64>,
    new_flat_usd_micros: i64,
    old_platform_bps: Option<i64>,
    new_platform_bps: i64,
    old_operator_bps: Option<i64>,
    new_operator_bps: i64,
    actor: String,
    reason: Option<String>,
    created_at: String,
}

/// Audit limit: default 100, clamped 1..=500 (ported Axum semantics);
/// a non-numeric limit is a 400 field error, never a 500.
pub(crate) fn parse_audit_limit(raw: Option<&str>) -> std::result::Result<i64, FieldError> {
    match raw.filter(|s| !s.trim().is_empty()) {
        None => Ok(100),
        Some(s) => s
            .trim()
            .parse::<i64>()
            .map(|n| n.clamp(1, 500))
            .map_err(|_| ("limit", "limit must be an integer".to_string())),
    }
}

pub(crate) async fn list_audit_log(req: &Request, env: &Env) -> Result<Response> {
    let url = match req.url() {
        Ok(u) => u,
        Err(e) => return err_json(env, 400, format!("invalid URL: {e}")),
    };
    let raw = url
        .query_pairs()
        .find(|(k, _)| k == "limit")
        .map(|(_, v)| v.into_owned());
    let limit = match parse_audit_limit(raw.as_deref()) {
        Ok(n) => n,
        Err((field, msg)) => return err_field_json(env, field, msg),
    };
    let db = env.d1("DB")?;
    let stmt = db
        .prepare(
            "SELECT id, chain_id, operator_collector, recipient, \
                    old_flat_usd_micros, new_flat_usd_micros, \
                    old_platform_bps, new_platform_bps, \
                    old_operator_bps, new_operator_bps, \
                    actor, reason, created_at \
             FROM fee_policy_audit_log ORDER BY id DESC LIMIT ?1",
        )
        .bind(&[(limit as f64).into()])?;
    let res = stmt.all().await?;
    let logs = res.results::<AuditLogRecord>()?;
    ok_json(env, &serde_json::json!({ "auditLogs": logs }))
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FactoryDeploymentRecord {
    pub(crate) chain_id: i64,
    pub(crate) factory_address: String,
    pub(crate) init_code_hash: String,
    pub(crate) fee_policy_signer: String,
    pub(crate) platform_collector: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) deployed_at: Option<String>,
}

/// Pure deployment validation (ported Axum semantics): supported chain,
/// non-zero EIP-55 factory, valid bytes32 init-code hash, EIP-55
/// signer/collector. Normalises in place; error leaves no write behind
/// because handlers validate before any D1 statement runs.
pub(crate) fn validate_deployment(
    rec: &mut FactoryDeploymentRecord,
) -> std::result::Result<(), FieldError> {
    let supported = u64::try_from(rec.chain_id)
        .ok()
        .is_some_and(|c| find_chain(c).is_some());
    if !supported {
        return Err(("chainId", format!("unsupported chainId: {}", rec.chain_id)));
    }
    let factory =
        parse_address(&rec.factory_address).map_err(|e| ("factoryAddress", e.to_string()))?;
    if factory == ZERO_ADDRESS {
        return Err((
            "factoryAddress",
            "factoryAddress cannot be zero".to_string(),
        ));
    }
    rec.factory_address = format_eip55(&factory);
    parse_bytes32(&rec.init_code_hash).map_err(|e| ("initCodeHash", e.to_string()))?;
    let signer =
        parse_address(&rec.fee_policy_signer).map_err(|e| ("feePolicySigner", e.to_string()))?;
    rec.fee_policy_signer = format_eip55(&signer);
    let collector =
        parse_address(&rec.platform_collector).map_err(|e| ("platformCollector", e.to_string()))?;
    rec.platform_collector = format_eip55(&collector);
    Ok(())
}

const DEPLOYMENT_COLUMNS: &str =
    "chain_id, factory_address, init_code_hash, fee_policy_signer, platform_collector, deployed_at";

pub(crate) async fn list_deployments(env: &Env) -> Result<Response> {
    let db = env.d1("DB")?;
    let res = db
        .prepare(format!(
            "SELECT {DEPLOYMENT_COLUMNS} FROM factory_deployments ORDER BY chain_id ASC"
        ))
        .all()
        .await?;
    let deployments = res.results::<FactoryDeploymentRecord>()?;
    ok_json(env, &serde_json::json!({ "deployments": deployments }))
}

pub(crate) async fn upsert_deployment(req: &mut Request, env: &Env) -> Result<Response> {
    let mut rec: FactoryDeploymentRecord = match read_json_body(req, env).await? {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    if let Err((field, msg)) = validate_deployment(&mut rec) {
        return err_field_json(env, field, msg);
    }
    let db = env.d1("DB")?;
    let stmt = db
        .prepare(format!(
            "INSERT INTO factory_deployments (chain_id, factory_address, init_code_hash, \
                    fee_policy_signer, platform_collector, deployed_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, COALESCE(?6, datetime('now'))) \
             ON CONFLICT (chain_id) DO UPDATE SET \
                    factory_address = excluded.factory_address, \
                    init_code_hash = excluded.init_code_hash, \
                    fee_policy_signer = excluded.fee_policy_signer, \
                    platform_collector = excluded.platform_collector, \
                    deployed_at = excluded.deployed_at \
             RETURNING {DEPLOYMENT_COLUMNS}"
        ))
        .bind(&[
            (rec.chain_id as f64).into(),
            rec.factory_address.clone().into(),
            rec.init_code_hash.clone().into(),
            rec.fee_policy_signer.clone().into(),
            rec.platform_collector.clone().into(),
            match &rec.deployed_at {
                Some(v) => v.clone().into(),
                None => worker::wasm_bindgen::JsValue::NULL,
            },
        ])?;
    match stmt.first::<FactoryDeploymentRecord>(None).await {
        Ok(Some(stored)) => ok_json(
            env,
            &serde_json::json!({ "status": "updated", "deployment": stored }),
        ),
        Ok(None) => err_json(env, 500, "deployment upsert did not persist"),
        Err(_) => err_json(env, 500, "deployment upsert failed"),
    }
}
