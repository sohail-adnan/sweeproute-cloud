//! D1 persistence for the Worker: stored fee policies and persisted
//! invoice fee-terms snapshots. Zero custody keys.

use serde::Deserialize;
use sweeproute_core::FeePolicyConfig;
use sweeproute_fee_terms::fee_policy_from_storage;
use worker::Env;

#[derive(Deserialize)]
pub(crate) struct PolicyRow {
    chain_id: i64,
    operator_collector: String,
    recipient: String,
    flat_fee_usd_micros: i64,
    platform_fee_bps: i64,
    operator_fee_bps: i64,
    epoch: i64,
}

/// Load the stored D1 policy for `(chainId, operatorCollector, recipient)`.
/// Address matching is case-insensitive, so a row seeded in any case
/// resolves identically.
pub(crate) async fn load_policy(
    env: &Env,
    chain_id: u64,
    operator_collector: &str,
    recipient: &str,
) -> std::result::Result<Option<FeePolicyConfig>, crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let stmt = db
        .prepare(
            "SELECT chain_id, operator_collector, recipient, flat_fee_usd_micros, \
                    platform_fee_bps, operator_fee_bps, epoch \
             FROM fee_policies \
             WHERE chain_id = ?1 AND lower(operator_collector) = lower(?2) \
               AND lower(recipient) = lower(?3)",
        )
        .bind(&[
            (chain_id as f64).into(),
            operator_collector.into(),
            recipient.into(),
        ])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let row = stmt
        .first::<PolicyRow>(None)
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    row.map(|r| {
        fee_policy_from_storage(
            r.chain_id,
            r.operator_collector,
            r.recipient,
            r.flat_fee_usd_micros,
            r.platform_fee_bps,
            r.operator_fee_bps,
            r.epoch,
        )
        .map_err(|e| crate::ApiError::Internal(e.to_string()))
    })
    .transpose()
}

/// Atomically upsert a fee policy and append its audit row (C22.E2),
/// validated against protocol
/// caps, epoch monotonicity enforced by the D1 trigger, both writes in
/// one D1 batch transaction so a policy never changes without audit.
pub(crate) async fn upsert_policy(
    env: &Env,
    policy: &FeePolicyConfig,
    actor: &str,
    reason: Option<&str>,
) -> std::result::Result<(), crate::ApiError> {
    policy
        .validate()
        .map_err(|e| crate::ApiError::BadRequest(e.to_string()))?;
    let existing = load_policy(
        env,
        policy.chain_id,
        &policy.operator_collector,
        &policy.recipient,
    )
    .await?;
    if let Some(old) = &existing {
        if policy.epoch <= old.epoch {
            return Err(crate::ApiError::BadRequest(format!(
                "policy epoch {} must exceed stored epoch {}",
                policy.epoch, old.epoch
            )));
        }
    }
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let id = format!(
        "{}-{}-{}",
        policy.chain_id,
        policy.operator_collector.to_ascii_lowercase(),
        policy.recipient.to_ascii_lowercase()
    );
    let upsert = db
        .prepare(
            "INSERT INTO fee_policies (id, chain_id, operator_collector, recipient, \
                    flat_fee_usd_micros, platform_fee_bps, operator_fee_bps, epoch, \
                    updated_by, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, datetime('now')) \
             ON CONFLICT (chain_id, operator_collector, recipient) DO UPDATE SET \
                    flat_fee_usd_micros = excluded.flat_fee_usd_micros, \
                    platform_fee_bps = excluded.platform_fee_bps, \
                    operator_fee_bps = excluded.operator_fee_bps, \
                    epoch = excluded.epoch, \
                    updated_by = excluded.updated_by, \
                    updated_at = datetime('now')",
        )
        .bind(&[
            id.into(),
            (policy.chain_id as f64).into(),
            policy.operator_collector.clone().into(),
            policy.recipient.clone().into(),
            (policy.flat_fee_usd_micros as f64).into(),
            (policy.platform_fee_bps as f64).into(),
            (policy.operator_fee_bps as f64).into(),
            (policy.epoch as f64).into(),
            actor.into(),
        ])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let old_flat = existing.as_ref().map(|o| o.flat_fee_usd_micros as f64);
    let old_plat = existing.as_ref().map(|o| o.platform_fee_bps as f64);
    let old_op = existing.as_ref().map(|o| o.operator_fee_bps as f64);
    let audit = db
        .prepare(
            "INSERT INTO fee_policy_audit_log (chain_id, operator_collector, recipient, \
                    old_flat_usd_micros, new_flat_usd_micros, old_platform_bps, \
                    new_platform_bps, old_operator_bps, new_operator_bps, actor, reason) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .bind(&[
            (policy.chain_id as f64).into(),
            policy.operator_collector.clone().into(),
            policy.recipient.clone().into(),
            old_flat
                .map(Into::into)
                .unwrap_or(worker::wasm_bindgen::JsValue::NULL),
            (policy.flat_fee_usd_micros as f64).into(),
            old_plat
                .map(Into::into)
                .unwrap_or(worker::wasm_bindgen::JsValue::NULL),
            (policy.platform_fee_bps as f64).into(),
            old_op
                .map(Into::into)
                .unwrap_or(worker::wasm_bindgen::JsValue::NULL),
            (policy.operator_fee_bps as f64).into(),
            actor.into(),
            reason
                .map(Into::into)
                .unwrap_or(worker::wasm_bindgen::JsValue::NULL),
        ])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    db.batch(vec![upsert, audit]).await.map_err(|_| {
        crate::ApiError::Conflict("policy epoch conflict or storage failure".to_string())
    })?;
    Ok(())
}
