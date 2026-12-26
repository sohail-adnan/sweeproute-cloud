//! D1 persistence for the Worker: stored fee policies and persisted
//! invoice fee-terms snapshots. Zero custody keys.

use serde::Deserialize;
use sweeproute_core::{invoice_idempotency::decide_idempotency, FeePolicyConfig};
use sweeproute_fee_terms::{fee_policy_from_storage, PersistedInvoiceTerms};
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
/// Address matching is case-insensitive, exactly as on the Axum/PostgreSQL
/// adapter, so a row seeded in any case resolves identically on both.
pub(crate) async fn load_policy(
    env: &Env,
    chain_id: u64,
    operator_collector: &str,
    recipient: &str,
) -> std::result::Result<Option<FeePolicyConfig>, (u16, String)> {
    let db = env.d1("DB").map_err(|e| (500, e.to_string()))?;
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
        .map_err(|e| (500, e.to_string()))?;
    let row = stmt
        .first::<PolicyRow>(None)
        .await
        .map_err(|e| (500, e.to_string()))?;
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
        .map_err(|e| (500, e))
    })
    .transpose()
}

#[derive(Deserialize)]
pub(crate) struct InvoiceRow {
    chain_id: i64,
    order_id: String,
    deposit_address: String,
    recipient: String,
    operator_collector: String,
    token_address: String,
    token_decimals: i64,
    expected_amount: String,
    received_amount: String,
    status: String,
    flat_fee_usd_micros: i64,
    platform_fee_bps: i64,
    operator_fee_bps: i64,
    policy_epoch: i64,
    policy_source: String,
    salt: String,
    request_fingerprint: Option<String>,
}

impl From<InvoiceRow> for PersistedInvoiceTerms {
    fn from(r: InvoiceRow) -> Self {
        PersistedInvoiceTerms {
            chain_id: r.chain_id as u64,
            order_id: r.order_id,
            recipient: r.recipient,
            operator_collector: r.operator_collector,
            token_address: r.token_address,
            token_decimals: r.token_decimals as u8,
            flat_fee_usd_micros: r.flat_fee_usd_micros as u32,
            platform_fee_bps: r.platform_fee_bps as u16,
            operator_fee_bps: r.operator_fee_bps as u16,
            policy_epoch: r.policy_epoch as u64,
            policy_source: r.policy_source,
            min_gross_amount: r.expected_amount,
            salt: r.salt,
            deposit_address: r.deposit_address,
            status: r.status,
            received_amount: r.received_amount,
        }
    }
}

pub(crate) const INVOICE_COLUMNS: &str =
    "chain_id, order_id, deposit_address, recipient, operator_collector, \
    token_address, token_decimals, expected_amount, received_amount, status, \
    flat_fee_usd_micros, platform_fee_bps, operator_fee_bps, policy_epoch, policy_source, salt, \
    request_fingerprint";

pub(crate) async fn load_invoice_by_chain_order(
    env: &Env,
    chain_id: u64,
    order_id: &str,
) -> std::result::Result<Option<PersistedInvoiceTerms>, (u16, String)> {
    let db = env.d1("DB").map_err(|e| (500, e.to_string()))?;
    let stmt = db
        .prepare(&format!(
            "SELECT {INVOICE_COLUMNS} FROM invoices WHERE chain_id = ?1 AND order_id = ?2"
        ))
        .bind(&[(chain_id as f64).into(), order_id.into()])
        .map_err(|e| (500, e.to_string()))?;
    let row = stmt
        .first::<InvoiceRow>(None)
        .await
        .map_err(|e| (500, e.to_string()))?;
    Ok(row.map(PersistedInvoiceTerms::from))
}

pub(crate) async fn load_invoice_by_salt(
    env: &Env,
    salt: &str,
) -> std::result::Result<Option<PersistedInvoiceTerms>, (u16, String)> {
    let db = env.d1("DB").map_err(|e| (500, e.to_string()))?;
    let stmt = db
        .prepare(&format!(
            "SELECT {INVOICE_COLUMNS} FROM invoices WHERE lower(salt) = lower(?1)"
        ))
        .bind(&[salt.into()])
        .map_err(|e| (500, e.to_string()))?;
    let row = stmt
        .first::<InvoiceRow>(None)
        .await
        .map_err(|e| (500, e.to_string()))?;
    Ok(row.map(PersistedInvoiceTerms::from))
}

/// Merchant-key lookup (C10): global unique index under the single-token
/// deployment; returns the persisted snapshot and its stored fingerprint.
pub(crate) async fn load_invoice_by_idempotency_key(
    env: &Env,
    key: &str,
) -> std::result::Result<Option<(PersistedInvoiceTerms, Option<String>)>, (u16, String)> {
    let db = env.d1("DB").map_err(|e| (500, e.to_string()))?;
    let stmt = db
        .prepare(&format!(
            "SELECT {INVOICE_COLUMNS} FROM invoices WHERE idempotency_key = ?1"
        ))
        .bind(&[key.into()])
        .map_err(|e| (500, e.to_string()))?;
    let row = stmt
        .first::<InvoiceRow>(None)
        .await
        .map_err(|e| (500, e.to_string()))?;
    Ok(row.map(|r| {
        let fingerprint = r.request_fingerprint.clone();
        (PersistedInvoiceTerms::from(r), fingerprint)
    }))
}

/// Bind a first-seen merchant key to a pre-existing invoice row.
pub(crate) async fn attach_idempotency_key(
    env: &Env,
    chain_id: u64,
    order_id: &str,
    key: &str,
    fingerprint: &str,
    expected_salt: &str,
) -> std::result::Result<Option<PersistedInvoiceTerms>, (u16, String)> {
    let db = env.d1("DB").map_err(|e| (500, e.to_string()))?;
    let stmt = db
        .prepare(
            "UPDATE invoices SET idempotency_key = ?1, request_fingerprint = ?2 \
             WHERE chain_id = ?3 AND order_id = ?4 AND idempotency_key IS NULL",
        )
        .bind(&[
            key.into(),
            fingerprint.into(),
            (chain_id as f64).into(),
            order_id.into(),
        ])
        .map_err(|e| (500, e.to_string()))?;
    let result = stmt.run().await;
    if let Ok(result) = &result {
        if result
            .meta()
            .ok()
            .flatten()
            .and_then(|m| m.changes)
            .unwrap_or(0)
            > 0
        {
            return Ok(None);
        }
    }
    let (code, msg) = match result {
        Ok(_) => (
            409,
            "Idempotency-Key cannot be bound to an existing invoice".to_string(),
        ),
        Err(error) => (500, error.to_string()),
    };
    if let Some((existing, stored_fingerprint)) = load_invoice_by_idempotency_key(env, key).await? {
        if existing.salt.eq_ignore_ascii_case(expected_salt)
            && decide_idempotency(stored_fingerprint.as_deref(), fingerprint)
                == sweeproute_core::invoice_idempotency::IdempotencyDecision::Replay
        {
            return Ok(Some(existing));
        }
        return Err((
            409,
            "Idempotency-Key already used with a different payload".to_string(),
        ));
    }
    Err((code, msg))
}

/// Atomically upsert a fee policy and append its audit row (C22.E2),
/// mirroring the Axum/PostgreSQL adapter: validated against protocol
/// caps, epoch monotonicity enforced by the D1 trigger, both writes in
/// one D1 batch transaction so a policy never changes without audit.
pub(crate) async fn upsert_policy(
    env: &Env,
    policy: &FeePolicyConfig,
    actor: &str,
    reason: Option<&str>,
) -> std::result::Result<(), (u16, String)> {
    policy.validate().map_err(|e| (400, e.to_string()))?;
    let existing = load_policy(
        env,
        policy.chain_id,
        &policy.operator_collector,
        &policy.recipient,
    )
    .await?;
    if let Some(old) = &existing {
        if policy.epoch <= old.epoch {
            return Err((
                400,
                format!(
                    "policy epoch {} must exceed stored epoch {}",
                    policy.epoch, old.epoch
                ),
            ));
        }
    }
    let db = env.d1("DB").map_err(|e| (500, e.to_string()))?;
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
        .map_err(|e| (500, e.to_string()))?;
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
        .map_err(|e| (500, e.to_string()))?;
    db.batch(vec![upsert, audit])
        .await
        .map_err(|_| (409, "policy epoch conflict or storage failure".to_string()))?;
    Ok(())
}
