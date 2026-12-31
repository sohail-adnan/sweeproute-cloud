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

// ------------------------------------------------------------ MCP-C2 operator control store

#[derive(Deserialize)]
struct IdRow {
    #[allow(dead_code)]
    id: String,
}

#[derive(Deserialize)]
struct EpochRow {
    epoch: i64,
}

#[derive(Deserialize)]
struct OperatorIdRow {
    #[allow(dead_code)]
    operator_id: String,
}

#[derive(Deserialize)]
struct StoredKeyRow {
    id: String,
    operator_id: String,
    operator_name: String,
    scopes: String,
    revoked: i64,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KeyListItem {
    pub(crate) id: String,
    pub(crate) operator_id: String,
    pub(crate) operator_name: String,
    pub(crate) scopes: serde_json::Value,
    pub(crate) revoked: i64,
}

#[derive(Deserialize)]
pub(crate) struct SignedConfigRow {
    pub(crate) epoch: i64,
    pub(crate) config_json: String,
    pub(crate) signature_hex: String,
}

#[derive(Deserialize)]
struct RegionSwitchRow {
    region: String,
    enabled: i64,
}

#[derive(Deserialize)]
struct LicenceEpochRow {
    epoch: i64,
}

fn control_audit_stmt(
    db: &worker::d1::D1Database,
    actor: &str,
    action: &str,
    detail: String,
) -> std::result::Result<worker::d1::D1PreparedStatement, crate::ApiError> {
    db.prepare("INSERT INTO control_audit_log (actor, action, detail) VALUES (?1, ?2, ?3)")
        .bind(&[actor.into(), action.into(), detail.into()])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))
}

async fn require_operator_exists(
    db: &worker::d1::D1Database,
    operator_id: &str,
) -> std::result::Result<(), crate::ApiError> {
    let row = db
        .prepare("SELECT id FROM operators WHERE id = ?1")
        .bind(&[operator_id.into()])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?
        .first::<IdRow>(None)
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    if row.is_none() {
        return Err(crate::ApiError::NotFound("operator not found".to_string()));
    }
    Ok(())
}

pub(crate) async fn load_operator_key(
    env: &Env,
    key_id: &str,
) -> std::result::Result<Option<crate::auth::OperatorKeyRecord>, crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    db.prepare(
        "SELECT k.operator_id AS operator_id, k.key_hash AS key_hash, \
                k.scopes AS scopes, k.revoked AS revoked, o.status AS status \
         FROM operator_keys k JOIN operators o ON o.id = k.operator_id \
         WHERE k.id = ?1",
    )
    .bind(&[key_id.into()])
    .map_err(|e| crate::ApiError::Internal(e.to_string()))?
    .first::<crate::auth::OperatorKeyRecord>(None)
    .await
    .map_err(|e| crate::ApiError::Internal(e.to_string()))
}

pub(crate) async fn list_operator_keys(
    env: &Env,
) -> std::result::Result<Vec<KeyListItem>, crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let stored = db
        .prepare(
            "SELECT k.id AS id, k.operator_id AS operator_id, \
                    o.name AS operator_name, k.scopes AS scopes, k.revoked AS revoked \
             FROM operator_keys k JOIN operators o ON o.id = k.operator_id \
             ORDER BY k.operator_id, k.id LIMIT 100",
        )
        .all()
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?
        .results::<StoredKeyRow>()
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let mut rows = Vec::with_capacity(stored.len());
    for row in stored {
        let scopes: serde_json::Value = serde_json::from_str(&row.scopes)
            .map_err(|_| crate::ApiError::Internal("stored key scopes are invalid".to_string()))?;
        rows.push(KeyListItem {
            id: row.id,
            operator_id: row.operator_id,
            operator_name: row.operator_name,
            scopes,
            revoked: row.revoked,
        });
    }
    Ok(rows)
}

pub(crate) async fn insert_operator_key(
    env: &Env,
    key_id: &str,
    operator_id: &str,
    key_hash: &str,
    scopes_json: &str,
    actor: &str,
) -> std::result::Result<(), crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    require_operator_exists(&db, operator_id).await?;
    let existing = db
        .prepare("SELECT id FROM operator_keys WHERE id = ?1")
        .bind(&[key_id.into()])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?
        .first::<IdRow>(None)
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    if existing.is_some() {
        return Err(crate::ApiError::Conflict("key already exists".to_string()));
    }
    let insert = db
        .prepare(
            "INSERT INTO operator_keys (id, operator_id, key_hash, scopes, revoked) \
             VALUES (?1, ?2, ?3, ?4, 0)",
        )
        .bind(&[
            key_id.into(),
            operator_id.into(),
            key_hash.into(),
            scopes_json.into(),
        ])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let audit = control_audit_stmt(
        &db,
        actor,
        "key.issue",
        format!("key {key_id} operator {operator_id}"),
    )?;
    db.batch(vec![insert, audit])
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    Ok(())
}

pub(crate) async fn revoke_operator_key(
    env: &Env,
    key_id: &str,
    actor: &str,
) -> std::result::Result<(), crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let existing = db
        .prepare("SELECT id FROM operator_keys WHERE id = ?1")
        .bind(&[key_id.into()])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?
        .first::<IdRow>(None)
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    if existing.is_none() {
        return Err(crate::ApiError::NotFound("key not found".to_string()));
    }
    let update = db
        .prepare("UPDATE operator_keys SET revoked = 1 WHERE id = ?1")
        .bind(&[key_id.into()])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let audit = control_audit_stmt(&db, actor, "key.revoke", format!("key {key_id}"))?;
    db.batch(vec![update, audit])
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    Ok(())
}

pub(crate) async fn load_latest_signed_config(
    env: &Env,
    operator_id: &str,
) -> std::result::Result<Option<SignedConfigRow>, crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    db.prepare(
        "SELECT epoch, config_json, signature_hex FROM signed_config_versions \
         WHERE operator_id = ?1 ORDER BY epoch DESC LIMIT 1",
    )
    .bind(&[operator_id.into()])
    .map_err(|e| crate::ApiError::Internal(e.to_string()))?
    .first::<SignedConfigRow>(None)
    .await
    .map_err(|e| crate::ApiError::Internal(e.to_string()))
}

pub(crate) async fn load_latest_config_epoch(
    env: &Env,
    operator_id: &str,
) -> std::result::Result<u64, crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let row = db
        .prepare(
            "SELECT epoch FROM signed_config_versions WHERE operator_id = ?1 \
             ORDER BY epoch DESC LIMIT 1",
        )
        .bind(&[operator_id.into()])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?
        .first::<EpochRow>(None)
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    Ok(row.map_or(0, |r| r.epoch.max(0) as u64))
}

pub(crate) async fn load_region_switches(
    env: &Env,
    operator_id: &str,
    require_operator: bool,
) -> std::result::Result<Vec<(String, bool)>, crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    if require_operator {
        require_operator_exists(&db, operator_id).await?;
    }
    let rows = db
        .prepare(
            "SELECT region, enabled FROM operator_region_switches \
             WHERE operator_id = ?1 ORDER BY region",
        )
        .bind(&[operator_id.into()])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?
        .all()
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?
        .results::<RegionSwitchRow>()
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    Ok(rows
        .into_iter()
        .map(|row| (row.region, row.enabled != 0))
        .collect())
}

pub(crate) async fn insert_signed_config_version(
    env: &Env,
    config: &sweeproute_core::shared::signedconfig::wire::WireConfig,
    config_json: &str,
    actor: &str,
) -> std::result::Result<(), crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    require_operator_exists(&db, &config.operator_id).await?;
    let insert_config = db
        .prepare(
            "INSERT INTO signed_config_versions (operator_id, epoch, config_json, signature_hex) \
             VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(&[
            config.operator_id.clone().into(),
            (config.epoch as f64).into(),
            config_json.into(),
            config.signature_hex.clone().into(),
        ])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let upsert_licence = db
        .prepare(
            "INSERT INTO licence_state (operator_id, epoch, expires_at, grace_secs, revoked_at, \
                    revocation_mode, revocation_grace_days, revocation_effective_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
             ON CONFLICT (operator_id) DO UPDATE SET epoch = excluded.epoch, \
               expires_at = excluded.expires_at, grace_secs = excluded.grace_secs, \
               revoked_at = excluded.revoked_at, revocation_mode = excluded.revocation_mode, \
               revocation_grace_days = excluded.revocation_grace_days, \
               revocation_effective_at = excluded.revocation_effective_at",
        )
        .bind(&[
            config.operator_id.clone().into(),
            (config.epoch as f64).into(),
            (config.expires_at as f64).into(),
            (config.grace_secs as f64).into(),
            if config.revoked_at == 0 {
                worker::wasm_bindgen::JsValue::NULL
            } else {
                (config.revoked_at as f64).into()
            },
            config.revocation_mode.clone().into(),
            (config.revocation_grace_days as f64).into(),
            (config.revocation_effective_at as f64).into(),
        ])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let audit = control_audit_stmt(
        &db,
        actor,
        "signed-config.publish",
        format!("operator {} epoch {}", config.operator_id, config.epoch),
    )?;
    db.batch(vec![insert_config, upsert_licence, audit])
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    Ok(())
}

pub(crate) async fn revoke_operator_licence(
    env: &Env,
    operator_id: &str,
    revoked_at: u64,
    mode: &str,
    grace_days: u32,
    effective_at: u64,
    actor: &str,
) -> std::result::Result<i64, crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let existing = db
        .prepare("SELECT operator_id FROM licence_state WHERE operator_id = ?1")
        .bind(&[operator_id.into()])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?
        .first::<OperatorIdRow>(None)
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    if existing.is_none() {
        return Err(crate::ApiError::NotFound("licence not found".to_string()));
    }
    let update = db
        .prepare(
            "UPDATE licence_state SET revoked_at = ?2, revocation_mode = ?3, \
                    revocation_grace_days = ?4, revocation_effective_at = ?5, epoch = epoch + 1 \
             WHERE operator_id = ?1",
        )
        .bind(&[
            operator_id.into(),
            (revoked_at as f64).into(),
            mode.into(),
            (grace_days as f64).into(),
            (effective_at as f64).into(),
        ])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let audit = control_audit_stmt(
        &db,
        actor,
        "licence.revoke",
        format!(
            "operator {operator_id} at {revoked_at} mode {mode} graceDays {grace_days} effective {effective_at}"
        ),
    )?;
    db.batch(vec![update, audit])
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let row = db
        .prepare("SELECT epoch FROM licence_state WHERE operator_id = ?1")
        .bind(&[operator_id.into()])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?
        .first::<LicenceEpochRow>(None)
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?
        .ok_or_else(|| crate::ApiError::Internal("licence row missing after update".to_string()))?;
    Ok(row.epoch)
}

pub(crate) async fn upsert_region_switch(
    env: &Env,
    operator_id: &str,
    region: &str,
    enabled: bool,
    actor: &str,
    now_secs: u64,
) -> std::result::Result<(), crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    require_operator_exists(&db, operator_id).await?;
    let upsert = db
        .prepare(
            "INSERT INTO operator_region_switches (operator_id, region, enabled, updated_by, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (operator_id, region) DO UPDATE SET \
               enabled = excluded.enabled, updated_by = excluded.updated_by, \
               updated_at = excluded.updated_at",
        )
        .bind(&[
            operator_id.into(),
            region.into(),
            (if enabled { 1.0 } else { 0.0 }).into(),
            actor.into(),
            (now_secs as f64).into(),
        ])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let audit = control_audit_stmt(
        &db,
        actor,
        "region-switch.set",
        format!("operator {operator_id} region {region} enabled {enabled}"),
    )?;
    db.batch(vec![upsert, audit])
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    Ok(())
}

/// Record one credential-health report (C6 ingest port): the
/// latest report per (operator, name) wins, so a re-report updates
/// the stored row in place instead of duplicating it. Same upsert
/// the shadow Worker runs for `POST /operator/credential-health`
/// (`shadow/worker/src/services.rs`). Metadata only — the table
/// has no column a secret value could occupy.
#[cfg(feature = "mod-operator-credential-health")]
pub(crate) async fn upsert_credential_health(
    env: &Env,
    operator_id: &str,
    name: &str,
    fingerprint: &str,
    status: &str,
    expires_at: Option<i64>,
    reported_at: i64,
) -> std::result::Result<(), crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    db.prepare(
        "INSERT INTO credential_health (operator_id, name, fingerprint, status, \
                expires_at, reported_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
         ON CONFLICT (operator_id, name) DO UPDATE SET \
           fingerprint = excluded.fingerprint, status = excluded.status, \
           expires_at = excluded.expires_at, reported_at = excluded.reported_at",
    )
    .bind(&[
        operator_id.into(),
        name.into(),
        fingerprint.into(),
        status.into(),
        expires_at.map_or(worker::wasm_bindgen::JsValue::NULL, |v| (v as f64).into()),
        (reported_at as f64).into(),
    ])
    .map_err(|e| crate::ApiError::Internal(e.to_string()))?
    .run()
    .await
    .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    Ok(())
}

pub(crate) async fn delete_region_switch(
    env: &Env,
    operator_id: &str,
    region: &str,
    actor: &str,
) -> std::result::Result<(), crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    require_operator_exists(&db, operator_id).await?;
    let delete = db
        .prepare("DELETE FROM operator_region_switches WHERE operator_id = ?1 AND region = ?2")
        .bind(&[operator_id.into(), region.into()])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let audit = control_audit_stmt(
        &db,
        actor,
        "region-switch.clear",
        format!("operator {operator_id} region {region}"),
    )?;
    db.batch(vec![delete, audit])
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    Ok(())
}
