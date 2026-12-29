// Admin and operator handlers for the shadow control plane.
// Split from lib.rs to satisfy the 800-line quality gate; no behaviour change.
use super::*;
use sweeproute_cloud_shadow::SignedConfigExt as _;

// ------------------------------------------------------------ operators

#[cfg(feature = "mod-operators")]
#[derive(Deserialize)]
pub(crate) struct OperatorRow {
    id: String,
    name: String,
    collector: String,
    status: String,
}

#[cfg(feature = "mod-operators")]
pub(crate) async fn list_operators(env: &Env) -> ApiResult<Response> {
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
pub(crate) async fn create_operator(body: &str, env: &Env, actor: &str) -> ApiResult<Response> {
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
        actor,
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
pub(crate) struct IssueKey {
    key_id: String,
    operator_id: String,
    scopes: Vec<Scope>,
}

#[cfg(feature = "mod-keys")]
pub(crate) async fn issue_key(body: &str, env: &Env, actor: &str) -> ApiResult<Response> {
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
        actor,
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
pub(crate) struct RevokeKey {
    key_id: String,
}

#[cfg(feature = "mod-keys")]
pub(crate) async fn revoke_key(body: &str, env: &Env, actor: &str) -> ApiResult<Response> {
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
    let audit = audit_stmt(
        &database,
        actor,
        "key.revoke",
        format!("key {}", request.key_id),
    )?;
    database
        .batch(vec![update, audit])
        .await
        .map_err(storage_err)?;
    ok(&serde_json::json!({ "status": "revoked", "keyId": request.key_id }))
}

// ------------------------------------------------------------ signed config

#[cfg(feature = "mod-signed-config")]
#[derive(Deserialize)]
pub(crate) struct SignedConfigRow {
    epoch: i64,
    config_json: String,
    signature_hex: String,
}

#[cfg(feature = "mod-signed-config")]
pub(crate) async fn operator_config(env: &Env, identity: Option<&Identity>) -> ApiResult<Response> {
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
pub(crate) async fn publish_signed_config(
    body: &str,
    env: &Env,
    actor: &str,
) -> ApiResult<Response> {
    let config: sweeproute_cloud_shadow::SignedConfig = parse_body(body)?;
    execute_publish_signed_config(&config, env, actor).await
}

/// The verified publish path, shared by the direct route and by
/// an approved pending action (packet 3b). Verification, epoch
/// monotonicity, and the audit row are identical either way; only
/// the actor recorded differs.
#[cfg(feature = "mod-signed-config")]
pub(crate) async fn execute_publish_signed_config(
    config: &sweeproute_cloud_shadow::SignedConfig,
    env: &Env,
    actor: &str,
) -> ApiResult<Response> {
    let config = config.clone();
    // Fail closed without the pinned platform public key, and
    // verify before anything is stored. Signing stays external.
    let configured = env
        .var("PLATFORM_PUBLIC_KEY_HEX")
        .ok()
        .map(|v| v.to_string());
    let public_key = platform_public_key(configured.as_deref())?;
    let pinned_key_id = env
        .var("PLATFORM_KEY_ID")
        .ok()
        .map(|v| v.to_string())
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| err(503, "platform key id not configured"))?;
    let latest = db(env)?
        .prepare(
            "SELECT epoch FROM signed_config_versions WHERE operator_id = ?1 \
             ORDER BY epoch DESC LIMIT 1",
        )
        .bind(&[config.operator_id.clone().into()])
        .map_err(storage_err)?
        .first::<serde_json::Value>(None)
        .await
        .map_err(storage_err)?;
    let last_epoch = latest
        .as_ref()
        .and_then(|v| v.get("epoch"))
        .and_then(serde_json::Value::as_u64);
    if last_epoch.is_some_and(|last| config.epoch <= last) {
        return Err(err(409, "config epoch must increase"));
    }
    let last_epoch = last_epoch.unwrap_or(0);
    config
        .verify(pinned_key_id.trim(), &public_key, last_epoch)
        .map_err(|_| err(403, "config signature verification failed"))?;
    // Core verify_config above validates the signed fee policy.
    let operator = db(env)?
        .prepare("SELECT id FROM operators WHERE id = ?1")
        .bind(&[config.operator_id.clone().into()])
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
            config.operator_id.clone().into(),
            (config.epoch as f64).into(),
            config_json.into(),
            config.signature_hex.clone().into(),
        ])
        .map_err(storage_err)?;
    let upsert_licence = database
        .prepare(
            "INSERT INTO licence_state (operator_id, epoch, expires_at, grace_secs, revoked_at, revocation_mode, revocation_grace_days, revocation_effective_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
             ON CONFLICT (operator_id) DO UPDATE SET epoch = excluded.epoch, \
               expires_at = excluded.expires_at, grace_secs = excluded.grace_secs, \
               revoked_at = excluded.revoked_at, revocation_mode = excluded.revocation_mode, revocation_grace_days = excluded.revocation_grace_days, revocation_effective_at = excluded.revocation_effective_at",
        )
        .bind(&[
            config.operator_id.clone().into(),
            (config.epoch as f64).into(),
            (config.expires_at as f64).into(),
            (config.grace_secs as f64).into(),
            if config.revoked_at == 0 { worker::wasm_bindgen::JsValue::NULL } else { (config.revoked_at as f64).into() },
            config.revocation_mode.clone().into(),
            (config.revocation_grace_days as f64).into(),
            (config.revocation_effective_at as f64).into(),
        ])
        .map_err(storage_err)?;
    let audit = audit_stmt(
        &database,
        actor,
        "signed-config.publish",
        format!("operator {} epoch {}", config.operator_id, config.epoch),
    )?;
    database
        .batch(vec![insert_config, upsert_licence, audit])
        .await
        .map_err(storage_err)?;
    json_response(
        201,
        &serde_json::json!({
            "status": "published",
            "operatorId": config.operator_id,
            "epoch": config.epoch,
        }),
    )
    .map_err(storage_err)
}

#[cfg(feature = "mod-signed-config")]
#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RevokeLicence {
    operator_id: String,
    revoked_at: u64,
    #[serde(default = "default_revocation_mode")]
    revocation_mode: String,
    #[serde(default)]
    revocation_grace_days: u32,
}
fn default_revocation_mode() -> String {
    "immediate".into()
}

#[cfg(feature = "mod-signed-config")]
pub(crate) async fn revoke_licence(body: &str, env: &Env, actor: &str) -> ApiResult<Response> {
    let request: RevokeLicence = parse_body(body)?;
    execute_revoke_licence(&request, env, actor).await
}

/// The revocation path, shared by the direct route and by an
/// approved pending action (packet 3b).
#[cfg(feature = "mod-signed-config")]
pub(crate) async fn execute_revoke_licence(
    request: &RevokeLicence,
    env: &Env,
    actor: &str,
) -> ApiResult<Response> {
    let request = request.clone();
    // Records revocation state and bumps epoch. Next externally
    // signed config carries immediate or grace mode to operator:
    // immediate pauses new invoices on receipt, grace pauses at
    // effective time; existing deposits always settle.
    if request.revocation_mode != "immediate" && request.revocation_mode != "grace" {
        return Err(err(400, "revocationMode must be immediate or grace"));
    }
    if request.revocation_grace_days > sweeproute_cloud_shadow::MAX_REVOCATION_GRACE_DAYS {
        return Err(err(400, "revocation grace exceeds core limit"));
    }
    if request.revocation_mode == "immediate" && request.revocation_grace_days != 0 {
        return Err(err(400, "immediate revocation needs zero grace days"));
    }
    if request.revocation_mode == "grace" && request.revocation_grace_days == 0 {
        return Err(err(400, "grace revocation needs at least 1 grace day"));
    }
    if request.revoked_at == 0 {
        return Err(err(400, "revokedAt must be non-zero"));
    }
    let effective_at = if request.revocation_mode == "grace" {
        u64::from(request.revocation_grace_days)
            .checked_mul(sweeproute_cloud_shadow::edge::SECONDS_PER_DAY)
            .and_then(|span| request.revoked_at.checked_add(span))
            .ok_or_else(|| err(400, "revocation effective time overflow"))?
    } else {
        request.revoked_at
    };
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
            "UPDATE licence_state SET revoked_at = ?2, revocation_mode = ?3, revocation_grace_days = ?4, revocation_effective_at = ?5, epoch = epoch + 1 \
             WHERE operator_id = ?1",
        )
        .bind(&[
            request.operator_id.clone().into(),
            (request.revoked_at as f64).into(),
            request.revocation_mode.clone().into(),
            (request.revocation_grace_days as f64).into(),
            (effective_at as f64).into(),
        ])
        .map_err(storage_err)?;
    let audit = audit_stmt(
        &database,
        actor,
        "licence.revoke",
        format!(
            "operator {} at {} mode {} graceDays {} effective {}",
            request.operator_id,
            request.revoked_at,
            request.revocation_mode,
            request.revocation_grace_days,
            effective_at
        ),
    )?;
    database
        .batch(vec![update, audit])
        .await
        .map_err(storage_err)?;
    ok(&serde_json::json!({
        "status": "revoked",
        "operatorId": request.operator_id,
        "revokedAt": request.revoked_at,
        "revocationMode": request.revocation_mode,
        "revocationEffectiveAt": effective_at,
    }))
}

// ------------------------------------------------------------ fee policy

#[cfg(feature = "mod-fee-policy")]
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
pub(crate) async fn list_policies(env: &Env) -> ApiResult<Response> {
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
pub(crate) async fn upsert_policy(body: &str, env: &Env, actor: &str) -> ApiResult<Response> {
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
        actor,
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
pub(crate) struct AuditRow {
    seq: i64,
    actor: String,
    action: String,
    detail: String,
}

#[cfg(feature = "mod-fee-policy")]
pub(crate) async fn list_audit(env: &Env) -> ApiResult<Response> {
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
pub(crate) struct DeploymentRow {
    chain_id: i64,
    factory: String,
    token: String,
}

#[cfg(feature = "mod-deployments")]
pub(crate) async fn list_deployments(env: &Env) -> ApiResult<Response> {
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
pub(crate) async fn upsert_deployment(body: &str, env: &Env, actor: &str) -> ApiResult<Response> {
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
        actor,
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
pub(crate) async fn heartbeat(
    body: &str,
    env: &Env,
    identity: Option<&Identity>,
) -> ApiResult<Response> {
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
pub(crate) async fn catchup(
    body: &str,
    env: &Env,
    identity: Option<&Identity>,
) -> ApiResult<Response> {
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
