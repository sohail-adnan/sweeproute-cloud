// Packet 5 admin services for the shadow control plane: the
// read models the admin panel needs beyond the original operator,
// policy, and deployment routes. Split from handlers.rs to satisfy
// the 800-line quality gate. Every handler here is admin-only (the
// router classifies /admin/ paths as Admin before dispatch) and
// returns metadata only: no key hash, no secret value, and no
// merchant field can appear in any response built in this file.
use super::*;

/// One typed D1 list query, shared by every list service below so
/// the query shape exists exactly once.
pub(crate) async fn list_rows<T>(env: &Env, sql: &str) -> ApiResult<Vec<T>>
where
    T: for<'de> Deserialize<'de>,
{
    db(env)?
        .prepare(sql)
        .all()
        .await
        .map_err(storage_err)?
        .results::<T>()
        .map_err(storage_err)
}

// ------------------------------------------------------- collector change

/// Payload of the `collector-change` pending action (packet 5d).
/// A collector change never executes on proposal: it runs only
/// when a second named admin approves the pending action, through
/// the shared approvals path.
#[cfg(feature = "mod-signed-config")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CollectorChange {
    pub(crate) operator_id: String,
    pub(crate) new_collector: String,
}

#[cfg(feature = "mod-signed-config")]
impl CollectorChange {
    pub(crate) fn validate(&self) -> ApiResult<()> {
        if self.operator_id.trim().is_empty() {
            return Err(err(400, "operator id is required"));
        }
        let Some(hex_part) = self.new_collector.strip_prefix("0x") else {
            return Err(err(400, "collector must be a 0x address"));
        };
        let bytes =
            hex::decode(hex_part).map_err(|_| err(400, "collector must be a 0x address"))?;
        if bytes.len() != 20 || bytes.iter().all(|b| *b == 0) {
            return Err(err(400, "collector must be a 0x address"));
        }
        Ok(())
    }
}

/// Execute an approved collector change: the operator row and
/// every current fee-policy row keyed by the old collector move
/// to the new collector in one batch, with the audit row. Fee
/// policies are current-state rows (epoch-bound), so re-pointing
/// them is the change itself; historical audit rows keep the old
/// address, which is what makes the rotation traceable.
#[cfg(feature = "mod-signed-config")]
pub(crate) async fn execute_collector_change(
    change: &CollectorChange,
    env: &Env,
    actor: &str,
) -> ApiResult<Response> {
    change.validate()?;
    let database = db(env)?;
    let current = database
        .prepare("SELECT collector FROM operators WHERE id = ?1")
        .bind(&[change.operator_id.clone().into()])
        .map_err(storage_err)?
        .first::<serde_json::Value>(None)
        .await
        .map_err(storage_err)?
        .and_then(|v| {
            v.get("collector")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        })
        .ok_or_else(|| err(404, "operator not found"))?;
    if current.eq_ignore_ascii_case(&change.new_collector) {
        return Err(err(409, "collector unchanged"));
    }
    let update_operator = database
        .prepare("UPDATE operators SET collector = ?2 WHERE id = ?1")
        .bind(&[
            change.operator_id.clone().into(),
            change.new_collector.clone().into(),
        ])
        .map_err(storage_err)?;
    let update_policies = database
        .prepare(
            "UPDATE fee_policies SET operator_collector = ?2 \
             WHERE lower(operator_collector) = lower(?1)",
        )
        .bind(&[current.clone().into(), change.new_collector.clone().into()])
        .map_err(storage_err)?;
    let audit = audit_stmt(
        &database,
        actor,
        "operator.collector.change",
        format!(
            "operator {} collector {} -> {}",
            change.operator_id, current, change.new_collector
        ),
    )?;
    database
        .batch(vec![update_operator, update_policies, audit])
        .await
        .map_err(storage_err)?;
    ok(&serde_json::json!({
        "status": "applied",
        "operatorId": change.operator_id,
        "oldCollector": current,
        "newCollector": change.new_collector,
    }))
}

// ------------------------------------------------------------ secret health

#[cfg(feature = "mod-heartbeat")]
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SecretHealthRow {
    operator_id: String,
    operator_name: String,
    name: String,
    fingerprint: String,
    status: String,
    expires_at: Option<i64>,
    reported_at: i64,
}

/// Operator ingest: one secret-health report. The core type
/// refuses anything that is not a name plus a SHA-256 fingerprint,
/// and the caller must be that operator with the heartbeat-write
/// scope (checked again here against the body, like the heartbeat
/// handler). Only metadata is stored; there is no field a secret
/// value could occupy.
#[cfg(feature = "mod-heartbeat")]
pub(crate) async fn report_secret_health(
    body: &str,
    env: &Env,
    identity: Option<&Identity>,
) -> ApiResult<Response> {
    let identity = identity.ok_or_else(|| err(401, "operator key invalid"))?;
    let report: sweeproute_cloud_shadow::SecretHealthReport = parse_body(body)?;
    identity
        .require_self(&report.operator_id)
        .map_err(|_| err(403, "cross-operator access refused"))?;
    report
        .validate()
        .map_err(|_| err(400, "secret health report invalid"))?;
    let status_text = match report.status {
        sweeproute_cloud_shadow::SecretHealthStatus::Ok => "ok",
        sweeproute_cloud_shadow::SecretHealthStatus::Expiring => "expiring",
        sweeproute_cloud_shadow::SecretHealthStatus::Expired => "expired",
        sweeproute_cloud_shadow::SecretHealthStatus::Missing => "missing",
    };
    let reported_at = (worker::Date::now().as_millis() / 1000) as i64;
    db(env)?
        .prepare(
            "INSERT INTO credential_health (operator_id, name, fingerprint, status, \
                    expires_at, reported_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT (operator_id, name) DO UPDATE SET \
               fingerprint = excluded.fingerprint, status = excluded.status, \
               expires_at = excluded.expires_at, reported_at = excluded.reported_at",
        )
        .bind(&[
            report.operator_id.clone().into(),
            report.name.clone().into(),
            report.fingerprint.clone().into(),
            status_text.into(),
            report
                .expires_at
                .map_or(worker::wasm_bindgen::JsValue::NULL, |v| (v as f64).into()),
            (reported_at as f64).into(),
        ])
        .map_err(storage_err)?
        .run()
        .await
        .map_err(storage_err)?;
    ok(&serde_json::json!({
        "status": "recorded",
        "operatorId": report.operator_id,
        "name": report.name,
    }))
}

/// Admin list: latest secret-health report per operator and
/// secret name, fingerprints and metadata only.
#[cfg(feature = "mod-heartbeat")]
pub(crate) async fn list_secret_health(env: &Env) -> ApiResult<Response> {
    let rows = list_rows::<SecretHealthRow>(
        env,
        "SELECT s.operator_id AS operator_id, o.name AS operator_name, \
                s.name AS name, s.fingerprint AS fingerprint, s.status AS status, \
                s.expires_at AS expires_at, s.reported_at AS reported_at \
         FROM credential_health s JOIN operators o ON o.id = s.operator_id \
         ORDER BY s.operator_id, s.name LIMIT 100",
    )
    .await?;
    ok(&serde_json::json!({ "credentialHealth": rows }))
}

// ------------------------------------------------------------ search

/// D1 row for one search hit. `seq` arrives as a D1 integer and
/// is widened into the core hit shape before it leaves here.
#[cfg(feature = "mod-search")]
#[derive(Deserialize)]
pub(crate) struct SearchRow {
    seq: i64,
    actor: String,
    action: String,
    detail: String,
}

/// Admin full-text search over the audit log detail text,
/// backed by the FTS5 index in migration 0005. The core turns
/// the raw `q` value into one quoted phrase, so user input can
/// never act as FTS5 syntax; an invalid query is a 400.
#[cfg(feature = "mod-search")]
pub(crate) async fn search_audit(env: &Env, raw_query: &str) -> ApiResult<Response> {
    let phrase = sweeproute_cloud_shadow::search::fts_match_phrase(raw_query)
        .map_err(|_| err(400, "invalid search query"))?;
    let rows = db(env)?
        .prepare(
            "SELECT l.seq AS seq, l.actor AS actor, l.action AS action, \
                    l.detail AS detail \
             FROM audit_search s JOIN fee_policy_audit_log l ON l.seq = s.rowid \
             WHERE audit_search MATCH ?1 ORDER BY l.seq DESC LIMIT 50",
        )
        .bind(&[phrase.into()])
        .map_err(storage_err)?
        .all()
        .await
        .map_err(storage_err)?
        .results::<SearchRow>()
        .map_err(storage_err)?;
    let hits: Vec<sweeproute_cloud_shadow::search::AuditSearchHit> = rows
        .into_iter()
        .map(|row| sweeproute_cloud_shadow::search::AuditSearchHit {
            seq: u64::try_from(row.seq).unwrap_or(0),
            actor: row.actor,
            action: row.action,
            detail: row.detail,
        })
        .collect();
    ok(&serde_json::json!({ "results": hits }))
}

// ------------------------------------------------------------ heartbeats

#[cfg(feature = "mod-heartbeat")]
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HeartbeatRow {
    operator_id: String,
    operator_name: String,
    node_version: String,
    config_epoch: i64,
    licence_state: String,
    healthy: i64,
    settled_count: i64,
}

/// Latest heartbeat per operator, joined with the operator name so
/// the admin panel does not need a second lookup per row.
#[cfg(feature = "mod-heartbeat")]
pub(crate) async fn list_heartbeats(env: &Env) -> ApiResult<Response> {
    let rows = list_rows::<HeartbeatRow>(
        env,
        "SELECT h.operator_id AS operator_id, o.name AS operator_name, \
                h.node_version AS node_version, h.config_epoch AS config_epoch, \
                h.licence_state AS licence_state, h.healthy AS healthy, \
                h.settled_count AS settled_count \
         FROM heartbeats h JOIN operators o ON o.id = h.operator_id \
         ORDER BY h.operator_id LIMIT 100",
    )
    .await?;
    ok(&serde_json::json!({ "heartbeats": rows }))
}

// ------------------------------------------------------------ operator keys

/// Stored key row as D1 returns it: scopes are still the stored
/// JSON string and the key hash column is never selected.
#[cfg(feature = "mod-keys")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StoredKeyRow {
    id: String,
    operator_id: String,
    operator_name: String,
    scopes: String,
    revoked: i64,
}

/// Key row as the admin panel sees it: scopes parsed back into a
/// JSON value, and no hash field exists on this shape at all.
#[cfg(feature = "mod-keys")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KeyListRow {
    id: String,
    operator_id: String,
    operator_name: String,
    scopes: serde_json::Value,
    revoked: i64,
}

#[cfg(feature = "mod-keys")]
pub(crate) async fn list_keys(env: &Env) -> ApiResult<Response> {
    let stored = list_rows::<StoredKeyRow>(
        env,
        "SELECT k.id AS id, k.operator_id AS operator_id, \
                o.name AS operator_name, k.scopes AS scopes, k.revoked AS revoked \
         FROM operator_keys k JOIN operators o ON o.id = k.operator_id \
         ORDER BY k.operator_id, k.id LIMIT 100",
    )
    .await?;
    let mut rows = Vec::with_capacity(stored.len());
    for row in stored {
        let scopes = serde_json::from_str(&row.scopes)
            .map_err(|_| err(500, "stored key scopes are invalid"))?;
        rows.push(KeyListRow {
            id: row.id,
            operator_id: row.operator_id,
            operator_name: row.operator_name,
            scopes,
            revoked: row.revoked,
        });
    }
    ok(&serde_json::json!({ "keys": rows }))
}

// ------------------------------------------------------------ licences

#[cfg(feature = "mod-signed-config")]
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LicenceRow {
    operator_id: String,
    operator_name: String,
    epoch: i64,
    expires_at: i64,
    grace_secs: i64,
    revoked_at: Option<i64>,
}

/// Licence state per operator, joined with the operator name so
/// the admin panel shows whose licence each row is.
#[cfg(feature = "mod-signed-config")]
pub(crate) async fn list_licences(env: &Env) -> ApiResult<Response> {
    let rows = list_rows::<LicenceRow>(
        env,
        "SELECT l.operator_id AS operator_id, o.name AS operator_name, \
                l.epoch AS epoch, l.expires_at AS expires_at, \
                l.grace_secs AS grace_secs, l.revoked_at AS revoked_at \
         FROM licence_state l JOIN operators o ON o.id = l.operator_id \
         ORDER BY l.operator_id LIMIT 100",
    )
    .await?;
    ok(&serde_json::json!({ "licences": rows }))
}

// ------------------------------------------------------------ revoked count

/// One COUNT(*) result row, shared by both counts below.
#[cfg(feature = "mod-signed-config")]
#[derive(Deserialize)]
pub(crate) struct CountRow {
    n: i64,
}

#[cfg(feature = "mod-signed-config")]
async fn count_rows(env: &Env, sql: &str) -> ApiResult<i64> {
    let rows = list_rows::<CountRow>(env, sql).await?;
    Ok(rows.first().map(|row| row.n).unwrap_or(0))
}

/// Revocation totals for the admin panel header: how many
/// licences are revoked and how many operator keys are revoked.
#[cfg(feature = "mod-signed-config")]
pub(crate) async fn revoked_count(env: &Env) -> ApiResult<Response> {
    let licences = count_rows(
        env,
        "SELECT COUNT(*) AS n FROM licence_state WHERE revoked_at IS NOT NULL",
    )
    .await?;
    let keys = count_rows(
        env,
        "SELECT COUNT(*) AS n FROM operator_keys WHERE revoked <> 0",
    )
    .await?;
    ok(&serde_json::json!({ "revokedLicences": licences, "revokedKeys": keys }))
}
