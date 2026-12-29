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
