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
