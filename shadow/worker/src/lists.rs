//! Keyset-paginated list endpoints (hand-rolled list
//! row 43), split out of handlers.rs for the file-size gate.
//! The pagination pattern itself lives once in the edge
//! crate: page_params reads `limit`/`cursor`, each query
//! fetches one page plus one proof row, and make_page drops
//! the proof row and names the next cursor.

use super::*;

#[cfg(feature = "mod-operators")]
#[derive(Deserialize)]
pub(crate) struct OperatorRow {
    id: String,
    name: String,
    collector: String,
    status: String,
}

#[cfg(feature = "mod-operators")]
pub(crate) async fn list_operators(env: &Env, query: &str) -> ApiResult<Response> {
    let params = sweeproute_cloud_shadow::edge::page_params(Some(query), 100, 500);
    let fetch = params.limit + 1;
    let database = db(env)?;
    let stmt = match &params.cursor {
        None => database
            .prepare("SELECT id, name, collector, status FROM operators ORDER BY id LIMIT ?1")
            .bind(&[(fetch as f64).into()])
            .map_err(storage_err)?,
        Some(cursor) => database
            .prepare(
                "SELECT id, name, collector, status FROM operators \
                 WHERE id > ?1 ORDER BY id LIMIT ?2",
            )
            .bind(&[cursor.clone().into(), (fetch as f64).into()])
            .map_err(storage_err)?,
    };
    let rows = stmt
        .all()
        .await
        .map_err(storage_err)?
        .results::<OperatorRow>()
        .map_err(storage_err)?;
    let page = sweeproute_cloud_shadow::edge::make_page(rows, params.limit, |r| r.id.clone());
    let operators: Vec<_> = page
        .items
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "id": r.id, "name": r.name, "collector": r.collector, "status": r.status
            })
        })
        .collect();
    ok(&serde_json::json!({ "operators": operators, "nextCursor": page.next_cursor }))
}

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
pub(crate) async fn list_policies(env: &Env, query: &str) -> ApiResult<Response> {
    let params = sweeproute_cloud_shadow::edge::page_params(Some(query), 100, 500);
    let fetch = params.limit + 1;
    let cursor = match &params.cursor {
        None => None,
        Some(raw) => {
            let parts: Vec<&str> = raw.split('|').collect();
            if parts.len() != 3 {
                return Err(err(400, "invalid cursor"));
            }
            let chain_id: i64 = parts[0].parse().map_err(|_| err(400, "invalid cursor"))?;
            Some((chain_id, parts[1].to_string(), parts[2].to_string()))
        }
    };
    let database = db(env)?;
    let stmt = match &cursor {
        None => database
            .prepare(
                "SELECT chain_id, operator_collector, recipient, flat_fee_usd_micros, \
                        platform_fee_bps, operator_fee_bps, epoch \
                 FROM fee_policies ORDER BY chain_id, operator_collector, recipient LIMIT ?1",
            )
            .bind(&[(fetch as f64).into()])
            .map_err(storage_err)?,
        Some((chain_id, operator, recipient)) => database
            .prepare(
                "SELECT chain_id, operator_collector, recipient, flat_fee_usd_micros, \
                        platform_fee_bps, operator_fee_bps, epoch \
                 FROM fee_policies \
                 WHERE (chain_id, operator_collector, recipient) > (?1, ?2, ?3) \
                 ORDER BY chain_id, operator_collector, recipient LIMIT ?4",
            )
            .bind(&[
                (*chain_id as f64).into(),
                operator.clone().into(),
                recipient.clone().into(),
                (fetch as f64).into(),
            ])
            .map_err(storage_err)?,
    };
    let rows = stmt
        .all()
        .await
        .map_err(storage_err)?
        .results::<PolicyRow>()
        .map_err(storage_err)?;
    let page = sweeproute_cloud_shadow::edge::make_page(rows, params.limit, |r| {
        format!("{}|{}|{}", r.chain_id, r.operator_collector, r.recipient)
    });
    let next_cursor = page.next_cursor;
    let policies: Vec<sweeproute_cloud_shadow::FeePolicy> =
        page.items.into_iter().map(Into::into).collect();
    ok(&serde_json::json!({ "policies": policies, "nextCursor": next_cursor }))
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
pub(crate) async fn list_audit(env: &Env, query: &str) -> ApiResult<Response> {
    let params = sweeproute_cloud_shadow::edge::page_params(Some(query), 100, 500);
    let fetch = params.limit + 1;
    let after = match &params.cursor {
        None => None,
        Some(raw) => Some(
            sweeproute_cloud_shadow::edge::cursor_i64(raw)
                .ok_or_else(|| err(400, "invalid cursor"))?,
        ),
    };
    let database = db(env)?;
    let stmt = match after {
        None => database
            .prepare(
                "SELECT seq, actor, action, detail FROM fee_policy_audit_log \
                 ORDER BY seq DESC LIMIT ?1",
            )
            .bind(&[(fetch as f64).into()])
            .map_err(storage_err)?,
        Some(after) => database
            .prepare(
                "SELECT seq, actor, action, detail FROM fee_policy_audit_log \
                 WHERE seq < ?1 ORDER BY seq DESC LIMIT ?2",
            )
            .bind(&[(after as f64).into(), (fetch as f64).into()])
            .map_err(storage_err)?,
    };
    let rows = stmt
        .all()
        .await
        .map_err(storage_err)?
        .results::<AuditRow>()
        .map_err(storage_err)?;
    let page =
        sweeproute_cloud_shadow::edge::make_page(rows, params.limit, |r| r.seq.to_string());
    ok(&serde_json::json!({ "auditLog": page.items, "nextCursor": page.next_cursor }))
}

#[cfg(feature = "mod-deployments")]
#[derive(Deserialize)]
pub(crate) struct DeploymentRow {
    chain_id: i64,
    factory: String,
    token: String,
}

#[cfg(feature = "mod-deployments")]
pub(crate) async fn list_deployments(env: &Env, query: &str) -> ApiResult<Response> {
    let params = sweeproute_cloud_shadow::edge::page_params(Some(query), 100, 500);
    let fetch = params.limit + 1;
    let after = match &params.cursor {
        None => None,
        Some(raw) => Some(
            sweeproute_cloud_shadow::edge::cursor_i64(raw)
                .ok_or_else(|| err(400, "invalid cursor"))?,
        ),
    };
    let database = db(env)?;
    let stmt = match after {
        None => database
            .prepare(
                "SELECT chain_id, factory, token FROM factory_deployments \
                 ORDER BY chain_id LIMIT ?1",
            )
            .bind(&[(fetch as f64).into()])
            .map_err(storage_err)?,
        Some(after) => database
            .prepare(
                "SELECT chain_id, factory, token FROM factory_deployments \
                 WHERE chain_id > ?1 ORDER BY chain_id LIMIT ?2",
            )
            .bind(&[(after as f64).into(), (fetch as f64).into()])
            .map_err(storage_err)?,
    };
    let rows = stmt
        .all()
        .await
        .map_err(storage_err)?
        .results::<DeploymentRow>()
        .map_err(storage_err)?;
    let page =
        sweeproute_cloud_shadow::edge::make_page(rows, params.limit, |r| r.chain_id.to_string());
    let deployments: Vec<_> = page
        .items
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "chainId": r.chain_id, "factory": r.factory, "token": r.token
            })
        })
        .collect();
    ok(&serde_json::json!({ "deployments": deployments, "nextCursor": page.next_cursor }))
}

