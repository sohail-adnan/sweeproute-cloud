// Per-operator region switch admin handlers (core CORE-16.E10):
// the stored switch map the signed-config publish path checks
// against. Split from handlers.rs for the file-size gate.
use super::*;

/// One stored region-switch row for one operator.
#[cfg(feature = "mod-signed-config")]
#[derive(Deserialize)]
pub(crate) struct RegionSwitchRow {
    pub(crate) region: String,
    pub(crate) enabled: i64,
}

/// Shared write/read guard: the operator must exist (404, like
/// the publish path) and, for writes, the region name must be a
/// core region (400 otherwise).
#[cfg(feature = "mod-signed-config")]
async fn require_operator(env: &Env, operator_id: &str) -> ApiResult<()> {
    let operator = db(env)?
        .prepare("SELECT id FROM operators WHERE id = ?1")
        .bind(&[operator_id.to_string().into()])
        .map_err(storage_err)?
        .first::<IdRow>(None)
        .await
        .map_err(storage_err)?;
    if operator.is_none() {
        return Err(err(404, "operator not found"));
    }
    Ok(())
}

#[cfg(feature = "mod-signed-config")]
async fn require_operator_and_region(env: &Env, operator_id: &str, region: &str) -> ApiResult<()> {
    require_operator(env, operator_id).await?;
    if sweeproute_cloud_shadow::validate_region_name(region).is_err() {
        return Err(err(400, "unknown region"));
    }
    Ok(())
}

#[cfg(feature = "mod-signed-config")]
pub(crate) async fn list_region_switches(env: &Env, operator_id: &str) -> ApiResult<Response> {
    if operator_id.trim().is_empty() {
        return Err(err(400, "operatorId is required"));
    }
    require_operator(env, operator_id).await?;
    let rows = db(env)?
        .prepare(
            "SELECT region, enabled FROM operator_region_switches \
             WHERE operator_id = ?1 ORDER BY region",
        )
        .bind(&[operator_id.to_string().into()])
        .map_err(storage_err)?
        .all()
        .await
        .map_err(storage_err)?
        .results::<RegionSwitchRow>()
        .map_err(storage_err)?;
    let switches: Vec<_> = rows
        .into_iter()
        .map(|row| {
            serde_json::json!({
                "region": row.region,
                "enabled": row.enabled != 0,
            })
        })
        .collect();
    ok(&serde_json::json!({
        "operatorId": operator_id,
        "switches": switches,
    }))
}

#[cfg(feature = "mod-signed-config")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SetRegionSwitch {
    operator_id: String,
    region: String,
    enabled: bool,
}

#[cfg(feature = "mod-signed-config")]
pub(crate) async fn set_region_switch(body: &str, env: &Env, actor: &str) -> ApiResult<Response> {
    let request: SetRegionSwitch = parse_body(body)?;
    require_operator_and_region(env, &request.operator_id, &request.region).await?;
    let database = db(env)?;
    let upsert = database
        .prepare(
            "INSERT INTO operator_region_switches (operator_id, region, enabled, updated_by, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (operator_id, region) DO UPDATE SET \
               enabled = excluded.enabled, updated_by = excluded.updated_by, \
               updated_at = excluded.updated_at",
        )
        .bind(&[
            request.operator_id.clone().into(),
            request.region.clone().into(),
            (if request.enabled { 1.0 } else { 0.0 }).into(),
            actor.into(),
            (now_unix_seconds() as f64).into(),
        ])
        .map_err(storage_err)?;
    let audit = audit_stmt(
        &database,
        actor,
        "region-switch.set",
        format!(
            "operator {} region {} enabled {}",
            request.operator_id, request.region, request.enabled
        ),
    )?;
    database
        .batch(vec![upsert, audit])
        .await
        .map_err(storage_err)?;
    ok(&serde_json::json!({
        "status": "updated",
        "operatorId": request.operator_id,
        "region": request.region,
        "enabled": request.enabled,
    }))
}

#[cfg(feature = "mod-signed-config")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ClearRegionSwitch {
    operator_id: String,
    region: String,
}

#[cfg(feature = "mod-signed-config")]
pub(crate) async fn clear_region_switch(body: &str, env: &Env, actor: &str) -> ApiResult<Response> {
    let request: ClearRegionSwitch = parse_body(body)?;
    require_operator_and_region(env, &request.operator_id, &request.region).await?;
    let database = db(env)?;
    let delete = database
        .prepare("DELETE FROM operator_region_switches WHERE operator_id = ?1 AND region = ?2")
        .bind(&[
            request.operator_id.clone().into(),
            request.region.clone().into(),
        ])
        .map_err(storage_err)?;
    let audit = audit_stmt(
        &database,
        actor,
        "region-switch.clear",
        format!("operator {} region {}", request.operator_id, request.region),
    )?;
    database
        .batch(vec![delete, audit])
        .await
        .map_err(storage_err)?;
    ok(&serde_json::json!({
        "status": "cleared",
        "operatorId": request.operator_id,
        "region": request.region,
    }))
}
