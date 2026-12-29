// Approve handlers for the shadow control plane (packet 3b,
// CONTRACTS.md C26.E1). Fee changes move draft, exact shared-core
// preview, second approval by a different named admin, apply, and
// audit. Signed-config publishes and licence revocations can move
// through the same two-admin pattern as pending actions: a named
// admin proposes, a different named admin approves, and approval
// executes the action through the exact verified path the direct
// route uses.
//
// Approval routes are named-admin only, enforced here in the
// handler (the typed policy path) and by absence in the Casbin
// policy (the legacy role holds no approval route). The unnamed
// legacy identity can never prove a second person, so it is
// refused whatever the feature set. No self-approval anywhere:
// proposer and approver are compared server-side on every
// approval, never trusted from the request body.
use super::*;
use sweeproute_cloud_shadow::ShadowError;
use sweeproute_cloud_shadow::fee::{DraftStatus, FeeDraft, FeeSchedule};

// ------------------------------------------------------------ pure gates

/// Approval work needs a named admin identity. The legacy shared
/// token and the tour identity are unnamed and always refused.
pub(crate) fn require_named_admin(admin: Option<&AdminIdentity>) -> ApiResult<&AdminIdentity> {
    match admin {
        Some(identity) if identity.named => Ok(identity),
        _ => Err(err(403, "approval routes need a named admin identity")),
    }
}

/// The second admin must be a different person from the proposer.
pub(crate) fn require_second_admin(proposer: &str, approver: &AdminIdentity) -> ApiResult<()> {
    if approver.id == proposer {
        return Err(err(403, "second approval must come from another admin"));
    }
    Ok(())
}

pub(crate) fn shadow_err(e: ShadowError) -> ApiError {
    match e {
        ShadowError::NotFound(m) => err(404, &m),
        ShadowError::Conflict(m) => err(409, &m),
        ShadowError::Forbidden(m) => err(403, &m),
        ShadowError::Invalid(m) => err(400, &m),
    }
}

// ------------------------------------------------------------ fee drafts

#[cfg(feature = "mod-fee-policy")]
#[derive(Deserialize)]
pub(crate) struct DraftRow {
    id: String,
    proposer: String,
    schedule_json: String,
    status: String,
    approver: Option<String>,
}

#[cfg(feature = "mod-fee-policy")]
impl DraftRow {
    fn into_draft(self) -> ApiResult<FeeDraft> {
        let schedule: FeeSchedule = serde_json::from_str(&self.schedule_json)
            .map_err(|_| err(500, "stored fee draft schedule invalid"))?;
        let status: DraftStatus = serde_json::from_str(&format!("\"{}\"", self.status))
            .map_err(|_| err(500, "stored fee draft status invalid"))?;
        Ok(FeeDraft {
            id: self.id,
            proposer: self.proposer,
            schedule,
            status,
            approver: self.approver,
        })
    }
}

#[cfg(feature = "mod-fee-policy")]
fn status_text(status: DraftStatus) -> ApiResult<String> {
    let text = serde_json::to_string(&status).map_err(|_| err(500, "status encoding failed"))?;
    Ok(text.trim_matches('"').to_string())
}

#[cfg(feature = "mod-fee-policy")]
async fn load_draft(env: &Env, draft_id: &str) -> ApiResult<FeeDraft> {
    let row = db(env)?
        .prepare(
            "SELECT id, proposer, schedule_json, status, approver FROM fee_drafts \
             WHERE id = ?1",
        )
        .bind(&[draft_id.into()])
        .map_err(storage_err)?
        .first::<DraftRow>(None)
        .await
        .map_err(storage_err)?
        .ok_or_else(|| err(404, "fee draft not found"))?;
    row.into_draft()
}

/// The schedule a new draft is diffed against: the latest applied
/// schedule, or the shared-core default before the first apply.
#[cfg(feature = "mod-fee-policy")]
async fn current_schedule(env: &Env) -> ApiResult<FeeSchedule> {
    let row = db(env)?
        .prepare("SELECT schedule_json FROM fee_schedule ORDER BY epoch DESC LIMIT 1")
        .first::<serde_json::Value>(None)
        .await
        .map_err(storage_err)?;
    match row
        .as_ref()
        .and_then(|v| v.get("schedule_json"))
        .and_then(serde_json::Value::as_str)
    {
        Some(json) => {
            serde_json::from_str(json).map_err(|_| err(500, "stored fee schedule invalid"))
        }
        None => Ok(FeeSchedule::default_schedule()),
    }
}

#[cfg(feature = "mod-fee-policy")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CreateDraft {
    id: String,
    schedule: FeeSchedule,
}

#[cfg(feature = "mod-fee-policy")]
pub(crate) async fn create_fee_draft(
    body: &str,
    env: &Env,
    admin: Option<&AdminIdentity>,
) -> ApiResult<Response> {
    let admin = require_named_admin(admin)?;
    let request: CreateDraft = parse_body(body)?;
    if request.id.trim().is_empty() {
        return Err(err(400, "draft id is required"));
    }
    let current = current_schedule(env).await?;
    let draft =
        FeeDraft::new(&request.id, &admin.id, request.schedule, &current).map_err(shadow_err)?;
    let database = db(env)?;
    let existing = database
        .prepare("SELECT id FROM fee_drafts WHERE id = ?1")
        .bind(&[draft.id.clone().into()])
        .map_err(storage_err)?
        .first::<serde_json::Value>(None)
        .await
        .map_err(storage_err)?;
    if existing.is_some() {
        return Err(err(409, "fee draft already exists"));
    }
    let schedule_json =
        serde_json::to_string(&draft.schedule).map_err(|_| err(500, "draft encoding failed"))?;
    let insert = database
        .prepare(
            "INSERT INTO fee_drafts (id, proposer, schedule_json, status, approver) \
             VALUES (?1, ?2, ?3, ?4, NULL)",
        )
        .bind(&[
            draft.id.clone().into(),
            draft.proposer.clone().into(),
            schedule_json.into(),
            status_text(draft.status)?.into(),
        ])
        .map_err(storage_err)?;
    let audit = audit_stmt(
        &database,
        &admin.id,
        "fee-draft.create",
        format!("draft {} epoch {}", draft.id, draft.schedule.epoch),
    )?;
    database
        .batch(vec![insert, audit])
        .await
        .map_err(storage_err)?;
    json_response(201, &draft).map_err(storage_err)
}

/// Weekly tier editor read model (packet 5e): the tiers of the
/// currently applied schedule. Editing happens by proposing a fee
/// draft whose schedule carries new weeklyTiers, through the same
/// submit/approve/apply flow as every other schedule change.
#[cfg(feature = "mod-fee-policy")]
pub(crate) async fn list_weekly_tiers(env: &Env) -> ApiResult<Response> {
    let schedule = current_schedule(env).await?;
    ok(&serde_json::json!({
        "epoch": schedule.epoch,
        "weeklyTiers": schedule.weekly_tiers,
    }))
}

#[cfg(feature = "mod-fee-policy")]
pub(crate) async fn list_fee_drafts(env: &Env) -> ApiResult<Response> {
    let rows = db(env)?
        .prepare(
            "SELECT id, proposer, schedule_json, status, approver FROM fee_drafts \
             ORDER BY id LIMIT 100",
        )
        .all()
        .await
        .map_err(storage_err)?
        .results::<DraftRow>()
        .map_err(storage_err)?;
    let mut drafts = Vec::with_capacity(rows.len());
    for row in rows {
        drafts.push(row.into_draft()?);
    }
    ok(&serde_json::json!({ "drafts": drafts }))
}

#[cfg(feature = "mod-fee-policy")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DraftAction {
    draft_id: String,
}

#[cfg(feature = "mod-fee-policy")]
async fn store_draft(env: &Env, draft: &FeeDraft, actor: &str, action: &str) -> ApiResult<()> {
    let database = db(env)?;
    let update = database
        .prepare("UPDATE fee_drafts SET status = ?2, approver = ?3 WHERE id = ?1")
        .bind(&[
            draft.id.clone().into(),
            status_text(draft.status)?.into(),
            draft
                .approver
                .clone()
                .map_or(worker::wasm_bindgen::JsValue::NULL, Into::into),
        ])
        .map_err(storage_err)?;
    let audit = audit_stmt(
        &database,
        actor,
        action,
        format!(
            "draft {} proposer {} epoch {}",
            draft.id, draft.proposer, draft.schedule.epoch
        ),
    )?;
    database
        .batch(vec![update, audit])
        .await
        .map_err(storage_err)?;
    Ok(())
}

#[cfg(feature = "mod-fee-policy")]
pub(crate) async fn submit_fee_draft(
    body: &str,
    env: &Env,
    admin: Option<&AdminIdentity>,
) -> ApiResult<Response> {
    let admin = require_named_admin(admin)?;
    let request: DraftAction = parse_body(body)?;
    let mut draft = load_draft(env, &request.draft_id).await?;
    if admin.id != draft.proposer {
        return Err(err(403, "only the proposer submits their draft"));
    }
    if draft.status != DraftStatus::Draft {
        return Err(err(409, "draft is not in draft state"));
    }
    draft.submit();
    store_draft(env, &draft, &admin.id, "fee-draft.submit").await?;
    ok(&serde_json::json!({ "status": "pending-approval", "draft": draft }))
}

#[cfg(feature = "mod-fee-policy")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DraftPreview {
    draft_id: String,
    amount: u128,
    token_decimals: u8,
    merchant_id: Option<String>,
    #[serde(default)]
    weekly_settled_volume_usd_micros: u64,
}

#[cfg(feature = "mod-fee-policy")]
pub(crate) async fn preview_fee_draft(body: &str, env: &Env) -> ApiResult<Response> {
    let request: DraftPreview = parse_body(body)?;
    let draft = load_draft(env, &request.draft_id).await?;
    let resolved = draft.schedule.resolve(
        request.merchant_id.as_deref(),
        request.weekly_settled_volume_usd_micros,
    );
    let preview =
        sweeproute_cloud_shadow::fee::preview(&resolved, request.amount, request.token_decimals)
            .map_err(shadow_err)?;
    ok(&serde_json::json!({
        "draftId": draft.id,
        "resolved": resolved,
        "grossAmount": preview.gross_amount.to_string(),
        "platformFee": preview.platform_fee.to_string(),
        "operatorFee": preview.operator_fee.to_string(),
        "netAmount": preview.net_amount.to_string(),
        "sweepable": preview.sweepable,
    }))
}

#[cfg(feature = "mod-fee-policy")]
pub(crate) async fn approve_fee_draft(
    body: &str,
    env: &Env,
    admin: Option<&AdminIdentity>,
) -> ApiResult<Response> {
    let admin = require_named_admin(admin)?;
    let request: DraftAction = parse_body(body)?;
    let mut draft = load_draft(env, &request.draft_id).await?;
    require_second_admin(&draft.proposer, admin)?;
    draft.approve(&admin.id).map_err(shadow_err)?;
    store_draft(env, &draft, &admin.id, "fee-draft.approve").await?;
    ok(&serde_json::json!({ "status": "approved", "draft": draft }))
}

#[cfg(feature = "mod-fee-policy")]
pub(crate) async fn apply_fee_draft(
    body: &str,
    env: &Env,
    admin: Option<&AdminIdentity>,
) -> ApiResult<Response> {
    let admin = require_named_admin(admin)?;
    let request: DraftAction = parse_body(body)?;
    let mut draft = load_draft(env, &request.draft_id).await?;
    let schedule = draft.apply().map_err(shadow_err)?;
    let approver = draft
        .approver
        .clone()
        .ok_or_else(|| err(500, "approved draft has no approver"))?;
    let schedule_json =
        serde_json::to_string(&schedule).map_err(|_| err(500, "schedule encoding failed"))?;
    let database = db(env)?;
    let insert = database
        .prepare(
            "INSERT INTO fee_schedule (epoch, schedule_json, applied_by, approved_by) \
             VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(&[
            (schedule.epoch as f64).into(),
            schedule_json.into(),
            admin.id.clone().into(),
            approver.into(),
        ])
        .map_err(storage_err)?;
    let update = database
        .prepare("UPDATE fee_drafts SET status = ?2, approver = ?3 WHERE id = ?1")
        .bind(&[
            draft.id.clone().into(),
            status_text(draft.status)?.into(),
            draft
                .approver
                .clone()
                .map_or(worker::wasm_bindgen::JsValue::NULL, Into::into),
        ])
        .map_err(storage_err)?;
    let audit = audit_stmt(
        &database,
        &admin.id,
        "fee-draft.apply",
        format!(
            "draft {} proposer {} epoch {}",
            draft.id, draft.proposer, schedule.epoch
        ),
    )?;
    database
        .batch(vec![insert, update, audit])
        .await
        .map_err(storage_err)?;
    ok(&serde_json::json!({
        "status": "applied",
        "draftId": draft.id,
        "epoch": schedule.epoch,
        "schedule": schedule,
    }))
}

// ------------------------------------------------------- pending actions

#[cfg(feature = "mod-signed-config")]
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PendingActionRow {
    id: String,
    kind: String,
    payload_json: String,
    proposer: String,
    status: String,
    approver: Option<String>,
}

#[cfg(feature = "mod-signed-config")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CreateAction {
    id: String,
    kind: String,
    payload: serde_json::Value,
}

/// Parse-check the payload against the underlying action's shape
/// at proposal time, so an approver is never asked to approve a
/// body that cannot execute. Signature and state checks still run
/// at execution, through the shared verified path.
#[cfg(feature = "mod-signed-config")]
fn validate_payload(kind: &str, payload: &serde_json::Value) -> ApiResult<()> {
    match kind {
        "signed-config" => {
            serde_json::from_value::<sweeproute_cloud_shadow::SignedConfig>(payload.clone())
                .map_err(|_| err(400, "payload is not a signed config"))?;
        }
        "licence-revoke" => {
            serde_json::from_value::<crate::handlers::RevokeLicence>(payload.clone())
                .map_err(|_| err(400, "payload is not a revocation request"))?;
        }
        "collector-change" => {
            let change =
                serde_json::from_value::<crate::services::CollectorChange>(payload.clone())
                    .map_err(|_| err(400, "payload is not a collector change"))?;
            change.validate()?;
        }
        _ => {
            return Err(err(
                400,
                "kind must be signed-config, licence-revoke or collector-change",
            ));
        }
    }
    Ok(())
}

#[cfg(feature = "mod-signed-config")]
pub(crate) async fn create_pending_action(
    body: &str,
    env: &Env,
    admin: Option<&AdminIdentity>,
) -> ApiResult<Response> {
    let admin = require_named_admin(admin)?;
    let request: CreateAction = parse_body(body)?;
    if request.id.trim().is_empty() {
        return Err(err(400, "action id is required"));
    }
    validate_payload(&request.kind, &request.payload)?;
    let payload_json =
        serde_json::to_string(&request.payload).map_err(|_| err(500, "payload encoding failed"))?;
    let database = db(env)?;
    let existing = database
        .prepare("SELECT id FROM pending_actions WHERE id = ?1")
        .bind(&[request.id.clone().into()])
        .map_err(storage_err)?
        .first::<serde_json::Value>(None)
        .await
        .map_err(storage_err)?;
    if existing.is_some() {
        return Err(err(409, "pending action already exists"));
    }
    let insert = database
        .prepare(
            "INSERT INTO pending_actions (id, kind, payload_json, proposer, status, approver) \
             VALUES (?1, ?2, ?3, ?4, 'pending', NULL)",
        )
        .bind(&[
            request.id.clone().into(),
            request.kind.clone().into(),
            payload_json.into(),
            admin.id.clone().into(),
        ])
        .map_err(storage_err)?;
    let audit = audit_stmt(
        &database,
        &admin.id,
        "approval.request",
        format!("action {} kind {}", request.id, request.kind),
    )?;
    database
        .batch(vec![insert, audit])
        .await
        .map_err(storage_err)?;
    json_response(
        201,
        &serde_json::json!({
            "status": "pending",
            "actionId": request.id,
            "kind": request.kind,
            "proposer": admin.id,
        }),
    )
    .map_err(storage_err)
}

#[cfg(feature = "mod-signed-config")]
pub(crate) async fn list_pending_actions(env: &Env) -> ApiResult<Response> {
    let rows = db(env)?
        .prepare(
            "SELECT id, kind, payload_json, proposer, status, approver \
             FROM pending_actions ORDER BY id LIMIT 100",
        )
        .all()
        .await
        .map_err(storage_err)?
        .results::<PendingActionRow>()
        .map_err(storage_err)?;
    let actions: Vec<_> = rows
        .into_iter()
        .map(|r| {
            let payload: serde_json::Value =
                serde_json::from_str(&r.payload_json).unwrap_or(serde_json::Value::Null);
            serde_json::json!({
                "id": r.id,
                "kind": r.kind,
                "payload": payload,
                "proposer": r.proposer,
                "status": r.status,
                "approver": r.approver,
            })
        })
        .collect();
    ok(&serde_json::json!({ "actions": actions }))
}

#[cfg(feature = "mod-signed-config")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ApproveAction {
    action_id: String,
}

#[cfg(feature = "mod-signed-config")]
pub(crate) async fn approve_pending_action(
    body: &str,
    env: &Env,
    admin: Option<&AdminIdentity>,
) -> ApiResult<Response> {
    let admin = require_named_admin(admin)?;
    let request: ApproveAction = parse_body(body)?;
    let row = db(env)?
        .prepare(
            "SELECT id, kind, payload_json, proposer, status, approver \
             FROM pending_actions WHERE id = ?1",
        )
        .bind(&[request.action_id.clone().into()])
        .map_err(storage_err)?
        .first::<PendingActionRow>(None)
        .await
        .map_err(storage_err)?
        .ok_or_else(|| err(404, "pending action not found"))?;
    if row.status != "pending" {
        return Err(err(409, "pending action is not pending"));
    }
    require_second_admin(&row.proposer, admin)?;
    // Claim before executing: the status flip and its audit land
    // first, so a failed execution consumes the action instead of
    // leaving it approvable twice. The proposer creates a fresh
    // action if execution failed.
    let database = db(env)?;
    let claim = database
        .prepare(
            "UPDATE pending_actions SET status = 'executed', approver = ?2 \
             WHERE id = ?1 AND status = 'pending'",
        )
        .bind(&[row.id.clone().into(), admin.id.clone().into()])
        .map_err(storage_err)?;
    let audit = audit_stmt(
        &database,
        &admin.id,
        "approval.execute",
        format!(
            "action {} kind {} proposer {}",
            row.id, row.kind, row.proposer
        ),
    )?;
    database
        .batch(vec![claim, audit])
        .await
        .map_err(storage_err)?;
    match row.kind.as_str() {
        "signed-config" => {
            let config: sweeproute_cloud_shadow::SignedConfig =
                serde_json::from_str(&row.payload_json)
                    .map_err(|_| err(500, "stored action payload invalid"))?;
            crate::handlers::execute_publish_signed_config(&config, env, &admin.id).await
        }
        "licence-revoke" => {
            let revoke: crate::handlers::RevokeLicence = serde_json::from_str(&row.payload_json)
                .map_err(|_| err(500, "stored action payload invalid"))?;
            crate::handlers::execute_revoke_licence(&revoke, env, &admin.id).await
        }
        "collector-change" => {
            let change: crate::services::CollectorChange = serde_json::from_str(&row.payload_json)
                .map_err(|_| err(500, "stored action payload invalid"))?;
            crate::services::execute_collector_change(&change, env, &admin.id).await
        }
        _ => Err(err(500, "stored action kind invalid")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(id: &str) -> AdminIdentity {
        AdminIdentity {
            id: id.into(),
            named: true,
        }
    }

    #[test]
    fn named_gate_refuses_unnamed_and_missing() {
        assert!(require_named_admin(Some(&named("alice"))).is_ok());
        let legacy = AdminIdentity {
            id: "legacy-admin".into(),
            named: false,
        };
        assert_eq!(
            require_named_admin(Some(&legacy)).unwrap_err().0,
            403,
            "the unnamed legacy identity can never approve"
        );
        assert_eq!(require_named_admin(None).unwrap_err().0, 403);
    }

    #[test]
    fn collector_change_payload_is_validated_at_proposal() {
        let good = serde_json::json!({
            "operatorId": "op-a",
            "newCollector": "0x1111111111111111111111111111111111111111",
        });
        assert!(validate_payload("collector-change", &good).is_ok());
        let zero = serde_json::json!({
            "operatorId": "op-a",
            "newCollector": "0x0000000000000000000000000000000000000000",
        });
        assert_eq!(
            validate_payload("collector-change", &zero).unwrap_err().0,
            400,
            "the zero address is not a collector"
        );
        let short = serde_json::json!({
            "operatorId": "op-a",
            "newCollector": "0x1234",
        });
        assert_eq!(
            validate_payload("collector-change", &short).unwrap_err().0,
            400
        );
        let unknown_field = serde_json::json!({
            "operatorId": "op-a",
            "newCollector": "0x1111111111111111111111111111111111111111",
            "secret": "nope",
        });
        assert_eq!(
            validate_payload("collector-change", &unknown_field)
                .unwrap_err()
                .0,
            400,
            "unknown fields are refused"
        );
        assert_eq!(validate_payload("bogus-kind", &good).unwrap_err().0, 400);
    }

    #[test]
    fn second_admin_must_differ_from_proposer() {
        assert!(require_second_admin("alice", &named("bob")).is_ok());
        assert_eq!(
            require_second_admin("alice", &named("alice"))
                .unwrap_err()
                .0,
            403,
            "self-approval is refused server-side"
        );
    }
}
