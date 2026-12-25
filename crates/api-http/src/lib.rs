//! Shared portable `axum` router for `sweeproute-cloud`.
//! Runs identically on Docker, AWS ECS/Lambda, Azure Container Apps, GCP Cloud Run, or VPS.

use std::sync::Arc;

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sweeproute_core::{
    find_chain, quote_split, FeePolicyConfig, PolicySigner, SplitRequest, MAX_OPERATOR_FEE_BPS,
    MAX_PLATFORM_FEE_BPS, MAX_PLATFORM_FLAT_USD_MICROS, SUPPORTED_CHAINS,
};
use sweeproute_db_postgres::{FactoryDeploymentRecord, PgStore};
use sweeproute_evm::{
    compute_create2_address, derive_salt, encode_sweep, encode_sweep_many, format_bytes32,
    format_eip55, hash_fee_policy_digest, normalize_order_id, parse_address, parse_bytes32,
    parse_hex_bytes, FeePolicyRaw, SweepItemRaw, ZERO_ADDRESS,
};
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;

pub struct AppState {
    pub db: Option<PgStore>,
    pub signer: Option<Arc<dyn PolicySigner + Send + Sync>>,
    pub signer_address: Option<String>,
    pub admin_token: Option<String>,
    pub init_code_hash: String,
    pub factories: std::collections::HashMap<u64, String>,
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    Router::new()
        .route("/", get(health))
        .route("/health", get(health))
        .route("/chains", get(list_chains))
        .route("/openapi.json", get(openapi_spec))
        .route("/predict", post(predict))
        .route("/fee-preview", post(fee_preview))
        .route("/calldata/sweep", post(calldata_sweep))
        .route("/calldata/sweep-many", post(calldata_sweep_many))
        .route("/admin/operators", get(list_operators).post(create_operator))
        .route("/admin/policies", get(get_policy).put(upsert_policy))
        .route("/admin/policies/sign", post(sign_policy))
        .route("/admin/audit-log", get(list_audit_log))
        .route("/admin/deployments", get(list_deployments).put(upsert_deployment))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

fn api_err(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<Value>) {
    (status, Json(json!({ "error": msg.into() })))
}

fn check_admin_auth(headers: &HeaderMap, state: &AppState) -> Result<(), (StatusCode, Json<Value>)> {
    let expected = state
        .admin_token
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| api_err(StatusCode::SERVICE_UNAVAILABLE, "ADMIN_API_TOKEN not configured"))?;

    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let token = auth.strip_prefix("Bearer ").unwrap_or("");
    if token.len() != expected.len()
        || token
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            != 0
    {
        return Err(api_err(StatusCode::UNAUTHORIZED, "invalid admin bearer token"));
    }
    Ok(())
}

fn require_db(state: &AppState) -> Result<&PgStore, (StatusCode, Json<Value>)> {
    state
        .db
        .as_ref()
        .ok_or_else(|| api_err(StatusCode::SERVICE_UNAVAILABLE, "DATABASE_URL not configured"))
}

fn resolve_factory(state: &AppState, chain_id: u64, override_addr: Option<&str>) -> Result<[u8; 20], (StatusCode, Json<Value>)> {
    if find_chain(chain_id).is_none() {
        return Err(api_err(StatusCode::BAD_REQUEST, format!("unsupported chainId: {chain_id}")));
    }
    let raw = override_addr
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .or_else(|| state.factories.get(&chain_id).cloned())
        .ok_or_else(|| api_err(StatusCode::BAD_REQUEST, format!("missing factory for chainId {chain_id}")))?;
    parse_address(&raw).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))
}

async fn health(State(state): State<Arc<AppState>>) -> Json<Value> {
    let db_ok = match &state.db {
        Some(db) => db.health_check().await.is_ok(),
        None => false,
    };
    Json(json!({
        "status": "ok",
        "service": "sweeproute-cloud",
        "custody": "none",
        "dbConnected": db_ok,
        "signerAddress": state.signer_address,
        "caps": {
            "maxPlatformFlatUsdMicros": MAX_PLATFORM_FLAT_USD_MICROS,
            "maxPlatformFeeBps": MAX_PLATFORM_FEE_BPS,
            "maxOperatorFeeBps": MAX_OPERATOR_FEE_BPS
        },
        "chains": SUPPORTED_CHAINS.iter().map(|c| c.chain_id).collect::<Vec<_>>()
    }))
}

async fn list_chains() -> Json<&'static [sweeproute_core::ChainConfig]> {
    Json(SUPPORTED_CHAINS)
}

async fn openapi_spec() -> Json<Value> {
    Json(json!({
        "openapi": "3.1.0",
        "info": {
            "title": "SweepRoute Cloud Control Plane API",
            "version": "0.1.0",
            "description": "Non-custodial multi-cloud control plane for SweepFactory (Base & BSC BEP-20)."
        },
        "paths": {
            "/health": { "get": { "summary": "Health and protocol caps" } },
            "/chains": { "get": { "summary": "Supported Base & BSC networks" } },
            "/predict": { "post": { "summary": "Compute deterministic CREATE2 deposit address" } },
            "/fee-preview": { "post": { "summary": "Quote exact integer two-tier split" } },
            "/calldata/sweep": { "post": { "summary": "Build unsigned sweep() calldata" } },
            "/calldata/sweep-many": { "post": { "summary": "Build unsigned sweepMany() batch calldata" } },
            "/admin/operators": { "get": { "summary": "List operators" }, "post": { "summary": "Register operator" } },
            "/admin/policies": { "get": { "summary": "Fetch fee policy" }, "put": { "summary": "Upsert bounded fee policy with audit log" } },
            "/admin/policies/sign": { "post": { "summary": "Compute & sign EIP-712 FeePolicy" } },
            "/admin/audit-log": { "get": { "summary": "List immutable fee policy audit logs" } },
            "/admin/deployments": { "get": { "summary": "List factory deployments" }, "put": { "summary": "Upsert factory deployment" } }
        }
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PredictReq {
    chain_id: u64,
    factory: Option<String>,
    init_code_hash: Option<String>,
    recipient: String,
    #[serde(default)]
    operator_collector: Option<String>,
    order_id: String,
}

async fn predict(
    State(state): State<Arc<AppState>>,
    Json(body): Json<PredictReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let factory = resolve_factory(&state, body.chain_id, body.factory.as_deref())?;
    let hash_str = body.init_code_hash.as_deref().unwrap_or(&state.init_code_hash);
    let init_hash = parse_bytes32(hash_str).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
    let recipient = parse_address(&body.recipient).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
    if recipient == ZERO_ADDRESS {
        return Err(api_err(StatusCode::BAD_REQUEST, "recipient cannot be zero"));
    }
    let op = match body.operator_collector.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(s) => parse_address(s).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?,
        None => ZERO_ADDRESS,
    };
    let order_id = normalize_order_id(&body.order_id).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
    let salt = derive_salt(&recipient, &op, &order_id);
    let deposit = compute_create2_address(&factory, &salt, &init_hash);
    Ok(Json(json!({
        "chainId": body.chain_id,
        "factory": format_eip55(&factory),
        "recipient": format_eip55(&recipient),
        "operatorCollector": format_eip55(&op),
        "orderIdBytes32": format_bytes32(&order_id),
        "salt": format_bytes32(&salt),
        "depositAddress": format_eip55(&deposit),
        "custody": "none"
    })))
}

async fn fee_preview(
    Json(body): Json<SplitRequest>,
) -> Result<Json<sweeproute_core::SplitQuote>, (StatusCode, Json<Value>)> {
    quote_split(&body)
        .map(Json)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyInput {
    #[serde(default)]
    recipient: Option<String>,
    #[serde(default)]
    flat_fee_usd_micros: u32,
    #[serde(default)]
    platform_fee_bps: u16,
    #[serde(default)]
    operator_fee_bps: u16,
    #[serde(default)]
    epoch: u64,
    #[serde(default)]
    valid_until: u64,
    #[serde(default)]
    signature: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SweepItemInput {
    recipient: String,
    #[serde(default)]
    operator_collector: Option<String>,
    order_id: String,
    token: String,
    #[serde(default)]
    min_net_amount: Option<String>,
    #[serde(default)]
    policy: Option<PolicyInput>,
}

fn parse_item(i: &SweepItemInput) -> Result<SweepItemRaw, (StatusCode, Json<Value>)> {
    let bad = |e: String| api_err(StatusCode::BAD_REQUEST, e);
    let recipient = parse_address(&i.recipient).map_err(bad)?;
    let operator_collector = match i.operator_collector.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(s) => parse_address(s).map_err(bad)?,
        None => ZERO_ADDRESS,
    };
    let order_id = normalize_order_id(&i.order_id).map_err(bad)?;
    let token = parse_address(&i.token).map_err(bad)?;
    let min_net_amount: u128 = match i.min_net_amount.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(s) => s.trim().parse().map_err(|_| bad(format!("invalid minNetAmount: {s}")))?,
        None => 0,
    };
    let policy = match &i.policy {
        Some(p) => FeePolicyRaw {
            recipient: match p.recipient.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(s) => parse_address(s).map_err(bad)?,
                None => ZERO_ADDRESS,
            },
            flat_fee_usd_micros: p.flat_fee_usd_micros,
            platform_fee_bps: p.platform_fee_bps,
            operator_fee_bps: p.operator_fee_bps,
            epoch: p.epoch,
            valid_until: p.valid_until,
            signature: match &p.signature {
                Some(s) => parse_hex_bytes(s).map_err(bad)?,
                None => Vec::new(),
            },
        },
        None => FeePolicyRaw::default(),
    };
    Ok(SweepItemRaw { recipient, operator_collector, order_id, token, min_net_amount, policy })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SweepReq {
    chain_id: u64,
    factory: Option<String>,
    item: SweepItemInput,
}

async fn calldata_sweep(
    State(state): State<Arc<AppState>>,
    Json(body): Json<SweepReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let factory = resolve_factory(&state, body.chain_id, body.factory.as_deref())?;
    let item = parse_item(&body.item)?;
    Ok(Json(json!({
        "chainId": body.chain_id,
        "to": format_eip55(&factory),
        "value": "0",
        "method": "sweep",
        "data": encode_sweep(&item),
        "custody": "none"
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SweepManyReq {
    chain_id: u64,
    factory: Option<String>,
    items: Vec<SweepItemInput>,
}

async fn calldata_sweep_many(
    State(state): State<Arc<AppState>>,
    Json(body): Json<SweepManyReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if body.items.is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "items cannot be empty"));
    }
    let factory = resolve_factory(&state, body.chain_id, body.factory.as_deref())?;
    let mut parsed = Vec::with_capacity(body.items.len());
    for i in &body.items {
        parsed.push(parse_item(i)?);
    }
    Ok(Json(json!({
        "chainId": body.chain_id,
        "to": format_eip55(&factory),
        "value": "0",
        "method": "sweepMany",
        "itemCount": parsed.len(),
        "data": encode_sweep_many(&parsed),
        "custody": "none"
    })))
}

// -----------------------------------------------------------------------------
// Admin Fee API (Protected by Bearer token)
// -----------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateOperatorReq {
    name: String,
    operator_collector: String,
}

async fn create_operator(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateOperatorReq>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    check_admin_auth(&headers, &state)?;
    let db = require_db(&state)?;
    let addr = parse_address(&body.operator_collector).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
    if addr == ZERO_ADDRESS {
        return Err(api_err(StatusCode::BAD_REQUEST, "operatorCollector cannot be zero"));
    }
    let rec = db
        .create_operator(body.name.trim(), &format_eip55(&addr))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((StatusCode::CREATED, Json(json!(rec))))
}

async fn list_operators(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_admin_auth(&headers, &state)?;
    let db = require_db(&state)?;
    let list = db
        .list_operators()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "operators": list })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyQuery {
    chain_id: u64,
    operator_collector: String,
    #[serde(default)]
    recipient: Option<String>,
}

async fn get_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<PolicyQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_admin_auth(&headers, &state)?;
    let db = require_db(&state)?;
    let op = format_eip55(&parse_address(&q.operator_collector).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?);
    let rec = match q.recipient.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(s) => format_eip55(&parse_address(s).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?),
        None => format_eip55(&ZERO_ADDRESS),
    };
    let found = db
        .get_policy(q.chain_id, &op, &rec)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({
        "policy": found.unwrap_or_else(|| FeePolicyConfig::default_launch(q.chain_id))
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpsertPolicyReq {
    policy: FeePolicyConfig,
    actor: String,
    #[serde(default)]
    reason: Option<String>,
}

async fn upsert_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<UpsertPolicyReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_admin_auth(&headers, &state)?;
    let db = require_db(&state)?;
    let mut normalized = body.policy;
    normalized.operator_collector =
        format_eip55(&parse_address(&normalized.operator_collector).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?);
    normalized.recipient =
        format_eip55(&parse_address(&normalized.recipient).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?);

    match db
        .upsert_policy(&normalized, body.actor.trim(), body.reason.as_deref())
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    {
        Ok(()) => Ok(Json(json!({ "status": "updated", "policy": normalized }))),
        Err(e) => Err(api_err(StatusCode::BAD_REQUEST, e.to_string())),
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct SignPolicyReq {
    chain_id: u64,
    factory: Option<String>,
    policy: FeePolicyConfig,
}

async fn sign_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<SignPolicyReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_admin_auth(&headers, &state)?;
    body.policy.validate().map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let factory = resolve_factory(&state, body.chain_id, body.factory.as_deref())?;
    let op = parse_address(&body.policy.operator_collector).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
    let rec = parse_address(&body.policy.recipient).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
    let raw = FeePolicyRaw {
        recipient: rec,
        flat_fee_usd_micros: body.policy.flat_fee_usd_micros,
        platform_fee_bps: body.policy.platform_fee_bps,
        operator_fee_bps: body.policy.operator_fee_bps,
        epoch: body.policy.epoch,
        valid_until: body.policy.valid_until,
        signature: Vec::new(),
    };
    let digest = hash_fee_policy_digest(body.chain_id, &factory, &op, &raw);
    let signer = state
        .signer
        .as_ref()
        .ok_or_else(|| api_err(StatusCode::SERVICE_UNAVAILABLE, "policy signer not configured"))?;
    let sig = signer
        .sign_digest(&digest)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(json!({
        "chainId": body.chain_id,
        "factory": format_eip55(&factory),
        "signerAddress": state.signer_address,
        "digest": format_bytes32(&digest),
        "signature": format!("0x{}", hex::encode(sig)),
        "policy": body.policy
    })))
}

#[derive(Deserialize)]
struct AuditQuery {
    #[serde(default = "default_audit_limit")]
    limit: i64,
}
fn default_audit_limit() -> i64 {
    100
}

async fn list_audit_log(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_admin_auth(&headers, &state)?;
    let db = require_db(&state)?;
    let logs = db
        .list_audit_logs(q.limit)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "auditLogs": logs })))
}

async fn list_deployments(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_admin_auth(&headers, &state)?;
    let db = require_db(&state)?;
    let deployments = db
        .list_deployments()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "deployments": deployments })))
}

async fn upsert_deployment(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(rec): Json<FactoryDeploymentRecord>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_admin_auth(&headers, &state)?;
    let db = require_db(&state)?;
    db.upsert_deployment(&rec)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "status": "updated", "deployment": rec })))
}
