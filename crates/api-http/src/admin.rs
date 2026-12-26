//! Admin handlers and the embedded zero-storage admin UI assets.

use std::sync::Arc;

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sweeproute_core::evm::{format_eip55, parse_address, ZERO_ADDRESS};
use sweeproute_core::FeePolicyConfig;
use sweeproute_db_postgres::FactoryDeploymentRecord;
use sweeproute_fee_terms::volume_tier_policy;

use crate::{api_err, check_bearer, ApiError, AppState};

pub(crate) const ADMIN_HTML: &str = include_str!("../assets/admin.html");
pub(crate) const ADMIN_CSS: &str = include_str!("../assets/admin.css");
pub(crate) const ADMIN_JS: &str = include_str!("../assets/admin.js");

pub(crate) fn static_asset(
    content_type: &'static str,
    body: &'static str,
) -> impl axum::response::IntoResponse {
    (
        StatusCode::OK,
        [
            ("content-type", content_type),
            (
                "content-security-policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'",
            ),
            ("x-frame-options", "DENY"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "no-referrer"),
        ],
        body,
    )
}

pub(crate) async fn admin_html() -> impl axum::response::IntoResponse {
    static_asset("text/html; charset=utf-8", ADMIN_HTML)
}

pub(crate) async fn admin_css() -> impl axum::response::IntoResponse {
    static_asset("text/css; charset=utf-8", ADMIN_CSS)
}

pub(crate) async fn admin_js() -> impl axum::response::IntoResponse {
    static_asset("application/javascript; charset=utf-8", ADMIN_JS)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CreateOperatorReq {
    name: String,
    operator_collector: String,
}

pub(crate) async fn create_operator(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateOperatorReq>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    check_bearer(&headers, &state.admin_token)?;
    let addr = parse_address(&body.operator_collector)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    if addr == ZERO_ADDRESS {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "operatorCollector cannot be zero",
        ));
    }
    let rec = state
        .db
        .create_operator(body.name.trim(), &format_eip55(&addr))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((StatusCode::CREATED, Json(json!(rec))))
}

pub(crate) async fn list_operators(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    check_bearer(&headers, &state.admin_token)?;
    let list = state
        .db
        .list_operators()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "operators": list })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyQuery {
    chain_id: u64,
    operator_collector: String,
    #[serde(default)]
    recipient: Option<String>,
}

pub(crate) async fn get_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<PolicyQuery>,
) -> Result<Json<Value>, ApiError> {
    check_bearer(&headers, &state.admin_token)?;
    let op = format_eip55(
        &parse_address(&q.operator_collector)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?,
    );
    let rec = match q.recipient.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(s) => format_eip55(
            &parse_address(s).map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?,
        ),
        None => format_eip55(&ZERO_ADDRESS),
    };
    let found = state
        .db
        .get_policy(q.chain_id, &op, &rec)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(
        json!({ "policy": found.unwrap_or_else(|| FeePolicyConfig::default_launch(q.chain_id)) }),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UpsertPolicyReq {
    pub(crate) policy: FeePolicyConfig,
    #[serde(default)]
    pub(crate) reason: Option<String>,
    /// When present, this is an automatic daily volume epoch: flat and
    /// platform fees are derived from the tier table in the shared
    /// fee-terms source (flat fixed $1.00, bps falling), caller
    /// flat/platform values are ignored, operator bps is preserved.
    #[serde(default)]
    pub(crate) previous_day_settled_volume_usd_micros: Option<u64>,
}

pub(crate) async fn upsert_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<UpsertPolicyReq>,
) -> Result<Json<Value>, ApiError> {
    check_bearer(&headers, &state.admin_token)?;
    let mut normalized = match body.previous_day_settled_volume_usd_micros {
        Some(volume) => volume_tier_policy(body.policy, volume),
        None => body.policy,
    };
    normalized.operator_collector = format_eip55(
        &parse_address(&normalized.operator_collector)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?,
    );
    normalized.recipient = format_eip55(
        &parse_address(&normalized.recipient)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?,
    );

    // Server-assigned actor (never trust self-claimed actor from request body).
    match state
        .db
        .upsert_policy(&normalized, "admin-bearer", body.reason.as_deref())
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    {
        Ok(()) => Ok(Json(json!({ "status": "updated", "policy": normalized }))),
        Err(e) => Err(api_err(StatusCode::BAD_REQUEST, e.to_string())),
    }
}

#[derive(Deserialize)]
pub(crate) struct AuditQuery {
    #[serde(default = "default_limit")]
    limit: i64,
}
pub(crate) fn default_limit() -> i64 {
    100
}

pub(crate) async fn list_audit_log(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    check_bearer(&headers, &state.admin_token)?;
    let logs = state
        .db
        .list_audit_logs(q.limit)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "auditLogs": logs })))
}

pub(crate) async fn list_deployments(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    check_bearer(&headers, &state.admin_token)?;
    let list = state
        .db
        .list_deployments()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "deployments": list })))
}

pub(crate) async fn upsert_deployment(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(rec): Json<FactoryDeploymentRecord>,
) -> Result<Json<Value>, ApiError> {
    check_bearer(&headers, &state.admin_token)?;
    state
        .db
        .upsert_deployment(&rec)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "status": "updated", "deployment": rec })))
}
