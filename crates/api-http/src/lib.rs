//! Shared portable `axum` router for `sweeproute-cloud`.
//! Zero private keys, pinned factories/tokens, authenticated endpoints, strict CORS.
//!
//! Fee terms come from one source only: the stored policy for
//! `(chainId, operatorCollector, recipient)`, or the launch default when no
//! policy is stored. Caller-supplied fee fields are accepted for wire
//! compatibility but never used. Predict, fee-preview, invoice creation and
//! sweep calldata all resolve through `sweeproute-fee-terms`, the same
//! builder the Cloudflare Worker uses, so both adapters return
//! byte-for-byte identical salt, deposit address, invoice terms and calldata
//! for the same order and stored policy. Invoice creation persists the
//! resolved terms; calldata by `invoiceId` rebuilds from that snapshot, so a
//! later policy change never alters an existing invoice.

use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    middleware,
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sweeproute_core::{
    cors::CorsAllowlist,
    find_chain,
    payment_plane::{select_effective_policy, validate_calldata_guard, RateLimiter},
    quote_split, FeePolicyConfig, SplitRequest, MAX_BATCH_SIZE, MAX_OPERATOR_FEE_BPS,
    MAX_PLATFORM_FEE_BPS, MAX_PLATFORM_FLAT_USD_MICROS, SUPPORTED_CHAINS,
    find_chain, payment_plane::RateLimiter, CoreError, FeePolicyConfig, MAX_BATCH_SIZE,
    MAX_OPERATOR_FEE_BPS, MAX_PLATFORM_FEE_BPS, MAX_PLATFORM_FLAT_USD_MICROS, SUPPORTED_CHAINS,
};
use sweeproute_db_postgres::{AuditLogRecord, FactoryDeploymentRecord, OperatorRecord, PgStore};
use sweeproute_evm::{format_eip55, parse_address, parse_bytes32, ZERO_ADDRESS};
use sweeproute_fee_terms::{
    build_terms, calldata_sweep_many_response, calldata_sweep_response, ensure_invoice_sweepable,
    fee_preview_response, invoice_response, parse_caller_addresses, predict_response,
    terms_from_snapshot, volume_tier_policy, BuiltTerms, CallerTerms, PersistedInvoiceTerms,
};
use tower_http::trace::TraceLayer;

mod cors_middleware;

use cors_middleware::strict_cors;
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Storage boundary for the Axum adapter. Production uses PostgreSQL
/// (`PgStore`); tests drive the real handlers against an in-memory store.
pub trait CloudStore: Send + Sync {
    fn health_check(&self) -> BoxFuture<'_, Result<(), String>>;
    fn get_policy(
        &self,
        chain_id: u64,
        operator_collector: &str,
        recipient: &str,
    ) -> BoxFuture<'_, Result<Option<FeePolicyConfig>, String>>;
    fn create_invoice(
        &self,
        snapshot: &PersistedInvoiceTerms,
    ) -> BoxFuture<'_, Result<Result<PersistedInvoiceTerms, String>, String>>;
    fn get_invoice_by_salt(
        &self,
        salt: &str,
    ) -> BoxFuture<'_, Result<Option<PersistedInvoiceTerms>, String>>;
    fn list_invoices(
        &self,
        limit: i64,
    ) -> BoxFuture<'_, Result<Vec<PersistedInvoiceTerms>, String>>;
    fn create_operator(
        &self,
        name: &str,
        operator_collector: &str,
    ) -> BoxFuture<'_, Result<OperatorRecord, String>>;
    fn list_operators(&self) -> BoxFuture<'_, Result<Vec<OperatorRecord>, String>>;
    fn upsert_policy(
        &self,
        policy: &FeePolicyConfig,
        actor: &str,
        reason: Option<&str>,
    ) -> BoxFuture<'_, Result<Result<(), CoreError>, String>>;
    fn list_audit_logs(&self, limit: i64) -> BoxFuture<'_, Result<Vec<AuditLogRecord>, String>>;
    fn list_deployments(&self) -> BoxFuture<'_, Result<Vec<FactoryDeploymentRecord>, String>>;
    fn upsert_deployment(&self, rec: &FactoryDeploymentRecord)
        -> BoxFuture<'_, Result<(), String>>;
}

impl CloudStore for PgStore {
    fn health_check(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move { PgStore::health_check(self).await.map_err(|e| e.to_string()) })
    }
    fn get_policy(
        &self,
        chain_id: u64,
        operator_collector: &str,
        recipient: &str,
    ) -> BoxFuture<'_, Result<Option<FeePolicyConfig>, String>> {
        let operator_collector = operator_collector.to_string();
        let recipient = recipient.to_string();
        Box::pin(async move {
            PgStore::get_policy(self, chain_id, &operator_collector, &recipient)
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn create_invoice(
        &self,
        snapshot: &PersistedInvoiceTerms,
    ) -> BoxFuture<'_, Result<Result<PersistedInvoiceTerms, String>, String>> {
        let snapshot = snapshot.clone();
        Box::pin(async move {
            PgStore::create_invoice(self, &snapshot)
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn get_invoice_by_salt(
        &self,
        salt: &str,
    ) -> BoxFuture<'_, Result<Option<PersistedInvoiceTerms>, String>> {
        let salt = salt.to_string();
        Box::pin(async move {
            PgStore::get_invoice_by_salt(self, &salt)
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn list_invoices(
        &self,
        limit: i64,
    ) -> BoxFuture<'_, Result<Vec<PersistedInvoiceTerms>, String>> {
        Box::pin(async move {
            PgStore::list_invoices(self, limit)
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn create_operator(
        &self,
        name: &str,
        operator_collector: &str,
    ) -> BoxFuture<'_, Result<OperatorRecord, String>> {
        let name = name.to_string();
        let operator_collector = operator_collector.to_string();
        Box::pin(async move {
            PgStore::create_operator(self, &name, &operator_collector)
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn list_operators(&self) -> BoxFuture<'_, Result<Vec<OperatorRecord>, String>> {
        Box::pin(async move {
            PgStore::list_operators(self)
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn upsert_policy(
        &self,
        policy: &FeePolicyConfig,
        actor: &str,
        reason: Option<&str>,
    ) -> BoxFuture<'_, Result<Result<(), CoreError>, String>> {
        let policy = policy.clone();
        let actor = actor.to_string();
        let reason = reason.map(str::to_string);
        Box::pin(async move {
            PgStore::upsert_policy(self, &policy, &actor, reason.as_deref())
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn list_audit_logs(&self, limit: i64) -> BoxFuture<'_, Result<Vec<AuditLogRecord>, String>> {
        Box::pin(async move {
            PgStore::list_audit_logs(self, limit)
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn list_deployments(&self) -> BoxFuture<'_, Result<Vec<FactoryDeploymentRecord>, String>> {
        Box::pin(async move {
            PgStore::list_deployments(self)
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn upsert_deployment(
        &self,
        rec: &FactoryDeploymentRecord,
    ) -> BoxFuture<'_, Result<(), String>> {
        let rec = rec.clone();
        Box::pin(async move {
            PgStore::upsert_deployment(self, &rec)
                .await
                .map_err(|e| e.to_string())
        })
    }
}

pub struct AppState {
    pub db: Arc<dyn CloudStore>,
    pub admin_token: String,
    pub api_token: String,
    pub allowed_origin: Option<String>,
    pub init_code_hash: String,
    pub factories: HashMap<u64, String>,
    pub pinned_tokens: HashMap<u64, (String, u8)>,
    pub rate_limiter: Arc<Mutex<RateLimiter>>,
}

pub fn build_router(state: Arc<AppState>) -> Router {
    // Strict CORS (CONTRACTS.md C4.R4/C4.E3): exact allowlist only, never a
    // wildcard, never credentials. `allowed_origin` holds the raw
    // comma-separated `ALLOWED_ORIGIN` value.
    let cors_allowlist = Arc::new(CorsAllowlist::parse(state.allowed_origin.as_deref()));

    Router::new()
        .route("/health", get(health))
        .route("/chains", get(list_chains))
        .route("/predict", post(predict))
        .route("/fee-preview", post(fee_preview))
        .route("/calldata/sweep", post(calldata_sweep))
        .route("/calldata/sweep-many", post(calldata_sweep_many))
        .route("/v1/invoices", get(list_invoices).post(create_invoice))
        .route(
            "/admin/operators",
            get(list_operators).post(create_operator),
        )
        .route("/admin/policies", get(get_policy).put(upsert_policy))
        .route("/admin/audit-log", get(list_audit_log))
        .route(
            "/admin/deployments",
            get(list_deployments).put(upsert_deployment),
        )
        .route("/admin", get(admin_html))
        .route("/admin.css", get(admin_css))
        .route("/admin.js", get(admin_js))
        .layer(middleware::from_fn_with_state(cors_allowlist, strict_cors))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

const ADMIN_HTML: &str = include_str!("../assets/admin.html");
const ADMIN_CSS: &str = include_str!("../assets/admin.css");
const ADMIN_JS: &str = include_str!("../assets/admin.js");

fn static_asset(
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

async fn admin_html() -> impl axum::response::IntoResponse {
    static_asset("text/html; charset=utf-8", ADMIN_HTML)
}

async fn admin_css() -> impl axum::response::IntoResponse {
    static_asset("text/css; charset=utf-8", ADMIN_CSS)
}

async fn admin_js() -> impl axum::response::IntoResponse {
    static_asset("application/javascript; charset=utf-8", ADMIN_JS)
}

type ApiError = (StatusCode, Json<Value>);

fn api_err(status: StatusCode, msg: impl Into<String>) -> ApiError {
    (status, Json(json!({ "error": msg.into() })))
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

fn check_rate_limit(state: &AppState, key: &str) -> Result<(), ApiError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let allowed = state
        .rate_limiter
        .lock()
        .is_ok_and(|mut rl| rl.allow(key, now));
    if !allowed {
        return Err(api_err(
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded",
        ));
    }
    Ok(())
}

fn check_bearer(headers: &HeaderMap, expected: &str) -> Result<(), ApiError> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    if expected.is_empty() || !ct_eq(token, expected) {
        return Err(api_err(StatusCode::UNAUTHORIZED, "invalid bearer token"));
    }
    Ok(())
}

fn check_api_auth(headers: &HeaderMap, state: &AppState) -> Result<(), ApiError> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    let api_ok = !state.api_token.is_empty() && ct_eq(token, &state.api_token);
    let admin_ok = !state.admin_token.is_empty() && ct_eq(token, &state.admin_token);
    if api_ok || admin_ok {
        let key = if admin_ok { "admin" } else { "api" };
        check_rate_limit(state, key)?;
        Ok(())
    } else {
        check_rate_limit(state, "unauth")?;
        Err(api_err(StatusCode::UNAUTHORIZED, "invalid bearer token"))
    }
}

fn resolve_factory(state: &AppState, chain_id: u64) -> Result<[u8; 20], ApiError> {
    if find_chain(chain_id).is_none() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!("unsupported chainId: {chain_id}"),
        ));
    }
    let raw = state.factories.get(&chain_id).ok_or_else(|| {
        api_err(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("factory not pinned for chainId {chain_id}"),
        )
    })?;
    parse_address(raw).map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))
}

fn resolve_pinned_token(state: &AppState, chain_id: u64) -> Result<([u8; 20], u8), ApiError> {
    let (addr_str, dec) = state.pinned_tokens.get(&chain_id).ok_or_else(|| {
        api_err(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("pinned token missing for chainId {chain_id}"),
        )
    })?;
    let addr =
        parse_address(addr_str).map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok((addr, *dec))
}

fn init_hash(state: &AppState) -> Result<[u8; 32], ApiError> {
    parse_bytes32(&state.init_code_hash).map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))
}

/// Resolve caller identity fields against the one fee-terms source: look up
/// the stored policy for `(chainId, operatorCollector, recipient)` and build
/// through the shared builder. Caller fee fields are never read.
async fn build_from_caller(
    state: &AppState,
    chain_id: u64,
    caller: &CallerTerms,
) -> Result<([u8; 20], BuiltTerms), ApiError> {
    let factory = resolve_factory(state, chain_id)?;
    let (token, decimals) = resolve_pinned_token(state, chain_id)?;
    let (recipient, operator_collector) =
        parse_caller_addresses(caller).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
    let stored = state
        .db
        .get_policy(
            chain_id,
            &format_eip55(&operator_collector),
            &format_eip55(&recipient),
        )
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let built = build_terms(
        chain_id,
        &factory,
        &init_hash(state)?,
        &token,
        decimals,
        caller,
        stored,
    )
    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
    Ok((factory, built))
}

async fn health(State(state): State<Arc<AppState>>) -> Result<Json<Value>, ApiError> {
    state
        .db
        .health_check()
        .await
        .map_err(|_| api_err(StatusCode::SERVICE_UNAVAILABLE, "database unavailable"))?;
    Ok(Json(json!({
        "status": "ok",
        "service": "sweeproute-cloud",
        "custody": "none",
        "signingKeysHeld": 0,
        "caps": {
            "maxPlatformFlatUsdMicros": MAX_PLATFORM_FLAT_USD_MICROS,
            "maxPlatformFeeBps": MAX_PLATFORM_FEE_BPS,
            "maxOperatorFeeBps": MAX_OPERATOR_FEE_BPS,
            "maxBatchSize": MAX_BATCH_SIZE
        },
        "chains": SUPPORTED_CHAINS.iter().map(|c| c.chain_id).collect::<Vec<_>>()
    })))
}

async fn list_chains(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<&'static [sweeproute_core::ChainConfig]>, ApiError> {
    check_api_auth(&headers, &state)?;
    Ok(Json(SUPPORTED_CHAINS))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PredictReq {
    chain_id: u64,
    terms: CallerTerms,
}

async fn predict(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<PredictReq>,
) -> Result<Json<Value>, ApiError> {
    check_api_auth(&headers, &state)?;
    let (factory, built) = build_from_caller(&state, body.chain_id, &body.terms).await?;
    Ok(Json(predict_response(body.chain_id, &factory, &built)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FeePreviewReq {
    chain_id: u64,
    amount: String,
    #[serde(default)]
    recipient: Option<String>,
    #[serde(default)]
    operator_collector: Option<String>,
    /// Ignored legacy fields: fee terms come from the stored policy or the
    /// launch default, never from the caller.
    #[serde(default)]
    #[allow(dead_code)]
    has_operator: Option<bool>,
    #[serde(default)]
    #[allow(dead_code)]
    flat_fee_usd_micros: Option<u32>,
    #[serde(default)]
    #[allow(dead_code)]
    platform_fee_bps: Option<u16>,
    #[serde(default)]
    #[allow(dead_code)]
    operator_fee_bps: Option<u16>,
}

async fn fee_preview(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<FeePreviewReq>,
) -> Result<Json<Value>, ApiError> {
    check_api_auth(&headers, &state)?;
    if find_chain(body.chain_id).is_none() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!("unsupported chainId: {}", body.chain_id),
        ));
    }
    let recipient = match body.recipient.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(s) => parse_address(s).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?,
        None => ZERO_ADDRESS,
    };
    let operator_collector = match body
        .operator_collector
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        Some(s) => parse_address(s).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?,
        None => ZERO_ADDRESS,
    };
    let stored = state
        .db
        .get_policy(
            body.chain_id,
            &format_eip55(&operator_collector),
            &format_eip55(&recipient),
        )
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    fee_preview_response(
        body.chain_id,
        &body.amount,
        &format_eip55(&operator_collector),
        &format_eip55(&recipient),
        stored,
    )
    .map(Json)
    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))
}

async fn create_invoice(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<PredictReq>,
) -> Result<Json<Value>, ApiError> {
    check_api_auth(&headers, &state)?;
    let (_factory, built) = build_from_caller(&state, body.chain_id, &body.terms).await?;
    ensure_invoice_sweepable(body.chain_id, &built)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
    match state
        .db
        .create_invoice(&built.snapshot)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
    {
        Ok(snapshot) => Ok(Json(invoice_response(&snapshot))),
        Err(conflict) => Err(api_err(StatusCode::CONFLICT, conflict)),
    }
}

async fn list_invoices(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    check_api_auth(&headers, &state)?;
    let invoices = state
        .db
        .list_invoices(100)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(json!({
        "invoices": invoices.iter().map(invoice_response).collect::<Vec<_>>()
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SweepItemInput {
    /// Caller identity terms; fee fields inside are ignored. Exactly one of
    /// `terms` / `invoiceId` must be present.
    #[serde(default)]
    terms: Option<CallerTerms>,
    /// Persisted invoice id (its salt). Calldata is rebuilt from the
    /// persisted snapshot, never from the current policy.
    #[serde(default)]
    invoice_id: Option<String>,
    #[serde(default)]
    min_net_amount: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SweepReq {
    chain_id: u64,
    item: SweepItemInput,
}

fn parse_min_net(raw: Option<&str>) -> Result<u128, ApiError> {
    match raw.filter(|s| !s.trim().is_empty()) {
        Some(s) => s
            .trim()
            .parse()
            .map_err(|_| api_err(StatusCode::BAD_REQUEST, "invalid minNetAmount")),
        None => Ok(0),
    }
}

async fn build_sweep_item(
    state: &AppState,
    chain_id: u64,
    item: &SweepItemInput,
) -> Result<([u8; 20], BuiltTerms, u128), ApiError> {
    let min_net_amount = parse_min_net(item.min_net_amount.as_deref())?;
    match (&item.terms, &item.invoice_id) {
        (Some(caller), None) => {
            let (factory, built) = build_from_caller(state, chain_id, caller).await?;
            Ok((factory, built, min_net_amount))
        }
        (None, Some(invoice_id)) => {
            let factory = resolve_factory(state, chain_id)?;
            let snapshot = state
                .db
                .get_invoice_by_salt(invoice_id.trim())
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
                .ok_or_else(|| {
                    api_err(
                        StatusCode::NOT_FOUND,
                        format!("invoice not found: {invoice_id}"),
                    )
                })?;
            if snapshot.chain_id != chain_id {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "invoice chainId {} does not match requested chainId {chain_id}",
                        snapshot.chain_id
                    ),
                ));
            }
            let built = terms_from_snapshot(&factory, &init_hash(state)?, &snapshot)
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
            Ok((factory, built, min_net_amount))
        }
        _ => Err(api_err(
            StatusCode::BAD_REQUEST,
            "exactly one of terms / invoiceId is required per sweep item",
        )),
    }
}

async fn calldata_sweep(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<SweepReq>,
) -> Result<Json<Value>, ApiError> {
    check_api_auth(&headers, &state)?;
    let (factory, built, min_net_amount) =
        build_sweep_item(&state, body.chain_id, &body.item).await?;
    calldata_sweep_response(body.chain_id, &factory, &built, min_net_amount)
        .map(Json)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SweepManyReq {
    chain_id: u64,
    items: Vec<SweepItemInput>,
}

async fn calldata_sweep_many(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<SweepManyReq>,
) -> Result<Json<Value>, ApiError> {
    check_api_auth(&headers, &state)?;
    if body.items.is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "items cannot be empty"));
    }
    if body.items.len() > MAX_BATCH_SIZE {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!("batch size exceeds MAX_BATCH_SIZE={MAX_BATCH_SIZE}"),
        ));
    }
    let factory = resolve_factory(&state, body.chain_id)?;
    let mut parsed = Vec::with_capacity(body.items.len());
    for item in &body.items {
        let (_item_factory, built, min_net_amount) =
            build_sweep_item(&state, body.chain_id, item).await?;
        parsed.push((built, min_net_amount));
    }
    calldata_sweep_many_response(body.chain_id, &factory, &parsed)
        .map(Json)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))
}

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
) -> Result<(StatusCode, Json<Value>), ApiError> {
    check_bearer(&headers, &state.admin_token)?;
    let addr =
        parse_address(&body.operator_collector).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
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
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok((StatusCode::CREATED, Json(json!(rec))))
}

async fn list_operators(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    check_bearer(&headers, &state.admin_token)?;
    let list = state
        .db
        .list_operators()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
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
) -> Result<Json<Value>, ApiError> {
    check_bearer(&headers, &state.admin_token)?;
    let op = format_eip55(
        &parse_address(&q.operator_collector).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?,
    );
    let rec = match q.recipient.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(s) => {
            format_eip55(&parse_address(s).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?)
        }
        None => format_eip55(&ZERO_ADDRESS),
    };
    let found = state
        .db
        .get_policy(q.chain_id, &op, &rec)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(
        json!({ "policy": found.unwrap_or_else(|| FeePolicyConfig::default_launch(q.chain_id)) }),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpsertPolicyReq {
    policy: FeePolicyConfig,
    #[serde(default)]
    reason: Option<String>,
    /// When present, this is an automatic daily volume epoch: flat and
    /// platform fees are derived from the tier table in the shared
    /// fee-terms source (flat fixed $1.00, bps falling), caller
    /// flat/platform values are ignored, operator bps is preserved.
    #[serde(default)]
    previous_day_settled_volume_usd_micros: Option<u64>,
}

async fn upsert_policy(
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
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?,
    );
    normalized.recipient = format_eip55(
        &parse_address(&normalized.recipient).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?,
    );

    // Server-assigned actor (never trust self-claimed actor from request body).
    match state
        .db
        .upsert_policy(&normalized, "admin-bearer", body.reason.as_deref())
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
    {
        Ok(()) => Ok(Json(json!({ "status": "updated", "policy": normalized }))),
        Err(e) => Err(api_err(StatusCode::BAD_REQUEST, e.to_string())),
    }
}

#[derive(Deserialize)]
struct AuditQuery {
    #[serde(default = "default_limit")]
    limit: i64,
}
fn default_limit() -> i64 {
    100
}

async fn list_audit_log(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    check_bearer(&headers, &state.admin_token)?;
    let logs = state
        .db
        .list_audit_logs(q.limit)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(json!({ "auditLogs": logs })))
}

async fn list_deployments(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    check_bearer(&headers, &state.admin_token)?;
    let list = state
        .db
        .list_deployments()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(json!({ "deployments": list })))
}

async fn upsert_deployment(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(rec): Json<FactoryDeploymentRecord>,
) -> Result<Json<Value>, ApiError> {
    check_bearer(&headers, &state.admin_token)?;
    state
        .db
        .upsert_deployment(&rec)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(json!({ "status": "updated", "deployment": rec })))
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;
    use sweeproute_fee_terms::decide_invoice_creation;
    use sweeproute_fee_terms::InvoiceCreateDecision;

    fn auth_hdr(val: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("authorization", HeaderValue::from_str(val).unwrap());
        h
    }

    #[test]
    fn bearer_auth_fails_closed_on_empty_or_wrong_token() {
        assert!(check_bearer(&HeaderMap::new(), "secret").is_err());
        assert!(check_bearer(&auth_hdr("Bearer "), "").is_err());
        assert!(check_bearer(&auth_hdr("Bearer wrong"), "secret").is_err());
        assert!(check_bearer(&auth_hdr("Bearer secret"), "secret").is_ok());
        assert!(!ct_eq("abc", "abd"));
        assert!(!ct_eq("abc", "ab"));
    }

    #[test]
    fn request_structs_reject_caller_factory_or_hash_fields_gracefully() {
        // PredictReq exposes no factory or initCodeHash fields; even if caller injects them,
        // server resolves strictly from AppState.factories and AppState.init_code_hash.
        // Caller fee fields parse for wire compatibility but are never used
        // (proven by the handler tests below).
        let req: PredictReq = serde_json::from_value(json!({
            "chainId": 84532,
            "factory": "0x000000000000000000000000000000000000dead",
            "initCodeHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "terms": {
                "recipient": "0x000000000000000000000000000000000000A001",
                "orderId": "ord-1",
                "flatFeeUsdMicros": 1,
                "platformFeeBps": 1,
                "operatorFeeBps": 1
            }
        }))
        .unwrap();
        assert_eq!(req.chain_id, 84532);
        assert_eq!(req.terms.flat_fee_usd_micros, Some(1));
        assert_eq!(req.terms.platform_fee_bps, Some(1));
    }

    #[test]
    fn batch_size_cap_and_fee_caps_match_solidity() {
        assert_eq!(MAX_BATCH_SIZE, 50);
        assert_eq!(MAX_PLATFORM_FLAT_USD_MICROS, 1_000_000);
        assert_eq!(MAX_PLATFORM_FEE_BPS, 100);
        assert_eq!(MAX_OPERATOR_FEE_BPS, 1_500);
    }

    #[test]
    fn test_admin_ui_assets_xss_free_and_no_storage() {
        for (name, content) in [("admin.html", ADMIN_HTML), ("admin.js", ADMIN_JS)] {
            for forbidden in [
                "innerHTML",
                "outerHTML",
                "document.write",
                "localStorage",
                "sessionStorage",
                "PolicySigner",
                "EIP-712",
            ] {
                assert!(
                    !content.contains(forbidden),
                    "{name} contains forbidden token: {forbidden}"
                );
            }
            let price_key = ["price", "usd"].join("_");
            assert!(
                !content.contains(&price_key),
                "{name} contains forbidden token: {price_key}"
            );
        }
        assert!(ADMIN_HTML.contains("admin-panel"));
        assert!(ADMIN_CSS.contains("--bg:"));
        assert!(ADMIN_JS.contains("/admin/operators"));
        assert!(ADMIN_JS.contains("/admin/policies"));
        assert!(ADMIN_JS.contains("/admin/audit-log"));
    }

    // ---- Production-handler tests against an in-memory CloudStore ----

    const CHAIN: u64 = 84532;
    const RECIPIENT: &str = "0x000000000000000000000000000000000000A001";
    const OPERATOR: &str = "0x00000000000000000000000000000000000009E2";
    const FACTORY: &str = "0x1d1499e622D69689cdf9004d05Ec547d650Ff211";
    const TOKEN: &str = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";

    #[derive(Default)]
    struct FakeStore {
        policies: Mutex<HashMap<(u64, String, String), FeePolicyConfig>>,
        invoices: Mutex<Vec<PersistedInvoiceTerms>>,
    }

    impl FakeStore {
        fn set_policy(&self, policy: FeePolicyConfig) {
            self.policies.lock().unwrap().insert(
                (
                    policy.chain_id,
                    policy.operator_collector.to_lowercase(),
                    policy.recipient.to_lowercase(),
                ),
                policy,
            );
        }
    }

    impl CloudStore for FakeStore {
        fn health_check(&self) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn get_policy(
            &self,
            chain_id: u64,
            operator_collector: &str,
            recipient: &str,
        ) -> BoxFuture<'_, Result<Option<FeePolicyConfig>, String>> {
            let found = self
                .policies
                .lock()
                .unwrap()
                .get(&(
                    chain_id,
                    operator_collector.to_lowercase(),
                    recipient.to_lowercase(),
                ))
                .cloned();
            Box::pin(async move { Ok(found) })
        }
        fn create_invoice(
            &self,
            snapshot: &PersistedInvoiceTerms,
        ) -> BoxFuture<'_, Result<Result<PersistedInvoiceTerms, String>, String>> {
            let snapshot = snapshot.clone();
            let mut invoices = self.invoices.lock().unwrap();
            let existing = invoices
                .iter()
                .find(|i| i.chain_id == snapshot.chain_id && i.order_id == snapshot.order_id)
                .cloned();
            let result = match decide_invoice_creation(existing.as_ref(), &snapshot) {
                InvoiceCreateDecision::Create => {
                    invoices.push(snapshot.clone());
                    Ok(snapshot)
                }
                InvoiceCreateDecision::ReturnExisting => Ok(existing.unwrap()),
                InvoiceCreateDecision::Conflict(msg) => Err(msg),
            };
            Box::pin(async move { Ok(result) })
        }
        fn get_invoice_by_salt(
            &self,
            salt: &str,
        ) -> BoxFuture<'_, Result<Option<PersistedInvoiceTerms>, String>> {
            let found = self
                .invoices
                .lock()
                .unwrap()
                .iter()
                .find(|i| i.salt.eq_ignore_ascii_case(salt))
                .cloned();
            Box::pin(async move { Ok(found) })
        }
        fn list_invoices(
            &self,
            _limit: i64,
        ) -> BoxFuture<'_, Result<Vec<PersistedInvoiceTerms>, String>> {
            let all = self.invoices.lock().unwrap().clone();
            Box::pin(async move { Ok(all) })
        }
        fn create_operator(
            &self,
            _name: &str,
            _operator_collector: &str,
        ) -> BoxFuture<'_, Result<OperatorRecord, String>> {
            Box::pin(async { Err("not implemented in FakeStore".to_string()) })
        }
        fn list_operators(&self) -> BoxFuture<'_, Result<Vec<OperatorRecord>, String>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn upsert_policy(
            &self,
            policy: &FeePolicyConfig,
            _actor: &str,
            _reason: Option<&str>,
        ) -> BoxFuture<'_, Result<Result<(), CoreError>, String>> {
            self.set_policy(policy.clone());
            Box::pin(async { Ok(Ok(())) })
        }
        fn list_audit_logs(
            &self,
            _limit: i64,
        ) -> BoxFuture<'_, Result<Vec<AuditLogRecord>, String>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn list_deployments(&self) -> BoxFuture<'_, Result<Vec<FactoryDeploymentRecord>, String>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn upsert_deployment(
            &self,
            _rec: &FactoryDeploymentRecord,
        ) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
    }

    fn stored_policy() -> FeePolicyConfig {
        FeePolicyConfig {
            chain_id: CHAIN,
            operator_collector: OPERATOR.to_string(),
            recipient: RECIPIENT.to_string(),
            flat_fee_usd_micros: 500_000,
            platform_fee_bps: 50,
            operator_fee_bps: 150,
            epoch: 7,
        }
    }

    fn test_state(store: Arc<FakeStore>) -> Arc<AppState> {
        Arc::new(AppState {
            db: store,
            admin_token: "admin-secret".to_string(),
            api_token: "api-secret".to_string(),
            allowed_origin: None,
            init_code_hash: sweeproute_core::VERIFIED_INIT_CODE_HASH.to_string(),
            factories: HashMap::from([(CHAIN, FACTORY.to_string())]),
            pinned_tokens: HashMap::from([(CHAIN, (TOKEN.to_string(), 6u8))]),
            rate_limiter: Arc::new(Mutex::new(RateLimiter::new(10_000, 60))),
        })
    }

    /// Caller fees deliberately differ from the stored policy.
    fn caller_terms(order_id: &str) -> CallerTerms {
        serde_json::from_value(json!({
            "recipient": RECIPIENT,
            "operatorCollector": OPERATOR,
            "orderId": order_id,
            "flatFeeUsdMicros": 1000000,
            "platformFeeBps": 100,
            "operatorFeeBps": 0,
            "minGrossAmount": "50000000"
        }))
        .unwrap()
    }

    fn api_auth() -> HeaderMap {
        auth_hdr("Bearer api-secret")
    }

    #[tokio::test]
    async fn test_shared_builder_and_axum_responses_byte_for_byte() {
        // The Worker calls the same sweeproute-fee-terms builder functions;
        // the Axum handlers must return their output byte-for-byte.
        let store = Arc::new(FakeStore::default());
        store.set_policy(stored_policy());
        let state = test_state(store);

        let caller = caller_terms("ord-parity-1");
        let factory = parse_address(FACTORY).unwrap();
        let built = build_terms(
            CHAIN,
            &factory,
            &parse_bytes32(sweeproute_core::VERIFIED_INIT_CODE_HASH).unwrap(),
            &parse_address(TOKEN).unwrap(),
            6,
            &caller,
            Some(stored_policy()),
        )
        .unwrap();

        let predict = predict(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: caller.clone(),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(
            serde_json::to_string(&predict).unwrap(),
            serde_json::to_string(&predict_response(CHAIN, &factory, &built)).unwrap()
        );

        let invoice = create_invoice(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: caller.clone(),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(
            serde_json::to_string(&invoice).unwrap(),
            serde_json::to_string(&invoice_response(&built.snapshot)).unwrap()
        );
        assert_eq!(invoice["salt"], predict["salt"]);
        assert_eq!(invoice["depositAddress"], predict["depositAddress"]);
        assert_eq!(invoice["feeTerms"], predict["feeTerms"]);

        let calldata = calldata_sweep(
            State(state.clone()),
            api_auth(),
            Json(SweepReq {
                chain_id: CHAIN,
                item: SweepItemInput {
                    terms: Some(caller),
                    invoice_id: None,
                    min_net_amount: Some("48500000".to_string()),
                },
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(
            serde_json::to_string(&calldata).unwrap(),
            serde_json::to_string(
                &calldata_sweep_response(CHAIN, &factory, &built, 48_500_000).unwrap()
            )
            .unwrap()
        );
        assert_eq!(calldata["salt"], predict["salt"]);
        assert_eq!(calldata["feeTerms"]["flatFeeUsdMicros"], 500_000);
        assert_eq!(calldata["feeTerms"]["operatorFeeBps"], 150);
        assert_eq!(calldata["policyEpoch"], 7);
    }

    #[tokio::test]
    async fn test_axum_invoice_policy_change_isolation_end_to_end() {
        let store = Arc::new(FakeStore::default());
        store.set_policy(stored_policy());
        let state = test_state(store.clone());

        // Create invoice under epoch 7; persisted snapshot carries the terms.
        let invoice = create_invoice(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: caller_terms("ord-iso-1"),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(invoice["feeTerms"]["policyEpoch"], 7);
        let invoice_id = invoice["id"].as_str().unwrap().to_string();
        {
            let persisted = store.invoices.lock().unwrap();
            assert_eq!(persisted.len(), 1);
            assert_eq!(persisted[0].flat_fee_usd_micros, 500_000);
            assert_eq!(persisted[0].platform_fee_bps, 50);
            assert_eq!(persisted[0].operator_fee_bps, 150);
            assert_eq!(persisted[0].policy_epoch, 7);
            assert_eq!(persisted[0].salt, invoice_id);
        }
        let calldata_before = calldata_sweep(
            State(state.clone()),
            api_auth(),
            Json(SweepReq {
                chain_id: CHAIN,
                item: SweepItemInput {
                    terms: None,
                    invoice_id: Some(invoice_id.clone()),
                    min_net_amount: Some("48500000".to_string()),
                },
            }),
        )
        .await
        .unwrap()
        .0;

        // Policy changes to epoch 8 with different fees.
        let mut new_policy = stored_policy();
        new_policy.flat_fee_usd_micros = 250_000;
        new_policy.platform_fee_bps = 25;
        new_policy.operator_fee_bps = 300;
        new_policy.epoch = 8;
        store.set_policy(new_policy);

        // Calldata by invoiceId is unchanged byte-for-byte.
        let calldata_after = calldata_sweep(
            State(state.clone()),
            api_auth(),
            Json(SweepReq {
                chain_id: CHAIN,
                item: SweepItemInput {
                    terms: None,
                    invoice_id: Some(invoice_id.clone()),
                    min_net_amount: Some("48500000".to_string()),
                },
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(
            serde_json::to_string(&calldata_after).unwrap(),
            serde_json::to_string(&calldata_before).unwrap()
        );

        // Re-creating the same order returns the persisted invoice unchanged.
        let recreated = create_invoice(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: caller_terms("ord-iso-1"),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(
            serde_json::to_string(&recreated).unwrap(),
            serde_json::to_string(&invoice).unwrap()
        );
        assert_eq!(store.invoices.lock().unwrap().len(), 1);

        // Same order with a different recipient is a conflict, not a rewrite.
        let mut conflicting = caller_terms("ord-iso-1");
        conflicting.recipient = "0x000000000000000000000000000000000000B002".to_string();
        let err = create_invoice(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: conflicting,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);

        // A new order resolves the new policy.
        let fresh = predict(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: caller_terms("ord-iso-2"),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(fresh["feeTerms"]["policyEpoch"], 8);
        assert_eq!(fresh["feeTerms"]["flatFeeUsdMicros"], 250_000);
        assert_ne!(fresh["salt"], invoice["salt"]);

        // Fee preview also follows the stored policy, not caller fees.
        let preview = fee_preview(
            State(state.clone()),
            api_auth(),
            Json(
                serde_json::from_value(json!({
                    "chainId": CHAIN,
                    "amount": "50000000",
                    "recipient": RECIPIENT,
                    "operatorCollector": OPERATOR,
                    "flatFeeUsdMicros": 1000000,
                    "platformFeeBps": 100,
                    "operatorFeeBps": 0
                }))
                .unwrap(),
            ),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(preview["feeTerms"]["policyEpoch"], 8);
        assert_eq!(preview["platformFlatFee"], "250000");
        assert_eq!(preview["operatorFee"], "1500000");
    }

    #[tokio::test]
    async fn test_axum_no_policy_default_predict_invoice_calldata() {
        let store = Arc::new(FakeStore::default());
        let state = test_state(store);
        let predict = predict(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: caller_terms("ord-def-1"),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(predict["feeTerms"]["flatFeeUsdMicros"], 1_000_000);
        assert_eq!(predict["feeTerms"]["platformFeeBps"], 100);
        assert_eq!(predict["feeTerms"]["operatorFeeBps"], 0);
        assert_eq!(predict["feeTerms"]["policyEpoch"], 0);
        assert_eq!(predict["feeTerms"]["policySource"], "default");

        let invoice = create_invoice(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: caller_terms("ord-def-1"),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(invoice["salt"], predict["salt"]);
        assert_eq!(invoice["feeTerms"], predict["feeTerms"]);

        let calldata = calldata_sweep(
            State(state.clone()),
            api_auth(),
            Json(SweepReq {
                chain_id: CHAIN,
                item: SweepItemInput {
                    terms: None,
                    invoice_id: Some(invoice["id"].as_str().unwrap().to_string()),
                    min_net_amount: Some("48500000".to_string()),
                },
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(calldata["salt"], predict["salt"]);
        assert_eq!(calldata["feeTerms"], predict["feeTerms"]);
    }
    #[tokio::test]
    async fn test_axum_volume_policy_upsert_then_predict_invoice_calldata() {
        let store = Arc::new(FakeStore::default());
        let state = test_state(store.clone());
        let mut policy = stored_policy();
        policy.epoch = 9;
        let admin_auth = auth_hdr(&format!("Bearer {}", state.admin_token));
        let written = upsert_policy(
            State(state.clone()),
            admin_auth,
            Json(UpsertPolicyReq {
                policy,
                reason: Some("daily volume tier".to_string()),
                previous_day_settled_volume_usd_micros: Some(1_000_000_000_000),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(written["policy"]["flatFeeUsdMicros"], 1_000_000);
        assert_eq!(written["policy"]["platformFeeBps"], 40);
        assert_eq!(written["policy"]["operatorFeeBps"], 150);
        assert_eq!(written["policy"]["epoch"], 9);
        let predict = predict(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: caller_terms("ord-tier-axum-1"),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(predict["feeTerms"]["flatFeeUsdMicros"], 1_000_000);
        assert_eq!(predict["feeTerms"]["platformFeeBps"], 40);
        assert_eq!(predict["feeTerms"]["operatorFeeBps"], 150);
        assert_eq!(predict["feeTerms"]["policyEpoch"], 9);
        let invoice = create_invoice(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: caller_terms("ord-tier-axum-1"),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(invoice["salt"], predict["salt"]);
        assert_eq!(invoice["feeTerms"], predict["feeTerms"]);
        {
            let persisted = store.invoices.lock().unwrap();
            assert_eq!(persisted[0].flat_fee_usd_micros, 1_000_000);
            assert_eq!(persisted[0].platform_fee_bps, 40);
            assert_eq!(persisted[0].operator_fee_bps, 150);
        }
        let calldata = calldata_sweep(
            State(state.clone()),
            api_auth(),
            Json(SweepReq {
                chain_id: CHAIN,
                item: SweepItemInput {
                    terms: None,
                    invoice_id: Some(invoice["id"].as_str().unwrap().to_string()),
                    min_net_amount: Some("47000000".to_string()),
                },
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(calldata["salt"], predict["salt"]);
        assert_eq!(calldata["feeTerms"], predict["feeTerms"]);
    }
}
