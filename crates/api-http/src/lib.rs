//! Shared portable `axum` router for `sweeproute-cloud`.
//! Zero private keys, pinned factories/tokens, authenticated endpoints, strict CORS.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    extract::{Query, Request, State},
    http::{header::HeaderName, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sweeproute_core::{
    cors::{CorsAllowlist, CorsDecision},
    find_chain,
    payment_plane::{select_effective_policy, validate_calldata_guard, RateLimiter},
    quote_split, FeePolicyConfig, SplitRequest, MAX_BATCH_SIZE, MAX_OPERATOR_FEE_BPS,
    MAX_PLATFORM_FEE_BPS, MAX_PLATFORM_FLAT_USD_MICROS, SUPPORTED_CHAINS,
};
use sweeproute_db_postgres::{FactoryDeploymentRecord, PgStore};
use sweeproute_evm::{
    compute_create2_address, derive_salt, encode_sweep, encode_sweep_many, format_bytes32,
    format_eip55, normalize_order_id, parse_address, parse_bytes32, DepositTermsRaw, SweepItemRaw,
    ZERO_ADDRESS,
};
use tower_http::trace::TraceLayer;

pub struct AppState {
    pub db: PgStore,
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

/// Translate the shared strict-CORS decision to HTTP. Preflights are answered
/// here (listed: `204` exact grant; unlisted: `403` with no grant) and never
/// reach auth or handlers; actual requests run, then gain the exact listed
/// origin or none, plus `Vary: Origin`.
async fn strict_cors(
    State(allowlist): State<Arc<CorsAllowlist>>,
    req: Request,
    next: Next,
) -> Response {
    let origin = req
        .headers()
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let preflight_method = if req.method() == Method::OPTIONS {
        req.headers()
            .get("access-control-request-method")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    } else {
        None
    };
    let preflight_headers = req
        .headers()
        .get("access-control-request-headers")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let decision = allowlist.decide(
        origin.as_deref(),
        preflight_method.as_deref(),
        preflight_headers.as_deref(),
    );
    match decision {
        CorsDecision::PreflightAllowed { .. } => {
            cors_response(StatusCode::NO_CONTENT, &decision)
        }
        CorsDecision::PreflightRefused => cors_response(StatusCode::FORBIDDEN, &decision),
        CorsDecision::Actual { .. } | CorsDecision::NotCors => {
            let mut resp = next.run(req).await;
            apply_cors_headers(resp.headers_mut(), &decision);
            resp
        }
    }
}

fn cors_response(status: StatusCode, decision: &CorsDecision) -> Response {
    let mut resp = if status == StatusCode::FORBIDDEN {
        (status, Json(json!({ "error": "origin not allowed" }))).into_response()
    } else {
        status.into_response()
    };
    apply_cors_headers(resp.headers_mut(), decision);
    resp
}

fn apply_cors_headers(headers: &mut HeaderMap, decision: &CorsDecision) {
    for (name, value) in decision.response_headers() {
        let Ok(name) = name.parse::<HeaderName>() else {
            continue;
        };
        if name == axum::http::header::VARY {
            // Merge with any Vary the handler set instead of replacing it.
            let merged = match headers.get(&name).and_then(|v| v.to_str().ok()) {
                Some(existing)
                    if !existing
                        .split(',')
                        .any(|part| part.trim().eq_ignore_ascii_case("origin")) =>
                {
                    format!("{existing}, {value}")
                }
                Some(existing) => existing.to_string(),
                None => value,
            };
            if let Ok(value) = merged.parse::<HeaderValue>() {
                headers.insert(name, value);
            }
        } else if let Ok(value) = value.parse::<HeaderValue>() {
            headers.insert(name, value);
        }
    }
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

fn api_err(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<Value>) {
    (status, Json(json!({ "error": msg.into() })))
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

fn check_rate_limit(state: &AppState, key: &str) -> Result<(), (StatusCode, Json<Value>)> {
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

fn check_bearer(headers: &HeaderMap, expected: &str) -> Result<(), (StatusCode, Json<Value>)> {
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

fn check_api_auth(headers: &HeaderMap, state: &AppState) -> Result<(), (StatusCode, Json<Value>)> {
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

fn resolve_factory(state: &AppState, chain_id: u64) -> Result<[u8; 20], (StatusCode, Json<Value>)> {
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

fn resolve_pinned_token(
    state: &AppState,
    chain_id: u64,
) -> Result<([u8; 20], u8), (StatusCode, Json<Value>)> {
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

async fn health(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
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
) -> Result<Json<&'static [sweeproute_core::ChainConfig]>, (StatusCode, Json<Value>)> {
    check_api_auth(&headers, &state)?;
    Ok(Json(SUPPORTED_CHAINS))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TermsInput {
    recipient: String,
    #[serde(default)]
    operator_collector: Option<String>,
    order_id: String,
    #[serde(default = "default_flat")]
    flat_fee_usd_micros: u32,
    #[serde(default = "default_plat_bps")]
    platform_fee_bps: u16,
    #[serde(default)]
    operator_fee_bps: u16,
    #[serde(default)]
    min_gross_amount: Option<String>,
}
fn default_flat() -> u32 {
    MAX_PLATFORM_FLAT_USD_MICROS
}
fn default_plat_bps() -> u16 {
    MAX_PLATFORM_FEE_BPS
}

fn parse_terms(
    state: &AppState,
    chain_id: u64,
    t: &TermsInput,
) -> Result<DepositTermsRaw, (StatusCode, Json<Value>)> {
    let bad = |e: String| api_err(StatusCode::BAD_REQUEST, e);
    let (pinned_token, pinned_dec) = resolve_pinned_token(state, chain_id)?;
    let recipient = parse_address(&t.recipient).map_err(bad)?;
    if recipient == ZERO_ADDRESS {
        return Err(bad("recipient cannot be zero".to_string()));
    }
    let operator_collector = match t
        .operator_collector
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        Some(s) => parse_address(s).map_err(bad)?,
        None => ZERO_ADDRESS,
    };
    if operator_collector == ZERO_ADDRESS && t.operator_fee_bps != 0 {
        return Err(bad(
            "operatorFeeBps requires non-zero operatorCollector".to_string()
        ));
    }
    if t.flat_fee_usd_micros > MAX_PLATFORM_FLAT_USD_MICROS {
        return Err(bad("flatFeeUsdMicros exceeds $1.00 cap".to_string()));
    }
    if t.platform_fee_bps > MAX_PLATFORM_FEE_BPS {
        return Err(bad("platformFeeBps exceeds 100 bps cap".to_string()));
    }
    if t.operator_fee_bps > MAX_OPERATOR_FEE_BPS {
        return Err(bad("operatorFeeBps exceeds 1500 bps cap".to_string()));
    }
    let min_gross_amount: u128 = match t
        .min_gross_amount
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        Some(s) => s
            .trim()
            .parse()
            .map_err(|_| bad(format!("invalid minGrossAmount: {s}")))?,
        None => 0,
    };
    let order_id = normalize_order_id(&t.order_id).map_err(bad)?;
    Ok(DepositTermsRaw {
        recipient,
        operator_collector,
        order_id,
        token: pinned_token,
        expected_decimals: pinned_dec,
        flat_fee_usd_micros: t.flat_fee_usd_micros,
        platform_fee_bps: t.platform_fee_bps,
        operator_fee_bps: t.operator_fee_bps,
        min_gross_amount,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PredictReq {
    chain_id: u64,
    terms: TermsInput,
}

async fn predict(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<PredictReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_api_auth(&headers, &state)?;
    let factory = resolve_factory(&state, body.chain_id)?;
    let init_hash = parse_bytes32(&state.init_code_hash)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let terms = parse_terms(&state, body.chain_id, &body.terms)?;
    let salt = derive_salt(body.chain_id, &factory, &terms);
    let deposit = compute_create2_address(&factory, &salt, &init_hash);
    Ok(Json(json!({
        "chainId": body.chain_id,
        "factory": format_eip55(&factory),
        "token": format_eip55(&terms.token),
        "expectedDecimals": terms.expected_decimals,
        "salt": format_bytes32(&salt),
        "depositAddress": format_eip55(&deposit),
        "custody": "none"
    })))
}

async fn fee_preview(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<SplitRequest>,
) -> Result<Json<sweeproute_core::SplitQuote>, (StatusCode, Json<Value>)> {
    check_api_auth(&headers, &state)?;
    quote_split(&body)
        .map(Json)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SweepItemInput {
    terms: TermsInput,
    #[serde(default)]
    min_net_amount: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SweepReq {
    chain_id: u64,
    item: SweepItemInput,
}

async fn calldata_sweep(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<SweepReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_api_auth(&headers, &state)?;
    let factory = resolve_factory(&state, body.chain_id)?;
    let mut terms = parse_terms(&state, body.chain_id, &body.item.terms)?;
    let stored = state
        .db
        .get_policy(
            body.chain_id,
            &format_eip55(&terms.operator_collector),
            &format_eip55(&terms.recipient),
        )
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let eff = select_effective_policy(stored, body.chain_id)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    terms.flat_fee_usd_micros = eff.flat_fee_usd_micros;
    terms.platform_fee_bps = eff.platform_fee_bps;
    terms.operator_fee_bps = eff.operator_fee_bps;

    let min_net_amount: u128 = match body
        .item
        .min_net_amount
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        Some(s) => s
            .trim()
            .parse()
            .map_err(|_| api_err(StatusCode::BAD_REQUEST, "invalid minNetAmount"))?,
        None => 0,
    };
    let quote = quote_split(&SplitRequest {
        chain_id: body.chain_id,
        amount: terms.min_gross_amount.to_string(),
        has_operator: terms.operator_collector != ZERO_ADDRESS,
        flat_fee_usd_micros: terms.flat_fee_usd_micros,
        platform_fee_bps: terms.platform_fee_bps,
        operator_fee_bps: terms.operator_fee_bps,
    })
    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    validate_calldata_guard(&quote, terms.min_gross_amount, min_net_amount)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;

    Ok(Json(json!({
        "chainId": body.chain_id,
        "to": format_eip55(&factory),
        "value": "0",
        "method": "sweep",
        "policyEpoch": eff.epoch,
        "data": encode_sweep(&SweepItemRaw { terms, min_net_amount }),
        "custody": "none"
    })))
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
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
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
    for i in &body.items {
        let mut terms = parse_terms(&state, body.chain_id, &i.terms)?;
        let stored = state
            .db
            .get_policy(
                body.chain_id,
                &format_eip55(&terms.operator_collector),
                &format_eip55(&terms.recipient),
            )
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let eff = select_effective_policy(stored, body.chain_id)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        terms.flat_fee_usd_micros = eff.flat_fee_usd_micros;
        terms.platform_fee_bps = eff.platform_fee_bps;
        terms.operator_fee_bps = eff.operator_fee_bps;

        let min_net_amount: u128 =
            match i.min_net_amount.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(s) => s
                    .trim()
                    .parse()
                    .map_err(|_| api_err(StatusCode::BAD_REQUEST, "invalid minNetAmount"))?,
                None => 0,
            };
        let quote = quote_split(&SplitRequest {
            chain_id: body.chain_id,
            amount: terms.min_gross_amount.to_string(),
            has_operator: terms.operator_collector != ZERO_ADDRESS,
            flat_fee_usd_micros: terms.flat_fee_usd_micros,
            platform_fee_bps: terms.platform_fee_bps,
            operator_fee_bps: terms.operator_fee_bps,
        })
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        validate_calldata_guard(&quote, terms.min_gross_amount, min_net_amount)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;

        parsed.push(SweepItemRaw {
            terms,
            min_net_amount,
        });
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
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((StatusCode::CREATED, Json(json!(rec))))
}

async fn list_operators(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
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
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
}

async fn upsert_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<UpsertPolicyReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_bearer(&headers, &state.admin_token)?;
    let mut normalized = body.policy;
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
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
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
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_bearer(&headers, &state.admin_token)?;
    let logs = state
        .db
        .list_audit_logs(q.limit)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "auditLogs": logs })))
}

async fn list_deployments(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_bearer(&headers, &state.admin_token)?;
    let list = state
        .db
        .list_deployments()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "deployments": list })))
}

async fn upsert_deployment(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(rec): Json<FactoryDeploymentRecord>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_bearer(&headers, &state.admin_token)?;
    state
        .db
        .upsert_deployment(&rec)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "status": "updated", "deployment": rec })))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let req: PredictReq = serde_json::from_value(json!({
            "chainId": 8453,
            "factory": "0x000000000000000000000000000000000000dead",
            "initCodeHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "terms": {
                "recipient": "0x000000000000000000000000000000000000A001",
                "orderId": "ord-1"
            }
        }))
        .unwrap();
        assert_eq!(req.chain_id, 8453);
        assert_eq!(req.terms.flat_fee_usd_micros, MAX_PLATFORM_FLAT_USD_MICROS);
        assert_eq!(req.terms.platform_fee_bps, MAX_PLATFORM_FEE_BPS);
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

    #[test]
    fn test_cors_middleware_translation_refuses_unlisted_and_grants_listed() {
        let allowlist = CorsAllowlist::parse(Some("https://app.example.com"));
        let refused = allowlist.decide(Some("https://evil.example.com"), Some("POST"), None);
        let resp = cors_response(StatusCode::FORBIDDEN, &refused);
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(resp.headers().get("access-control-allow-origin").is_none());
        assert!(resp
            .headers()
            .get("vary")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Origin"));

        let allowed = allowlist.decide(
            Some("https://app.example.com"),
            Some("POST"),
            Some("authorization"),
        );
        let resp = cors_response(StatusCode::NO_CONTENT, &allowed);
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            resp.headers()
                .get("access-control-allow-origin")
                .unwrap()
                .to_str()
                .unwrap(),
            "https://app.example.com"
        );
        assert!(resp
            .headers()
            .get("access-control-allow-credentials")
            .is_none());
    }
}
