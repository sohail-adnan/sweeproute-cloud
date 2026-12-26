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
    sync::{Arc, Mutex},
};

use axum::{
    http::StatusCode,
    middleware,
    routing::{get, post},
    Json, Router,
};
use serde_json::Value;
use sweeproute_core::{cors::CorsAllowlist, payment_plane::RateLimiter, secret_util::SecretString};
use tower_http::trace::TraceLayer;

mod cors_middleware;

use cors_middleware::strict_cors;

mod admin;
mod handlers;
mod helpers;
mod store;

pub(crate) use admin::{
    admin_css, admin_html, admin_js, create_operator, get_policy, list_audit_log, list_deployments,
    list_operators, upsert_deployment, upsert_policy,
};
#[cfg(test)]
pub(crate) use admin::{UpsertPolicyReq, ADMIN_CSS, ADMIN_HTML, ADMIN_JS};
pub(crate) use handlers::{
    calldata_sweep, calldata_sweep_many, create_invoice, fee_preview, health, list_chains,
    list_invoices, predict,
};
#[cfg(test)]
pub(crate) use helpers::ct_eq;
pub(crate) use helpers::{
    api_err, build_from_caller, check_api_auth, check_bearer, resolve_factory,
};
pub use store::{BoxFuture, CloudStore, InvoiceCreateResult};

pub struct AppState {
    pub db: Arc<dyn CloudStore>,
    pub admin_token: SecretString,
    pub api_token: SecretString,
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

pub(crate) type ApiError = (StatusCode, Json<Value>);

#[cfg(test)]
mod tests;
