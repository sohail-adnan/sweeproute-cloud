//! Thin Cloudflare Workers adapter — ZERO private keys, pinned factories, bearer auth,
//! strict CORS. Cloud is operator-control only (C24): merchant write handlers and
//! both drain reads (GET /v1/sweeps, GET /v1/invoices) are deleted and their paths
//! answer 410 tombstones; only the scheduled handler remains to drain existing work
//! until its deletion slice.

#[allow(unused_imports)]
use sweeproute_core::FeePolicyConfig;
use sweeproute_core::evm::{ZERO_ADDRESS, format_eip55, parse_address};
#[allow(unused_imports)]
use sweeproute_core::{
    SUPPORTED_CHAINS,
    cors::{CorsAllowlist, CorsDecision},
    find_chain,
};
#[allow(unused_imports)]
use sweeproute_fee_terms::{UpsertPolicyReq, volume_tier_policy};
use worker::*;

// Strict CORS (CONTRACTS.md C4.R4/C4.E3) is applied once, in the fetch
// wrapper below, from the shared core decision. Handlers return plain
// responses; they never set CORS headers themselves.
fn apply_cors_headers(resp: &mut Response, decision: &CorsDecision) -> Result<()> {
    for (name, value) in decision.response_headers() {
        if name.eq_ignore_ascii_case("vary") {
            let merged = match resp.headers().get("Vary")? {
                Some(existing)
                    if !existing
                        .split(',')
                        .any(|part| part.trim().eq_ignore_ascii_case("origin")) =>
                {
                    format!("{existing}, {value}")
                }
                Some(existing) => existing,
                None => value,
            };
            resp.headers_mut().set("Vary", &merged)?;
        } else {
            resp.headers_mut().set(name, &value)?;
        }
    }
    Ok(())
}

/// Minimal unauthenticated health body (C20.E1): status only, no service
/// names, versions, caps, chain IDs, URLs or counts.
fn health_body() -> serde_json::Value {
    serde_json::json!({ "status": "ok" })
}

/// Apply the one shared security header set (including HSTS,
/// OWASP LOW-5, 2026-12-29) to a response. The shadow worker
/// already sets this set on every JSON response; the main
/// worker only set it on admin static assets, so its JSON
/// responses went out bare. Every JSON response builder below
/// passes through here.
fn with_security_headers(mut resp: Response) -> Result<Response> {
    for (name, value) in sweeproute_core::security_headers::SECURITY_HEADERS {
        resp.headers_mut().set(name, value)?;
    }
    Ok(resp)
}

fn ok_json<T: serde::Serialize>(_env: &Env, v: &T) -> Result<Response> {
    with_security_headers(Response::from_json(v)?)
}

/// Typed adapter error (hand-rolled list row 41): replaces
/// the `(status, String)` tuples the handlers used to pass
/// around. The HTTP status is a property of the variant, and
/// the one conversion to a response happens at the handler
/// edge through `into_response`.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ApiError {
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    TooManyRequests(String),
    #[error("{0}")]
    Internal(String),
    #[error("{0}")]
    Unavailable(String),
}

impl ApiError {
    pub(crate) fn status(&self) -> u16 {
        match self {
            ApiError::BadRequest(_) => 400,
            ApiError::Unauthorized(_) => 401,
            ApiError::Forbidden(_) => 403,
            ApiError::NotFound(_) => 404,
            ApiError::Conflict(_) => 409,
            ApiError::TooManyRequests(_) => 429,
            ApiError::Internal(_) => 500,
            ApiError::Unavailable(_) => 503,
        }
    }

    pub(crate) fn into_response(self, env: &Env) -> Result<Response> {
        err_json(env, self.status(), self.to_string())
    }
}

fn err_json(_env: &Env, status: u16, msg: impl Into<String>) -> Result<Response> {
    // OWASP LOW-4 (2026-12-29): a 500 body never carries the
    // underlying error text (D1/storage/parser internals ride
    // in `Internal` variants). The original is logged
    // server-side only; the client gets the shared shape with
    // a generic message. Client-error messages are deliberate
    // API text and pass through unchanged.
    let msg = msg.into();
    let msg = if status >= 500 {
        console_log!("internal error response sanitised: {msg}");
        "internal error".to_string()
    } else {
        msg
    };
    with_security_headers(
        Response::from_json(&serde_json::json!({ "error": msg }))?.with_status(status),
    )
}

mod admin;
mod admin_control;
mod auth;
mod config;
mod mcp;
mod mcp_catalogue;
mod modules;
// The Casbin policy lives once in the shared `sweeproute-policy`
// crate (crates/policy); this alias keeps the `crate::policy::...`
// paths the auth code and P13 tests already use.
use sweeproute_policy as policy;
mod validation;

use auth::{check_admin_auth, check_auth};
use validation::read_json_body;

mod d1_store;

#[allow(unused_imports)]
use d1_store::{load_policy, upsert_policy};

/// The one clock for the live worker (hand-rolled list
/// row 36): unix seconds from the Worker `Date` API. Every
/// wall-clock "now" in this adapter comes from here; the
/// scheduled handler uses the event's own timestamp instead.
/// (The helper cannot live in the portable core crates: it
/// needs the Worker runtime.)
pub(crate) fn now_unix_seconds() -> u64 {
    (worker::Date::now().as_millis() / 1000) as u64
}

#[event(fetch)]
pub async fn main(req: Request, env: Env, ctx: Context) -> Result<Response> {
    // Decide CORS before auth/handlers: a listed preflight gets the exact
    // grant, an unlisted preflight is refused with no grant, and actual
    // responses gain the exact listed origin or none, plus `Vary: Origin`.
    let origin = req.headers().get("Origin")?;
    let preflight_method = if req.method() == Method::Options {
        req.headers().get("Access-Control-Request-Method")?
    } else {
        None
    };
    let preflight_headers = req.headers().get("Access-Control-Request-Headers")?;
    let configured = config::allowed_origin(&env);
    let decision = CorsAllowlist::parse(configured.as_deref()).decide(
        origin.as_deref(),
        preflight_method.as_deref(),
        preflight_headers.as_deref(),
    );
    match decision {
        CorsDecision::PreflightAllowed { .. } => {
            let mut resp = Response::empty()?.with_status(204);
            apply_cors_headers(&mut resp, &decision)?;
            Ok(resp)
        }
        CorsDecision::PreflightRefused => {
            let mut resp = with_security_headers(
                Response::from_json(&serde_json::json!({ "error": "origin not allowed" }))?
                    .with_status(403),
            )?;
            apply_cors_headers(&mut resp, &decision)?;
            Ok(resp)
        }
        CorsDecision::Actual { .. } | CorsDecision::NotCors => {
            let method_str = if req.method() == Method::Get {
                "GET"
            } else {
                ""
            };
            let path = req.path();
            let mut resp = handle_request(req, env, ctx).await?;
            if let Some(value) =
                sweeproute_core::cache_control::no_store_header_for(method_str, &path)
            {
                resp.headers_mut().set("Cache-Control", value)?;
            }
            apply_cors_headers(&mut resp, &decision)?;
            Ok(resp)
        }
    }
}

#[allow(dead_code)]
pub(crate) async fn get_fee_policy(
    env: &Env,
    chain_id: u64,
    operator_collector: &str,
    recipient: Option<&str>,
) -> std::result::Result<FeePolicyConfig, ApiError> {
    if find_chain(chain_id).is_none() {
        return Err(ApiError::BadRequest(format!(
            "unsupported chainId: {chain_id}"
        )));
    }
    let trimmed_operator = operator_collector.trim();
    if trimmed_operator.is_empty() {
        return Err(ApiError::BadRequest(
            "operatorCollector is required".to_string(),
        ));
    }
    let operator = parse_address(trimmed_operator)
        .map(|a| format_eip55(&a))
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let recipient = match recipient.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => parse_address(s)
            .map(|a| format_eip55(&a))
            .map_err(|e| ApiError::BadRequest(e.to_string()))?,
        None => format_eip55(&ZERO_ADDRESS),
    };
    let found = load_policy(env, chain_id, &operator, &recipient).await?;
    Ok(found.unwrap_or_else(|| FeePolicyConfig::default_launch(chain_id)))
}

#[allow(dead_code)]
pub(crate) async fn upsert_fee_policy(
    env: &Env,
    body: UpsertPolicyReq,
    actor: &str,
) -> std::result::Result<FeePolicyConfig, ApiError> {
    if find_chain(body.policy.chain_id).is_none() {
        return Err(ApiError::BadRequest(format!(
            "unsupported chainId: {}",
            body.policy.chain_id
        )));
    }
    let mut normalized = match body.previous_day_settled_volume_usd_micros {
        Some(volume) => volume_tier_policy(body.policy, volume),
        None => body.policy,
    };
    normalized.operator_collector = parse_address(&normalized.operator_collector)
        .map(|a| format_eip55(&a))
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    normalized.recipient = parse_address(&normalized.recipient)
        .map(|a| format_eip55(&a))
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    upsert_policy(env, &normalized, actor, body.reason.as_deref()).await?;
    Ok(normalized)
}

async fn handle_request(mut req: Request, env: Env, _ctx: Context) -> Result<Response> {
    if (req.method(), req.path().as_str()) == (Method::Get, "/health")
        || (req.method(), req.path().as_str()) == (Method::Get, "/")
    {
        return ok_json(&env, &health_body());
    }

    // C24: disabled operator routes answer 404 before auth/D1.
    if modules::route_disabled(&env, &req.method(), req.path().as_str()) {
        return err_json(&env, 404, format!("route not found: {}", req.path()));
    }

    // C24.E6/E8/E9: merchant write and both deleted drain-read tombstones
    // answer 410 before authentication, body parsing, RPC, or D1 access,
    // so no new merchant work can be created in cloud. Only the scheduled
    // handler stays drain-only.
    if modules::merchant_write_frozen(modules::method_str(&req.method()), req.path().as_str()) {
        return err_json(
            &env,
            modules::MERCHANT_WRITE_FROZEN_STATUS,
            modules::MERCHANT_WRITE_FROZEN_MESSAGE,
        );
    }

    // Embedded cloud edition UI static assets (U0 / C23.E2): public, zero
    // token storage; every admin JSON route below stays admin-token only.
    if modules::is_admin_ui_enabled(&env) {
        if (req.method(), req.path().as_str()) == (Method::Get, "/admin") {
            return admin::serve_ui_index();
        }
        if let Some(resp) = admin::try_serve_ui(&req)? {
            return Ok(resp);
        }
    } else if req.method() == Method::Get && req.path().starts_with("/assets/") {
        return err_json(&env, 404, format!("route not found: {}", req.path()));
    }

    #[cfg(feature = "mod-mcp")]
    if req.path() == "/mcp" && modules::is_mcp_enabled(&env) {
        return mcp::handle_http(req, &env).await;
    }

    // Admin routes authorise against ADMIN_IDENTITIES_JSON or
    // ADMIN_AUTH_TOKEN (C22.E2); /operator/config authorises against
    // scoped operator keys (ConfigRead) and /operator/credential-health
    // against scoped operator keys (HeartbeatWrite); every other
    // authenticated route uses API_AUTH_TOKEN.
    if req.path().starts_with("/admin/") {
        if let Err(e) = check_admin_auth(&req, &env).await {
            return e.into_response(&env);
        }
    } else if (req.method(), req.path().as_str()) == (Method::Get, "/operator/config") {
        #[cfg(feature = "mod-signed-config")]
        {
            return match auth::check_operator_auth(&req, &env).await {
                Ok(identity) => {
                    admin_control::handle_operator_config(&env, &identity.operator_id).await
                }
                Err(e) => e.into_response(&env),
            };
        }
        #[cfg(not(feature = "mod-signed-config"))]
        {
            return err_json(&env, 404, "route not found: /operator/config");
        }
    } else if (req.method(), req.path().as_str()) == (Method::Post, "/operator/credential-health") {
        // C6 ingest port: scoped operator keys only, heartbeat-write
        // scope enforced through the same Casbin gateway as
        // /operator/config (crates/policy), never the API token and
        // never the admin token.
        #[cfg(feature = "mod-operator-credential-health")]
        {
            return admin_control::handle_credential_health_route(&mut req, &env).await;
        }
        #[cfg(not(feature = "mod-operator-credential-health"))]
        {
            return err_json(&env, 404, "route not found: /operator/credential-health");
        }
    } else if let Err(e) = check_auth(&req, &env).await {
        return e.into_response(&env);
    }

    // Admin operators/audit/deployments (C23.E2) live in admin.rs;
    // operator-control endpoints (MCP-C2) live in admin_control.rs;
    // admin policies stay here with the fee-terms resolution.
    // Post-auth dispatch runs on the worker crate's Router
    // (hand-rolled list row 32). The pre-auth gates above stay
    // hand-ordered on purpose: module policy and the merchant
    // freeze must answer before authentication, and the Router
    // has no middleware for that.
    let router = worker::Router::new();
    let router = admin::register(router);
    let router = admin_control::register(router);
    #[cfg(feature = "mod-chains")]
    let router = router.get_async("/chains", |_req, ctx| async move {
        ok_json(&ctx.env, &SUPPORTED_CHAINS)
    });
    #[cfg(feature = "mod-admin-policies")]
    let router = router.get_async("/admin/policies", |req, ctx| async move {
        let env = &ctx.env;
        let url = match req.url() {
            Ok(u) => u,
            Err(e) => return err_json(env, 400, format!("invalid URL: {e}")),
        };
        let chain_id: u64 =
            match validation::query_param(&url, "chainId").and_then(|v| v.parse().ok()) {
                Some(c) => c,
                None => return err_json(env, 400, "chainId query parameter is required"),
            };
        let operator = match validation::query_param(&url, "operatorCollector")
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
        {
            Some(s) => s,
            None => {
                return err_json(env, 400, "operatorCollector query parameter is required");
            }
        };
        let recipient = validation::query_param(&url, "recipient");
        match get_fee_policy(env, chain_id, &operator, recipient.as_deref()).await {
            Ok(policy) => ok_json(env, &serde_json::json!({ "policy": policy })),
            Err(e) => e.into_response(env),
        }
    });
    #[cfg(feature = "mod-admin-policies")]
    let router = router.put_async("/admin/policies", |mut req, ctx| async move {
        let env = &ctx.env;
        // Same shared C21 validation as every other write route:
        // sanitized 400 fieldErrors, never raw serde errors.
        let body: UpsertPolicyReq = match read_json_body(&mut req, env).await? {
            Ok(b) => b,
            Err(resp) => return Ok(resp),
        };
        // Server-assigned actor, never a self-claimed body field.
        match upsert_fee_policy(env, body, "admin-bearer").await {
            Ok(normalized) => ok_json(
                env,
                &serde_json::json!({ "status": "updated", "policy": normalized }),
            ),
            Err(e) => e.into_response(env),
        }
    });
    let router = router.or_else_any_method_async("/*catchall", |req, ctx| async move {
        err_json(&ctx.env, 404, format!("route not found: {}", req.path()))
    });
    router.run(req, env).await
}

mod rpc;
mod sweep_phase;
mod watcher;
mod webhook_outbox;

use webhook_outbox::dispatch_webhook_outbox;
#[event(scheduled)]
pub async fn scheduled(event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    let Ok(db) = env.d1("DB") else {
        console_log!("scheduled watcher skipped: D1 binding unavailable");
        return;
    };
    // One "now" for the whole invocation (hand-rolled list
    // row 36): the scheduled event's own timestamp, which the
    // sweep and watcher phases already used. The outbox used
    // to fetch a separate wall-clock now.
    let now_ts = (event.schedule() / 1000.0) as u64;
    if dispatch_webhook_outbox(&db, now_ts).await.is_err() {
        console_log!("webhook outbox dispatch failed");
    }
    // Exactly-once sweep phase runs even when no invoice is pending:
    // confirmed invoices must sweep without waiting for new deposits.
    sweep_phase::run_sweep_phase(&env, &db, now_ts).await;
    watcher::run_payment_watcher(&env, &db, now_ts).await;
}

#[cfg(test)]
mod tests;
