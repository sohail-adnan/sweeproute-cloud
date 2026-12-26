//! Thin Cloudflare Workers adapter — ZERO private keys, pinned factories, bearer auth,
//! strict CORS. Cloud is operator-control only (C24): merchant write handlers are
//! deleted and their paths answer 410 tombstones; merchant reads and the scheduled
//! handler remain only to drain existing work until their deletion slices.

use sweeproute_core::evm::{format_eip55, parse_address, ZERO_ADDRESS};
#[cfg(feature = "mod-admin-policies")]
use sweeproute_core::FeePolicyConfig;
#[allow(unused_imports)]
use sweeproute_core::{
    cors::{CorsAllowlist, CorsDecision},
    find_chain, SUPPORTED_CHAINS,
};
#[allow(unused_imports)]
use sweeproute_fee_terms::{
    invoice_response, volume_tier_policy, PersistedInvoiceTerms, UpsertPolicyReq,
};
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

fn ok_json<T: serde::Serialize>(_env: &Env, v: &T) -> Result<Response> {
    Response::from_json(v)
}

fn err_json(_env: &Env, status: u16, msg: impl Into<String>) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({ "error": msg.into() }))?.with_status(status))
}

mod admin;
mod auth;
mod modules;
mod validation;

use auth::{check_admin_auth, check_auth};
use validation::read_json_body;

mod d1_store;

#[allow(unused_imports)]
use d1_store::{load_policy, upsert_policy, InvoiceRow, INVOICE_COLUMNS};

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
    let configured = env.var("ALLOWED_ORIGIN").ok().map(|v| v.to_string());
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
            let mut resp =
                Response::from_json(&serde_json::json!({ "error": "origin not allowed" }))?
                    .with_status(403);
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

    // C24.E6 Slice 1: merchant writes are frozen with 410 before
    // authentication, body parsing, RPC, or D1 access, so no new
    // merchant work can be created in cloud. Merchant reads and the
    // scheduled handler remain only to drain existing work.
    let method_str = match req.method() {
        Method::Get => "GET",
        Method::Post => "POST",
        Method::Put => "PUT",
        _ => "",
    };
    if modules::merchant_write_frozen(method_str, req.path().as_str()) {
        return err_json(
            &env,
            modules::MERCHANT_WRITE_FROZEN_STATUS,
            modules::MERCHANT_WRITE_FROZEN_MESSAGE,
        );
    }

    // Embedded admin UI static assets (C23.E2): public, zero token
    // storage; every admin JSON route below stays admin-token only.
    match (req.method(), req.path().as_str()) {
        (Method::Get, "/admin") => {
            return admin::static_asset("text/html; charset=utf-8", admin::ADMIN_HTML)
        }
        (Method::Get, "/admin.css") => {
            return admin::static_asset("text/css; charset=utf-8", admin::ADMIN_CSS)
        }
        (Method::Get, "/admin.js") => {
            return admin::static_asset("application/javascript; charset=utf-8", admin::ADMIN_JS)
        }
        _ => {}
    }

    // Admin routes authorise against the distinct ADMIN_AUTH_TOKEN only
    // (C22.E2); every other authenticated route uses API_AUTH_TOKEN.
    let auth_result = if req.path().starts_with("/admin/") {
        check_admin_auth(&req, &env)
    } else {
        check_auth(&req, &env)
    };
    if let Err((code, msg)) = auth_result {
        return err_json(&env, code, msg);
    }

    // Admin operators/audit/deployments (C23.E2) live in admin.rs;
    // admin policies stay here with the fee-terms resolution.
    if let Some(resp) = admin::handle_admin_route(&mut req, &env).await? {
        return Ok(resp);
    }

    match (req.method(), req.path().as_str()) {
        #[cfg(feature = "mod-chains")]
        (Method::Get, "/chains") => ok_json(&env, &SUPPORTED_CHAINS),

        #[cfg(feature = "mod-admin-policies")]
        (Method::Get, "/admin/policies") => {
            let url = match req.url() {
                Ok(u) => u,
                Err(e) => return err_json(&env, 400, format!("invalid URL: {e}")),
            };
            let param = |name: &str| {
                url.query_pairs()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.into_owned())
            };
            let chain_id: u64 = match param("chainId").and_then(|v| v.parse().ok()) {
                Some(c) => c,
                None => return err_json(&env, 400, "chainId query parameter is required"),
            };
            if find_chain(chain_id).is_none() {
                return err_json(&env, 400, format!("unsupported chainId: {chain_id}"));
            }
            let operator = match param("operatorCollector")
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                Some(s) => match parse_address(s) {
                    Ok(a) => format_eip55(&a),
                    Err(e) => return err_json(&env, 400, e.to_string()),
                },
                None => {
                    return err_json(&env, 400, "operatorCollector query parameter is required")
                }
            };
            let recipient = match param("recipient")
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                Some(s) => match parse_address(s) {
                    Ok(a) => format_eip55(&a),
                    Err(e) => return err_json(&env, 400, e.to_string()),
                },
                None => format_eip55(&ZERO_ADDRESS),
            };
            match load_policy(&env, chain_id, &operator, &recipient).await {
                Ok(found) => ok_json(
                    &env,
                    &serde_json::json!({
                        "policy": found
                            .unwrap_or_else(|| FeePolicyConfig::default_launch(chain_id))
                    }),
                ),
                Err((code, msg)) => err_json(&env, code, msg),
            }
        }

        #[cfg(feature = "mod-admin-policies")]
        (Method::Put, "/admin/policies") => {
            // Same shared C21 validation as every other write route:
            // sanitized 400 fieldErrors, never raw serde errors.
            let body: UpsertPolicyReq = match read_json_body(&mut req, &env).await? {
                Ok(b) => b,
                Err(resp) => return Ok(resp),
            };
            if find_chain(body.policy.chain_id).is_none() {
                return err_json(
                    &env,
                    400,
                    format!("unsupported chainId: {}", body.policy.chain_id),
                );
            }
            let mut normalized = match body.previous_day_settled_volume_usd_micros {
                Some(volume) => volume_tier_policy(body.policy, volume),
                None => body.policy,
            };
            normalized.operator_collector = match parse_address(&normalized.operator_collector) {
                Ok(a) => format_eip55(&a),
                Err(e) => return err_json(&env, 400, e.to_string()),
            };
            normalized.recipient = match parse_address(&normalized.recipient) {
                Ok(a) => format_eip55(&a),
                Err(e) => return err_json(&env, 400, e.to_string()),
            };
            // Server-assigned actor, never a self-claimed body field.
            match upsert_policy(&env, &normalized, "admin-bearer", body.reason.as_deref()).await {
                Ok(()) => ok_json(
                    &env,
                    &serde_json::json!({ "status": "updated", "policy": normalized }),
                ),
                Err((code, msg)) => err_json(&env, code, msg),
            }
        }

        (Method::Get, "/v1/sweeps") => match sweep_phase::list_sweeps(&env).await {
            Ok(v) => ok_json(&env, &v),
            Err(e) => err_json(&env, 500, format!("sweeps list failed: {e}")),
        },

        (Method::Get, "/v1/invoices") => {
            let db = env.d1("DB")?;
            let stmt = db.prepare(&format!(
                "SELECT {INVOICE_COLUMNS} FROM invoices ORDER BY created_at DESC LIMIT 100"
            ));
            let res = stmt.all().await?;
            let rows = res.results::<InvoiceRow>()?;
            let invoices: Vec<_> = rows
                .into_iter()
                .map(|r| invoice_response(&PersistedInvoiceTerms::from(r)))
                .collect();
            ok_json(&env, &serde_json::json!({ "invoices": invoices }))
        }

        _ => err_json(&env, 404, format!("route not found: {}", req.path())),
    }
}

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
    let now_ts = (Date::now().as_millis() / 1000) as u64;
    if dispatch_webhook_outbox(&db, now_ts).await.is_err() {
        console_log!("webhook outbox dispatch failed");
    }
    // Exactly-once sweep phase runs even when no invoice is pending:
    // confirmed invoices must sweep without waiting for new deposits.
    let sweep_now_ts = (event.schedule() / 1000.0) as u64;
    sweep_phase::run_sweep_phase(&env, &db, sweep_now_ts).await;
    watcher::run_payment_watcher(&env, &db, sweep_now_ts).await;
}

#[cfg(test)]
mod tests;
