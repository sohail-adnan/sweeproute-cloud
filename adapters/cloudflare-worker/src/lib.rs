//! Thin Cloudflare Workers adapter — ZERO private keys, pinned factories, bearer auth,
//! strict CORS, and MAX_BATCH_SIZE=50 matching `SweepFactory.sol`.
//!
//! Fee terms come from one source only: the D1 `fee_policies` row for
//! `(chainId, operatorCollector, recipient)`, or the launch default when no
//! policy is stored. Caller-supplied fee fields are accepted for wire
//! compatibility but never used. Predict, fee-preview, invoice creation and
//! sweep calldata all resolve through `sweeproute-fee-terms`, so predict,
//! invoice creation and calldata return byte-for-byte identical salt,
//! deposit address, invoice terms and calldata for the same order and
//! stored policy. Invoice creation persists the resolved terms in
//! D1; calldata by `invoiceId` rebuilds from that snapshot, so a later
//! policy change never alters an existing invoice.

use sweeproute_core::evm::{format_eip55, parse_address, parse_bytes32, ZERO_ADDRESS};
use sweeproute_core::FeePolicyConfig;
use sweeproute_core::{
    cors::{CorsAllowlist, CorsDecision},
    find_chain, MAX_BATCH_SIZE, SUPPORTED_CHAINS, VERIFIED_INIT_CODE_HASH,
};
use sweeproute_fee_terms::{
    build_terms, calldata_sweep_many_response, calldata_sweep_response, decide_invoice_creation,
    ensure_invoice_sweepable, fee_preview_response, invoice_idempotency_fingerprint_with_webhook,
    invoice_response, parse_caller_addresses, predict_response, terms_from_snapshot,
    validate_webhook_input, volume_tier_policy, BuiltTerms, CallerTerms, CreateInvoiceReq,
    FeePreviewReq, InvoiceCreateDecision, PersistedInvoiceTerms, PredictReq, SweepItemInput,
    SweepManyReq, SweepReq, UpsertPolicyReq,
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

fn worker_cache_control_header(method: &str, path: &str) -> Option<&'static str> {
    sweeproute_core::cache_control::no_store_header_for(method, path)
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

fn invoice_response_with_replay(
    snapshot: &PersistedInvoiceTerms,
    replay: Option<bool>,
) -> serde_json::Value {
    let mut value = invoice_response(snapshot);
    if let (Some(replay), Some(obj)) = (replay, value.as_object_mut()) {
        obj.insert("idempotentReplay".to_string(), serde_json::json!(replay));
    }
    value
}

fn idempotency_response(
    env: &Env,
    invoice: &PersistedInvoiceTerms,
    stored_fingerprint: Option<&str>,
    fingerprint: &str,
) -> Result<Response> {
    match sweeproute_core::invoice_idempotency::decide_idempotency(stored_fingerprint, fingerprint)
    {
        sweeproute_core::invoice_idempotency::IdempotencyDecision::Replay => {
            let mut value = invoice_response(invoice);
            if let Some(obj) = value.as_object_mut() {
                obj.insert("idempotentReplay".to_string(), serde_json::json!(true));
            }
            ok_json(env, &value)
        }
        _ => err_json(
            env,
            409,
            "Idempotency-Key already used with a different payload",
        ),
    }
}

mod admin;
mod auth;
mod validation;

use auth::{check_admin_auth, check_auth, resolve_factory, resolve_token};
use validation::{err_field_json, read_json_body};

mod d1_store;

use d1_store::{
    attach_idempotency_key, load_invoice_by_chain_order, load_invoice_by_idempotency_key,
    load_invoice_by_salt, load_policy, upsert_policy, InvoiceRow, INVOICE_COLUMNS,
};

async fn attach_key_or_resolve_race(
    env: &Env,
    chain_id: u64,
    order_id: &str,
    key: &str,
    fingerprint: &str,
    expected_salt: &str,
) -> Result<Option<Response>> {
    // attach_idempotency_key itself resolves the race: Ok(None) bound the
    // key to this invoice; Ok(Some(existing)) is a same-salt, same-
    // fingerprint replay; Err is a conflict or storage failure.
    match attach_idempotency_key(env, chain_id, order_id, key, fingerprint, expected_salt).await {
        Ok(None) => Ok(None),
        Ok(Some(existing)) => {
            let value = invoice_response_with_replay(&existing, Some(true));
            Ok(Some(ok_json(env, &value)?))
        }
        Err((code, msg)) => Ok(Some(err_json(env, code, msg)?)),
    }
}

/// Resolve caller identity fields against the one fee-terms source: look up
/// the stored D1 policy and build through the shared builder. Caller fee
/// fields are never read.
async fn build_from_caller(
    env: &Env,
    chain_id: u64,
    caller: &CallerTerms,
) -> std::result::Result<([u8; 20], BuiltTerms), (u16, String)> {
    let factory = resolve_factory(env, chain_id)?;
    let (token, decimals) = resolve_token(env, chain_id)?;
    let (recipient, operator_collector) = parse_caller_addresses(caller).map_err(|e| (400, e))?;
    let stored = load_policy(
        env,
        chain_id,
        &format_eip55(&operator_collector),
        &format_eip55(&recipient),
    )
    .await?;
    let init_hash = parse_bytes32(VERIFIED_INIT_CODE_HASH).map_err(|e| (500, e.to_string()))?;
    let built = build_terms(
        chain_id, &factory, &init_hash, &token, decimals, caller, stored,
    )
    .map_err(|e| (400, e))?;
    Ok((factory, built))
}

fn parse_min_net(raw: Option<&str>) -> std::result::Result<u128, (u16, String)> {
    match raw.filter(|s| !s.trim().is_empty()) {
        Some(s) => s
            .trim()
            .parse()
            .map_err(|_| (400, "invalid minNetAmount".to_string())),
        None => Ok(0),
    }
}

async fn build_sweep_item(
    env: &Env,
    chain_id: u64,
    item: &SweepItemInput,
) -> std::result::Result<([u8; 20], BuiltTerms, u128), (u16, String)> {
    let min_net_amount = parse_min_net(item.min_net_amount.as_deref())?;
    match (&item.terms, &item.invoice_id) {
        (Some(caller), None) => {
            let (factory, built) = build_from_caller(env, chain_id, caller).await?;
            Ok((factory, built, min_net_amount))
        }
        (None, Some(invoice_id)) => {
            let factory = resolve_factory(env, chain_id)?;
            let snapshot = load_invoice_by_salt(env, invoice_id.trim())
                .await?
                .ok_or_else(|| (404, format!("invoice not found: {invoice_id}")))?;
            if snapshot.chain_id != chain_id {
                return Err((
                    400,
                    format!(
                        "invoice chainId {} does not match requested chainId {chain_id}",
                        snapshot.chain_id
                    ),
                ));
            }
            let init_hash =
                parse_bytes32(VERIFIED_INIT_CODE_HASH).map_err(|e| (500, e.to_string()))?;
            let built =
                terms_from_snapshot(&factory, &init_hash, &snapshot).map_err(|e| (400, e))?;
            Ok((factory, built, min_net_amount))
        }
        _ => Err((
            400,
            "exactly one of terms / invoiceId is required per sweep item".to_string(),
        )),
    }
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
            if let Some(value) = worker_cache_control_header(method_str, &path) {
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

    // Static admin UI shell (ported from Axum): carries no data and no
    // token; every /admin/* API below still requires ADMIN_AUTH_TOKEN.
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

    match (req.method(), req.path().as_str()) {
        (Method::Get, "/chains") => ok_json(&env, &SUPPORTED_CHAINS),

        (Method::Post, "/predict") => {
            let body: PredictReq = match read_json_body(&mut req, &env).await? {
                Ok(b) => b,
                Err(resp) => return Ok(resp),
            };
            match build_from_caller(&env, body.chain_id, &body.terms).await {
                Ok((factory, built)) => {
                    ok_json(&env, &predict_response(body.chain_id, &factory, &built))
                }
                Err((400, msg)) => err_field_json(&env, "terms", msg),
                Err((code, msg)) => err_json(&env, code, msg),
            }
        }

        (Method::Post, "/fee-preview") => {
            let body: FeePreviewReq = match read_json_body(&mut req, &env).await? {
                Ok(b) => b,
                Err(resp) => return Ok(resp),
            };
            if find_chain(body.chain_id).is_none() {
                return err_field_json(
                    &env,
                    "chainId",
                    format!("unsupported chainId: {}", body.chain_id),
                );
            }
            let recipient = match body.recipient.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(s) => match parse_address(s) {
                    Ok(a) => a,
                    Err(e) => return err_field_json(&env, "recipient", e.to_string()),
                },
                None => ZERO_ADDRESS,
            };
            let operator_collector = match body
                .operator_collector
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                Some(s) => match parse_address(s) {
                    Ok(a) => a,
                    Err(e) => return err_field_json(&env, "operatorCollector", e.to_string()),
                },
                None => ZERO_ADDRESS,
            };
            let stored = match load_policy(
                &env,
                body.chain_id,
                &format_eip55(&operator_collector),
                &format_eip55(&recipient),
            )
            .await
            {
                Ok(p) => p,
                Err((code, msg)) => return err_json(&env, code, msg),
            };
            match fee_preview_response(
                body.chain_id,
                &body.amount,
                &format_eip55(&operator_collector),
                &format_eip55(&recipient),
                stored,
            ) {
                Ok(v) => ok_json(&env, &v),
                Err(e) => err_field_json(&env, "amount", e),
            }
        }

        (Method::Post, "/calldata/sweep") => {
            let body: SweepReq = match read_json_body(&mut req, &env).await? {
                Ok(b) => b,
                Err(resp) => return Ok(resp),
            };
            match build_sweep_item(&env, body.chain_id, &body.item).await {
                Ok((factory, built, min_net_amount)) => {
                    match calldata_sweep_response(body.chain_id, &factory, &built, min_net_amount) {
                        Ok(v) => ok_json(&env, &v),
                        Err(e) => err_field_json(&env, "item", e),
                    }
                }
                Err((400, msg)) => err_field_json(&env, "item", msg),
                Err((code, msg)) => err_json(&env, code, msg),
            }
        }

        (Method::Post, "/calldata/sweep-many") => {
            let body: SweepManyReq = match read_json_body(&mut req, &env).await? {
                Ok(b) => b,
                Err(resp) => return Ok(resp),
            };
            if body.items.is_empty() {
                return err_field_json(&env, "items", "items cannot be empty");
            }
            if body.items.len() > MAX_BATCH_SIZE {
                return err_field_json(
                    &env,
                    "items",
                    format!("batch size exceeds MAX_BATCH_SIZE={MAX_BATCH_SIZE}"),
                );
            }
            let factory = match resolve_factory(&env, body.chain_id) {
                Ok(f) => f,
                Err((400, msg)) => return err_field_json(&env, "chainId", msg),
                Err((code, msg)) => return err_json(&env, code, msg),
            };
            let mut parsed = Vec::with_capacity(body.items.len());
            for item in &body.items {
                match build_sweep_item(&env, body.chain_id, item).await {
                    Ok((_item_factory, built, min_net_amount)) => {
                        parsed.push((built, min_net_amount))
                    }
                    Err((400, msg)) => return err_field_json(&env, "items", msg),
                    Err((code, msg)) => return err_json(&env, code, msg),
                }
            }
            match calldata_sweep_many_response(body.chain_id, &factory, &parsed) {
                Ok(v) => ok_json(&env, &v),
                Err(e) => err_field_json(&env, "items", e),
            }
        }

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

        (Method::Get, "/admin/operators") => admin::list_operators(&env).await,

        (Method::Post, "/admin/operators") => admin::create_operator(&mut req, &env).await,

        (Method::Get, "/admin/audit-log") => admin::list_audit_log(&req, &env).await,

        (Method::Get, "/admin/deployments") => admin::list_deployments(&env).await,

        (Method::Post, "/admin/deployments") => admin::upsert_deployment(&mut req, &env).await,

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

        (Method::Post, "/v1/invoices") => {
            let body: CreateInvoiceReq = match read_json_body(&mut req, &env).await? {
                Ok(b) => b,
                Err(resp) => return Ok(resp),
            };
            // Webhook destination validated before any row is written
            // (C22.E1); the secret is persisted for HMAC delivery and
            // never returned.
            let webhook = match validate_webhook_input(
                body.webhook_url.as_deref(),
                body.webhook_secret.as_deref(),
            ) {
                Ok(w) => w,
                Err(e) => return err_field_json(&env, "webhookUrl", e),
            };
            // Merchant-key idempotency (C10): invalid key rejected 400
            // before any invoice row is written.
            let raw_key = req.headers().get("idempotency-key").ok().flatten();
            let idempotency_key =
                match sweeproute_core::invoice_idempotency::validate_idempotency_key(
                    raw_key.as_deref(),
                ) {
                    Ok(k) => k,
                    Err(e) => return err_field_json(&env, "idempotencyKey", e.to_string()),
                };
            let (_factory, built) = match build_from_caller(&env, body.chain_id, &body.terms).await
            {
                Ok(v) => v,
                Err((400, msg)) => return err_field_json(&env, "terms", msg),
                Err((code, msg)) => return err_json(&env, code, msg),
            };
            // Dust/sweepable check runs after idempotent replay and
            // existing-invoice returns (below), so replay survives a
            // policy becoming unsweepable; only new invoices are refused.
            let fingerprint =
                invoice_idempotency_fingerprint_with_webhook(&built.snapshot, webhook.as_ref());
            if let Some(key) = idempotency_key.as_deref() {
                match load_invoice_by_idempotency_key(&env, key).await {
                    Ok(Some((existing, stored_fingerprint))) => {
                        return idempotency_response(
                            &env,
                            &existing,
                            stored_fingerprint.as_deref(),
                            &fingerprint,
                        );
                    }
                    Ok(None) => {}
                    Err((code, msg)) => return err_json(&env, code, msg),
                }
            }
            // Idempotent per (chainId, orderId): an existing invoice is
            // returned with its persisted terms unchanged, even if the
            // policy has since changed.
            match load_invoice_by_chain_order(&env, body.chain_id, &built.snapshot.order_id).await {
                Ok(existing) => match decide_invoice_creation(existing.as_ref(), &built.snapshot) {
                    InvoiceCreateDecision::ReturnExisting => match existing {
                        Some(existing) => {
                            if let Some(key) = idempotency_key.as_deref() {
                                if let Some(response) = attach_key_or_resolve_race(
                                    &env,
                                    body.chain_id,
                                    &existing.order_id,
                                    key,
                                    &fingerprint,
                                    &existing.salt,
                                )
                                .await?
                                {
                                    return Ok(response);
                                }
                            }
                            let replay = idempotency_key.is_some().then_some(true);
                            let value = invoice_response_with_replay(&existing, replay);
                            return ok_json(&env, &value);
                        }
                        None => {
                            return err_json(&env, 500, "existing invoice vanished");
                        }
                    },
                    InvoiceCreateDecision::Conflict(msg) => {
                        return err_json(&env, 409, msg);
                    }
                    InvoiceCreateDecision::Create => {}
                },
                Err((code, msg)) => return err_json(&env, code, msg),
            }
            if let Err(e) = ensure_invoice_sweepable(body.chain_id, &built) {
                return err_field_json(&env, "terms.minGrossAmount", e);
            }
            // Record the creation block for watcher lookback (C22.E3).
            // RPC failure never blocks creation: NULL falls back to the
            // cursor-overlap scan.
            let created_block: Option<u64> = async {
                let rpc_url = watcher::rpc_url_for_chain(&env, body.chain_id)?;
                let value =
                    watcher::worker_rpc_call(&rpc_url, "eth_blockNumber", serde_json::json!([]))
                        .await
                        .ok()?;
                let hex = value.as_str()?;
                u64::from_str_radix(hex.strip_prefix("0x")?, 16).ok()
            }
            .await;
            let snap = &built.snapshot;
            let db = env.d1("DB")?;
            let stmt = db.prepare(
                "INSERT INTO invoices (id, chain_id, order_id, deposit_address, recipient, \
                        operator_collector, token_address, token_decimals, expected_amount, \
                        flat_fee_usd_micros, platform_fee_bps, operator_fee_bps, \
                        policy_epoch, policy_source, salt, idempotency_key, \
                        request_fingerprint, webhook_url, webhook_secret, created_block) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20) \
                 ON CONFLICT (chain_id, order_id) DO NOTHING",
            );
            let bound = match stmt.bind(&[
                snap.salt.clone().into(),
                (snap.chain_id as f64).into(),
                snap.order_id.clone().into(),
                snap.deposit_address.clone().into(),
                snap.recipient.clone().into(),
                snap.operator_collector.clone().into(),
                snap.token_address.clone().into(),
                (snap.token_decimals as f64).into(),
                snap.min_gross_amount.clone().into(),
                (snap.flat_fee_usd_micros as f64).into(),
                (snap.platform_fee_bps as f64).into(),
                (snap.operator_fee_bps as f64).into(),
                (snap.policy_epoch as f64).into(),
                snap.policy_source.clone().into(),
                snap.salt.clone().into(),
                match &idempotency_key {
                    Some(k) => k.clone().into(),
                    None => wasm_bindgen::JsValue::NULL,
                },
                match &idempotency_key {
                    Some(_) => fingerprint.clone().into(),
                    None => wasm_bindgen::JsValue::NULL,
                },
                match &webhook {
                    Some(w) => w.url.clone().into(),
                    None => wasm_bindgen::JsValue::NULL,
                },
                match &webhook {
                    Some(w) => w.secret.clone().into(),
                    None => wasm_bindgen::JsValue::NULL,
                },
                match created_block {
                    Some(b) => (b as f64).into(),
                    None => wasm_bindgen::JsValue::NULL,
                },
            ]) {
                Ok(s) => s,
                Err(e) => return err_json(&env, 500, e.to_string()),
            };
            let insert_result = match bound.run().await {
                Ok(result) => result,
                Err(e) => {
                    // Unique idempotency-key race: replay/conflict, never 500
                    // for a concurrent duplicate (C10.F1).
                    if let Some(key) = idempotency_key.as_deref() {
                        if let Ok(Some((existing, stored_fingerprint))) =
                            load_invoice_by_idempotency_key(&env, key).await
                        {
                            return match sweeproute_core::invoice_idempotency::decide_idempotency(
                            stored_fingerprint.as_deref(),
                            &fingerprint,
                        ) {
                            sweeproute_core::invoice_idempotency::IdempotencyDecision::Replay => {
                                let value = invoice_response_with_replay(&existing, Some(true));
                                ok_json(&env, &value)
                            }
                            _ => err_json(
                                &env,
                                409,
                                "Idempotency-Key already used with a different payload",
                            ),
                        };
                        }
                    }
                    return err_json(&env, 500, e.to_string());
                }
            };
            if insert_result
                .meta()
                .ok()
                .flatten()
                .and_then(|m| m.changes)
                .unwrap_or(0)
                == 0
            {
                if let Some(key) = idempotency_key.as_deref() {
                    match attach_idempotency_key(
                        &env,
                        body.chain_id,
                        &snap.order_id,
                        key,
                        &fingerprint,
                        &snap.salt,
                    )
                    .await
                    {
                        Ok(Some(existing)) => {
                            let value = invoice_response_with_replay(&existing, Some(true));
                            return ok_json(&env, &value);
                        }
                        Ok(None) => {}
                        Err((code, msg)) => return err_json(&env, code, msg),
                    }
                }
            }
            // Return the persisted row (covers a concurrent create winning
            // the insert race with the same order).
            match load_invoice_by_chain_order(&env, body.chain_id, &snap.order_id).await {
                Ok(Some(persisted)) => match decide_invoice_creation(Some(&persisted), snap) {
                    InvoiceCreateDecision::Conflict(msg) => err_json(&env, 409, msg),
                    _ => {
                        let replay = idempotency_key.is_some().then_some(
                            insert_result
                                .meta()
                                .ok()
                                .flatten()
                                .and_then(|m| m.changes)
                                .unwrap_or(0)
                                == 0,
                        );
                        let value = invoice_response_with_replay(&persisted, replay);
                        ok_json(&env, &value)
                    }
                },
                Ok(None) => err_json(&env, 500, "invoice insert did not persist"),
                Err((code, msg)) => err_json(&env, code, msg),
            }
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
