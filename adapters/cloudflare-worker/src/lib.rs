//! Thin Cloudflare Workers adapter — ZERO private keys, pinned factories, bearer auth,
//! strict CORS, and MAX_BATCH_SIZE=50 matching `SweepFactory.sol`.
//!
//! Fee terms come from one source only: the D1 `fee_policies` row for
//! `(chainId, operatorCollector, recipient)`, or the launch default when no
//! policy is stored. Caller-supplied fee fields are accepted for wire
//! compatibility but never used. Predict, fee-preview, invoice creation and
//! sweep calldata all resolve through `sweeproute-fee-terms`, the same
//! builder the Axum server uses, so both adapters return byte-for-byte
//! identical salt, deposit address, invoice terms and calldata for the same
//! order and stored policy. Invoice creation persists the resolved terms in
//! D1; calldata by `invoiceId` rebuilds from that snapshot, so a later
//! policy change never alters an existing invoice.

use serde::Deserialize;
use sweeproute_core::{
    cors::{CorsAllowlist, CorsDecision},
    find_chain, quote_split, SplitRequest, MAX_BATCH_SIZE, MAX_OPERATOR_FEE_BPS,
    MAX_PLATFORM_FEE_BPS, MAX_PLATFORM_FLAT_USD_MICROS, SUPPORTED_CHAINS, VERIFIED_INIT_CODE_HASH,
    find_chain, FeePolicyConfig, MAX_BATCH_SIZE, SUPPORTED_CHAINS, VERIFIED_INIT_CODE_HASH,
};
use sweeproute_evm::{format_eip55, parse_address, parse_bytes32, ZERO_ADDRESS};
use sweeproute_fee_terms::{
    build_terms, calldata_sweep_many_response, calldata_sweep_response, decide_invoice_creation,
    ensure_invoice_sweepable, fee_preview_response, invoice_response, parse_caller_addresses,
    predict_response, terms_from_snapshot, BuiltTerms, CallerTerms, InvoiceCreateDecision,
    PersistedInvoiceTerms,
};
use worker::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PredictReq {
    chain_id: u64,
    terms: CallerTerms,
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SweepManyReq {
    chain_id: u64,
    items: Vec<SweepItemInput>,
}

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

fn ok_json<T: serde::Serialize>(_env: &Env, v: &T) -> Result<Response> {
    Response::from_json(v)
}

fn err_json(_env: &Env, status: u16, msg: impl Into<String>) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({ "error": msg.into() }))?.with_status(status))
}

fn check_auth(req: &Request, env: &Env) -> std::result::Result<(), (u16, String)> {
    let expected = env
        .secret("API_AUTH_TOKEN")
        .ok()
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (503, "API_AUTH_TOKEN secret not configured".to_string()))?;
    let header = req
        .headers()
        .get("authorization")
        .ok()
        .flatten()
        .unwrap_or_default();
    let token = header.strip_prefix("Bearer ").unwrap_or("");
    if token.len() != expected.len()
        || token
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            != 0
    {
        return Err((401, "invalid bearer token".to_string()));
    }
    Ok(())
}

fn env_non_zero(env: &Env, key: &str) -> Option<String> {
    env.var(key).ok().map(|v| v.to_string()).filter(|s| {
        !s.trim().is_empty() && !s.trim().chars().all(|c| c == '0' || c == 'x' || c == 'X')
    })
}

fn resolve_factory(env: &Env, chain_id: u64) -> std::result::Result<[u8; 20], (u16, String)> {
    let chain =
        find_chain(chain_id).ok_or_else(|| (400, format!("unsupported chainId: {chain_id}")))?;
    let raw = env_non_zero(env, chain.factory_env_var)
        .ok_or_else(|| (503, format!("factory not pinned for chainId {chain_id}")))?;
    parse_address(&raw).map_err(|e| (500, e))
}

fn resolve_token(env: &Env, chain_id: u64) -> std::result::Result<([u8; 20], u8), (u16, String)> {
    let chain =
        find_chain(chain_id).ok_or_else(|| (400, format!("unsupported chainId: {chain_id}")))?;
    let token_str = if !chain.token_address.is_empty() {
        chain.token_address.to_string()
    } else {
        env_non_zero(env, "BSC_TESTNET_USDT")
            .ok_or_else(|| (503, format!("pinned token missing for chainId {chain_id}")))?
    };
    let token = parse_address(&token_str).map_err(|e| (500, e))?;
    Ok((token, chain.token_decimals))
}

#[derive(Deserialize)]
struct PolicyRow {
    chain_id: i64,
    operator_collector: String,
    recipient: String,
    flat_fee_usd_micros: i64,
    platform_fee_bps: i64,
    operator_fee_bps: i64,
    epoch: i64,
}

/// Load the stored D1 policy for `(chainId, operatorCollector, recipient)`.
/// Address matching is case-insensitive, exactly as on the Axum/PostgreSQL
/// adapter, so a row seeded in any case resolves identically on both.
async fn load_policy(
    env: &Env,
    chain_id: u64,
    operator_collector: &str,
    recipient: &str,
) -> std::result::Result<Option<FeePolicyConfig>, (u16, String)> {
    let db = env.d1("DB").map_err(|e| (500, e.to_string()))?;
    let stmt = db
        .prepare(
            "SELECT chain_id, operator_collector, recipient, flat_fee_usd_micros, \
                    platform_fee_bps, operator_fee_bps, epoch \
             FROM fee_policies \
             WHERE chain_id = ?1 AND lower(operator_collector) = lower(?2) \
               AND lower(recipient) = lower(?3)",
        )
        .bind(&[
            (chain_id as f64).into(),
            operator_collector.into(),
            recipient.into(),
        ])
        .map_err(|e| (500, e.to_string()))?;
    let row = stmt
        .first::<PolicyRow>(None)
        .await
        .map_err(|e| (500, e.to_string()))?;
    Ok(row.map(|r| FeePolicyConfig {
        chain_id: r.chain_id as u64,
        operator_collector: r.operator_collector,
        recipient: r.recipient,
        flat_fee_usd_micros: r.flat_fee_usd_micros as u32,
        platform_fee_bps: r.platform_fee_bps as u16,
        operator_fee_bps: r.operator_fee_bps as u16,
        epoch: r.epoch as u64,
    }))
}

#[derive(Deserialize)]
struct InvoiceRow {
    chain_id: i64,
    order_id: String,
    deposit_address: String,
    recipient: String,
    operator_collector: String,
    token_address: String,
    token_decimals: i64,
    expected_amount: String,
    received_amount: String,
    status: String,
    flat_fee_usd_micros: i64,
    platform_fee_bps: i64,
    operator_fee_bps: i64,
    policy_epoch: i64,
    policy_source: String,
    salt: String,
}

impl From<InvoiceRow> for PersistedInvoiceTerms {
    fn from(r: InvoiceRow) -> Self {
        PersistedInvoiceTerms {
            chain_id: r.chain_id as u64,
            order_id: r.order_id,
            recipient: r.recipient,
            operator_collector: r.operator_collector,
            token_address: r.token_address,
            token_decimals: r.token_decimals as u8,
            flat_fee_usd_micros: r.flat_fee_usd_micros as u32,
            platform_fee_bps: r.platform_fee_bps as u16,
            operator_fee_bps: r.operator_fee_bps as u16,
            policy_epoch: r.policy_epoch as u64,
            policy_source: r.policy_source,
            min_gross_amount: r.expected_amount,
            salt: r.salt,
            deposit_address: r.deposit_address,
            status: r.status,
            received_amount: r.received_amount,
        }
    }
}

const INVOICE_COLUMNS: &str =
    "chain_id, order_id, deposit_address, recipient, operator_collector, \
    token_address, token_decimals, expected_amount, received_amount, status, \
    flat_fee_usd_micros, platform_fee_bps, operator_fee_bps, policy_epoch, policy_source, salt";

async fn load_invoice_by_chain_order(
    env: &Env,
    chain_id: u64,
    order_id: &str,
) -> std::result::Result<Option<PersistedInvoiceTerms>, (u16, String)> {
    let db = env.d1("DB").map_err(|e| (500, e.to_string()))?;
    let stmt = db
        .prepare(&format!(
            "SELECT {INVOICE_COLUMNS} FROM invoices WHERE chain_id = ?1 AND order_id = ?2"
        ))
        .bind(&[(chain_id as f64).into(), order_id.into()])
        .map_err(|e| (500, e.to_string()))?;
    let row = stmt
        .first::<InvoiceRow>(None)
        .await
        .map_err(|e| (500, e.to_string()))?;
    Ok(row.map(PersistedInvoiceTerms::from))
}

async fn load_invoice_by_salt(
    env: &Env,
    salt: &str,
) -> std::result::Result<Option<PersistedInvoiceTerms>, (u16, String)> {
    let db = env.d1("DB").map_err(|e| (500, e.to_string()))?;
    let stmt = db
        .prepare(&format!(
            "SELECT {INVOICE_COLUMNS} FROM invoices WHERE lower(salt) = lower(?1)"
        ))
        .bind(&[salt.into()])
        .map_err(|e| (500, e.to_string()))?;
    let row = stmt
        .first::<InvoiceRow>(None)
        .await
        .map_err(|e| (500, e.to_string()))?;
    Ok(row.map(PersistedInvoiceTerms::from))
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
    let init_hash = parse_bytes32(VERIFIED_INIT_CODE_HASH).map_err(|e| (500, e))?;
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
            let init_hash = parse_bytes32(VERIFIED_INIT_CODE_HASH).map_err(|e| (500, e))?;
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
            let mut resp = handle_request(req, env, ctx).await?;
            apply_cors_headers(&mut resp, &decision)?;
            Ok(resp)
        }
    }
}

async fn handle_request(mut req: Request, env: Env, _ctx: Context) -> Result<Response> {
    if (req.method(), req.path().as_str()) == (Method::Get, "/health")
        || (req.method(), req.path().as_str()) == (Method::Get, "/")
    {
        return ok_json(
            &env,
            &serde_json::json!({
                "status": "ok",
                "service": "sweeproute-cloud-worker",
                "custody": "none",
                "signingKeysHeld": 0,
                "maxBatchSize": MAX_BATCH_SIZE,
                "chains": SUPPORTED_CHAINS.iter().map(|c| c.chain_id).collect::<Vec<_>>()
            }),
        );
    }

    if let Err((code, msg)) = check_auth(&req, &env) {
        return err_json(&env, code, msg);
    }

    match (req.method(), req.path().as_str()) {
        (Method::Get, "/chains") => ok_json(&env, &SUPPORTED_CHAINS),

        (Method::Post, "/predict") => {
            let body: PredictReq = match req.json().await {
                Ok(b) => b,
                Err(e) => return err_json(&env, 400, format!("invalid JSON: {e}")),
            };
            match build_from_caller(&env, body.chain_id, &body.terms).await {
                Ok((factory, built)) => {
                    ok_json(&env, &predict_response(body.chain_id, &factory, &built))
                }
                Err((code, msg)) => err_json(&env, code, msg),
            }
        }

        (Method::Post, "/fee-preview") => {
            let body: FeePreviewReq = match req.json().await {
                Ok(b) => b,
                Err(e) => return err_json(&env, 400, format!("invalid JSON: {e}")),
            };
            if find_chain(body.chain_id).is_none() {
                return err_json(&env, 400, format!("unsupported chainId: {}", body.chain_id));
            }
            let recipient = match body.recipient.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(s) => match parse_address(s) {
                    Ok(a) => a,
                    Err(e) => return err_json(&env, 400, e),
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
                    Err(e) => return err_json(&env, 400, e),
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
                Err(e) => err_json(&env, 400, e),
            }
        }

        (Method::Post, "/calldata/sweep") => {
            let body: SweepReq = match req.json().await {
                Ok(b) => b,
                Err(e) => return err_json(&env, 400, format!("invalid JSON: {e}")),
            };
            match build_sweep_item(&env, body.chain_id, &body.item).await {
                Ok((factory, built, min_net_amount)) => {
                    match calldata_sweep_response(body.chain_id, &factory, &built, min_net_amount) {
                        Ok(v) => ok_json(&env, &v),
                        Err(e) => err_json(&env, 400, e),
                    }
                }
                Err((code, msg)) => err_json(&env, code, msg),
            }
        }

        (Method::Post, "/calldata/sweep-many") => {
            let body: SweepManyReq = match req.json().await {
                Ok(b) => b,
                Err(e) => return err_json(&env, 400, format!("invalid JSON: {e}")),
            };
            if body.items.is_empty() {
                return err_json(&env, 400, "items cannot be empty");
            }
            if body.items.len() > MAX_BATCH_SIZE {
                return err_json(
                    &env,
                    400,
                    format!("batch size exceeds MAX_BATCH_SIZE={MAX_BATCH_SIZE}"),
                );
            }
            let factory = match resolve_factory(&env, body.chain_id) {
                Ok(f) => f,
                Err((code, msg)) => return err_json(&env, code, msg),
            };
            let mut parsed = Vec::with_capacity(body.items.len());
            for item in &body.items {
                match build_sweep_item(&env, body.chain_id, item).await {
                    Ok((_item_factory, built, min_net_amount)) => {
                        parsed.push((built, min_net_amount))
                    }
                    Err((code, msg)) => return err_json(&env, code, msg),
                }
            }
            match calldata_sweep_many_response(body.chain_id, &factory, &parsed) {
                Ok(v) => ok_json(&env, &v),
                Err(e) => err_json(&env, 400, e),
            }
        }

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
            let body: PredictReq = match req.json().await {
                Ok(b) => b,
                Err(e) => return err_json(&env, 400, format!("invalid JSON: {e}")),
            };
            let (_factory, built) = match build_from_caller(&env, body.chain_id, &body.terms).await
            {
                Ok(v) => v,
                Err((code, msg)) => return err_json(&env, code, msg),
            };
            if let Err(e) = ensure_invoice_sweepable(body.chain_id, &built) {
                return err_json(&env, 400, e);
            }
            // Idempotent per (chainId, orderId): an existing invoice is
            // returned with its persisted terms unchanged, even if the
            // policy has since changed.
            match load_invoice_by_chain_order(&env, body.chain_id, &built.snapshot.order_id).await {
                Ok(existing) => match decide_invoice_creation(existing.as_ref(), &built.snapshot) {
                    InvoiceCreateDecision::ReturnExisting => {
                        return ok_json(&env, &invoice_response(&existing.unwrap()));
                    }
                    InvoiceCreateDecision::Conflict(msg) => {
                        return err_json(&env, 409, msg);
                    }
                    InvoiceCreateDecision::Create => {}
                },
                Err((code, msg)) => return err_json(&env, code, msg),
            }
            let snap = &built.snapshot;
            let db = env.d1("DB")?;
            let stmt = db.prepare(
                "INSERT INTO invoices (id, chain_id, order_id, deposit_address, recipient, \
                        operator_collector, token_address, token_decimals, expected_amount, \
                        flat_fee_usd_micros, platform_fee_bps, operator_fee_bps, \
                        policy_epoch, policy_source, salt) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15) \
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
            ]) {
                Ok(s) => s,
                Err(e) => return err_json(&env, 500, e.to_string()),
            };
            if let Err(e) = bound.run().await {
                return err_json(&env, 500, e.to_string());
            }
            // Return the persisted row (covers a concurrent create winning
            // the insert race with the same order).
            match load_invoice_by_chain_order(&env, body.chain_id, &snap.order_id).await {
                Ok(Some(persisted)) => match decide_invoice_creation(Some(&persisted), snap) {
                    InvoiceCreateDecision::Conflict(msg) => err_json(&env, 409, msg),
                    _ => ok_json(&env, &invoice_response(&persisted)),
                },
                Ok(None) => err_json(&env, 500, "invoice insert did not persist"),
                Err((code, msg)) => err_json(&env, code, msg),
            }
        }

        _ => err_json(&env, 404, format!("route not found: {}", req.path())),
    }
}

fn rpc_url_for_chain(env: &Env, chain_id: u64) -> Option<String> {
    let key = match chain_id {
        8453 => "BASE_RPC_URL",
        84532 => "BASE_SEPOLIA_RPC_URL",
        56 => "BSC_RPC_URL",
        97 => "BSC_TESTNET_RPC_URL",
        _ => return None,
    };
    env.var(key)
        .ok()
        .map(|v| v.to_string())
        .filter(|s| !s.trim().is_empty())
}

async fn worker_rpc_call(
    rpc_url: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value> {
    let headers = Headers::new();
    headers.set("Content-Type", "application/json")?;
    let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })
        .to_string();
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body.into()));
    let req = Request::new_with_init(rpc_url, &init)?;
    let mut resp = Fetch::Request(req).send().await?;
    let val: serde_json::Value = resp.json().await?;
    if let Some(err) = val.get("error") {
        return Err(Error::RustError(format!("RPC error ({method}): {err}")));
    }
    val.get("result")
        .cloned()
        .ok_or_else(|| Error::RustError(format!("RPC missing result ({method})")))
}

async fn post_hmac_webhook(
    url: &str,
    delivery: &sweeproute_core::payment_plane::WebhookEvent,
) -> Result<()> {
    // Reject obvious internal/metadata destinations inside Worker as well.
    let lower = url.to_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://"))
        || lower.contains("localhost")
        || lower.contains("127.0.0.1")
        || lower.contains("169.254.169.254")
    {
        return Err(Error::RustError("refusing unsafe webhook URL".to_string()));
    }
    let headers = Headers::new();
    headers.set("Content-Type", "application/json")?;
    headers.set("X-SweepRoute-Signature", &delivery.signature_header)?;
    headers.set("X-SweepRoute-Event", &delivery.event_type)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(delivery.payload_json.clone().into()));
    let req = Request::new_with_init(url, &init)?;
    let _ = Fetch::Request(req).send().await?;
    Ok(())
}

#[derive(serde::Deserialize)]
struct ScheduledInvoiceRow {
    id: String,
    chain_id: i64,
    deposit_address: String,
    token_address: String,
    expected_amount: String,
    confirmations_required: i64,
    status: String,
    webhook_url: Option<String>,
    webhook_secret: Option<String>,
}

#[derive(serde::Deserialize)]
struct ActiveEventRow {
    amount: String,
    block_number: i64,
}

#[event(scheduled)]
pub async fn scheduled(event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    let Ok(db) = env.d1("DB") else {
        return;
    };
    let Ok(res) = db
        .prepare(
            "SELECT id, chain_id, deposit_address, token_address, expected_amount, \
                    confirmations_required, status, webhook_url, webhook_secret \
             FROM invoices WHERE status IN ('pending', 'confirming') LIMIT 100",
        )
        .all()
        .await
    else {
        return;
    };
    let Ok(rows) = res.results::<ScheduledInvoiceRow>() else {
        return;
    };
    if rows.is_empty() {
        return;
    }

    let mut by_chain: std::collections::BTreeMap<u64, Vec<ScheduledInvoiceRow>> =
        std::collections::BTreeMap::new();
    for r in rows {
        by_chain.entry(r.chain_id as u64).or_default().push(r);
    }
    let now_ts = (event.schedule() / 1000.0) as u64;

    for (chain_id, invoices) in by_chain {
        let Some(rpc_url) = rpc_url_for_chain(&env, chain_id) else {
            continue;
        };
        let Ok(cid_val) = worker_rpc_call(&rpc_url, "eth_chainId", serde_json::json!([])).await
        else {
            continue;
        };
        let Ok(got_chain) =
            sweeproute_core::payment_plane::parse_hex_u64(cid_val.as_str().unwrap_or("0x0"))
        else {
            continue;
        };
        if got_chain != chain_id {
            continue;
        }
        let Ok(blk_val) = worker_rpc_call(&rpc_url, "eth_blockNumber", serde_json::json!([])).await
        else {
            continue;
        };
        let Ok(latest_block) =
            sweeproute_core::payment_plane::parse_hex_u64(blk_val.as_str().unwrap_or("0x0"))
        else {
            continue;
        };
        let from_block = latest_block.saturating_sub(200);
        let addr_topics: Vec<String> = invoices
            .iter()
            .map(|i| sweeproute_core::payment_plane::address_to_topic(&i.deposit_address))
            .collect();
        let filter = serde_json::json!([{
            "fromBlock": format!("0x{from_block:x}"),
            "toBlock": format!("0x{latest_block:x}"),
            "topics": [sweeproute_core::payment_plane::ERC20_TRANSFER_TOPIC, serde_json::Value::Null, addr_topics]
        }]);
        let Ok(logs_val) = worker_rpc_call(&rpc_url, "eth_getLogs", filter).await else {
            continue;
        };
        if let Some(arr) = logs_val.as_array() {
            for raw in arr {
                let Some(topics) = raw.get("topics").and_then(|v| v.as_array()) else {
                    continue;
                };
                if topics.len() < 3 {
                    continue;
                }
                let (
                    Some(t0),
                    Some(t2),
                    Some(data),
                    Some(tx_hash),
                    Some(log_idx),
                    Some(blk_hex),
                    Some(tok_addr),
                ) = (
                    topics[0].as_str(),
                    topics[2].as_str(),
                    raw.get("data").and_then(|v| v.as_str()),
                    raw.get("transactionHash").and_then(|v| v.as_str()),
                    raw.get("logIndex").and_then(|v| v.as_str()),
                    raw.get("blockNumber").and_then(|v| v.as_str()),
                    raw.get("address").and_then(|v| v.as_str()),
                )
                else {
                    continue;
                };
                let removed = raw
                    .get("removed")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let Some(parsed) = sweeproute_core::payment_plane::parse_erc20_transfer_fields(
                    chain_id, t0, t2, data, tx_hash, log_idx, blk_hex, removed,
                ) else {
                    continue;
                };
                let Some(inv) = invoices.iter().find(|i| {
                    i.deposit_address.eq_ignore_ascii_case(&parsed.to_address)
                        && i.token_address.eq_ignore_ascii_case(tok_addr)
                }) else {
                    continue;
                };
                let ev_id = format!(
                    "{}-{}-{}",
                    parsed.chain_id, parsed.tx_hash, parsed.log_index
                );
                if let Ok(stmt) = db
                    .prepare(
                        "INSERT INTO deposit_events (id, invoice_id, chain_id, tx_hash, log_index, block_number, amount, removed) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                         ON CONFLICT (chain_id, tx_hash, log_index) DO UPDATE SET \
                           block_number = excluded.block_number, removed = excluded.removed",
                    )
                    .bind(&[
                        ev_id.into(),
                        inv.id.clone().into(),
                        (parsed.chain_id as f64).into(),
                        parsed.tx_hash.into(),
                        (parsed.log_index as f64).into(),
                        (parsed.block_number as f64).into(),
                        parsed.amount.to_string().into(),
                        (if parsed.removed { 1 } else { 0 }).into(),
                    ])
                {
                    let _ = stmt.run().await;
                }
            }
        }

        // Reconcile totals & block-height confirmations from active D1 events and dispatch HMAC webhook.
        for inv in &invoices {
            let Ok(ev_stmt) = db
                .prepare("SELECT amount, block_number FROM deposit_events WHERE invoice_id = ?1 AND removed = 0")
                .bind(&[inv.id.clone().into()])
            else { continue; };
            let Ok(ev_res) = ev_stmt.all().await else {
                continue;
            };
            let Ok(evs) = ev_res.results::<ActiveEventRow>() else {
                continue;
            };
            let mut total: u128 = 0;
            let mut max_blk: u64 = 0;
            for ev in &evs {
                total = total.saturating_add(ev.amount.parse::<u128>().unwrap_or(0));
                let b = ev.block_number.max(0) as u64;
                if b > max_blk {
                    max_blk = b;
                }
            }
            let confs =
                sweeproute_core::payment_plane::compute_confirmations(latest_block, max_blk);
            let expected: u128 = inv.expected_amount.parse().unwrap_or(0);
            let next = sweeproute_core::payment_plane::next_invoice_status(
                total,
                expected,
                confs,
                inv.confirmations_required.max(1) as u64,
            );
            let next_str = match next {
                sweeproute_core::payment_plane::InvoiceStatus::Pending => "pending",
                sweeproute_core::payment_plane::InvoiceStatus::Confirming => "confirming",
                sweeproute_core::payment_plane::InvoiceStatus::Confirmed => "confirmed",
                sweeproute_core::payment_plane::InvoiceStatus::Swept => "swept",
            };
            if let Ok(up) = db
                .prepare("UPDATE invoices SET received_amount = ?1, confirmations = ?2, status = ?3 WHERE id = ?4")
                .bind(&[
                    total.to_string().into(),
                    (confs as f64).into(),
                    next_str.into(),
                    inv.id.clone().into(),
                ])
            {
                let _ = up.run().await;
            }
            if next_str == "confirmed" && inv.status != "confirmed" {
                if let (Some(wurl), Some(wsec)) =
                    (inv.webhook_url.as_deref(), inv.webhook_secret.as_deref())
                {
                    if !wurl.trim().is_empty() && !wsec.trim().is_empty() {
                        let delivery = sweeproute_core::payment_plane::build_webhook_delivery(
                            "payment.confirmed",
                            &inv.id,
                            chain_id,
                            total,
                            confs,
                            wsec,
                            now_ts,
                        );
                        let _ = post_hmac_webhook(wurl, &delivery).await;
                    }
                }
            }
        }
    }
}
