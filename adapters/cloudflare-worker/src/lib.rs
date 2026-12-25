//! Thin Cloudflare Workers adapter — ZERO private keys, pinned factories, bearer auth,
//! strict CORS, and MAX_BATCH_SIZE=50 matching `SweepFactory.sol`.

use serde::Deserialize;
use sweeproute_core::{
    cors::{CorsAllowlist, CorsDecision},
    find_chain, quote_split, SplitRequest, MAX_BATCH_SIZE, MAX_OPERATOR_FEE_BPS,
    MAX_PLATFORM_FEE_BPS, MAX_PLATFORM_FLAT_USD_MICROS, SUPPORTED_CHAINS, VERIFIED_INIT_CODE_HASH,
};
use sweeproute_evm::{
    compute_create2_address, derive_salt, encode_sweep, encode_sweep_many, format_bytes32,
    format_eip55, normalize_order_id, parse_address, parse_bytes32, DepositTermsRaw, SweepItemRaw,
    ZERO_ADDRESS,
};
use worker::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TermsInput {
    recipient: String,
    #[serde(default)]
    operator_collector: Option<String>,
    order_id: String,
    #[serde(default = "default_flat")]
    flat_fee_usd_micros: u32,
    #[serde(default = "default_plat")]
    platform_fee_bps: u16,
    #[serde(default)]
    operator_fee_bps: u16,
    #[serde(default)]
    min_gross_amount: Option<String>,
}
fn default_flat() -> u32 {
    MAX_PLATFORM_FLAT_USD_MICROS
}
fn default_plat() -> u16 {
    MAX_PLATFORM_FEE_BPS
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PredictReq {
    chain_id: u64,
    terms: TermsInput,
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

fn resolve_factory(env: &Env, chain_id: u64) -> std::result::Result<[u8; 20], String> {
    let chain = find_chain(chain_id).ok_or_else(|| format!("unsupported chainId: {chain_id}"))?;
    let raw = env_non_zero(env, chain.factory_env_var)
        .ok_or_else(|| format!("factory not pinned for chainId {chain_id}"))?;
    parse_address(&raw)
}

fn parse_terms(
    env: &Env,
    chain_id: u64,
    t: &TermsInput,
) -> std::result::Result<DepositTermsRaw, String> {
    let chain = find_chain(chain_id).ok_or_else(|| format!("unsupported chainId: {chain_id}"))?;
    let token_str = if !chain.token_address.is_empty() {
        chain.token_address.to_string()
    } else {
        env_non_zero(env, "BSC_TESTNET_USDT")
            .ok_or_else(|| "BSC_TESTNET_USDT not configured".to_string())?
    };
    let token = parse_address(&token_str)?;
    let recipient = parse_address(&t.recipient)?;
    if recipient == ZERO_ADDRESS {
        return Err("recipient cannot be zero".to_string());
    }
    let operator_collector = match t
        .operator_collector
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        Some(s) => parse_address(s)?,
        None => ZERO_ADDRESS,
    };
    if operator_collector == ZERO_ADDRESS && t.operator_fee_bps != 0 {
        return Err("operatorFeeBps requires non-zero operatorCollector".to_string());
    }
    if t.flat_fee_usd_micros > MAX_PLATFORM_FLAT_USD_MICROS {
        return Err("flatFeeUsdMicros exceeds $1.00 cap".to_string());
    }
    if t.platform_fee_bps > MAX_PLATFORM_FEE_BPS {
        return Err("platformFeeBps exceeds 100 bps cap".to_string());
    }
    if t.operator_fee_bps > MAX_OPERATOR_FEE_BPS {
        return Err("operatorFeeBps exceeds 1500 bps cap".to_string());
    }
    let min_gross_amount: u128 = match t
        .min_gross_amount
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        Some(s) => s
            .trim()
            .parse()
            .map_err(|_| format!("invalid minGrossAmount: {s}"))?,
        None => 0,
    };
    let order_id = normalize_order_id(&t.order_id)?;
    Ok(DepositTermsRaw {
        recipient,
        operator_collector,
        order_id,
        token,
        expected_decimals: chain.token_decimals,
        flat_fee_usd_micros: t.flat_fee_usd_micros,
        platform_fee_bps: t.platform_fee_bps,
        operator_fee_bps: t.operator_fee_bps,
        min_gross_amount,
    })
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
            let factory = match resolve_factory(&env, body.chain_id) {
                Ok(f) => f,
                Err(e) => return err_json(&env, 400, e),
            };
            let init_hash = match parse_bytes32(VERIFIED_INIT_CODE_HASH) {
                Ok(h) => h,
                Err(e) => return err_json(&env, 500, e),
            };
            let terms = match parse_terms(&env, body.chain_id, &body.terms) {
                Ok(t) => t,
                Err(e) => return err_json(&env, 400, e),
            };
            let salt = derive_salt(body.chain_id, &factory, &terms);
            let deposit = compute_create2_address(&factory, &salt, &init_hash);
            ok_json(
                &env,
                &serde_json::json!({
                    "chainId": body.chain_id,
                    "factory": format_eip55(&factory),
                    "token": format_eip55(&terms.token),
                    "expectedDecimals": terms.expected_decimals,
                    "salt": format_bytes32(&salt),
                    "depositAddress": format_eip55(&deposit),
                    "custody": "none"
                }),
            )
        }

        (Method::Post, "/fee-preview") => {
            let body: SplitRequest = match req.json().await {
                Ok(b) => b,
                Err(e) => return err_json(&env, 400, format!("invalid JSON: {e}")),
            };
            match quote_split(&body) {
                Ok(q) => ok_json(&env, &q),
                Err(e) => err_json(&env, 400, e.to_string()),
            }
        }

        (Method::Post, "/calldata/sweep") => {
            let body: SweepReq = match req.json().await {
                Ok(b) => b,
                Err(e) => return err_json(&env, 400, format!("invalid JSON: {e}")),
            };
            let factory = match resolve_factory(&env, body.chain_id) {
                Ok(f) => f,
                Err(e) => return err_json(&env, 400, e),
            };
            let terms = match parse_terms(&env, body.chain_id, &body.item.terms) {
                Ok(t) => t,
                Err(e) => return err_json(&env, 400, e),
            };
            let min_net_amount: u128 = match body
                .item
                .min_net_amount
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                Some(s) => match s.trim().parse() {
                    Ok(v) => v,
                    Err(_) => return err_json(&env, 400, "invalid minNetAmount"),
                },
                None => 0,
            };
            let quote = match quote_split(&SplitRequest {
                chain_id: body.chain_id,
                amount: terms.min_gross_amount.to_string(),
                has_operator: terms.operator_collector != ZERO_ADDRESS,
                flat_fee_usd_micros: terms.flat_fee_usd_micros,
                platform_fee_bps: terms.platform_fee_bps,
                operator_fee_bps: terms.operator_fee_bps,
            }) {
                Ok(q) => q,
                Err(e) => return err_json(&env, 400, e.to_string()),
            };
            if let Err(e) = sweeproute_core::payment_plane::validate_calldata_guard(
                &quote,
                terms.min_gross_amount,
                min_net_amount,
            ) {
                return err_json(&env, 400, e.to_string());
            }
            ok_json(
                &env,
                &serde_json::json!({
                    "chainId": body.chain_id,
                    "to": format_eip55(&factory),
                    "value": "0",
                    "method": "sweep",
                    "data": encode_sweep(&SweepItemRaw { terms, min_net_amount }),
                    "custody": "none"
                }),
            )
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
                Err(e) => return err_json(&env, 400, e),
            };
            let mut parsed = Vec::with_capacity(body.items.len());
            for i in &body.items {
                let terms = match parse_terms(&env, body.chain_id, &i.terms) {
                    Ok(t) => t,
                    Err(e) => return err_json(&env, 400, e),
                };
                let min_net_amount: u128 =
                    match i.min_net_amount.as_deref().filter(|s| !s.trim().is_empty()) {
                        Some(s) => match s.trim().parse() {
                            Ok(v) => v,
                            Err(_) => return err_json(&env, 400, "invalid minNetAmount"),
                        },
                        None => 0,
                    };
                let quote = match quote_split(&SplitRequest {
                    chain_id: body.chain_id,
                    amount: terms.min_gross_amount.to_string(),
                    has_operator: terms.operator_collector != ZERO_ADDRESS,
                    flat_fee_usd_micros: terms.flat_fee_usd_micros,
                    platform_fee_bps: terms.platform_fee_bps,
                    operator_fee_bps: terms.operator_fee_bps,
                }) {
                    Ok(q) => q,
                    Err(e) => return err_json(&env, 400, e.to_string()),
                };
                if let Err(e) = sweeproute_core::payment_plane::validate_calldata_guard(
                    &quote,
                    terms.min_gross_amount,
                    min_net_amount,
                ) {
                    return err_json(&env, 400, e.to_string());
                }
                parsed.push(SweepItemRaw {
                    terms,
                    min_net_amount,
                });
            }
            ok_json(
                &env,
                &serde_json::json!({
                    "chainId": body.chain_id,
                    "to": format_eip55(&factory),
                    "value": "0",
                    "method": "sweepMany",
                    "itemCount": parsed.len(),
                    "data": encode_sweep_many(&parsed),
                    "custody": "none"
                }),
            )
        }

        (Method::Get, "/v1/invoices") => {
            let db = env.d1("DB")?;
            let stmt = db.prepare("SELECT id, chain_id, order_id, deposit_address, status, expected_amount, received_amount FROM invoices ORDER BY created_at DESC LIMIT 100");
            let res = stmt.all().await?;
            ok_json(
                &env,
                &serde_json::json!({ "invoices": res.results::<serde_json::Value>()? }),
            )
        }

        (Method::Post, "/v1/invoices") => {
            let body: PredictReq = match req.json().await {
                Ok(b) => b,
                Err(e) => return err_json(&env, 400, format!("invalid JSON: {e}")),
            };
            let factory = match resolve_factory(&env, body.chain_id) {
                Ok(f) => f,
                Err(e) => return err_json(&env, 400, e),
            };
            let init_hash = match parse_bytes32(VERIFIED_INIT_CODE_HASH) {
                Ok(h) => h,
                Err(e) => return err_json(&env, 500, e),
            };
            let terms = match parse_terms(&env, body.chain_id, &body.terms) {
                Ok(t) => t,
                Err(e) => return err_json(&env, 400, e),
            };
            let quote = match quote_split(&SplitRequest {
                chain_id: body.chain_id,
                amount: terms.min_gross_amount.to_string(),
                has_operator: terms.operator_collector != ZERO_ADDRESS,
                flat_fee_usd_micros: terms.flat_fee_usd_micros,
                platform_fee_bps: terms.platform_fee_bps,
                operator_fee_bps: terms.operator_fee_bps,
            }) {
                Ok(q) => q,
                Err(e) => return err_json(&env, 400, e.to_string()),
            };
            if let Err(e) = sweeproute_core::payment_plane::validate_calldata_guard(
                &quote,
                terms.min_gross_amount,
                1,
            ) {
                return err_json(&env, 400, e.to_string());
            }
            let salt = derive_salt(body.chain_id, &factory, &terms);
            let deposit = format_eip55(&compute_create2_address(&factory, &salt, &init_hash));
            let id = format_bytes32(&salt);
            let db = env.d1("DB")?;
            let stmt = db.prepare(
                "INSERT INTO invoices (id, chain_id, order_id, deposit_address, recipient, operator_collector, token_address, token_decimals, expected_amount) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"
            );
            stmt.bind(&[
                id.clone().into(),
                (body.chain_id as f64).into(),
                body.terms.order_id.clone().into(),
                deposit.clone().into(),
                format_eip55(&terms.recipient).into(),
                format_eip55(&terms.operator_collector).into(),
                format_eip55(&terms.token).into(),
                (terms.expected_decimals as f64).into(),
                terms.min_gross_amount.to_string().into(),
            ])?
            .run()
            .await?;
            ok_json(
                &env,
                &serde_json::json!({ "id": id, "depositAddress": deposit, "status": "pending", "custody": "none" }),
            )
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
