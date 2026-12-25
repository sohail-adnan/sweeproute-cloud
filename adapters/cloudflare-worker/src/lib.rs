//! Thin Cloudflare Workers adapter — ZERO private keys, pinned factories, bearer auth,
//! strict CORS, and MAX_BATCH_SIZE=50 matching `SweepFactory.sol`.

use serde::Deserialize;
use sweeproute_core::{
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
fn default_flat() -> u32 { MAX_PLATFORM_FLAT_USD_MICROS }
fn default_plat() -> u16 { MAX_PLATFORM_FEE_BPS }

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

fn with_cors(env: &Env, mut resp: Response) -> Result<Response> {
    if let Ok(origin) = env.var("ALLOWED_ORIGIN") {
        let o = origin.to_string();
        if !o.trim().is_empty() {
            let h = resp.headers_mut();
            h.set("Access-Control-Allow-Origin", o.trim())?;
            h.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")?;
            h.set("Access-Control-Allow-Headers", "Content-Type, Authorization")?;
        }
    }
    Ok(resp)
}

fn ok_json<T: serde::Serialize>(env: &Env, v: &T) -> Result<Response> {
    with_cors(env, Response::from_json(v)?)
}

fn err_json(env: &Env, status: u16, msg: impl Into<String>) -> Result<Response> {
    with_cors(env, Response::from_json(&serde_json::json!({ "error": msg.into() }))?.with_status(status))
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
        || token.bytes().zip(expected.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) != 0
    {
        return Err((401, "invalid bearer token".to_string()));
    }
    Ok(())
}

fn env_non_zero(env: &Env, key: &str) -> Option<String> {
    env.var(key)
        .ok()
        .map(|v| v.to_string())
        .filter(|s| !s.trim().is_empty() && !s.trim().chars().all(|c| c == '0' || c == 'x' || c == 'X'))
}

fn resolve_factory(env: &Env, chain_id: u64) -> std::result::Result<[u8; 20], String> {
    let chain = find_chain(chain_id).ok_or_else(|| format!("unsupported chainId: {chain_id}"))?;
    let raw = env_non_zero(env, chain.factory_env_var)
        .ok_or_else(|| format!("factory not pinned for chainId {chain_id}"))?;
    parse_address(&raw)
}

fn parse_terms(env: &Env, chain_id: u64, t: &TermsInput) -> std::result::Result<DepositTermsRaw, String> {
    let chain = find_chain(chain_id).ok_or_else(|| format!("unsupported chainId: {chain_id}"))?;
    let token_str = if !chain.token_address.is_empty() {
        chain.token_address.to_string()
    } else {
        env_non_zero(env, "BSC_TESTNET_USDT").ok_or_else(|| "BSC_TESTNET_USDT not configured".to_string())?
    };
    let token = parse_address(&token_str)?;
    let recipient = parse_address(&t.recipient)?;
    if recipient == ZERO_ADDRESS {
        return Err("recipient cannot be zero".to_string());
    }
    let operator_collector = match t.operator_collector.as_deref().filter(|s| !s.trim().is_empty()) {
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
    let min_gross_amount: u128 = match t.min_gross_amount.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(s) => s.trim().parse().map_err(|_| format!("invalid minGrossAmount: {s}"))?,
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
pub async fn main(mut req: Request, env: Env, _ctx: Context) -> Result<Response> {
    if req.method() == Method::Options {
        return with_cors(&env, Response::empty()?.with_status(204));
    }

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
            let min_net_amount: u128 = match body.item.min_net_amount.as_deref().filter(|s| !s.trim().is_empty()) {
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
            if let Err(e) = sweeproute_core::payment_plane::validate_calldata_guard(&quote, terms.min_gross_amount, min_net_amount) {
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
                return err_json(&env, 400, format!("batch size exceeds MAX_BATCH_SIZE={MAX_BATCH_SIZE}"));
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
                let min_net_amount: u128 = match i.min_net_amount.as_deref().filter(|s| !s.trim().is_empty()) {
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
                if let Err(e) = sweeproute_core::payment_plane::validate_calldata_guard(&quote, terms.min_gross_amount, min_net_amount) {
                    return err_json(&env, 400, e.to_string());
                }
                parsed.push(SweepItemRaw { terms, min_net_amount });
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
            ok_json(&env, &serde_json::json!({ "invoices": res.results::<serde_json::Value>()? }))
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
            if let Err(e) = sweeproute_core::payment_plane::validate_calldata_guard(&quote, terms.min_gross_amount, 1) {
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
            ])?.run().await?;
            ok_json(&env, &serde_json::json!({ "id": id, "depositAddress": deposit, "status": "pending", "custody": "none" }))
        }

        _ => err_json(&env, 404, format!("route not found: {}", req.path())),
    }
}

#[event(scheduled)]
pub async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    if let Ok(db) = env.d1("DB") {
        let _ = db
            .prepare("SELECT id, chain_id, deposit_address, expected_amount, status FROM invoices WHERE status IN ('pending', 'confirming') LIMIT 100")
            .all()
            .await;
    }
}
