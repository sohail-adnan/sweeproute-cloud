//! Thin Cloudflare Workers adapter delegating all domain logic to `sweeproute-core` & `sweeproute-evm`.

use serde::{Deserialize, Serialize};
use sweeproute_core::{
    find_chain, quote_split, FeePolicyConfig, SplitRequest, MAX_OPERATOR_FEE_BPS,
    MAX_PLATFORM_FEE_BPS, MAX_PLATFORM_FLAT_USD_MICROS, SUPPORTED_CHAINS,
};
use sweeproute_evm::{
    compute_create2_address, derive_salt, encode_sweep, encode_sweep_many, format_bytes32,
    format_eip55, hash_fee_policy_digest, normalize_order_id, parse_address, parse_bytes32,
    parse_hex_bytes, FeePolicyRaw, SweepItemRaw, ZERO_ADDRESS,
};
use worker::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PredictReq {
    chain_id: u64,
    factory: Option<String>,
    init_code_hash: Option<String>,
    recipient: String,
    #[serde(default)]
    operator_collector: Option<String>,
    order_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyDigestReq {
    chain_id: u64,
    factory: Option<String>,
    policy: FeePolicyConfig,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyInput {
    #[serde(default)]
    recipient: Option<String>,
    #[serde(default)]
    flat_fee_usd_micros: u32,
    #[serde(default)]
    platform_fee_bps: u16,
    #[serde(default)]
    operator_fee_bps: u16,
    #[serde(default)]
    epoch: u64,
    #[serde(default)]
    valid_until: u64,
    #[serde(default)]
    signature: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SweepItemInput {
    recipient: String,
    #[serde(default)]
    operator_collector: Option<String>,
    order_id: String,
    token: String,
    #[serde(default)]
    min_net_amount: Option<String>,
    #[serde(default)]
    policy: Option<PolicyInput>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SweepReq {
    chain_id: u64,
    factory: Option<String>,
    item: SweepItemInput,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SweepManyReq {
    chain_id: u64,
    factory: Option<String>,
    items: Vec<SweepItemInput>,
}

fn with_cors(mut resp: Response) -> Result<Response> {
    let h = resp.headers_mut();
    h.set("Access-Control-Allow-Origin", "*")?;
    h.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")?;
    h.set("Access-Control-Allow-Headers", "Content-Type, Authorization")?;
    Ok(resp)
}

fn ok_json<T: Serialize>(v: &T) -> Result<Response> {
    with_cors(Response::from_json(v)?)
}

fn err_json(status: u16, msg: impl Into<String>) -> Result<Response> {
    with_cors(Response::from_json(&serde_json::json!({ "error": msg.into() }))?.with_status(status))
}

fn env_non_zero(env: &Env, key: &str) -> Option<String> {
    env.var(key)
        .ok()
        .map(|v| v.to_string())
        .filter(|s| !s.trim().is_empty() && !s.trim().chars().all(|c| c == '0' || c == 'x' || c == 'X'))
}

fn parse_item(i: &SweepItemInput) -> std::result::Result<SweepItemRaw, String> {
    let recipient = parse_address(&i.recipient)?;
    let operator_collector = match &i.operator_collector {
        Some(s) if !s.trim().is_empty() => parse_address(s)?,
        _ => ZERO_ADDRESS,
    };
    let order_id = normalize_order_id(&i.order_id)?;
    let token = parse_address(&i.token)?;
    let min_net_amount: u128 = match &i.min_net_amount {
        Some(s) if !s.trim().is_empty() => s.trim().parse().map_err(|_| format!("invalid minNetAmount: {s}"))?,
        _ => 0,
    };
    let policy = match &i.policy {
        Some(p) => FeePolicyRaw {
            recipient: match &p.recipient {
                Some(s) if !s.trim().is_empty() => parse_address(s)?,
                _ => ZERO_ADDRESS,
            },
            flat_fee_usd_micros: p.flat_fee_usd_micros,
            platform_fee_bps: p.platform_fee_bps,
            operator_fee_bps: p.operator_fee_bps,
            epoch: p.epoch,
            valid_until: p.valid_until,
            signature: match &p.signature {
                Some(s) => parse_hex_bytes(s)?,
                None => Vec::new(),
            },
        },
        None => FeePolicyRaw::default(),
    };
    Ok(SweepItemRaw {
        recipient,
        operator_collector,
        order_id,
        token,
        min_net_amount,
        policy,
    })
}

fn resolve_factory(env: &Env, chain_id: u64, override_addr: Option<&str>) -> std::result::Result<[u8; 20], String> {
    let chain = find_chain(chain_id).ok_or_else(|| format!("unsupported chainId: {chain_id}"))?;
    let raw = override_addr
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .or_else(|| env_non_zero(env, chain.factory_env_var))
        .ok_or_else(|| format!("missing factory address (set {} or pass `factory`)", chain.factory_env_var))?;
    parse_address(&raw)
}

#[event(fetch)]
pub async fn main(mut req: Request, env: Env, _ctx: Context) -> Result<Response> {
    if req.method() == Method::Options {
        return with_cors(Response::empty()?.with_status(204));
    }

    match (req.method(), req.path().as_str()) {
        (Method::Get, "/") | (Method::Get, "/health") => ok_json(&serde_json::json!({
            "status": "ok",
            "service": "sweeproute-cloud-worker",
            "custody": "none",
            "caps": {
                "maxPlatformFlatUsdMicros": MAX_PLATFORM_FLAT_USD_MICROS,
                "maxPlatformFeeBps": MAX_PLATFORM_FEE_BPS,
                "maxOperatorFeeBps": MAX_OPERATOR_FEE_BPS
            },
            "chains": SUPPORTED_CHAINS.iter().map(|c| c.chain_id).collect::<Vec<_>>()
        })),

        (Method::Get, "/chains") => ok_json(&SUPPORTED_CHAINS),

        (Method::Post, "/predict") => {
            let body: PredictReq = match req.json().await {
                Ok(b) => b,
                Err(e) => return err_json(400, format!("invalid JSON: {e}")),
            };
            let factory = match resolve_factory(&env, body.chain_id, body.factory.as_deref()) {
                Ok(f) => f,
                Err(e) => return err_json(400, e),
            };
            let init_hash_str = match body.init_code_hash.as_deref().filter(|s| !s.trim().is_empty()).map(str::to_string).or_else(|| env_non_zero(&env, "INIT_CODE_HASH")) {
                Some(h) => h,
                None => return err_json(400, "missing initCodeHash"),
            };
            let init_hash = match parse_bytes32(&init_hash_str) {
                Ok(h) => h,
                Err(e) => return err_json(400, e),
            };
            let recipient = match parse_address(&body.recipient) {
                Ok(a) if a != ZERO_ADDRESS => a,
                _ => return err_json(400, "invalid or zero recipient"),
            };
            let operator = match body.operator_collector.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(s) => match parse_address(s) {
                    Ok(a) => a,
                    Err(e) => return err_json(400, e),
                },
                None => ZERO_ADDRESS,
            };
            let order_id = match normalize_order_id(&body.order_id) {
                Ok(o) => o,
                Err(e) => return err_json(400, e),
            };
            let salt = derive_salt(&recipient, &operator, &order_id);
            let deposit = compute_create2_address(&factory, &salt, &init_hash);
            ok_json(&serde_json::json!({
                "chainId": body.chain_id,
                "factory": format_eip55(&factory),
                "recipient": format_eip55(&recipient),
                "operatorCollector": format_eip55(&operator),
                "orderIdBytes32": format_bytes32(&order_id),
                "salt": format_bytes32(&salt),
                "depositAddress": format_eip55(&deposit),
                "custody": "none"
            }))
        }

        (Method::Post, "/fee-preview") => {
            let body: SplitRequest = match req.json().await {
                Ok(b) => b,
                Err(e) => return err_json(400, format!("invalid JSON: {e}")),
            };
            match quote_split(&body) {
                Ok(q) => ok_json(&q),
                Err(e) => err_json(400, e.to_string()),
            }
        }

        (Method::Post, "/admin/policies/digest") => {
            let body: PolicyDigestReq = match req.json().await {
                Ok(b) => b,
                Err(e) => return err_json(400, format!("invalid JSON: {e}")),
            };
            if let Err(e) = body.policy.validate() {
                return err_json(400, e.to_string());
            }
            let factory = match resolve_factory(&env, body.chain_id, body.factory.as_deref()) {
                Ok(f) => f,
                Err(e) => return err_json(400, e),
            };
            let op = match parse_address(&body.policy.operator_collector) {
                Ok(a) => a,
                Err(e) => return err_json(400, e),
            };
            let rec = match parse_address(&body.policy.recipient) {
                Ok(a) => a,
                Err(e) => return err_json(400, e),
            };
            let raw = FeePolicyRaw {
                recipient: rec,
                flat_fee_usd_micros: body.policy.flat_fee_usd_micros,
                platform_fee_bps: body.policy.platform_fee_bps,
                operator_fee_bps: body.policy.operator_fee_bps,
                epoch: body.policy.epoch,
                valid_until: body.policy.valid_until,
                signature: Vec::new(),
            };
            let digest = hash_fee_policy_digest(body.chain_id, &factory, &op, &raw);
            ok_json(&serde_json::json!({
                "chainId": body.chain_id,
                "factory": format_eip55(&factory),
                "digest": format_bytes32(&digest),
                "policy": body.policy
            }))
        }

        (Method::Post, "/admin/policies/sign") => {
            let expected = match env.secret("ADMIN_API_TOKEN").ok().map(|s| s.to_string()) {
                Some(t) if !t.is_empty() => t,
                _ => return err_json(503, "ADMIN_API_TOKEN secret not configured"),
            };
            let provided = req
                .headers()
                .get("authorization")
                .ok()
                .flatten()
                .unwrap_or_default();
            let token = provided.strip_prefix("Bearer ").unwrap_or("");
            if token.len() != expected.len()
                || token
                    .bytes()
                    .zip(expected.bytes())
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                    != 0
            {
                return err_json(401, "invalid admin bearer token");
            }
            let signer_key = match env.secret("POLICY_SIGNER_KEY").ok().map(|s| s.to_string()) {
                Some(k) if !k.is_empty() => k,
                _ => return err_json(503, "POLICY_SIGNER_KEY secret not configured"),
            };
            let signer = match sweeproute_evm::signer::LocalSecp256k1Signer::from_hex_key(&signer_key) {
                Ok(s) => s,
                Err(e) => return err_json(500, e),
            };
            let body: PolicyDigestReq = match req.json().await {
                Ok(b) => b,
                Err(e) => return err_json(400, format!("invalid JSON: {e}")),
            };
            if let Err(e) = body.policy.validate() {
                return err_json(400, e.to_string());
            }
            let factory = match resolve_factory(&env, body.chain_id, body.factory.as_deref()) {
                Ok(f) => f,
                Err(e) => return err_json(400, e),
            };
            let op = match parse_address(&body.policy.operator_collector) {
                Ok(a) => a,
                Err(e) => return err_json(400, e),
            };
            let rec = match parse_address(&body.policy.recipient) {
                Ok(a) => a,
                Err(e) => return err_json(400, e),
            };
            let raw = FeePolicyRaw {
                recipient: rec,
                flat_fee_usd_micros: body.policy.flat_fee_usd_micros,
                platform_fee_bps: body.policy.platform_fee_bps,
                operator_fee_bps: body.policy.operator_fee_bps,
                epoch: body.policy.epoch,
                valid_until: body.policy.valid_until,
                signature: Vec::new(),
            };
            let digest = hash_fee_policy_digest(body.chain_id, &factory, &op, &raw);
            let sig = match signer.sign_prehash_recoverable(&digest) {
                Ok(s) => s,
                Err(e) => return err_json(500, e),
            };
            let sig_hex: String = sig.iter().map(|b| format!("{b:02x}")).collect();
            ok_json(&serde_json::json!({
                "chainId": body.chain_id,
                "factory": format_eip55(&factory),
                "signerAddress": signer.address_eip55(),
                "digest": format_bytes32(&digest),
                "signature": format!("0x{sig_hex}"),
                "policy": body.policy
            }))
        }

        (Method::Post, "/calldata/sweep") => {
            let body: SweepReq = match req.json().await {
                Ok(b) => b,
                Err(e) => return err_json(400, format!("invalid JSON: {e}")),
            };
            let factory = match resolve_factory(&env, body.chain_id, body.factory.as_deref()) {
                Ok(f) => f,
                Err(e) => return err_json(400, e),
            };
            let item = match parse_item(&body.item) {
                Ok(i) => i,
                Err(e) => return err_json(400, e),
            };
            ok_json(&serde_json::json!({
                "chainId": body.chain_id,
                "to": format_eip55(&factory),
                "value": "0",
                "method": "sweep",
                "data": encode_sweep(&item),
                "custody": "none"
            }))
        }

        (Method::Post, "/calldata/sweep-many") => {
            let body: SweepManyReq = match req.json().await {
                Ok(b) => b,
                Err(e) => return err_json(400, format!("invalid JSON: {e}")),
            };
            if body.items.is_empty() {
                return err_json(400, "items cannot be empty");
            }
            let factory = match resolve_factory(&env, body.chain_id, body.factory.as_deref()) {
                Ok(f) => f,
                Err(e) => return err_json(400, e),
            };
            let mut parsed = Vec::with_capacity(body.items.len());
            for i in &body.items {
                match parse_item(i) {
                    Ok(item) => parsed.push(item),
                    Err(e) => return err_json(400, e),
                }
            }
            ok_json(&serde_json::json!({
                "chainId": body.chain_id,
                "to": format_eip55(&factory),
                "value": "0",
                "method": "sweepMany",
                "itemCount": parsed.len(),
                "data": encode_sweep_many(&parsed),
                "custody": "none"
            }))
        }

        _ => err_json(404, format!("route not found: {}", req.path())),
    }
}
