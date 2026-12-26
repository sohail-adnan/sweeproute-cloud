//! Bearer auth and pinned factory/token resolution for the Worker.

use sweeproute_core::evm::parse_address;
use sweeproute_core::find_chain;
use worker::*;

pub(crate) fn check_auth(req: &Request, env: &Env) -> std::result::Result<(), (u16, String)> {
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

pub(crate) fn env_non_zero(env: &Env, key: &str) -> Option<String> {
    env.var(key).ok().map(|v| v.to_string()).filter(|s| {
        !s.trim().is_empty() && !s.trim().chars().all(|c| c == '0' || c == 'x' || c == 'X')
    })
}

pub(crate) fn resolve_factory(
    env: &Env,
    chain_id: u64,
) -> std::result::Result<[u8; 20], (u16, String)> {
    let chain =
        find_chain(chain_id).ok_or_else(|| (400, format!("unsupported chainId: {chain_id}")))?;
    let raw = env_non_zero(env, chain.factory_env_var)
        .ok_or_else(|| (503, format!("factory not pinned for chainId {chain_id}")))?;
    parse_address(&raw).map_err(|e| (500, e.to_string()))
}

pub(crate) fn resolve_token(
    env: &Env,
    chain_id: u64,
) -> std::result::Result<([u8; 20], u8), (u16, String)> {
    let chain =
        find_chain(chain_id).ok_or_else(|| (400, format!("unsupported chainId: {chain_id}")))?;
    let token_str = if !chain.token_address.is_empty() {
        chain.token_address.to_string()
    } else {
        env_non_zero(env, "BSC_TESTNET_USDT")
            .ok_or_else(|| (503, format!("pinned token missing for chainId {chain_id}")))?
    };
    let token = parse_address(&token_str).map_err(|e| (500, e.to_string()))?;
    Ok((token, chain.token_decimals))
}
