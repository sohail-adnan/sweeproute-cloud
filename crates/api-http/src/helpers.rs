//! Auth, rate-limit and fee-terms resolution helpers shared by handlers.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    http::{HeaderMap, StatusCode},
    Json,
};
use serde_json::json;
use sweeproute_core::evm::{format_eip55, parse_address, parse_bytes32};
use sweeproute_core::find_chain;
use sweeproute_fee_terms::{build_terms, parse_caller_addresses, BuiltTerms, CallerTerms};

use crate::{ApiError, AppState};

pub(crate) fn api_err(status: StatusCode, msg: impl Into<String>) -> ApiError {
    (status, Json(json!({ "error": msg.into() })))
}

pub(crate) fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

pub(crate) fn check_rate_limit(state: &AppState, key: &str) -> Result<(), ApiError> {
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

pub(crate) fn check_bearer(headers: &HeaderMap, expected: &str) -> Result<(), ApiError> {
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

pub(crate) fn check_api_auth(headers: &HeaderMap, state: &AppState) -> Result<(), ApiError> {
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

pub(crate) fn resolve_factory(state: &AppState, chain_id: u64) -> Result<[u8; 20], ApiError> {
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
    parse_address(raw).map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

pub(crate) fn resolve_pinned_token(
    state: &AppState,
    chain_id: u64,
) -> Result<([u8; 20], u8), ApiError> {
    let (addr_str, dec) = state.pinned_tokens.get(&chain_id).ok_or_else(|| {
        api_err(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("pinned token missing for chainId {chain_id}"),
        )
    })?;
    let addr = parse_address(addr_str)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((addr, *dec))
}

pub(crate) fn init_hash(state: &AppState) -> Result<[u8; 32], ApiError> {
    parse_bytes32(&state.init_code_hash)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

/// Resolve caller identity fields against the one fee-terms source: look up
/// the stored policy for `(chainId, operatorCollector, recipient)` and build
/// through the shared builder. Caller fee fields are never read.
pub(crate) async fn build_from_caller(
    state: &AppState,
    chain_id: u64,
    caller: &CallerTerms,
) -> Result<([u8; 20], BuiltTerms), ApiError> {
    let factory = resolve_factory(state, chain_id)?;
    let (token, decimals) = resolve_pinned_token(state, chain_id)?;
    let (recipient, operator_collector) = parse_caller_addresses(caller)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let stored = state
        .db
        .get_policy(
            chain_id,
            &format_eip55(&operator_collector),
            &format_eip55(&recipient),
        )
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let built = build_terms(
        chain_id,
        &factory,
        &init_hash(state)?,
        &token,
        decimals,
        caller,
        stored,
    )
    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok((factory, built))
}
