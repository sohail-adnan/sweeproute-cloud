//! Auth, rate-limit and fee-terms resolution helpers shared by handlers.

use std::collections::BTreeMap;

use axum::{
    body::Bytes,
    extract::{FromRequest, Request},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::de::DeserializeOwned;
use serde_json::json;
use sweeproute_core::evm::{format_eip55, parse_address, parse_bytes32};
use sweeproute_core::secret_util::{constant_time_eq_secret, SecretString};
use sweeproute_core::{find_chain, CoreError};
use sweeproute_fee_terms::{
    build_terms, parse_caller_addresses, parse_json_body, BuiltTerms, CallerTerms,
};

use crate::{ApiError, AppState};

pub(crate) fn api_err(status: StatusCode, msg: impl Into<String>) -> ApiError {
    (status, Json(json!({ "error": msg.into() })))
}

pub(crate) fn api_validation_err(
    msg: impl Into<String>,
    field_errors: BTreeMap<String, String>,
) -> ApiError {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "error": msg.into(),
            "fieldErrors": field_errors,
        })),
    )
}

pub(crate) fn api_field_err(field: impl Into<String>, msg: impl Into<String>) -> ApiError {
    let message = msg.into();
    let mut field_errors = BTreeMap::new();
    field_errors.insert(field.into(), message.clone());
    api_validation_err(message, field_errors)
}

/// Axum JSON extractor that returns `400 Bad Request` with sanitized
/// `fieldErrors` on malformed JSON, wrong types, missing fields, or
/// rejected unknown fields (never 422/500 or raw parser internals).
pub(crate) struct ValidatedJson<T>(pub(crate) T);

impl<S, T> FromRequest<S> for ValidatedJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        if let Some(ct) = req.headers().get("content-type") {
            let ct_str = ct.to_str().unwrap_or("");
            let media = ct_str.split(';').next().unwrap_or("").trim();
            if !media.eq_ignore_ascii_case("application/json") {
                return Err(api_field_err("contentType", "expected application/json"));
            }
        }
        let bytes = Bytes::from_request(req, state).await.map_err(|rej| {
            if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
                api_err(StatusCode::PAYLOAD_TOO_LARGE, "request body too large")
            } else {
                api_field_err("body", "failed to read request body")
            }
        })?;
        let parsed = parse_json_body::<T>(&bytes)
            .map_err(|e| api_validation_err(e.message, e.field_errors))?;
        Ok(Self(parsed))
    }
}

pub(crate) fn policy_core_error_to_api(err: &CoreError) -> ApiError {
    let field = match err {
        CoreError::UnsupportedChain(_) => "policy.chainId",
        CoreError::FlatFeeExceedsCap { .. } => "policy.flatFeeUsdMicros",
        CoreError::PlatformBpsExceedsCap { .. } => "policy.platformFeeBps",
        CoreError::OperatorBpsExceedsCap { .. } => "policy.operatorFeeBps",
        CoreError::OperatorFeeWithoutCollector => "policy.operatorCollector",
        _ => "policy",
    };
    api_field_err(field, err.to_string())
}

#[cfg(test)]
pub(crate) use sweeproute_core::secret_util::constant_time_eq_str as ct_eq;

pub(crate) fn check_bearer(headers: &HeaderMap, expected: &SecretString) -> Result<(), ApiError> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    if !constant_time_eq_secret(token, expected) {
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
    // Rate limiting is the tower_governor layer in build_router (per
    // presented bearer key), not a hand-rolled check here.
    let api_ok = constant_time_eq_secret(token, &state.api_token);
    let admin_ok = constant_time_eq_secret(token, &state.admin_token);
    if api_ok || admin_ok {
        Ok(())
    } else {
        Err(api_err(StatusCode::UNAUTHORIZED, "invalid bearer token"))
    }
}

pub(crate) fn resolve_factory(state: &AppState, chain_id: u64) -> Result<[u8; 20], ApiError> {
    if find_chain(chain_id).is_none() {
        return Err(api_field_err(
            "chainId",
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
    let (recipient, operator_collector) = parse_caller_addresses(caller).map_err(|e| {
        let field = if e.contains("operator") {
            "terms.operatorCollector"
        } else {
            "terms.recipient"
        };
        api_field_err(field, e)
    })?;
    let stored = state
        .db
        .get_policy(
            chain_id,
            &format_eip55(&operator_collector),
            &format_eip55(&recipient),
        )
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let built = build_terms(
        chain_id,
        &factory,
        &init_hash(state)?,
        &token,
        decimals,
        caller,
        stored,
    )
    .map_err(|e| {
        let field = if e.contains("minGrossAmount") {
            "terms.minGrossAmount"
        } else if e.contains("orderId") {
            "terms.orderId"
        } else {
            "terms"
        };
        api_field_err(field, e)
    })?;
    Ok((factory, built))
}
