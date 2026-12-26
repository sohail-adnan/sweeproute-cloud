//! Frozen merchant-plane helpers (CONTRACTS.md C24.E4).
//!
//! These helpers serve only the merchant removal-target routes.
//! They are grouped here so a removal slice deletes this file
//! together with those routes. No feature flag may be added for
//! this module: merchant capability is removed from cloud, never
//! flagged, and the operator container owns it instead.

use sweeproute_fee_terms::{invoice_response, PersistedInvoiceTerms};
use worker::{Env, Response, Result};

use crate::d1_store::attach_idempotency_key;
use crate::{err_json, ok_json};

pub(crate) fn invoice_response_with_replay(
    snapshot: &PersistedInvoiceTerms,
    replay: Option<bool>,
) -> serde_json::Value {
    let mut value = invoice_response(snapshot);
    if let (Some(replay), Some(obj)) = (replay, value.as_object_mut()) {
        obj.insert("idempotentReplay".to_string(), serde_json::json!(replay));
    }
    value
}

pub(crate) fn idempotency_response(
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

pub(crate) async fn attach_key_or_resolve_race(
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
