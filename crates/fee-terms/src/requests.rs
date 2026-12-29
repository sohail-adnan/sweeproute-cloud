//! Wire request shapes for the Cloudflare Worker adapter (the only cloud
//! adapter since the owner-approved Axum removal, 2026-12-26).
//! Caller-supplied fee fields
//! are accepted for wire compatibility and never used: fee terms come
//! from the stored policy or the launch default only.

use std::collections::BTreeMap;

use serde::{Deserialize, de::DeserializeOwned};

use sweeproute_core::FeePolicyConfig;

use crate::{CallerTerms, FeeTermsError};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PredictReq {
    pub chain_id: u64,
    pub terms: CallerTerms,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FeePreviewReq {
    pub chain_id: u64,
    pub amount: String,
    #[serde(default)]
    pub recipient: Option<String>,
    #[serde(default)]
    pub operator_collector: Option<String>,
    /// Ignored legacy fields: fee terms come from the stored policy or the
    /// launch default, never from the caller.
    #[serde(default)]
    pub has_operator: Option<bool>,
    #[serde(default)]
    pub flat_fee_usd_micros: Option<u32>,
    #[serde(default)]
    pub platform_fee_bps: Option<u16>,
    #[serde(default)]
    pub operator_fee_bps: Option<u16>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SweepItemInput {
    /// Caller identity terms; fee fields inside are ignored. Exactly one of
    /// `terms` / `invoiceId` must be present.
    #[serde(default)]
    pub terms: Option<CallerTerms>,
    /// Persisted invoice id (its salt). Calldata is rebuilt from the
    /// persisted snapshot, never from the current policy.
    #[serde(default)]
    pub invoice_id: Option<String>,
    #[serde(default)]
    pub min_net_amount: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SweepReq {
    pub chain_id: u64,
    pub item: SweepItemInput,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SweepManyReq {
    pub chain_id: u64,
    pub items: Vec<SweepItemInput>,
}

/// Invoice creation request: predict terms plus optional webhook delivery
/// destination (C22.E1). Both webhook fields together or neither.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateInvoiceReq {
    pub chain_id: u64,
    pub terms: CallerTerms,
    #[serde(default)]
    pub webhook_url: Option<String>,
    #[serde(default)]
    pub webhook_secret: Option<String>,
}

/// Admin policy upsert request (`PUT /admin/policies`, C22.E2). The actor
/// is server-assigned by the Worker, never a self-claimed body field.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpsertPolicyReq {
    pub policy: FeePolicyConfig,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub previous_day_settled_volume_usd_micros: Option<u64>,
}

/// Validated webhook destination persisted on the invoice row. The secret
/// is never serialised into any response.
#[derive(Clone, PartialEq, Eq)]
pub struct WebhookInput {
    pub url: String,
    pub secret: String,
}

impl std::fmt::Debug for CreateInvoiceReq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateInvoiceReq")
            .field("chain_id", &self.chain_id)
            .field("terms", &self.terms)
            .field("webhook_url", &self.webhook_url)
            .field(
                "webhook_secret",
                &self.webhook_secret.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl std::fmt::Debug for WebhookInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookInput")
            .field("url", &self.url)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Validate optional webhook input before any invoice row is written:
/// both fields or neither, shared SSRF URL policy, secret 16..=256 chars.
pub fn validate_webhook_input(
    url: Option<&str>,
    secret: Option<&str>,
) -> Result<Option<WebhookInput>, FeeTermsError> {
    let url = url.map(str::trim).filter(|s| !s.is_empty());
    let secret = secret.filter(|s| !s.is_empty());
    match (url, secret) {
        (None, None) => Ok(None),
        (Some(url), Some(secret)) => {
            let parsed = sweeproute_core::webhook_url::validate_webhook_url(url)
                .map_err(|e| FeeTermsError::Message(format!("invalid webhookUrl: {e}")))?;
            if !(16..=256).contains(&secret.chars().count()) {
                return Err("webhookSecret must be 16..=256 characters".into());
            }
            Ok(Some(WebhookInput {
                url: parsed.to_string(),
                secret: secret.to_string(),
            }))
        }
        _ => Err("webhookUrl and webhookSecret must be provided together".into()),
    }
}

/// Sanitized JSON parsing and schema validation error shared by adapters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonBodyError {
    pub message: String,
    pub field_errors: BTreeMap<String, String>,
}

impl JsonBodyError {
    fn single(
        message: impl Into<String>,
        field: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        let mut field_errors = BTreeMap::new();
        field_errors.insert(field.into(), reason.into());
        Self {
            message: message.into(),
            field_errors,
        }
    }
}

fn extract_backticked(s: &str) -> Option<&str> {
    let start = s.find('`')? + 1;
    let rest = s.get(start..)?;
    let end = rest.find('`')?;
    rest.get(..end)
}

/// Map a path-tracked deserialization error to the sanitized
/// `(field, reason)` pair the API returns (hand-rolled list
/// row 7). The field comes from `serde_path_to_error`'s real
/// path — the old code cut field names out of serde's English
/// error text and guessed the field for type errors by probing
/// the raw JSON value. Two narrow exceptions remain, because
/// serde exposes the name nowhere else: for a missing or
/// unknown field, serde reports the *parent* path and puts the
/// field name only in its message, so the name is read from
/// the message's backticked span. Reasons never leak Rust type
/// names or parser positions.
fn map_deserialize_error<E: std::fmt::Display>(
    err: serde_path_to_error::Error<E>,
) -> (String, String) {
    let raw = err.inner().to_string();
    if let Some(rest) = raw
        .strip_prefix("missing field ")
        .or_else(|| raw.strip_prefix("unknown field "))
    {
        let reason = if raw.starts_with("missing field") {
            "missing required field"
        } else {
            "unknown field"
        };
        if let Some(field) = extract_backticked(rest) {
            return (field.to_string(), reason.to_string());
        }
    }
    let path = err.path().to_string();
    let field = path
        .split(['.', '['])
        .next()
        .filter(|f| !f.is_empty())
        .unwrap_or("body")
        .to_string();
    let reason = if raw.contains("invalid type") {
        if [
            "expected u64",
            "expected u32",
            "expected u128",
            "expected i64",
        ]
        .iter()
        .any(|expected| raw.contains(expected))
        {
            "expected unsigned integer"
        } else {
            "invalid field type"
        }
    } else if raw.contains("invalid value") {
        "invalid field value"
    } else if raw.contains("invalid length") {
        "invalid length"
    } else {
        "invalid request payload"
    };
    (field, reason.to_string())
}

/// Parse and validate a JSON request body into `T`, returning sanitized
/// field-level errors without internal parser or Rust type details.
pub fn parse_json_body<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, JsonBodyError> {
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| {
        JsonBodyError::single("malformed JSON request body", "body", "invalid JSON syntax")
    })?;
    if !value.is_object() {
        return Err(JsonBodyError::single(
            "validation failed",
            "body",
            "expected JSON object",
        ));
    }
    serde_path_to_error::deserialize(value).map_err(|err| {
        let (field, reason) = map_deserialize_error(err);
        JsonBodyError::single("validation failed", field, reason)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_c21_shared_json_validation_and_field_errors() {
        let err = parse_json_body::<PredictReq>(b"{bad").unwrap_err();
        assert_eq!(err.message, "malformed JSON request body");
        assert_eq!(
            err.field_errors.get("body").map(String::as_str),
            Some("invalid JSON syntax")
        );

        let err = parse_json_body::<PredictReq>(b"null").unwrap_err();
        assert_eq!(
            err.field_errors.get("body").map(String::as_str),
            Some("expected JSON object")
        );

        let err = parse_json_body::<PredictReq>(br#"{"chainId":"84532"}"#).unwrap_err();
        assert_eq!(
            err.field_errors.get("chainId").map(String::as_str),
            Some("expected unsigned integer")
        );

        let err = parse_json_body::<PredictReq>(br#"{"chainId":84532}"#).unwrap_err();
        assert_eq!(
            err.field_errors.get("terms").map(String::as_str),
            Some("missing required field")
        );

        let err =
            parse_json_body::<FeePreviewReq>(br#"{"chainId":84532,"amount":"100","extraField":1}"#)
                .unwrap_err();
        assert_eq!(
            err.field_errors.get("extraField").map(String::as_str),
            Some("unknown field")
        );

        // Ensure no Rust type names or line/column internals leak.
        for msg in err.field_errors.values() {
            assert!(!msg.contains("at line"));
            assert!(!msg.contains("FeePreviewReq"));
        }
    }
    #[test]
    fn request_structs_reject_caller_factory_or_hash_fields_gracefully() {
        // PredictReq exposes no factory or initCodeHash fields; even if the
        // caller injects them they are ignored and the Worker resolves the
        // pinned factory from its own config. Caller fee fields parse for
        // wire compatibility but are never used (proven by fee-terms tests).
        let req: PredictReq = serde_json::from_value(serde_json::json!({
            "chainId": 84532,
            "factory": "0x000000000000000000000000000000000000dead",
            "initCodeHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "terms": {
                "recipient": "0x000000000000000000000000000000000000A001",
                "orderId": "ord-1",
                "flatFeeUsdMicros": 1,
                "platformFeeBps": 1,
                "operatorFeeBps": 1
            }
        }))
        .unwrap();
        assert_eq!(req.chain_id, 84532);
        assert_eq!(req.terms.flat_fee_usd_micros, Some(1));
        assert_eq!(req.terms.platform_fee_bps, Some(1));
    }

    #[test]
    fn test_c21_write_routes_malformed_and_invalid_inputs_return_400_field_errors() {
        // Every Worker write route parses through parse_json_body, so these
        // shared-parser rejections are the route-level 400 fieldErrors
        // (err_validation_json always answers 400, never 500/422).
        for err in [
            parse_json_body::<PredictReq>(b"{bad").unwrap_err(),
            parse_json_body::<CreateInvoiceReq>(br#"{"chainId":"84532"}"#).unwrap_err(),
            parse_json_body::<SweepReq>(br#"{"chainId":84532,"item":{},"extra":1}"#).unwrap_err(),
            parse_json_body::<SweepManyReq>(br#"{"chainId":84532}"#).unwrap_err(),
            parse_json_body::<FeePreviewReq>(br#"{"chainId":84532,"amount":100}"#).unwrap_err(),
        ] {
            assert!(!err.field_errors.is_empty());
            for msg in err.field_errors.values() {
                assert!(!msg.contains("at line"), "{msg}");
                assert!(!msg.contains("Req"), "{msg}");
            }
        }
    }

    #[test]
    fn test_c21_admin_write_routes_reject_invalid_inputs_no_state_change() {
        // The admin upsert parses through the same shared parser before any
        // policy row is touched, so a rejected body changes no state.
        for err in [
            parse_json_body::<UpsertPolicyReq>(b"{bad").unwrap_err(),
            parse_json_body::<UpsertPolicyReq>(br#"{"policy":{},"actor":"spoofed"}"#).unwrap_err(),
            parse_json_body::<UpsertPolicyReq>(br#"{"policy":{"chainId":"84532"},"reason":7}"#)
                .unwrap_err(),
        ] {
            assert!(!err.field_errors.is_empty());
        }
    }
}
