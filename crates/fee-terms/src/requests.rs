//! Wire request shapes for the Cloudflare Worker (Axum adapter removed
//! under C23). Caller-supplied fee fields
//! are accepted for wire compatibility and never used: fee terms come
//! from the stored policy or the launch default only.

use std::collections::BTreeMap;

use serde::{de::DeserializeOwned, Deserialize};

use crate::CallerTerms;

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
) -> Result<Option<WebhookInput>, String> {
    let url = url.map(str::trim).filter(|s| !s.is_empty());
    let secret = secret.filter(|s| !s.is_empty());
    match (url, secret) {
        (None, None) => Ok(None),
        (Some(url), Some(secret)) => {
            let parsed = sweeproute_core::webhook_url::validate_webhook_url(url)
                .map_err(|e| format!("invalid webhookUrl: {e}"))?;
            if !(16..=256).contains(&secret.chars().count()) {
                return Err("webhookSecret must be 16..=256 characters".to_string());
            }
            Ok(Some(WebhookInput {
                url: parsed.to_string(),
                secret: secret.to_string(),
            }))
        }
        _ => Err("webhookUrl and webhookSecret must be provided together".to_string()),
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

fn sanitize_serde_data_error(raw: &str) -> (String, String) {
    if let Some(rest) = raw.strip_prefix("missing field `") {
        if let Some(field) = rest.split('`').next() {
            return (field.to_string(), "missing required field".to_string());
        }
    }
    if let Some(rest) = raw.strip_prefix("unknown field `") {
        if let Some(field) = rest.split('`').next() {
            return (field.to_string(), "unknown field".to_string());
        }
    }
    // `serde_json::from_value` prefixes nested field errors or type errors;
    // avoid leaking Rust type names or line/column info.
    if raw.contains("missing field `") {
        if let Some(idx) = raw.find("missing field `") {
            if let Some(field) = extract_backticked(&raw[idx..]) {
                return (field.to_string(), "missing required field".to_string());
            }
        }
    }
    if raw.contains("unknown field `") {
        if let Some(idx) = raw.find("unknown field `") {
            if let Some(field) = extract_backticked(&raw[idx..]) {
                return (field.to_string(), "unknown field".to_string());
            }
        }
    }
    let reason = if raw.contains("invalid type") {
        "invalid field type"
    } else if raw.contains("invalid value") {
        "invalid field value"
    } else if raw.contains("invalid length") {
        "invalid length"
    } else {
        "invalid request payload"
    };
    ("body".to_string(), reason.to_string())
}

/// Infer the offending top-level field for type/range mismatches using the
/// raw JSON object when `serde_json::from_value` fails without a field path.
fn refine_field_from_value(err: &serde_json::Error, value: &serde_json::Value) -> (String, String) {
    let raw = err.to_string();
    let (field, reason) = sanitize_serde_data_error(&raw);
    if field != "body" {
        return (field, reason);
    }
    if let Some(obj) = value.as_object() {
        // Common numeric/string type mismatches on top-level keys.
        if let Some(v) = obj.get("chainId") {
            if !v.is_u64() {
                return (
                    "chainId".to_string(),
                    "expected unsigned integer".to_string(),
                );
            }
        }
    }
    (field, reason)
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
    serde_json::from_value::<T>(value.clone()).map_err(|err| {
        let (field, reason) = refine_field_from_value(&err, &value);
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
        // PredictReq tolerates unknown fields for wire compatibility, but a
        // caller factory/hash is never read: only chainId + terms survive.
        let predict_factory = parse_json_body::<PredictReq>(
            br#"{"chainId":84532,"factory":"0x0000000000000000000000000000000000000001","initCodeHash":"0x00","terms":{"amount":"100","recipient":"0x0000000000000000000000000000000000000002","operatorCollector":"0x0000000000000000000000000000000000000003","orderId":"o1"}}"#,
        )
        .expect("predict ignores caller factory/hash fields");
        assert_eq!(predict_factory.chain_id, 84532);

        let fee_preview_factory = parse_json_body::<FeePreviewReq>(
            br#"{"chainId":84532,"factory":"0x01","terms":{"recipient":"0x0000000000000000000000000000000000000002","orderId":"o1"}}"#,
        )
        .unwrap_err();
        assert_eq!(
            fee_preview_factory
                .field_errors
                .get("factory")
                .map(String::as_str),
            Some("unknown field")
        );

        let sweep_factory =
            parse_json_body::<SweepReq>(br#"{"chainId":84532,"factory":"0x01","item":{}}"#)
                .unwrap_err();
        assert_eq!(
            sweep_factory
                .field_errors
                .get("factory")
                .map(String::as_str),
            Some("unknown field")
        );

        let sweep_many_hash = parse_json_body::<SweepManyReq>(
            br#"{"chainId":84532,"initCodeHash":"0x01","items":[]}"#,
        )
        .unwrap_err();
        assert_eq!(
            sweep_many_hash
                .field_errors
                .get("initCodeHash")
                .map(String::as_str),
            Some("unknown field")
        );

        let create_invoice_factory = parse_json_body::<CreateInvoiceReq>(
            br#"{"chainId":84532,"factory":"0x01","terms":{"recipient":"0x0000000000000000000000000000000000000002","orderId":"o1"}}"#,
        )
        .unwrap_err();
        assert_eq!(
            create_invoice_factory
                .field_errors
                .get("factory")
                .map(String::as_str),
            Some("unknown field")
        );
    }
}
