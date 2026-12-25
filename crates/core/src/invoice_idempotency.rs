//! Merchant-key idempotency for invoice creation (issue #8, contract C10).
//!
//! Pure decision logic shared by the production invoice-creation path: the
//! Worker validates the `Idempotency-Key` header, fingerprints the canonical
//! create payload, and resolves create/replay/conflict against the stored
//! fingerprint under a unique index on the key. No keys, no custody.

use sha2::{Digest, Sha256};

/// Maximum accepted `Idempotency-Key` length (characters).
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;

/// Validate an optional merchant `Idempotency-Key` header value.
///
/// `None` (header absent) keeps the previous non-idempotent behaviour.
/// A present key must be 1-128 printable ASCII characters with no
/// whitespace; surrounding whitespace is trimmed first. Anything else is
/// rejected so a malformed key can never silently alias another invoice.
pub fn validate_idempotency_key(raw: Option<&str>) -> Result<Option<String>, &'static str> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let key = raw.trim();
    if key.is_empty() || key.len() > MAX_IDEMPOTENCY_KEY_LEN {
        return Err("Idempotency-Key must be 1-128 characters");
    }
    if !key.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err("Idempotency-Key must be printable ASCII without whitespace");
    }
    Ok(Some(key.to_string()))
}

/// Canonical invoice-creation payload fields that define invoice identity.
///
/// Every field that can change the created invoice (chain, order, parties,
/// token, amount, fee terms) is included, so reusing a key with any of them
/// changed is a conflict, while a byte-identical retry (modulo address
/// casing) fingerprints identically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvoiceCreatePayload<'a> {
    pub chain_id: u64,
    /// Normalised order id (bytes32 hex as derived from the merchant orderId).
    pub order_id: &'a str,
    pub recipient: &'a str,
    pub operator_collector: &'a str,
    pub token_address: &'a str,
    pub token_decimals: u8,
    pub expected_amount: u128,
    pub flat_fee_usd_micros: u32,
    pub platform_fee_bps: u16,
    pub operator_fee_bps: u16,
}

impl InvoiceCreatePayload<'_> {
    /// SHA-256 hex fingerprint over length-prefixed canonical fields, so no
    /// field-boundary ambiguity can make two different payloads collide.
    pub fn fingerprint(&self) -> String {
        let fields: [String; 10] = [
            self.chain_id.to_string(),
            self.order_id.trim().to_lowercase(),
            self.recipient.trim().to_lowercase(),
            self.operator_collector.trim().to_lowercase(),
            self.token_address.trim().to_lowercase(),
            self.token_decimals.to_string(),
            self.expected_amount.to_string(),
            self.flat_fee_usd_micros.to_string(),
            self.platform_fee_bps.to_string(),
            self.operator_fee_bps.to_string(),
        ];
        let mut hasher = Sha256::new();
        hasher.update(b"sweeproute-invoice-create-v1");
        for field in &fields {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field.as_bytes());
        }
        hex::encode(hasher.finalize())
    }
}

/// Outcome of resolving a create request against the stored fingerprint
/// for its idempotency key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdempotencyDecision {
    /// No invoice stored under this key yet: create it.
    Create,
    /// Same key, same payload: return the original invoice unchanged.
    Replay,
    /// Same key, different payload: reject, original invoice unchanged.
    Conflict,
}

impl IdempotencyDecision {
    /// HTTP status for the decision (create/replay keep the existing `200`
    /// create response; a payload conflict is `409`).
    pub fn http_status(&self) -> u16 {
        match self {
            IdempotencyDecision::Create | IdempotencyDecision::Replay => 200,
            IdempotencyDecision::Conflict => 409,
        }
    }
}

/// Resolve create vs replay vs conflict. Used both for the pre-insert lookup
/// and for the loser of the unique-index race, which re-reads the stored
/// fingerprint and resolves through this same decision.
pub fn decide_idempotency(
    existing_fingerprint: Option<&str>,
    new_fingerprint: &str,
) -> IdempotencyDecision {
    match existing_fingerprint {
        None => IdempotencyDecision::Create,
        Some(existing) if existing == new_fingerprint => IdempotencyDecision::Replay,
        Some(_) => IdempotencyDecision::Conflict,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn payload<'a>() -> InvoiceCreatePayload<'a> {
        InvoiceCreatePayload {
            chain_id: 84532,
            order_id: "0x545cb0d85983f3ccbbac5736bf40fd8b61c46400a8399acedcb56044105cdfa5",
            recipient: "0xA001000000000000000000000000000000000001",
            operator_collector: "0x0000000000000000000000000000000000000000",
            token_address: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
            token_decimals: 6,
            expected_amount: 50_000_000,
            flat_fee_usd_micros: 1_000_000,
            platform_fee_bps: 100,
            operator_fee_bps: 0,
        }
    }

    #[test]
    fn test_invoice_idempotency_key_validation() {
        assert_eq!(validate_idempotency_key(None), Ok(None));
        assert_eq!(
            validate_idempotency_key(Some("order-123_retry.1")),
            Ok(Some("order-123_retry.1".to_string()))
        );
        assert_eq!(
            validate_idempotency_key(Some(&"k".repeat(128))).map(|v| v.map(|s| s.len())),
            Ok(Some(128))
        );
        // Present-but-empty, over-long, whitespace-bearing and non-ASCII keys
        // are rejected before any invoice row is written.
        assert!(validate_idempotency_key(Some("")).is_err());
        assert!(validate_idempotency_key(Some("   ")).is_err());
        assert!(validate_idempotency_key(Some(&"k".repeat(129))).is_err());
        assert!(validate_idempotency_key(Some("has space")).is_err());
        assert!(validate_idempotency_key(Some("kéy")).is_err());
    }

    #[test]
    fn test_invoice_create_idempotent_by_merchant_key() {
        // Simulate the production store: key -> (invoice id, deposit address,
        // payload fingerprint), exactly as the unique-indexed row holds them.
        let mut store: BTreeMap<String, (String, String, String)> = BTreeMap::new();
        let key = validate_idempotency_key(Some("merchant-key-1"))
            .unwrap()
            .unwrap();
        let fp = payload().fingerprint();

        // First create.
        assert_eq!(decide_idempotency(None, &fp), IdempotencyDecision::Create);
        store.insert(
            key.clone(),
            (
                "inv-1".to_string(),
                "0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB".to_string(),
                fp.clone(),
            ),
        );

        // Retry with the same key and payload (address casing may differ):
        // same fingerprint, replay decision, same id/address, no second row.
        let mut retry = payload();
        retry.recipient = "0xa001000000000000000000000000000000000001";
        retry.token_address = "0x036cbd53842c5426634e7929541ec2318f3dcf7e";
        assert_eq!(retry.fingerprint(), fp);
        let existing = store.get(&key).unwrap();
        let decision = decide_idempotency(Some(&existing.2), &retry.fingerprint());
        assert_eq!(decision, IdempotencyDecision::Replay);
        assert_eq!(decision.http_status(), 200);
        assert_eq!(existing.0, "inv-1");
        assert_eq!(existing.1, "0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB");
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn test_invoice_create_same_key_different_payload_conflicts_409() {
        let original_fp = payload().fingerprint();
        let variants: Vec<InvoiceCreatePayload> = vec![
            InvoiceCreatePayload {
                expected_amount: 60_000_000,
                ..payload()
            },
            InvoiceCreatePayload {
                recipient: "0xA002000000000000000000000000000000000002",
                ..payload()
            },
            InvoiceCreatePayload {
                chain_id: 8453,
                ..payload()
            },
            InvoiceCreatePayload {
                order_id: "0x0000000000000000000000000000000000000000000000000000000000000001",
                ..payload()
            },
            InvoiceCreatePayload {
                platform_fee_bps: 50,
                ..payload()
            },
            InvoiceCreatePayload {
                operator_fee_bps: 200,
                operator_collector: "0x09E2000000000000000000000000000000000002",
                ..payload()
            },
        ];
        for variant in variants {
            assert_ne!(variant.fingerprint(), original_fp);
            let decision = decide_idempotency(Some(&original_fp), &variant.fingerprint());
            assert_eq!(decision, IdempotencyDecision::Conflict);
            assert_eq!(decision.http_status(), 409);
        }
    }

    #[test]
    fn test_invoice_create_race_resolves_to_replay_or_conflict() {
        // The loser of the unique-index race re-reads the stored fingerprint
        // and resolves through the same decision: never a second row, never
        // a bare 500 for a duplicate.
        let fp = payload().fingerprint();
        assert_eq!(
            decide_idempotency(Some(&fp), &fp),
            IdempotencyDecision::Replay
        );
        let mut other = payload();
        other.expected_amount = 1;
        assert_eq!(
            decide_idempotency(Some(&fp), &other.fingerprint()),
            IdempotencyDecision::Conflict
        );
        assert_eq!(decide_idempotency(None, &fp), IdempotencyDecision::Create);
        // No key keeps the previous behaviour (no idempotency claim made).
        assert_eq!(validate_idempotency_key(None), Ok(None));
    }
}
