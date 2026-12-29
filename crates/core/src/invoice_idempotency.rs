//! Merchant-key idempotency for invoice creation (issue #8, contract C10).
//!
//! Pure decision logic shared by the production invoice-creation path: the
//! Worker validates the `Idempotency-Key` header, fingerprints the canonical
//! create payload, and resolves create/replay/conflict against the stored
//! fingerprint under a unique index on the key. No keys, no custody.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Frame fields for fingerprinting: the domain prefix, then each
/// field as an 8-byte big-endian length followed by its bytes, so
/// no field-boundary ambiguity can make two different field lists
/// hash alike. Every fingerprint in this module uses this framing.
fn framed_bytes(domain: &str, fields: &[&str]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        domain.len() + fields.iter().map(|f| 8 + f.len()).sum::<usize>(),
    );
    out.extend_from_slice(domain.as_bytes());
    for field in fields {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out
}

/// SHA-256 hex fingerprint over framed fields under a domain prefix.
pub fn framed_fingerprint(domain: &str, fields: &[&str]) -> String {
    hex::encode(Sha256::digest(framed_bytes(domain, fields)))
}

/// HMAC-SHA256 hex over framed fields under a domain prefix. The
/// key enters only as the HMAC key and never appears in the output,
/// so a secret can bind a fingerprint without being stored in it
/// or recoverable from it.
pub fn hmac_framed_fingerprint(domain: &str, key: &[u8], fields: &[&str]) -> String {
    let bytes = framed_bytes(domain, fields);
    // HMAC-SHA256 accepts keys of any length, so new_from_slice
    // cannot fail; the nested fallback only keeps this function
    // total, with no panic path, if that ever changed.
    let mut mac = match HmacSha256::new_from_slice(key) {
        Ok(mac) => mac,
        Err(_) => match HmacSha256::new_from_slice(&[]) {
            Ok(mac) => mac,
            Err(_) => return hex::encode(Sha256::digest(&bytes)),
        },
    };
    mac.update(&bytes);
    hex::encode(mac.finalize().into_bytes())
}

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
/// Every merchant-supplied field that defines the invoice (chain, order,
/// parties, token, amount) is included, so reusing a key with any of them
/// changed is a conflict, while a byte-identical retry (modulo address
/// casing) fingerprints identically. Server-resolved fee terms are
/// deliberately excluded: caller fee fields are ignored (one fee-terms
/// source, C6.E3), and an identical merchant retry after a policy change
/// must replay the original snapshot, not conflict.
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
}

impl InvoiceCreatePayload<'_> {
    /// SHA-256 hex fingerprint over length-prefixed canonical fields, so no
    /// field-boundary ambiguity can make two different payloads collide.
    pub fn fingerprint(&self) -> String {
        let fields: [String; 7] = [
            self.chain_id.to_string(),
            self.order_id.trim().to_lowercase(),
            self.recipient.trim().to_lowercase(),
            self.operator_collector.trim().to_lowercase(),
            self.token_address.trim().to_lowercase(),
            self.token_decimals.to_string(),
            self.expected_amount.to_string(),
        ];
        let refs: Vec<&str> = fields.iter().map(String::as_str).collect();
        framed_fingerprint("sweeproute-invoice-create-v1", &refs)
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
                operator_collector: "0x09E2000000000000000000000000000000000002",
                ..payload()
            },
            InvoiceCreatePayload {
                token_decimals: 18,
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

    #[test]
    fn test_framed_fingerprint_has_no_field_boundary_ambiguity() {
        // The old string-glued scheme could alias different field
        // splits; length-prefix framing cannot.
        let a = framed_fingerprint("d", &["ab", "c"]);
        let b = framed_fingerprint("d", &["a", "bc"]);
        assert_ne!(a, b);
        assert_eq!(a.len(), 64);
        // Domain separation: same fields under another domain differ.
        assert_ne!(a, framed_fingerprint("e", &["ab", "c"]));
        // Stability: same input, same fingerprint.
        assert_eq!(a, framed_fingerprint("d", &["ab", "c"]));
    }

    #[test]
    fn test_hmac_framed_fingerprint_is_keyed_and_stable() {
        let url = "https://example.com/hook";
        let a = hmac_framed_fingerprint("d", b"secret-1", &[url]);
        assert_eq!(a, hmac_framed_fingerprint("d", b"secret-1", &[url]));
        assert_eq!(a.len(), 64);
        // Another secret or another URL is another fingerprint, and
        // the keyed value differs from the unkeyed framing.
        assert_ne!(a, hmac_framed_fingerprint("d", b"secret-2", &[url]));
        assert_ne!(
            a,
            hmac_framed_fingerprint("d", b"secret-1", &["https://example.com/other"])
        );
        assert_ne!(a, framed_fingerprint("d", &[url]));
    }
}
