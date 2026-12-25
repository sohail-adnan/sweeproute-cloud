//! One fee-terms source shared by the Cloudflare Worker and the Axum server.
//!
//! Predict, fee-preview, invoice creation and sweep calldata all resolve fee
//! terms through this crate: the stored policy for
//! `(chainId, operatorCollector, recipient)` when one exists, otherwise the
//! launch default. Caller-supplied fee fields are accepted on the wire for
//! compatibility but are never used. Invoice creation persists the resolved
//! terms as a [`PersistedInvoiceTerms`] snapshot; calldata for an existing
//! invoice is rebuilt from that snapshot, never from the current policy.
//! Zero private keys, zero custody.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sweeproute_core::FeePolicyConfig;
use sweeproute_evm::DepositTermsRaw;

/// Caller terms as accepted on the wire. The fee fields are ignored: the
/// stored policy (or launch default) is the only fee-terms source.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallerTerms {
    pub recipient: String,
    #[serde(default)]
    pub operator_collector: Option<String>,
    pub order_id: String,
    /// Ignored. Kept so existing clients sending fee fields do not break.
    #[serde(default)]
    pub flat_fee_usd_micros: Option<u32>,
    /// Ignored. Kept so existing clients sending fee fields do not break.
    #[serde(default)]
    pub platform_fee_bps: Option<u16>,
    /// Ignored. Kept so existing clients sending fee fields do not break.
    #[serde(default)]
    pub operator_fee_bps: Option<u16>,
    #[serde(default)]
    pub min_gross_amount: Option<String>,
}

/// Fee terms resolved from the one source: a stored policy or the default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedFeeTerms {
    pub flat_fee_usd_micros: u32,
    pub platform_fee_bps: u16,
    pub operator_fee_bps: u16,
    pub policy_epoch: u64,
    /// `"stored"` or `"default"`.
    pub policy_source: String,
}

/// Fee terms persisted on an invoice row at creation time. Later policy
/// changes must never mutate this snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedInvoiceTerms {
    pub chain_id: u64,
    pub order_id: String,
    pub recipient: String,
    pub operator_collector: String,
    pub token_address: String,
    pub token_decimals: u8,
    pub flat_fee_usd_micros: u32,
    pub platform_fee_bps: u16,
    pub operator_fee_bps: u16,
    pub policy_epoch: u64,
    pub policy_source: String,
    pub min_gross_amount: String,
    pub salt: String,
    pub deposit_address: String,
    pub status: String,
    pub received_amount: String,
}

/// Terms built from one resolved fee-terms source, ready for salt/calldata.
#[derive(Debug, Clone)]
pub struct BuiltTerms {
    pub terms: DepositTermsRaw,
    pub resolved: ResolvedFeeTerms,
    pub salt: [u8; 32],
    pub deposit_address: [u8; 20],
    pub snapshot: PersistedInvoiceTerms,
}

/// What invoice creation must do when an invoice may already exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvoiceCreateDecision {
    Create,
    ReturnExisting,
    Conflict(String),
}

pub fn resolve_fee_terms(
    _stored: Option<FeePolicyConfig>,
    _chain_id: u64,
    _operator_collector: &str,
    _recipient: &str,
) -> Result<ResolvedFeeTerms, String> {
    Err("unimplemented: one fee-terms source (issue #2)".to_string())
}

pub fn parse_caller_addresses(
    _caller: &CallerTerms,
) -> Result<([u8; 20], [u8; 20]), String> {
    Err("unimplemented: one fee-terms source (issue #2)".to_string())
}

#[allow(clippy::too_many_arguments)]
pub fn build_terms(
    _chain_id: u64,
    _factory: &[u8; 20],
    _init_code_hash: &[u8; 32],
    _token: &[u8; 20],
    _token_decimals: u8,
    _caller: &CallerTerms,
    _stored: Option<FeePolicyConfig>,
) -> Result<BuiltTerms, String> {
    Err("unimplemented: one fee-terms source (issue #2)".to_string())
}

pub fn terms_from_snapshot(
    _factory: &[u8; 20],
    _init_code_hash: &[u8; 32],
    _snapshot: &PersistedInvoiceTerms,
) -> Result<BuiltTerms, String> {
    Err("unimplemented: one fee-terms source (issue #2)".to_string())
}

pub fn decide_invoice_creation(
    _existing: Option<&PersistedInvoiceTerms>,
    _proposed: &PersistedInvoiceTerms,
) -> InvoiceCreateDecision {
    InvoiceCreateDecision::Conflict("unimplemented: one fee-terms source (issue #2)".to_string())
}

pub fn ensure_invoice_sweepable(_chain_id: u64, _built: &BuiltTerms) -> Result<(), String> {
    Err("unimplemented: one fee-terms source (issue #2)".to_string())
}

pub fn predict_response(_chain_id: u64, _factory: &[u8; 20], _built: &BuiltTerms) -> Value {
    Value::Null
}

pub fn invoice_response(_factory: &[u8; 20], _snapshot: &PersistedInvoiceTerms) -> Value {
    Value::Null
}

pub fn calldata_sweep_response(
    _chain_id: u64,
    _factory: &[u8; 20],
    _built: &BuiltTerms,
    _min_net_amount: u128,
) -> Result<Value, String> {
    Err("unimplemented: one fee-terms source (issue #2)".to_string())
}

pub fn calldata_sweep_many_response(
    _chain_id: u64,
    _factory: &[u8; 20],
    _items: &[(BuiltTerms, u128)],
) -> Result<Value, String> {
    Err("unimplemented: one fee-terms source (issue #2)".to_string())
}

pub fn fee_preview_response(
    _chain_id: u64,
    _amount: &str,
    _operator_collector: &str,
    _recipient: &str,
    _stored: Option<FeePolicyConfig>,
) -> Result<Value, String> {
    Err("unimplemented: one fee-terms source (issue #2)".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sweeproute_evm::{
        compute_create2_address, derive_salt, encode_sweep, format_bytes32, format_eip55,
        normalize_order_id, parse_address, parse_bytes32,
    };

    const CHAIN: u64 = 84532; // Base Sepolia (testnet)
    const RECIPIENT: &str = "0x000000000000000000000000000000000000A001";
    const OPERATOR: &str = "0x00000000000000000000000000000000000009E2";
    const TOKEN: &str = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";

    fn factory() -> [u8; 20] {
        parse_address("0x1d1499e622D69689cdf9004d05Ec547d650Ff211").unwrap()
    }
    fn init_hash() -> [u8; 32] {
        parse_bytes32(sweeproute_core::VERIFIED_INIT_CODE_HASH).unwrap()
    }
    fn token() -> [u8; 20] {
        parse_address(TOKEN).unwrap()
    }
    /// Stored policy deliberately different from every caller fee below.
    fn stored_policy() -> FeePolicyConfig {
        FeePolicyConfig {
            chain_id: CHAIN,
            operator_collector: OPERATOR.to_string(),
            recipient: RECIPIENT.to_string(),
            flat_fee_usd_micros: 500_000,
            platform_fee_bps: 50,
            operator_fee_bps: 150,
            epoch: 7,
        }
    }
    /// Caller asks for launch-max platform fees and zero operator fee.
    fn caller(order_id: &str) -> CallerTerms {
        CallerTerms {
            recipient: RECIPIENT.to_string(),
            operator_collector: Some(OPERATOR.to_string()),
            order_id: order_id.to_string(),
            flat_fee_usd_micros: Some(1_000_000),
            platform_fee_bps: Some(100),
            operator_fee_bps: Some(0),
            min_gross_amount: Some("50000000".to_string()),
        }
    }
    fn build(order_id: &str, stored: Option<FeePolicyConfig>) -> BuiltTerms {
        build_terms(
            CHAIN,
            &factory(),
            &init_hash(),
            &token(),
            6,
            &caller(order_id),
            stored,
        )
        .unwrap()
    }

    #[test]
    fn test_predict_invoice_calldata_use_stored_policy_not_caller_fees() {
        let built = build("ord-policy-1", Some(stored_policy()));
        // Resolved terms are the stored policy, never the caller fees.
        assert_eq!(built.resolved.flat_fee_usd_micros, 500_000);
        assert_eq!(built.resolved.platform_fee_bps, 50);
        assert_eq!(built.resolved.operator_fee_bps, 150);
        assert_eq!(built.resolved.policy_epoch, 7);
        assert_eq!(built.resolved.policy_source, "stored");
        assert_eq!(built.terms.flat_fee_usd_micros, 500_000);
        assert_eq!(built.terms.platform_fee_bps, 50);
        assert_eq!(built.terms.operator_fee_bps, 150);

        // Predict, invoice snapshot and calldata commit to the same salt/terms.
        let predict = predict_response(CHAIN, &factory(), &built);
        let invoice = invoice_response(&factory(), &built.snapshot);
        let calldata = calldata_sweep_response(CHAIN, &factory(), &built, 48_500_000).unwrap();
        assert_eq!(predict["salt"], invoice["salt"]);
        assert_eq!(predict["salt"], calldata["salt"]);
        assert_eq!(predict["depositAddress"], invoice["depositAddress"]);
        assert_eq!(predict["depositAddress"], calldata["depositAddress"]);
        assert_eq!(predict["feeTerms"], invoice["feeTerms"]);
        assert_eq!(predict["feeTerms"], calldata["feeTerms"]);
        assert_eq!(predict["feeTerms"]["flatFeeUsdMicros"], 500_000);
        assert_eq!(predict["feeTerms"]["platformFeeBps"], 50);
        assert_eq!(predict["feeTerms"]["operatorFeeBps"], 150);
        assert_eq!(predict["feeTerms"]["policyEpoch"], 7);
        assert_eq!(invoice["id"], predict["salt"]);
        assert_eq!(built.snapshot.flat_fee_usd_micros, 500_000);
        assert_eq!(built.snapshot.policy_epoch, 7);
        assert_eq!(built.snapshot.salt, predict["salt"].as_str().unwrap());

        // Calldata is exactly the ABI encoding of the policy terms.
        let expected_data = encode_sweep(&sweeproute_evm::SweepItemRaw {
            terms: built.terms.clone(),
            min_net_amount: 48_500_000,
        });
        assert_eq!(calldata["data"].as_str().unwrap(), expected_data);

        // The caller-fee salt (the old predict behaviour) is a different address.
        let mut caller_terms = built.terms.clone();
        caller_terms.flat_fee_usd_micros = 1_000_000;
        caller_terms.platform_fee_bps = 100;
        caller_terms.operator_fee_bps = 0;
        let caller_salt = derive_salt(CHAIN, &factory(), &caller_terms);
        assert_ne!(format_bytes32(&caller_salt), predict["salt"].as_str().unwrap());
        let caller_deposit = compute_create2_address(&factory(), &caller_salt, &init_hash());
        assert_ne!(
            format_eip55(&caller_deposit),
            predict["depositAddress"].as_str().unwrap()
        );
        assert_eq!(
            built.terms.order_id,
            normalize_order_id("ord-policy-1").unwrap()
        );
    }

    #[test]
    fn test_no_policy_default_predict_invoice_calldata_identical() {
        let built = build("ord-default-1", None);
        assert_eq!(built.resolved.flat_fee_usd_micros, 1_000_000);
        assert_eq!(built.resolved.platform_fee_bps, 100);
        assert_eq!(built.resolved.operator_fee_bps, 0);
        assert_eq!(built.resolved.policy_epoch, 0);
        assert_eq!(built.resolved.policy_source, "default");

        let predict = predict_response(CHAIN, &factory(), &built);
        let invoice = invoice_response(&factory(), &built.snapshot);
        let calldata = calldata_sweep_response(CHAIN, &factory(), &built, 48_500_000).unwrap();
        assert_eq!(predict["salt"], invoice["salt"]);
        assert_eq!(predict["salt"], calldata["salt"]);
        assert_eq!(predict["depositAddress"], invoice["depositAddress"]);
        assert_eq!(predict["feeTerms"], invoice["feeTerms"]);
        assert_eq!(predict["feeTerms"], calldata["feeTerms"]);
        assert_eq!(predict["feeTerms"]["policySource"], "default");
        assert_eq!(built.snapshot.policy_epoch, 0);
        // Rebuilding from the persisted snapshot reproduces the same calldata.
        let rebuilt = terms_from_snapshot(&factory(), &init_hash(), &built.snapshot).unwrap();
        let calldata2 = calldata_sweep_response(CHAIN, &factory(), &rebuilt, 48_500_000).unwrap();
        assert_eq!(calldata["data"], calldata2["data"]);
    }

    #[test]
    fn test_fee_preview_uses_stored_policy_not_caller_fees() {
        let preview = fee_preview_response(
            CHAIN,
            "50000000",
            OPERATOR,
            RECIPIENT,
            Some(stored_policy()),
        )
        .unwrap();
        // $50 with policy flat $0.50 + 0.50% platform + 1.50% operator.
        assert_eq!(preview["platformFlatFee"], "500000");
        assert_eq!(preview["platformBpsFee"], "250000");
        assert_eq!(preview["platformFee"], "750000");
        assert_eq!(preview["operatorFee"], "750000");
        assert_eq!(preview["netAmount"], "48500000");
        assert_eq!(preview["sweepable"], true);
        assert_eq!(preview["feeTerms"]["flatFeeUsdMicros"], 500_000);
        assert_eq!(preview["feeTerms"]["policyEpoch"], 7);

        let default_preview =
            fee_preview_response(CHAIN, "50000000", OPERATOR, RECIPIENT, None).unwrap();
        assert_eq!(default_preview["platformFee"], "1500000");
        assert_eq!(default_preview["operatorFee"], "0");
        assert_eq!(default_preview["feeTerms"]["policySource"], "default");
    }

    #[test]
    fn test_policy_change_never_alters_existing_invoice_terms() {
        let original = build("ord-isolation-1", Some(stored_policy()));
        let original_calldata =
            calldata_sweep_response(CHAIN, &factory(), &original, 48_500_000).unwrap();

        // Policy changes after invoice creation.
        let mut new_policy = stored_policy();
        new_policy.flat_fee_usd_micros = 250_000;
        new_policy.platform_fee_bps = 25;
        new_policy.operator_fee_bps = 300;
        new_policy.epoch = 8;

        // A new order resolves the new policy and gets a different address.
        let fresh = build("ord-isolation-2", Some(new_policy.clone()));
        assert_eq!(fresh.resolved.policy_epoch, 8);
        assert_ne!(fresh.snapshot.salt, original.snapshot.salt);
        assert_ne!(fresh.snapshot.deposit_address, original.snapshot.deposit_address);

        // Re-creating the same order under the new policy must return the
        // persisted snapshot, never rewrite it.
        let reproposed = build("ord-isolation-1", Some(new_policy));
        assert_eq!(
            decide_invoice_creation(Some(&original.snapshot), &reproposed.snapshot),
            InvoiceCreateDecision::ReturnExisting
        );
        // A different recipient for the same order is a conflict, not a rewrite.
        let mut conflicting = reproposed.snapshot.clone();
        conflicting.recipient = "0x000000000000000000000000000000000000B002".to_string();
        assert!(matches!(
            decide_invoice_creation(Some(&original.snapshot), &conflicting),
            InvoiceCreateDecision::Conflict(_)
        ));
        assert_eq!(
            decide_invoice_creation(None, &original.snapshot),
            InvoiceCreateDecision::Create
        );

        // Calldata rebuilt from the persisted snapshot is byte-identical to
        // the calldata from creation time, despite the policy change.
        let rebuilt = terms_from_snapshot(&factory(), &init_hash(), &original.snapshot).unwrap();
        assert_eq!(rebuilt.resolved.policy_epoch, 7);
        assert_eq!(rebuilt.resolved.flat_fee_usd_micros, 500_000);
        let rebuilt_calldata =
            calldata_sweep_response(CHAIN, &factory(), &rebuilt, 48_500_000).unwrap();
        assert_eq!(rebuilt_calldata["data"], original_calldata["data"]);
        assert_eq!(rebuilt_calldata["salt"], original_calldata["salt"]);
    }

    #[test]
    fn test_mismatched_stored_policy_fails_closed() {
        // Policy stored for another recipient must not be silently applied.
        let mut wrong_recipient = stored_policy();
        wrong_recipient.recipient = "0x000000000000000000000000000000000000B002".to_string();
        assert!(build_terms(
            CHAIN,
            &factory(),
            &init_hash(),
            &token(),
            6,
            &caller("ord-mismatch-1"),
            Some(wrong_recipient),
        )
        .is_err());
        // Policy stored for another chain must not be silently applied.
        let mut wrong_chain = stored_policy();
        wrong_chain.chain_id = 8453;
        assert!(resolve_fee_terms(Some(wrong_chain), CHAIN, OPERATOR, RECIPIENT).is_err());
        // Operator fee without an operator collector fails closed.
        let mut no_operator = stored_policy();
        no_operator.operator_collector =
            "0x0000000000000000000000000000000000000000".to_string();
        assert!(resolve_fee_terms(
            Some(no_operator),
            CHAIN,
            "0x0000000000000000000000000000000000000000",
            RECIPIENT,
        )
        .is_err());
        // Case-insensitive address match is accepted (D1/Pg rows may differ in case).
        let mut lower = stored_policy();
        lower.operator_collector = OPERATOR.to_lowercase();
        lower.recipient = RECIPIENT.to_lowercase();
        let resolved = resolve_fee_terms(Some(lower), CHAIN, OPERATOR, RECIPIENT).unwrap();
        assert_eq!(resolved.policy_epoch, 7);
    }

    #[test]
    fn test_snapshot_salt_mismatch_fails_closed() {
        let built = build("ord-snapshot-1", Some(stored_policy()));
        let mut tampered = built.snapshot.clone();
        tampered.flat_fee_usd_micros = 1;
        assert!(terms_from_snapshot(&factory(), &init_hash(), &tampered).is_err());
        let mut tampered_salt = built.snapshot.clone();
        tampered_salt.salt =
            "0x0000000000000000000000000000000000000000000000000000000000000001".to_string();
        assert!(terms_from_snapshot(&factory(), &init_hash(), &tampered_salt).is_err());
        let mut tampered_deposit = built.snapshot.clone();
        tampered_deposit.deposit_address =
            "0x000000000000000000000000000000000000B002".to_string();
        assert!(terms_from_snapshot(&factory(), &init_hash(), &tampered_deposit).is_err());
        // The untampered snapshot rebuilds exactly.
        let rebuilt = terms_from_snapshot(&factory(), &init_hash(), &built.snapshot).unwrap();
        assert_eq!(rebuilt.snapshot, built.snapshot);
    }
}
