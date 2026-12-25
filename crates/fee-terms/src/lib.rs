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
use serde_json::{json, Value};
use sweeproute_core::{
    payment_plane::{select_effective_policy, validate_calldata_guard},
    quote_split, FeePolicyConfig, SplitRequest,
};
use sweeproute_evm::{
    compute_create2_address, derive_salt, encode_sweep, encode_sweep_many, format_bytes32,
    format_eip55, normalize_order_id, parse_address, DepositTermsRaw, SweepItemRaw, ZERO_ADDRESS,
};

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

/// One automatic volume-pricing tier. The flat fee is fixed at $1.00 at
/// every tier; only the platform percentage falls with daily volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeTier {
    pub tier: u8,
    /// Floor of previous-UTC-day settled volume, in USD micros.
    pub min_daily_settled_volume_usd_micros: u64,
    pub flat_fee_usd_micros: u32,
    pub platform_fee_bps: u16,
}

/// T0-T9 by previous-UTC-day settled volume (design 2026-12-25):
/// flat $1.00 fixed, platform 1.00% down to 0.10%.
pub const VOLUME_TIERS: [VolumeTier; 10] = [
    VolumeTier {
        tier: 0,
        min_daily_settled_volume_usd_micros: 0,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 100,
    },
    VolumeTier {
        tier: 1,
        min_daily_settled_volume_usd_micros: 10_000_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 90,
    },
    VolumeTier {
        tier: 2,
        min_daily_settled_volume_usd_micros: 50_000_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 80,
    },
    VolumeTier {
        tier: 3,
        min_daily_settled_volume_usd_micros: 100_000_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 70,
    },
    VolumeTier {
        tier: 4,
        min_daily_settled_volume_usd_micros: 250_000_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 60,
    },
    VolumeTier {
        tier: 5,
        min_daily_settled_volume_usd_micros: 500_000_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 50,
    },
    VolumeTier {
        tier: 6,
        min_daily_settled_volume_usd_micros: 1_000_000_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 40,
    },
    VolumeTier {
        tier: 7,
        min_daily_settled_volume_usd_micros: 5_000_000_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 30,
    },
    VolumeTier {
        tier: 8,
        min_daily_settled_volume_usd_micros: 10_000_000_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 20,
    },
    VolumeTier {
        tier: 9,
        min_daily_settled_volume_usd_micros: 50_000_000_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 10,
    },
];

pub fn volume_tier_for_daily_settled_volume_usd_micros(volume_usd_micros: u64) -> VolumeTier {
    VOLUME_TIERS
        .iter()
        .rev()
        .find(|t| volume_usd_micros >= t.min_daily_settled_volume_usd_micros)
        .copied()
        .unwrap_or(VOLUME_TIERS[0])
}

/// Derive the stored policy for a daily volume epoch from a base policy
/// identity: flat fixed at $1.00, platform bps from the tier, operator
/// percentage and epoch preserved unchanged. Caller flat/platform values
/// in `base` are discarded.
pub fn volume_tier_policy(
    mut base: FeePolicyConfig,
    previous_day_settled_volume_usd_micros: u64,
) -> FeePolicyConfig {
    let tier =
        volume_tier_for_daily_settled_volume_usd_micros(previous_day_settled_volume_usd_micros);
    base.flat_fee_usd_micros = tier.flat_fee_usd_micros;
    base.platform_fee_bps = tier.platform_fee_bps;
    base
}

/// Resolve the one fee-terms source. A stored policy must match the requested
/// chain/operator/recipient (case-insensitive) or this fails closed; with no
/// stored policy the launch default applies. Caller fees play no part here.
pub fn resolve_fee_terms(
    stored: Option<FeePolicyConfig>,
    chain_id: u64,
    operator_collector: &str,
    recipient: &str,
) -> Result<ResolvedFeeTerms, String> {
    let policy_source = if stored.is_some() {
        "stored"
    } else {
        "default"
    };
    if let Some(policy) = &stored {
        if policy.chain_id != chain_id {
            return Err(format!(
                "stored policy chainId {} does not match requested chainId {chain_id}",
                policy.chain_id
            ));
        }
        if !policy
            .operator_collector
            .eq_ignore_ascii_case(operator_collector)
        {
            return Err(
                "stored policy operatorCollector does not match requested operatorCollector"
                    .to_string(),
            );
        }
        if !policy.recipient.eq_ignore_ascii_case(recipient) {
            return Err("stored policy recipient does not match requested recipient".to_string());
        }
    }
    let policy = select_effective_policy(stored, chain_id).map_err(|e| e.to_string())?;
    Ok(ResolvedFeeTerms {
        flat_fee_usd_micros: policy.flat_fee_usd_micros,
        platform_fee_bps: policy.platform_fee_bps,
        operator_fee_bps: policy.operator_fee_bps,
        policy_epoch: policy.epoch,
        policy_source: policy_source.to_string(),
    })
}

pub fn parse_caller_addresses(caller: &CallerTerms) -> Result<([u8; 20], [u8; 20]), String> {
    let recipient = parse_address(&caller.recipient)?;
    if recipient == ZERO_ADDRESS {
        return Err("recipient cannot be zero".to_string());
    }
    let operator_collector = match caller
        .operator_collector
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        Some(s) => parse_address(s)?,
        None => ZERO_ADDRESS,
    };
    Ok((recipient, operator_collector))
}

fn parse_min_gross(raw: Option<&str>) -> Result<u128, String> {
    match raw.filter(|s| !s.trim().is_empty()) {
        Some(s) => s
            .trim()
            .parse()
            .map_err(|_| format!("invalid minGrossAmount: {s}")),
        None => Ok(0),
    }
}

/// Build deposit terms from caller identity fields plus the one resolved
/// fee-terms source. Caller fee fields in `caller` are never read.
#[allow(clippy::too_many_arguments)]
pub fn build_terms(
    chain_id: u64,
    factory: &[u8; 20],
    init_code_hash: &[u8; 32],
    token: &[u8; 20],
    token_decimals: u8,
    caller: &CallerTerms,
    stored: Option<FeePolicyConfig>,
) -> Result<BuiltTerms, String> {
    let (recipient, operator_collector) = parse_caller_addresses(caller)?;
    let resolved = resolve_fee_terms(
        stored,
        chain_id,
        &format_eip55(&operator_collector),
        &format_eip55(&recipient),
    )?;
    let terms = DepositTermsRaw {
        recipient,
        operator_collector,
        order_id: normalize_order_id(&caller.order_id)?,
        token: *token,
        expected_decimals: token_decimals,
        flat_fee_usd_micros: resolved.flat_fee_usd_micros,
        platform_fee_bps: resolved.platform_fee_bps,
        operator_fee_bps: resolved.operator_fee_bps,
        min_gross_amount: parse_min_gross(caller.min_gross_amount.as_deref())?,
    };
    Ok(finish_build(
        chain_id,
        factory,
        init_code_hash,
        terms,
        resolved,
        caller.order_id.trim().to_string(),
        "pending".to_string(),
        "0".to_string(),
    ))
}

fn finish_build(
    chain_id: u64,
    factory: &[u8; 20],
    init_code_hash: &[u8; 32],
    terms: DepositTermsRaw,
    resolved: ResolvedFeeTerms,
    order_id: String,
    status: String,
    received_amount: String,
) -> BuiltTerms {
    let salt = derive_salt(chain_id, factory, &terms);
    let deposit_address = compute_create2_address(factory, &salt, init_code_hash);
    let snapshot = PersistedInvoiceTerms {
        chain_id,
        order_id,
        recipient: format_eip55(&terms.recipient),
        operator_collector: format_eip55(&terms.operator_collector),
        token_address: format_eip55(&terms.token),
        token_decimals: terms.expected_decimals,
        flat_fee_usd_micros: resolved.flat_fee_usd_micros,
        platform_fee_bps: resolved.platform_fee_bps,
        operator_fee_bps: resolved.operator_fee_bps,
        policy_epoch: resolved.policy_epoch,
        policy_source: resolved.policy_source.clone(),
        min_gross_amount: terms.min_gross_amount.to_string(),
        salt: format_bytes32(&salt),
        deposit_address: format_eip55(&deposit_address),
        status,
        received_amount,
    };
    BuiltTerms {
        terms,
        resolved,
        salt,
        deposit_address,
        snapshot,
    }
}

/// Rebuild terms from a persisted invoice snapshot. The current policy is
/// never consulted; a snapshot whose recomputed salt/deposit address does
/// not match the stored values fails closed.
pub fn terms_from_snapshot(
    factory: &[u8; 20],
    init_code_hash: &[u8; 32],
    snapshot: &PersistedInvoiceTerms,
) -> Result<BuiltTerms, String> {
    let recipient = parse_address(&snapshot.recipient)?;
    if recipient == ZERO_ADDRESS {
        return Err("persisted invoice recipient cannot be zero".to_string());
    }
    let operator_collector = parse_address(&snapshot.operator_collector)?;
    let token = parse_address(&snapshot.token_address)?;
    // Caps and operator/collector consistency, exactly as for a stored policy.
    FeePolicyConfig {
        chain_id: snapshot.chain_id,
        operator_collector: snapshot.operator_collector.clone(),
        recipient: snapshot.recipient.clone(),
        flat_fee_usd_micros: snapshot.flat_fee_usd_micros,
        platform_fee_bps: snapshot.platform_fee_bps,
        operator_fee_bps: snapshot.operator_fee_bps,
        epoch: snapshot.policy_epoch,
    }
    .validate()
    .map_err(|e| e.to_string())?;
    let resolved = ResolvedFeeTerms {
        flat_fee_usd_micros: snapshot.flat_fee_usd_micros,
        platform_fee_bps: snapshot.platform_fee_bps,
        operator_fee_bps: snapshot.operator_fee_bps,
        policy_epoch: snapshot.policy_epoch,
        policy_source: snapshot.policy_source.clone(),
    };
    let terms = DepositTermsRaw {
        recipient,
        operator_collector,
        order_id: normalize_order_id(&snapshot.order_id)?,
        token,
        expected_decimals: snapshot.token_decimals,
        flat_fee_usd_micros: snapshot.flat_fee_usd_micros,
        platform_fee_bps: snapshot.platform_fee_bps,
        operator_fee_bps: snapshot.operator_fee_bps,
        min_gross_amount: parse_min_gross(Some(&snapshot.min_gross_amount))?,
    };
    let built = finish_build(
        snapshot.chain_id,
        factory,
        init_code_hash,
        terms,
        resolved,
        snapshot.order_id.clone(),
        snapshot.status.clone(),
        snapshot.received_amount.clone(),
    );
    if !built.snapshot.salt.eq_ignore_ascii_case(&snapshot.salt) {
        return Err(
            "persisted invoice salt does not match recomputed salt (fail-closed)".to_string(),
        );
    }
    if !built
        .snapshot
        .deposit_address
        .eq_ignore_ascii_case(&snapshot.deposit_address)
    {
        return Err(
            "persisted invoice depositAddress does not match recomputed address (fail-closed)"
                .to_string(),
        );
    }
    Ok(built)
}

/// Invoice creation is idempotent per `(chainId, orderId)`: the same order
/// with the same recipient/operator/token/minGross returns the persisted
/// snapshot unchanged even if the policy has since changed; a different
/// recipient/operator/token/minGross for the same order is a conflict.
pub fn decide_invoice_creation(
    existing: Option<&PersistedInvoiceTerms>,
    proposed: &PersistedInvoiceTerms,
) -> InvoiceCreateDecision {
    let Some(existing) = existing else {
        return InvoiceCreateDecision::Create;
    };
    let same_identity = existing.chain_id == proposed.chain_id
        && existing.order_id == proposed.order_id
        && existing.recipient.eq_ignore_ascii_case(&proposed.recipient)
        && existing
            .operator_collector
            .eq_ignore_ascii_case(&proposed.operator_collector)
        && existing
            .token_address
            .eq_ignore_ascii_case(&proposed.token_address)
        && existing.token_decimals == proposed.token_decimals
        && existing.min_gross_amount == proposed.min_gross_amount;
    if same_identity {
        InvoiceCreateDecision::ReturnExisting
    } else {
        InvoiceCreateDecision::Conflict(format!(
            "invoice already exists for chainId {} orderId {} with different terms",
            proposed.chain_id, proposed.order_id
        ))
    }
}

fn quote_for(chain_id: u64, built: &BuiltTerms) -> Result<sweeproute_core::SplitQuote, String> {
    quote_split(&SplitRequest {
        chain_id,
        amount: built.terms.min_gross_amount.to_string(),
        has_operator: built.terms.operator_collector != ZERO_ADDRESS,
        flat_fee_usd_micros: built.resolved.flat_fee_usd_micros,
        platform_fee_bps: built.resolved.platform_fee_bps,
        operator_fee_bps: built.resolved.operator_fee_bps,
    })
    .map_err(|e| e.to_string())
}

/// Invoice creation refuses dust: minGross must be > 0 and sweepable under
/// the resolved terms.
pub fn ensure_invoice_sweepable(chain_id: u64, built: &BuiltTerms) -> Result<(), String> {
    let quote = quote_for(chain_id, built)?;
    validate_calldata_guard(&quote, built.terms.min_gross_amount, 1).map_err(|e| e.to_string())
}

fn fee_terms_json(resolved: &ResolvedFeeTerms) -> Value {
    serde_json::to_value(resolved).expect("ResolvedFeeTerms always serializes")
}

pub fn predict_response(chain_id: u64, factory: &[u8; 20], built: &BuiltTerms) -> Value {
    json!({
        "chainId": chain_id,
        "factory": format_eip55(factory),
        "token": format_eip55(&built.terms.token),
        "expectedDecimals": built.terms.expected_decimals,
        "recipient": built.snapshot.recipient,
        "operatorCollector": built.snapshot.operator_collector,
        "orderId": built.snapshot.order_id,
        "minGrossAmount": built.snapshot.min_gross_amount,
        "salt": built.snapshot.salt,
        "depositAddress": built.snapshot.deposit_address,
        "feeTerms": fee_terms_json(&built.resolved),
        "custody": "none"
    })
}

pub fn invoice_response(snapshot: &PersistedInvoiceTerms) -> Value {
    json!({
        "id": snapshot.salt,
        "chainId": snapshot.chain_id,
        "orderId": snapshot.order_id,
        "recipient": snapshot.recipient,
        "operatorCollector": snapshot.operator_collector,
        "token": snapshot.token_address,
        "expectedDecimals": snapshot.token_decimals,
        "expectedAmount": snapshot.min_gross_amount,
        "minGrossAmount": snapshot.min_gross_amount,
        "salt": snapshot.salt,
        "depositAddress": snapshot.deposit_address,
        "status": snapshot.status,
        "receivedAmount": snapshot.received_amount,
        "feeTerms": fee_terms_json(&ResolvedFeeTerms {
            flat_fee_usd_micros: snapshot.flat_fee_usd_micros,
            platform_fee_bps: snapshot.platform_fee_bps,
            operator_fee_bps: snapshot.operator_fee_bps,
            policy_epoch: snapshot.policy_epoch,
            policy_source: snapshot.policy_source.clone(),
        }),
        "custody": "none"
    })
}

pub fn calldata_sweep_response(
    chain_id: u64,
    factory: &[u8; 20],
    built: &BuiltTerms,
    min_net_amount: u128,
) -> Result<Value, String> {
    let quote = quote_for(chain_id, built)?;
    validate_calldata_guard(&quote, built.terms.min_gross_amount, min_net_amount)
        .map_err(|e| e.to_string())?;
    Ok(json!({
        "chainId": chain_id,
        "to": format_eip55(factory),
        "value": "0",
        "method": "sweep",
        "policyEpoch": built.resolved.policy_epoch,
        "feeTerms": fee_terms_json(&built.resolved),
        "salt": built.snapshot.salt,
        "depositAddress": built.snapshot.deposit_address,
        "data": encode_sweep(&SweepItemRaw { terms: built.terms.clone(), min_net_amount }),
        "custody": "none"
    }))
}

pub fn calldata_sweep_many_response(
    chain_id: u64,
    factory: &[u8; 20],
    items: &[(BuiltTerms, u128)],
) -> Result<Value, String> {
    let mut raw_items = Vec::with_capacity(items.len());
    for (built, min_net_amount) in items {
        let quote = quote_for(chain_id, built)?;
        validate_calldata_guard(&quote, built.terms.min_gross_amount, *min_net_amount)
            .map_err(|e| e.to_string())?;
        raw_items.push(SweepItemRaw {
            terms: built.terms.clone(),
            min_net_amount: *min_net_amount,
        });
    }
    Ok(json!({
        "chainId": chain_id,
        "to": format_eip55(factory),
        "value": "0",
        "method": "sweepMany",
        "itemCount": items.len(),
        "policyEpochs": items.iter().map(|(b, _)| b.resolved.policy_epoch).collect::<Vec<_>>(),
        "feeTerms": items.iter().map(|(b, _)| fee_terms_json(&b.resolved)).collect::<Vec<_>>(),
        "salts": items.iter().map(|(b, _)| b.snapshot.salt.clone()).collect::<Vec<_>>(),
        "depositAddresses": items.iter().map(|(b, _)| b.snapshot.deposit_address.clone()).collect::<Vec<_>>(),
        "data": encode_sweep_many(&raw_items),
        "custody": "none"
    }))
}

/// Fee preview from the same one source: stored policy or launch default.
/// Caller fee fields are not an input to this function at all.
pub fn fee_preview_response(
    chain_id: u64,
    amount: &str,
    operator_collector: &str,
    recipient: &str,
    stored: Option<FeePolicyConfig>,
) -> Result<Value, String> {
    let operator = parse_address(operator_collector)?;
    let _recipient = parse_address(recipient)?;
    let resolved = resolve_fee_terms(
        stored,
        chain_id,
        &format_eip55(&operator),
        &format_eip55(&_recipient),
    )?;
    let quote = quote_split(&SplitRequest {
        chain_id,
        amount: amount.to_string(),
        has_operator: operator != ZERO_ADDRESS,
        flat_fee_usd_micros: resolved.flat_fee_usd_micros,
        platform_fee_bps: resolved.platform_fee_bps,
        operator_fee_bps: resolved.operator_fee_bps,
    })
    .map_err(|e| e.to_string())?;
    let mut value = serde_json::to_value(&quote).expect("SplitQuote always serializes");
    if let Some(obj) = value.as_object_mut() {
        obj.insert("policyEpoch".to_string(), json!(resolved.policy_epoch));
        obj.insert("feeTerms".to_string(), fee_terms_json(&resolved));
    }
    Ok(value)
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
        let invoice = invoice_response(&built.snapshot);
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
        assert_ne!(
            format_bytes32(&caller_salt),
            predict["salt"].as_str().unwrap()
        );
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
        let invoice = invoice_response(&built.snapshot);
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
        assert_ne!(
            fresh.snapshot.deposit_address,
            original.snapshot.deposit_address
        );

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
        no_operator.operator_collector = "0x0000000000000000000000000000000000000000".to_string();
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
        tampered_deposit.deposit_address = "0x000000000000000000000000000000000000B002".to_string();
        assert!(terms_from_snapshot(&factory(), &init_hash(), &tampered_deposit).is_err());
        // The untampered snapshot rebuilds exactly.
        let rebuilt = terms_from_snapshot(&factory(), &init_hash(), &built.snapshot).unwrap();
        assert_eq!(rebuilt.snapshot, built.snapshot);
    }
    #[test]
    fn test_volume_tier_policy_fixed_flat_falling_bps_predict_invoice_calldata() {
        let cases: [(u64, u16); 12] = [
            (0, 100),
            (9_999, 100),
            (10_000, 90),
            (50_000, 80),
            (100_000, 70),
            (250_000, 60),
            (500_000, 50),
            (1_000_000, 40),
            (5_000_000, 30),
            (10_000_000, 20),
            (49_999_999, 20),
            (50_000_000, 10),
        ];
        let mut salts = std::collections::HashSet::new();
        for (i, (daily_usd, bps)) in cases.iter().enumerate() {
            let policy = volume_tier_policy(stored_policy(), daily_usd * 1_000_000);
            assert_eq!(policy.flat_fee_usd_micros, 1_000_000, "daily {daily_usd}");
            assert_eq!(policy.platform_fee_bps, *bps, "daily {daily_usd}");
            assert_eq!(policy.operator_fee_bps, 150, "daily {daily_usd}");
            let built = build(&format!("ord-tier-{i}"), Some(policy));
            let predict = predict_response(CHAIN, &factory(), &built);
            let invoice = invoice_response(&built.snapshot);
            let calldata = calldata_sweep_response(CHAIN, &factory(), &built, 47_000_000).unwrap();
            assert_eq!(predict["feeTerms"], invoice["feeTerms"]);
            assert_eq!(predict["feeTerms"], calldata["feeTerms"]);
            assert_eq!(predict["feeTerms"]["flatFeeUsdMicros"], 1_000_000);
            assert_eq!(predict["feeTerms"]["platformFeeBps"], *bps);
            assert_eq!(predict["feeTerms"]["operatorFeeBps"], 150);
            assert_eq!(predict["salt"], invoice["salt"]);
            assert_eq!(predict["salt"], calldata["salt"]);
            salts.insert(predict["salt"].as_str().unwrap().to_string());
        }
        assert_eq!(salts.len(), cases.len());
        assert_eq!(VOLUME_TIERS.len(), 10);
        assert_eq!(VOLUME_TIERS[0].platform_fee_bps, 100);
        assert_eq!(VOLUME_TIERS[9].platform_fee_bps, 10);
        assert!(VOLUME_TIERS
            .iter()
            .all(|t| t.flat_fee_usd_micros == 1_000_000));
    }
}
