use serde_json::{json, Value};
use sweeproute_core::evm::{
    encode_sweep_calldata, encode_sweep_many_calldata, format_eip55, parse_address, SweepItem,
    ZERO_ADDRESS,
};
use sweeproute_core::{
    payment_plane::validate_calldata_guard, quote_split, FeePolicyConfig, SplitRequest,
};

use crate::{resolve_fee_terms, BuiltTerms, PersistedInvoiceTerms, ResolvedFeeTerms};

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
    json!({
        "flatFeeUsdMicros": resolved.flat_fee_usd_micros,
        "platformFeeBps": resolved.platform_fee_bps,
        "operatorFeeBps": resolved.operator_fee_bps,
        "policyEpoch": resolved.policy_epoch,
        "policySource": resolved.policy_source,
    })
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
        "data": encode_sweep_calldata(&SweepItem { terms: built.terms, min_net_amount }),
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
        raw_items.push(SweepItem {
            terms: built.terms,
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
        "data": encode_sweep_many_calldata(&raw_items),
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
    let operator = parse_address(operator_collector).map_err(|e| e.to_string())?;
    let recipient_addr = parse_address(recipient).map_err(|e| e.to_string())?;
    let resolved = resolve_fee_terms(
        stored,
        chain_id,
        &format_eip55(&operator),
        &format_eip55(&recipient_addr),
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
    let mut value = serde_json::to_value(&quote).map_err(|e| e.to_string())?;
    if let Some(obj) = value.as_object_mut() {
        obj.insert("policyEpoch".to_string(), json!(resolved.policy_epoch));
        obj.insert("feeTerms".to_string(), fee_terms_json(&resolved));
    }
    Ok(value)
}
