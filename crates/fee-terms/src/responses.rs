use serde::Serialize;
use serde_json::Value;
use sweeproute_core::evm::{
    SweepItem, ZERO_ADDRESS, encode_sweep_calldata, encode_sweep_many_calldata, format_eip55,
    parse_address,
};
use sweeproute_core::{
    FeePolicyConfig, SplitQuote, SplitRequest, payment_plane::validate_calldata_guard, quote_split,
};

use crate::{BuiltTerms, PersistedInvoiceTerms, ResolvedFeeTerms, resolve_fee_terms};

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

/// Typed response views (hand-rolled list row 8): the wire
/// shapes are serde structs, not hand-built `json!` maps. Field
/// order here is the document order; serde_json maps are
/// key-sorted either way in this workspace (no preserve_order),
/// so the emitted bytes are unchanged.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FeeTermsView {
    flat_fee_usd_micros: u32,
    platform_fee_bps: u16,
    operator_fee_bps: u16,
    policy_epoch: u64,
    policy_source: String,
}

fn fee_terms_view(resolved: &ResolvedFeeTerms) -> FeeTermsView {
    FeeTermsView {
        flat_fee_usd_micros: resolved.flat_fee_usd_micros,
        platform_fee_bps: resolved.platform_fee_bps,
        operator_fee_bps: resolved.operator_fee_bps,
        policy_epoch: resolved.policy_epoch,
        policy_source: resolved.policy_source.clone(),
    }
}

fn to_json<T: Serialize>(view: &T) -> Result<Value, String> {
    serde_json::to_value(view).map_err(|e| e.to_string())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PredictResponse {
    chain_id: u64,
    factory: String,
    token: String,
    expected_decimals: u8,
    recipient: String,
    operator_collector: String,
    order_id: String,
    min_gross_amount: String,
    salt: String,
    deposit_address: String,
    fee_terms: FeeTermsView,
    custody: &'static str,
}

pub fn predict_response(
    chain_id: u64,
    factory: &[u8; 20],
    built: &BuiltTerms,
) -> Result<Value, String> {
    to_json(&PredictResponse {
        chain_id,
        factory: format_eip55(factory),
        token: format_eip55(&built.terms.token),
        expected_decimals: built.terms.expected_decimals,
        recipient: built.snapshot.recipient.clone(),
        operator_collector: built.snapshot.operator_collector.clone(),
        order_id: built.snapshot.order_id.clone(),
        min_gross_amount: built.snapshot.min_gross_amount.clone(),
        salt: built.snapshot.salt.clone(),
        deposit_address: built.snapshot.deposit_address.clone(),
        fee_terms: fee_terms_view(&built.resolved),
        custody: "none",
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InvoiceResponse {
    id: String,
    chain_id: u64,
    order_id: String,
    recipient: String,
    operator_collector: String,
    token: String,
    expected_decimals: u8,
    expected_amount: String,
    min_gross_amount: String,
    salt: String,
    deposit_address: String,
    status: String,
    received_amount: String,
    fee_terms: FeeTermsView,
    custody: &'static str,
}

pub fn invoice_response(snapshot: &PersistedInvoiceTerms) -> Result<Value, String> {
    to_json(&InvoiceResponse {
        id: snapshot.salt.clone(),
        chain_id: snapshot.chain_id,
        order_id: snapshot.order_id.clone(),
        recipient: snapshot.recipient.clone(),
        operator_collector: snapshot.operator_collector.clone(),
        token: snapshot.token_address.clone(),
        expected_decimals: snapshot.token_decimals,
        expected_amount: snapshot.min_gross_amount.clone(),
        min_gross_amount: snapshot.min_gross_amount.clone(),
        salt: snapshot.salt.clone(),
        deposit_address: snapshot.deposit_address.clone(),
        status: snapshot.status.clone(),
        received_amount: snapshot.received_amount.clone(),
        fee_terms: fee_terms_view(&ResolvedFeeTerms {
            flat_fee_usd_micros: snapshot.flat_fee_usd_micros,
            platform_fee_bps: snapshot.platform_fee_bps,
            operator_fee_bps: snapshot.operator_fee_bps,
            policy_epoch: snapshot.policy_epoch,
            policy_source: snapshot.policy_source.clone(),
        }),
        custody: "none",
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CalldataSweepResponse {
    chain_id: u64,
    to: String,
    value: &'static str,
    method: &'static str,
    policy_epoch: u64,
    fee_terms: FeeTermsView,
    salt: String,
    deposit_address: String,
    data: String,
    custody: &'static str,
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
    to_json(&CalldataSweepResponse {
        chain_id,
        to: format_eip55(factory),
        value: "0",
        method: "sweep",
        policy_epoch: built.resolved.policy_epoch,
        fee_terms: fee_terms_view(&built.resolved),
        salt: built.snapshot.salt.clone(),
        deposit_address: built.snapshot.deposit_address.clone(),
        data: encode_sweep_calldata(&SweepItem {
            terms: built.terms,
            min_net_amount,
        }),
        custody: "none",
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CalldataSweepManyResponse {
    chain_id: u64,
    to: String,
    value: &'static str,
    method: &'static str,
    item_count: usize,
    policy_epochs: Vec<u64>,
    fee_terms: Vec<FeeTermsView>,
    salts: Vec<String>,
    deposit_addresses: Vec<String>,
    data: String,
    custody: &'static str,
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
    to_json(&CalldataSweepManyResponse {
        chain_id,
        to: format_eip55(factory),
        value: "0",
        method: "sweepMany",
        item_count: items.len(),
        policy_epochs: items.iter().map(|(b, _)| b.resolved.policy_epoch).collect(),
        fee_terms: items
            .iter()
            .map(|(b, _)| fee_terms_view(&b.resolved))
            .collect(),
        salts: items.iter().map(|(b, _)| b.snapshot.salt.clone()).collect(),
        deposit_addresses: items
            .iter()
            .map(|(b, _)| b.snapshot.deposit_address.clone())
            .collect(),
        data: encode_sweep_many_calldata(&raw_items),
        custody: "none",
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FeePreviewResponse {
    #[serde(flatten)]
    quote: SplitQuote,
    policy_epoch: u64,
    fee_terms: FeeTermsView,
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
    to_json(&FeePreviewResponse {
        policy_epoch: resolved.policy_epoch,
        fee_terms: fee_terms_view(&resolved),
        quote,
    })
}
