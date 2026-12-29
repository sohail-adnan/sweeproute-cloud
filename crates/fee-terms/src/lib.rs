//! One fee-terms source for the Cloudflare Worker (only cloud adapter).
//!
//! Predict, fee-preview, invoice creation and sweep calldata all resolve fee
//! terms through this crate: the stored policy for
//! `(chainId, operatorCollector, recipient)` when one exists, otherwise the
//! launch default. Caller-supplied fee fields are accepted on the wire for
//! compatibility but are never used. Invoice creation persists the resolved
//! terms as a [`PersistedInvoiceTerms`] snapshot; calldata for an existing
//! invoice is rebuilt from that snapshot, never from the current policy.
//! Zero private keys, zero custody.
//!
//! Shared-core gap (CONTRACTS.md C12.F1): at the pinned shared-core
//! revision there is no fee-terms resolution API — no `FeePolicyConfig`,
//! stored-policy/default selection, persisted-snapshot rebuild, or
//! volume-tier table — so this crate remains cloud-owned on top of the
//! consumed primitives (quote, EVM, caps, registry). Moving it needs a
//! core API first; do not duplicate it into core from here.

use serde::{Deserialize, Serialize};
use sweeproute_core::evm::{
    DepositTerms, ZERO_ADDRESS, compute_create2_address, derive_salt, format_bytes32, format_eip55,
    normalize_order_id, parse_address,
};
use sweeproute_core::{
    FeePolicyConfig,
    invoice_idempotency::{InvoiceCreatePayload, framed_fingerprint, hmac_framed_fingerprint},
    payment_plane::select_effective_policy,
};

mod requests;
mod responses;
mod volume;

pub use requests::{
    CreateInvoiceReq, FeePreviewReq, JsonBodyError, PredictReq, SweepItemInput, SweepManyReq,
    SweepReq, UpsertPolicyReq, WebhookInput, parse_json_body, validate_webhook_input,
};
pub use responses::{
    calldata_sweep_many_response, calldata_sweep_response, ensure_invoice_sweepable,
    fee_preview_response, invoice_response, predict_response,
};
pub use volume::{
    VOLUME_TIERS, VolumeTier, volume_tier_for_daily_settled_volume_usd_micros, volume_tier_policy,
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

/// Typed fee-terms error (hand-rolled list row 41): core
/// errors keep their type instead of being flattened into a
/// string with `map_err(|e| e.to_string())`; the crate's own
/// message errors keep their exact text as the `Message`
/// variant's Display, so every message a caller sees is
/// unchanged.
#[derive(Debug, thiserror::Error)]
pub enum FeeTermsError {
    #[error(transparent)]
    Core(#[from] sweeproute_core::CoreError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Message(String),
}

/// Shared-core errors enter through the cloud facade's own
/// variant-for-variant conversion, so callers see one type.
impl From<sweeproute_core::shared::CoreError> for FeeTermsError {
    fn from(e: sweeproute_core::shared::CoreError) -> Self {
        FeeTermsError::Core(e.into())
    }
}

impl From<String> for FeeTermsError {
    fn from(message: String) -> Self {
        FeeTermsError::Message(message)
    }
}

impl From<&str> for FeeTermsError {
    fn from(message: &str) -> Self {
        FeeTermsError::Message(message.to_string())
    }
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
    pub terms: DepositTerms,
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

/// Resolve the one fee-terms source. A stored policy must match the requested
/// chain/operator/recipient (case-insensitive) or this fails closed; with no
/// stored policy the launch default applies. Caller fees play no part here.
pub fn resolve_fee_terms(
    stored: Option<FeePolicyConfig>,
    chain_id: u64,
    operator_collector: &str,
    recipient: &str,
) -> Result<ResolvedFeeTerms, FeeTermsError> {
    let policy_source = if stored.is_some() {
        "stored"
    } else {
        "default"
    };
    if let Some(policy) = &stored {
        if policy.chain_id != chain_id {
            return Err(FeeTermsError::Message(format!(
                "stored policy chainId {} does not match requested chainId {chain_id}",
                policy.chain_id
            )));
        }
        if !policy
            .operator_collector
            .eq_ignore_ascii_case(operator_collector)
        {
            return Err(
                "stored policy operatorCollector does not match requested operatorCollector".into(),
            );
        }
        if !policy.recipient.eq_ignore_ascii_case(recipient) {
            return Err("stored policy recipient does not match requested recipient".into());
        }
    }
    let policy = select_effective_policy(stored, chain_id)?;
    Ok(ResolvedFeeTerms {
        flat_fee_usd_micros: policy.flat_fee_usd_micros,
        platform_fee_bps: policy.platform_fee_bps,
        operator_fee_bps: policy.operator_fee_bps,
        policy_epoch: policy.epoch,
        policy_source: policy_source.to_string(),
    })
}

/// Decode a policy row from D1 storage without narrowing
/// signed database values through lossy casts.
pub fn fee_policy_from_storage(
    chain_id: i64,
    operator_collector: String,
    recipient: String,
    flat_fee_usd_micros: i64,
    platform_fee_bps: i64,
    operator_fee_bps: i64,
    epoch: i64,
) -> Result<FeePolicyConfig, FeeTermsError> {
    let policy = FeePolicyConfig {
        chain_id: u64::try_from(chain_id).map_err(|_| "stored policy chainId is negative")?,
        operator_collector,
        recipient,
        flat_fee_usd_micros: u32::try_from(flat_fee_usd_micros)
            .map_err(|_| "stored policy flatFeeUsdMicros is out of range")?,
        platform_fee_bps: u16::try_from(platform_fee_bps)
            .map_err(|_| "stored policy platformFeeBps is out of range")?,
        operator_fee_bps: u16::try_from(operator_fee_bps)
            .map_err(|_| "stored policy operatorFeeBps is out of range")?,
        epoch: u64::try_from(epoch).map_err(|_| "stored policy epoch is negative")?,
    };
    policy.validate()?;
    Ok(policy)
}

pub fn parse_caller_addresses(caller: &CallerTerms) -> Result<([u8; 20], [u8; 20]), FeeTermsError> {
    let recipient = parse_address(&caller.recipient)?;
    if recipient == ZERO_ADDRESS {
        return Err("recipient cannot be zero".into());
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

fn parse_min_gross(raw: Option<&str>) -> Result<u128, FeeTermsError> {
    match raw.filter(|s| !s.trim().is_empty()) {
        Some(s) => s
            .trim()
            .parse()
            .map_err(|_| FeeTermsError::Message(format!("invalid minGrossAmount: {s}"))),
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
) -> Result<BuiltTerms, FeeTermsError> {
    let (recipient, operator_collector) = parse_caller_addresses(caller)?;
    let resolved = resolve_fee_terms(
        stored,
        chain_id,
        &format_eip55(&operator_collector),
        &format_eip55(&recipient),
    )?;
    let terms = DepositTerms {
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
    terms: DepositTerms,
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
) -> Result<BuiltTerms, FeeTermsError> {
    let recipient = parse_address(&snapshot.recipient)?;
    if recipient == ZERO_ADDRESS {
        return Err("persisted invoice recipient cannot be zero".into());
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
    .validate()?;
    let resolved = ResolvedFeeTerms {
        flat_fee_usd_micros: snapshot.flat_fee_usd_micros,
        platform_fee_bps: snapshot.platform_fee_bps,
        operator_fee_bps: snapshot.operator_fee_bps,
        policy_epoch: snapshot.policy_epoch,
        policy_source: snapshot.policy_source.clone(),
    };
    let terms = DepositTerms {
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
        return Err("persisted invoice salt does not match recomputed salt (fail-closed)".into());
    }
    if !built
        .snapshot
        .deposit_address
        .eq_ignore_ascii_case(&snapshot.deposit_address)
    {
        return Err(
            "persisted invoice depositAddress does not match recomputed address (fail-closed)"
                .into(),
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

/// Merchant-key idempotency fingerprint (C10) for a resolved invoice
/// snapshot: merchant identity fields only, never server-resolved fees.
pub fn invoice_idempotency_fingerprint(snapshot: &PersistedInvoiceTerms) -> String {
    let order_id = normalize_order_id(&snapshot.order_id).map_or_else(
        |_| snapshot.order_id.clone(),
        |bytes| format_bytes32(&bytes),
    );
    InvoiceCreatePayload {
        chain_id: snapshot.chain_id,
        order_id: &order_id,
        recipient: &snapshot.recipient,
        operator_collector: &snapshot.operator_collector,
        token_address: &snapshot.token_address,
        token_decimals: snapshot.token_decimals,
        expected_amount: snapshot.min_gross_amount.parse().unwrap_or(0),
    }
    .fingerprint()
}

/// Idempotency fingerprint including the webhook destination (C22.E1):
/// a replay with a different or newly added webhook conflicts instead
/// of silently keeping the first destination. Built with the core
/// framed-fingerprint helpers (length-prefixed fields, domain
/// separated): the secret enters only as an HMAC key over the framed
/// URL, never plaintext, and the webhook signing function is no
/// longer borrowed as a general HMAC tool. The value is a single
/// hex digest; it differs from the previous string-glued format, so
/// a fingerprint stored by the old format resolves as a conflict,
/// never a false replay.
pub fn invoice_idempotency_fingerprint_with_webhook(
    snapshot: &PersistedInvoiceTerms,
    webhook: Option<&crate::requests::WebhookInput>,
) -> String {
    let base = invoice_idempotency_fingerprint(snapshot);
    match webhook {
        None => framed_fingerprint("sweeproute-invoice-webhook-v1", &[&base, "none"]),
        Some(wh) => {
            let secret_mac = hmac_framed_fingerprint(
                "sweeproute-webhook-secret-v1",
                wh.secret.as_bytes(),
                &[&wh.url],
            );
            framed_fingerprint(
                "sweeproute-invoice-webhook-v1",
                &[&base, "some", &wh.url, &secret_mac],
            )
        }
    }
}

#[cfg(test)]
mod tests;
