//! Wire request shapes shared by both production adapters (Axum and
//! Cloudflare Worker) so the two cannot drift. Caller-supplied fee fields
//! are accepted for wire compatibility and never used: fee terms come
//! from the stored policy or the launch default only.

use serde::Deserialize;

use crate::CallerTerms;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PredictReq {
    pub chain_id: u64,
    pub terms: CallerTerms,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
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
#[serde(rename_all = "camelCase")]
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
#[serde(rename_all = "camelCase")]
pub struct SweepReq {
    pub chain_id: u64,
    pub item: SweepItemInput,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SweepManyReq {
    pub chain_id: u64,
    pub items: Vec<SweepItemInput>,
}
