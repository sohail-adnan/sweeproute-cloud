//! Exactly-once sweep engine for the cloud control plane (P0-2, node issue #3).
//!
//! The Cloudflare Worker scheduled handler and the tests in
//! `crates/sweep/tests/production_cycle.rs` drive the *same*
//! [`run_sweep_cycle`] function. The Worker supplies a D1-backed
//! [`SweepStore`], an HTTP [`Relayer`] (bearer auth + `Idempotency-Key`)
//! and an RPC [`ReceiptSource`]; tests supply faithful in-memory doubles
//! plus the real D1 SQL constants below executed against SQLite.
//!
//! Zero custody / zero signing keys: this crate only builds unsigned
//! `sweepMany` calldata and asks an external relayer to submit it. The
//! relayer contract is: `POST` JSON `{batchId, idempotencyKey, chainId,
//! to, value: "0", data}` with `Authorization: Bearer <token>` and
//! `Idempotency-Key: <batch id>`; a repeat of the same key MUST return
//! the same `txHash` and MUST NOT broadcast a second transaction.

use std::future::Future;

use serde::{Deserialize, Serialize};
use sweeproute_core::{quote_split, SplitRequest, MAX_BATCH_SIZE};
use sweeproute_evm::{
    encode_sweep_many, format_eip55, normalize_order_id, parse_address, DepositTermsRaw,
    SweepItemRaw, ZERO_ADDRESS,
};

/// Atomic one-winner claim (D1/SQLite). A single UPDATE: concurrent runs
/// cannot both claim the same confirmed invoice because the second UPDATE
/// re-checks `status = 'confirmed' AND sweep_batch_id IS NULL`.
/// Params: ?1 batch_id, ?2 chain_id, ?3 limit.
pub const CLAIM_CONFIRMED_SQL: &str = "UPDATE invoices SET sweep_batch_id = ?1 \
     WHERE id IN (SELECT id FROM invoices \
                  WHERE chain_id = ?2 AND status = 'confirmed' AND sweep_batch_id IS NULL \
                  ORDER BY created_at, id LIMIT ?3) \
       AND status = 'confirmed' AND sweep_batch_id IS NULL \
     RETURNING id, chain_id, order_id, recipient, operator_collector, token_address, \
               token_decimals, expected_amount, received_amount, \
               flat_fee_usd_micros, platform_fee_bps, operator_fee_bps";

/// Batch row is created (status `claiming`) *before* claiming, so a crash
/// after claim still leaves a resumable batch. Idempotency key = batch id.
/// Params: ?1 chain_id, ?2 now_unix.
pub const CREATE_BATCH_SQL: &str = "INSERT INTO sweep_batches \
     (id, chain_id, idempotency_key, invoice_ids, calldata, status, attempts, created_at_unix, updated_at_unix) \
     VALUES ('sweep-' || lower(hex(randomblob(16))), ?1, '', '[]', NULL, 'claiming', 0, ?2, ?2) \
     RETURNING id, chain_id, idempotency_key, invoice_ids, calldata, tx_hash, status, \
               attempts, last_error, created_at_unix, updated_at_unix";

/// After creation the idempotency key is pinned to the batch id forever.
/// Param: ?1 batch_id.
pub const PIN_IDEMPOTENCY_KEY_SQL: &str =
    "UPDATE sweep_batches SET idempotency_key = id WHERE id = ?1 AND idempotency_key = ''";

/// Params: ?1 batch_id, ?2 now_unix.
pub const CONFIRM_BATCH_SQL: &str = "UPDATE sweep_batches SET status = 'confirmed', \
     last_error = NULL, updated_at_unix = ?2 WHERE id = ?1 AND status IN ('submitted', 'submission_unknown')";

/// Param: ?1 batch_id. Only invoices claimed by this batch become swept.
pub const CONFIRM_INVOICES_SQL: &str =
    "UPDATE invoices SET status = 'swept' WHERE sweep_batch_id = ?1 AND status = 'confirmed'";

/// Params: ?1 batch_id, ?2 error, ?3 now_unix.
pub const REVERT_BATCH_SQL: &str = "UPDATE sweep_batches SET status = 'failed', \
     last_error = ?2, updated_at_unix = ?3 WHERE id = ?1";

/// Param: ?1 batch_id. Reverted sweep: invoices are re-claimable.
pub const RELEASE_INVOICES_SQL: &str = "UPDATE invoices SET sweep_batch_id = NULL \
     WHERE sweep_batch_id = ?1 AND status = 'confirmed'";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchStatus {
    Claiming,
    Queued,
    Submitting,
    Submitted,
    SubmissionUnknown,
    Confirmed,
    Failed,
}

impl BatchStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            BatchStatus::Claiming => "claiming",
            BatchStatus::Queued => "queued",
            BatchStatus::Submitting => "submitting",
            BatchStatus::Submitted => "submitted",
            BatchStatus::SubmissionUnknown => "submission_unknown",
            BatchStatus::Confirmed => "confirmed",
            BatchStatus::Failed => "failed",
        }
    }
    pub fn from_str(s: &str) -> Result<Self, String> {
        Ok(match s {
            "claiming" => BatchStatus::Claiming,
            "queued" => BatchStatus::Queued,
            "submitting" => BatchStatus::Submitting,
            "submitted" => BatchStatus::Submitted,
            "submission_unknown" => BatchStatus::SubmissionUnknown,
            "confirmed" => BatchStatus::Confirmed,
            "failed" => BatchStatus::Failed,
            other => return Err(format!("unknown sweep batch status: {other}")),
        })
    }
    pub fn is_open(&self) -> bool {
        !matches!(self, BatchStatus::Confirmed | BatchStatus::Failed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimedInvoice {
    pub id: String,
    pub chain_id: u64,
    pub order_id: String,
    pub recipient: String,
    pub operator_collector: String,
    pub token_address: String,
    pub token_decimals: u8,
    pub expected_amount: u128,
    pub received_amount: u128,
    pub flat_fee_usd_micros: u32,
    pub platform_fee_bps: u16,
    pub operator_fee_bps: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SweepBatchRecord {
    pub id: String,
    pub chain_id: u64,
    pub idempotency_key: String,
    pub invoice_ids: Vec<String>,
    pub calldata: Option<String>,
    pub tx_hash: Option<String>,
    pub status: BatchStatus,
    pub attempts: u32,
    pub last_error: Option<String>,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
}

impl SweepBatchRecord {
    /// Stuck = open and either old, repeatedly attempted, or unknown.
    pub fn is_stuck(&self, now_unix: u64, stuck_after_secs: u64) -> bool {
        self.status.is_open()
            && (self.status == BatchStatus::SubmissionUnknown
                || self.attempts >= 3
                || now_unix.saturating_sub(self.created_at_unix) >= stuck_after_secs)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayerRequest {
    pub batch_id: String,
    pub idempotency_key: String,
    pub chain_id: u64,
    pub to: String,
    pub data: String,
}

/// Classification of one relayer submission attempt. `Unknown` means the
/// transaction may already be broadcast: never requeue, never use a new
/// idempotency key. `Rejected` means the relayer definitively refused
/// before broadcast (e.g. auth/validation 4xx): safe to retry same key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayerOutcome {
    Submitted { tx_hash: String },
    Rejected { error: String },
    Unknown { error: String },
}

/// Classify an HTTP relayer response. Only a 2xx carrying a well-formed
/// tx hash is `Submitted`; 4xx (except 408/429) is a definitive
/// rejection; everything else is ambiguous.
pub fn classify_relayer_http(status: u16, tx_hash: Option<&str>) -> RelayerOutcome {
    let _ = (status, tx_hash);
    RelayerOutcome::Unknown { error: "not implemented".to_string() }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptOutcome {
    Pending,
    Success { to: String },
    Reverted { to: Option<String> },
}

pub trait SweepStore: Sync {
    fn open_batches(
        &self,
        chain_id: u64,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<SweepBatchRecord>, String>> + Send;
    fn create_claiming_batch(
        &self,
        chain_id: u64,
        now_unix: u64,
    ) -> impl Future<Output = Result<SweepBatchRecord, String>> + Send;
    /// Atomically claim up to `limit` confirmed, unclaimed invoices.
    fn claim_confirmed(
        &self,
        chain_id: u64,
        batch_id: &str,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<ClaimedInvoice>, String>> + Send;
    fn claimed_invoices(
        &self,
        batch_id: &str,
    ) -> impl Future<Output = Result<Vec<ClaimedInvoice>, String>> + Send;
    fn delete_batch_if_empty(
        &self,
        batch_id: &str,
    ) -> impl Future<Output = Result<(), String>> + Send;
    fn save_calldata(
        &self,
        batch_id: &str,
        invoice_ids: &[String],
        calldata: &str,
        now_unix: u64,
    ) -> impl Future<Output = Result<(), String>> + Send;
    /// Persist `submitting` + attempts+1 BEFORE the relayer POST, so a
    /// crash mid-POST resumes as ambiguous, not as a fresh submission.
    /// Returns false when another run already holds the submission lease.
    fn mark_submitting(
        &self,
        batch_id: &str,
        now_unix: u64,
    ) -> impl Future<Output = Result<bool, String>> + Send;
    fn record_submitted(
        &self,
        batch_id: &str,
        tx_hash: &str,
        now_unix: u64,
    ) -> impl Future<Output = Result<(), String>> + Send;
    fn record_submission_unknown(
        &self,
        batch_id: &str,
        error: &str,
        now_unix: u64,
    ) -> impl Future<Output = Result<(), String>> + Send;
    fn record_rejected(
        &self,
        batch_id: &str,
        error: &str,
        now_unix: u64,
    ) -> impl Future<Output = Result<(), String>> + Send;
    /// Batch confirmed + its invoices swept (one store operation).
    fn record_confirmed(
        &self,
        batch_id: &str,
        now_unix: u64,
    ) -> impl Future<Output = Result<(), String>> + Send;
    /// Batch failed + its invoices released to confirmed/re-claimable.
    fn record_reverted(
        &self,
        batch_id: &str,
        error: &str,
        now_unix: u64,
    ) -> impl Future<Output = Result<(), String>> + Send;
    /// Batch failed, claim kept (bad terms/dust): visible, never looped.
    fn record_failed(
        &self,
        batch_id: &str,
        error: &str,
        now_unix: u64,
    ) -> impl Future<Output = Result<(), String>> + Send;
}

pub trait Relayer: Sync {
    fn submit(
        &self,
        req: &RelayerRequest,
    ) -> impl Future<Output = RelayerOutcome> + Send;
}

pub trait ReceiptSource: Sync {
    fn receipt(
        &self,
        chain_id: u64,
        tx_hash: &str,
    ) -> impl Future<Output = Result<ReceiptOutcome, String>> + Send;
}

#[derive(Debug, Clone)]
pub struct SweepCycleConfig {
    pub chain_id: u64,
    pub factory: [u8; 20],
    pub max_batch_size: usize,
    pub max_batches_per_cycle: usize,
    pub stuck_after_secs: u64,
    pub now_unix: u64,
}

impl SweepCycleConfig {
    pub fn new(chain_id: u64, factory: [u8; 20], now_unix: u64) -> Self {
        Self {
            chain_id,
            factory,
            max_batch_size: MAX_BATCH_SIZE,
            max_batches_per_cycle: 5,
            stuck_after_secs: 3600,
            now_unix,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SweepCycleReport {
    pub batches_processed: usize,
    pub claimed_invoices: usize,
    pub submitted: usize,
    pub confirmed: usize,
    pub reverted: usize,
    pub submission_unknown: usize,
    pub rejected: usize,
    pub failed: usize,
    pub stuck_batch_ids: Vec<String>,
}

/// Build deterministic `sweepMany` calldata from persisted invoice terms.
/// Fails closed on underpayment, dust/unsweepable quotes, or bad terms.
pub fn build_sweep_calldata(
    chain_id: u64,
    invoices: &[ClaimedInvoice],
) -> Result<String, String> {
    let _ = (chain_id, invoices);
    Err("not implemented".to_string())
}

/// One production sweep cycle for one chain: resume open batches first
/// (claiming/queued/submitting/submission_unknown/submitted), then claim
/// newly confirmed invoices. A batch with a known tx hash is only ever
/// receipt-polled, never resubmitted.
pub async fn run_sweep_cycle<S, R, P>(
    store: &S,
    relayer: &R,
    receipts: &P,
    cfg: &SweepCycleConfig,
) -> Result<SweepCycleReport, String>
where
    S: SweepStore,
    R: Relayer,
    P: ReceiptSource,
{
    let _ = (store, relayer, receipts, cfg);
    Err("not implemented: confirmed cloud payments are never swept".to_string())
}

// Keep imports referenced in the skeleton; the fix uses them for real.
#[allow(dead_code)]
fn _skeleton_refs() {
    let _ = quote_split;
    let _: Option<SplitRequest> = None;
    let _ = encode_sweep_many;
    let _ = format_eip55;
    let _ = normalize_order_id;
    let _ = parse_address;
    let _: Option<DepositTermsRaw> = None;
    let _: Option<SweepItemRaw> = None;
    let _ = ZERO_ADDRESS;
}
