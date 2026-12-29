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
use sweeproute_core::evm::{
    DepositTerms, SweepItem, ZERO_ADDRESS, compute_create2_address, derive_salt,
    encode_sweep_many_calldata, format_bytes32, format_eip55, normalize_order_id, parse_address,
    parse_bytes32,
};
use sweeproute_core::{MAX_BATCH_SIZE, SplitRequest, VERIFIED_INIT_CODE_HASH, quote_split};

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
               flat_fee_usd_micros, platform_fee_bps, operator_fee_bps, deposit_address, salt";

/// Batch row is created (status `claiming`) *before* claiming, so a crash
/// after claim still leaves a resumable batch. Idempotency key = batch id.
/// Params: ?1 batch id (from `new_batch_id`), ?2 chain_id, ?3 now_unix.
pub const CREATE_BATCH_SQL: &str = "INSERT INTO sweep_batches \
     (id, chain_id, idempotency_key, invoice_ids, calldata, status, attempts, created_at_unix, updated_at_unix) \
     VALUES (?1, ?2, ?1, '[]', NULL, 'claiming', 0, ?3, ?3) \
     RETURNING id, chain_id, idempotency_key, invoice_ids, calldata, tx_hash, status, \
               attempts, last_error, created_at_unix, updated_at_unix";

/// A new sweep batch ID, generated in Rust with the `uuid`
/// crate (v4) instead of inside SQL (hand-rolled list row 38):
/// `sweep-` plus the 32 lowercase hex digits of the UUID, the
/// same shape the old `randomblob` SQL produced, but visible
/// to Rust-side review and tests.
pub fn new_batch_id() -> String {
    format!("sweep-{}", uuid::Uuid::new_v4().simple())
}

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
    /// The storage name, taken from the serde `snake_case`
    /// derive on the enum (hand-rolled list row 50): the derive
    /// is the single source for both directions, so the two
    /// hand match blocks are gone.
    pub fn as_str(&self) -> String {
        match serde_json::to_value(self) {
            Ok(serde_json::Value::String(name)) => name,
            _ => String::new(),
        }
    }
    pub fn parse_status(s: &str) -> Result<Self, String> {
        serde_json::from_value(serde_json::Value::String(s.to_string()))
            .map_err(|_| format!("unknown sweep batch status: {s}"))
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
    /// Persisted snapshot binding (migration 0003): recomputed salt/deposit
    /// must match, else the batch fails closed and is never submitted.
    pub deposit_address: String,
    pub salt: String,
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
    if (200..300).contains(&status) {
        return match tx_hash {
            Some(tx) if is_tx_hash(tx) => RelayerOutcome::Submitted {
                tx_hash: tx.to_lowercase(),
            },
            _ => RelayerOutcome::Unknown {
                error: format!("relayer HTTP {status} without a valid txHash"),
            },
        };
    }
    if (400..500).contains(&status) && status != 408 && status != 429 {
        return RelayerOutcome::Rejected {
            error: format!("relayer definitively rejected submission: HTTP {status}"),
        };
    }
    RelayerOutcome::Unknown {
        error: format!("ambiguous relayer outcome: HTTP {status}"),
    }
}

pub fn is_tx_hash(s: &str) -> bool {
    // The one shared bytes32 parser: exactly 64 hex digits. It
    // also tolerates surrounding whitespace, a 0X prefix, or a
    // bare hash, which the previous hand check rejected;
    // relayer-returned hashes are unaffected.
    sweeproute_core::evm::parse_bytes32(s).is_ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptOutcome {
    Pending,
    Success { to: String },
    Reverted { to: Option<String> },
}

pub trait SweepStore {
    fn open_batches(
        &self,
        chain_id: u64,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<SweepBatchRecord>, String>>;
    fn create_claiming_batch(
        &self,
        chain_id: u64,
        now_unix: u64,
    ) -> impl Future<Output = Result<SweepBatchRecord, String>>;
    /// Atomically claim up to `limit` confirmed, unclaimed invoices.
    fn claim_confirmed(
        &self,
        chain_id: u64,
        batch_id: &str,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<ClaimedInvoice>, String>>;
    fn claimed_invoices(
        &self,
        batch_id: &str,
    ) -> impl Future<Output = Result<Vec<ClaimedInvoice>, String>>;
    fn delete_batch_if_empty(&self, batch_id: &str) -> impl Future<Output = Result<(), String>>;
    fn save_calldata(
        &self,
        batch_id: &str,
        invoice_ids: &[String],
        calldata: &str,
        now_unix: u64,
    ) -> impl Future<Output = Result<(), String>>;
    /// Persist `submitting` + attempts+1 BEFORE the relayer POST, so a
    /// crash mid-POST resumes as ambiguous, not as a fresh submission.
    /// Returns false when another run already holds the submission lease.
    fn mark_submitting(
        &self,
        batch_id: &str,
        now_unix: u64,
    ) -> impl Future<Output = Result<bool, String>>;
    fn record_submitted(
        &self,
        batch_id: &str,
        tx_hash: &str,
        now_unix: u64,
    ) -> impl Future<Output = Result<(), String>>;
    fn record_submission_unknown(
        &self,
        batch_id: &str,
        error: &str,
        now_unix: u64,
    ) -> impl Future<Output = Result<(), String>>;
    fn record_rejected(
        &self,
        batch_id: &str,
        error: &str,
        now_unix: u64,
    ) -> impl Future<Output = Result<(), String>>;
    /// Batch confirmed + its invoices swept (one store operation).
    fn record_confirmed(
        &self,
        batch_id: &str,
        now_unix: u64,
    ) -> impl Future<Output = Result<(), String>>;
    /// Batch failed + its invoices released to confirmed/re-claimable.
    fn record_reverted(
        &self,
        batch_id: &str,
        error: &str,
        now_unix: u64,
    ) -> impl Future<Output = Result<(), String>>;
    /// Batch failed, claim kept (bad terms/dust): visible, never looped.
    fn record_failed(
        &self,
        batch_id: &str,
        error: &str,
        now_unix: u64,
    ) -> impl Future<Output = Result<(), String>>;
}

pub trait Relayer {
    fn submit(&self, req: &RelayerRequest) -> impl Future<Output = RelayerOutcome>;
}

pub trait ReceiptSource {
    fn receipt(
        &self,
        chain_id: u64,
        tx_hash: &str,
    ) -> impl Future<Output = Result<ReceiptOutcome, String>>;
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
    factory: &[u8; 20],
    invoices: &[ClaimedInvoice],
) -> Result<String, String> {
    if invoices.is_empty() {
        return Err("cannot build sweep calldata for zero invoices".to_string());
    }
    if invoices.len() > MAX_BATCH_SIZE {
        return Err(format!(
            "batch size {} exceeds MAX_BATCH_SIZE={MAX_BATCH_SIZE}",
            invoices.len()
        ));
    }
    let mut sorted: Vec<&ClaimedInvoice> = invoices.iter().collect();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    // Duplicate items in one batch are rejected, never double-swept (issue #13).
    if sorted.windows(2).any(|w| w[0].id == w[1].id) {
        return Err("duplicate invoice in sweep batch".to_string());
    }
    let mut items = Vec::with_capacity(sorted.len());
    for inv in sorted {
        if inv.chain_id != chain_id {
            return Err(format!(
                "invoice {} is for chain {}, not {chain_id}",
                inv.id, inv.chain_id
            ));
        }
        if inv.expected_amount == 0 || inv.received_amount < inv.expected_amount {
            return Err(format!(
                "invoice {} underpaid: received {} < expected {}",
                inv.id, inv.received_amount, inv.expected_amount
            ));
        }
        let recipient = parse_address(&inv.recipient).map_err(|e| e.to_string())?;
        if recipient == ZERO_ADDRESS {
            return Err(format!("invoice {} recipient is zero", inv.id));
        }
        let operator_collector =
            parse_address(&inv.operator_collector).map_err(|e| e.to_string())?;
        if operator_collector == ZERO_ADDRESS && inv.operator_fee_bps != 0 {
            return Err(format!("invoice {} operator bps without collector", inv.id));
        }
        let quote = quote_split(&SplitRequest {
            chain_id,
            amount: inv.received_amount.to_string(),
            has_operator: operator_collector != ZERO_ADDRESS,
            flat_fee_usd_micros: inv.flat_fee_usd_micros,
            platform_fee_bps: inv.platform_fee_bps,
            operator_fee_bps: inv.operator_fee_bps,
        })
        .map_err(|e| e.to_string())?;
        let min_net_amount: u128 = quote
            .net_amount
            .parse()
            .map_err(|_| format!("invoice {} quote net_amount unparseable", inv.id))?;
        sweeproute_core::payment_plane::validate_calldata_guard(
            &quote,
            inv.expected_amount,
            min_net_amount,
        )
        .map_err(|e| format!("invoice {}: {e}", inv.id))?;
        let terms = DepositTerms {
            recipient,
            operator_collector,
            order_id: normalize_order_id(&inv.order_id).map_err(|e| e.to_string())?,
            token: parse_address(&inv.token_address).map_err(|e| e.to_string())?,
            expected_decimals: inv.token_decimals,
            flat_fee_usd_micros: inv.flat_fee_usd_micros,
            platform_fee_bps: inv.platform_fee_bps,
            operator_fee_bps: inv.operator_fee_bps,
            min_gross_amount: inv.expected_amount,
        };
        // Snapshot binding: the persisted salt/deposit must recompute from
        // exactly these terms, or calldata could sweep a different deposit
        // than the one that was funded. Legacy rows without a salt fail
        // closed (visible failed batch), never submit unverified terms.
        let salt = derive_salt(chain_id, factory, &terms);
        if inv.salt.is_empty() || !format_bytes32(&salt).eq_ignore_ascii_case(&inv.salt) {
            return Err(format!(
                "invoice {} persisted salt does not match recomputed salt (fail-closed)",
                inv.id
            ));
        }
        let init_hash = parse_bytes32(VERIFIED_INIT_CODE_HASH).map_err(|e| e.to_string())?;
        let deposit = compute_create2_address(factory, &salt, &init_hash);
        if !format_eip55(&deposit).eq_ignore_ascii_case(&inv.deposit_address) {
            return Err(format!(
                "invoice {} persisted depositAddress does not match recomputed address (fail-closed)",
                inv.id
            ));
        }
        items.push(SweepItem {
            terms,
            min_net_amount,
        });
    }
    Ok(encode_sweep_many_calldata(&items))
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
    let mut report = SweepCycleReport::default();
    let open = store
        .open_batches(cfg.chain_id, cfg.max_batches_per_cycle)
        .await?;
    for batch in open {
        report.batches_processed += 1;
        process_batch(store, relayer, receipts, cfg, batch, &mut report).await?;
    }
    // At most one newly-claimed batch per cycle: a sweep that reverts in
    // this cycle releases its invoices, and they must not be re-claimed
    // and resubmitted in a hot loop within the same cron run.
    if report.batches_processed < cfg.max_batches_per_cycle {
        let batch = store
            .create_claiming_batch(cfg.chain_id, cfg.now_unix)
            .await?;
        let claimed = store
            .claim_confirmed(
                cfg.chain_id,
                &batch.id,
                cfg.max_batch_size.min(MAX_BATCH_SIZE),
            )
            .await?;
        if claimed.is_empty() {
            store.delete_batch_if_empty(&batch.id).await?;
        } else {
            report.claimed_invoices += claimed.len();
            report.batches_processed += 1;
            process_batch(store, relayer, receipts, cfg, batch, &mut report).await?;
        }
    }
    let still_open = store.open_batches(cfg.chain_id, 100).await?;
    report.stuck_batch_ids = still_open
        .iter()
        .filter(|b| b.is_stuck(cfg.now_unix, cfg.stuck_after_secs))
        .map(|b| b.id.clone())
        .collect();
    Ok(report)
}

async fn process_batch<S, R, P>(
    store: &S,
    relayer: &R,
    receipts: &P,
    cfg: &SweepCycleConfig,
    batch: SweepBatchRecord,
    report: &mut SweepCycleReport,
) -> Result<(), String>
where
    S: SweepStore,
    R: Relayer,
    P: ReceiptSource,
{
    // Known tx hash: receipt polling only, never resubmit.
    if let Some(tx_hash) = batch.tx_hash.clone() {
        return poll_receipt(store, receipts, cfg, &batch.id, &tx_hash, report).await;
    }

    let calldata = if let Some(existing) = batch.calldata.clone() {
        existing
    } else {
        let mut claimed = store.claimed_invoices(&batch.id).await?;
        if claimed.is_empty() {
            // Crash after batch creation, before claim: claim now.
            claimed = store
                .claim_confirmed(
                    cfg.chain_id,
                    &batch.id,
                    cfg.max_batch_size.min(MAX_BATCH_SIZE),
                )
                .await?;
            report.claimed_invoices += claimed.len();
            if claimed.is_empty() {
                store.delete_batch_if_empty(&batch.id).await?;
                return Ok(());
            }
        }
        match build_sweep_calldata(cfg.chain_id, &cfg.factory, &claimed) {
            Ok(data) => {
                let ids: Vec<String> = claimed.iter().map(|i| i.id.clone()).collect();
                store
                    .save_calldata(&batch.id, &ids, &data, cfg.now_unix)
                    .await?;
                data
            }
            Err(e) => {
                // Bad terms/dust: keep the claim, fail visibly, never loop.
                store.record_failed(&batch.id, &e, cfg.now_unix).await?;
                report.failed += 1;
                return Ok(());
            }
        }
    };

    if !store.mark_submitting(&batch.id, cfg.now_unix).await? {
        return Ok(()); // another run holds the submission lease
    }
    let req = RelayerRequest {
        batch_id: batch.id.clone(),
        idempotency_key: if batch.idempotency_key.is_empty() {
            batch.id.clone()
        } else {
            batch.idempotency_key.clone()
        },
        chain_id: cfg.chain_id,
        to: format_eip55(&cfg.factory),
        data: calldata,
    };
    match relayer.submit(&req).await {
        RelayerOutcome::Submitted { tx_hash } if is_tx_hash(&tx_hash) => {
            let tx_hash = tx_hash.to_lowercase();
            store
                .record_submitted(&batch.id, &tx_hash, cfg.now_unix)
                .await?;
            report.submitted += 1;
            poll_receipt(store, receipts, cfg, &batch.id, &tx_hash, report).await
        }
        RelayerOutcome::Submitted { tx_hash } => {
            store
                .record_submission_unknown(
                    &batch.id,
                    &format!("relayer returned malformed txHash: {tx_hash}"),
                    cfg.now_unix,
                )
                .await?;
            report.submission_unknown += 1;
            Ok(())
        }
        RelayerOutcome::Rejected { error } => {
            store
                .record_rejected(&batch.id, &error, cfg.now_unix)
                .await?;
            report.rejected += 1;
            Ok(())
        }
        RelayerOutcome::Unknown { error } => {
            store
                .record_submission_unknown(&batch.id, &error, cfg.now_unix)
                .await?;
            report.submission_unknown += 1;
            Ok(())
        }
    }
}

async fn poll_receipt<S, P>(
    store: &S,
    receipts: &P,
    cfg: &SweepCycleConfig,
    batch_id: &str,
    tx_hash: &str,
    report: &mut SweepCycleReport,
) -> Result<(), String>
where
    S: SweepStore,
    P: ReceiptSource,
{
    match receipts.receipt(cfg.chain_id, tx_hash).await {
        Ok(ReceiptOutcome::Pending) => Ok(()),
        Ok(ReceiptOutcome::Success { to }) => {
            if to.eq_ignore_ascii_case(&format_eip55(&cfg.factory)) {
                store.record_confirmed(batch_id, cfg.now_unix).await?;
                report.confirmed += 1;
            } else {
                store
                    .record_submission_unknown(
                        batch_id,
                        &format!("receipt to {to} != factory {}", format_eip55(&cfg.factory)),
                        cfg.now_unix,
                    )
                    .await?;
                report.submission_unknown += 1;
            }
            Ok(())
        }
        Ok(ReceiptOutcome::Reverted { to })
            if !to
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case(&format_eip55(&cfg.factory))) =>
        {
            // Only a receipt to our factory proves this sweep reverted:
            // missing or different destinations keep the claim for review.
            store
                .record_submission_unknown(
                    batch_id,
                    &format!(
                        "reverted receipt to {} != factory {}",
                        to.as_deref().unwrap_or("<missing>"),
                        format_eip55(&cfg.factory)
                    ),
                    cfg.now_unix,
                )
                .await?;
            report.submission_unknown += 1;
            Ok(())
        }
        Ok(ReceiptOutcome::Reverted { .. }) => {
            store
                .record_reverted(
                    batch_id,
                    &format!("sweep tx {tx_hash} reverted on-chain"),
                    cfg.now_unix,
                )
                .await?;
            report.reverted += 1;
            Ok(())
        }
        Err(e) => {
            store
                .record_submission_unknown(
                    batch_id,
                    &format!("receipt poll failed for {tx_hash}: {e}"),
                    cfg.now_unix,
                )
                .await?;
            report.submission_unknown += 1;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_status_names_come_from_the_serde_derive() {
        for (status, name) in [
            (BatchStatus::Claiming, "claiming"),
            (BatchStatus::Queued, "queued"),
            (BatchStatus::Submitting, "submitting"),
            (BatchStatus::Submitted, "submitted"),
            (BatchStatus::SubmissionUnknown, "submission_unknown"),
            (BatchStatus::Confirmed, "confirmed"),
            (BatchStatus::Failed, "failed"),
        ] {
            assert_eq!(status.as_str(), name);
            assert_eq!(BatchStatus::parse_status(name), Ok(status));
        }
        assert!(BatchStatus::parse_status("bogus").is_err());
    }

    #[test]
    fn batch_ids_have_the_sweep_shape() {
        let a = new_batch_id();
        let b = new_batch_id();
        assert_ne!(a, b);
        let digits = a.strip_prefix("sweep-").expect("prefix");
        assert_eq!(digits.len(), 32);
        assert!(
            digits
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }
}
