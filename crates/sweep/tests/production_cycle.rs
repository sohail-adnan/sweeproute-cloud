//! Production-path tests for P0-2 cloud half: these drive the same
//! `run_sweep_cycle` the Cloudflare Worker scheduled handler calls, with
//! an in-memory store implementing the same atomic-claim semantics as
//! the D1 SQL (proven separately against real SQLite), a fake relayer
//! honouring idempotency keys, and a fake receipt source.

use std::collections::BTreeMap;
use std::sync::Mutex;

use sweeproute_sweep::{
    BatchStatus, ClaimedInvoice, ReceiptOutcome, ReceiptSource, Relayer, RelayerOutcome,
    RelayerRequest, SweepBatchRecord, SweepCycleConfig, SweepStore, build_sweep_calldata,
    classify_relayer_http, run_sweep_cycle,
};

const CHAIN: u64 = 84532;
const NOW: u64 = 1_700_000_000;
const FACTORY: [u8; 20] = [0x1d; 20];

fn invoice(id: &str) -> ClaimedInvoice {
    let terms = sweeproute_core::evm::DepositTerms {
        recipient: sweeproute_core::evm::parse_address(
            "0x000000000000000000000000000000000000A001",
        )
        .unwrap(),
        operator_collector: sweeproute_core::evm::parse_address(
            "0x00000000000000000000000000000000000009E2",
        )
        .unwrap(),
        order_id: sweeproute_core::evm::normalize_order_id(&format!("ord-{id}")).unwrap(),
        token: sweeproute_core::evm::parse_address("0x036CbD53842c5426634e7929541eC2318f3dCF7e")
            .unwrap(),
        expected_decimals: 6,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 100,
        operator_fee_bps: 200,
        min_gross_amount: 50_000_000,
    };
    let salt = sweeproute_core::evm::derive_salt(CHAIN, &FACTORY, &terms);
    let init =
        sweeproute_core::evm::parse_bytes32(sweeproute_core::VERIFIED_INIT_CODE_HASH).unwrap();
    let deposit = sweeproute_core::evm::compute_create2_address(&FACTORY, &salt, &init);
    ClaimedInvoice {
        deposit_address: sweeproute_core::evm::format_eip55(&deposit),
        salt: sweeproute_core::evm::format_bytes32(&salt),
        id: id.to_string(),
        chain_id: CHAIN,
        order_id: format!("ord-{id}"),
        recipient: "0x000000000000000000000000000000000000A001".to_string(),
        operator_collector: "0x00000000000000000000000000000000000009E2".to_string(),
        token_address: "0x036CbD53842c5426634e7929541eC2318f3dCF7e".to_string(),
        token_decimals: 6,
        expected_amount: 50_000_000,
        received_amount: 50_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 100,
        operator_fee_bps: 200,
    }
}

#[derive(Clone, PartialEq, Debug)]
enum InvState {
    Confirmed,
    Swept,
}

#[derive(Default)]
struct Inner {
    invoices: BTreeMap<String, (ClaimedInvoice, InvState, Option<String>)>,
    batches: BTreeMap<String, SweepBatchRecord>,
    next_batch: u64,
}

#[derive(Default)]
struct MemStore {
    inner: Mutex<Inner>,
}
impl MemStore {
    fn add_confirmed(&self, inv: ClaimedInvoice) {
        self.inner
            .lock()
            .unwrap()
            .invoices
            .insert(inv.id.clone(), (inv, InvState::Confirmed, None));
    }
    fn invoice_state(&self, id: &str) -> (InvState, Option<String>) {
        let g = self.inner.lock().unwrap();
        let (_, s, b) = &g.invoices[id];
        (s.clone(), b.clone())
    }
    fn batches(&self) -> Vec<SweepBatchRecord> {
        self.inner
            .lock()
            .unwrap()
            .batches
            .values()
            .cloned()
            .collect()
    }
}

#[allow(clippy::unused_async_trait_impl)] // trait signatures require async; the in-memory doubles never await
impl SweepStore for MemStore {
    async fn open_batches(
        &self,
        chain_id: u64,
        limit: usize,
    ) -> Result<Vec<SweepBatchRecord>, String> {
        let g = self.inner.lock().unwrap();
        Ok(g.batches
            .values()
            .filter(|b| b.chain_id == chain_id && b.status.is_open())
            .take(limit)
            .cloned()
            .collect())
    }
    async fn create_claiming_batch(
        &self,
        chain_id: u64,
        now_unix: u64,
    ) -> Result<SweepBatchRecord, String> {
        let mut g = self.inner.lock().unwrap();
        g.next_batch += 1;
        let id = format!("sweep-{:032x}", g.next_batch);
        let batch = SweepBatchRecord {
            id: id.clone(),
            chain_id,
            idempotency_key: id.clone(),
            invoice_ids: vec![],
            calldata: None,
            tx_hash: None,
            status: BatchStatus::Claiming,
            attempts: 0,
            last_error: None,
            created_at_unix: now_unix,
            updated_at_unix: now_unix,
        };
        g.batches.insert(id, batch.clone());
        Ok(batch)
    }
    async fn claim_confirmed(
        &self,
        chain_id: u64,
        batch_id: &str,
        limit: usize,
    ) -> Result<Vec<ClaimedInvoice>, String> {
        // One lock = the atomic UPDATE ... WHERE confirmed AND unclaimed.
        tokio::task::yield_now().await;
        let mut g = self.inner.lock().unwrap();
        let ids: Vec<String> = g
            .invoices
            .values()
            .filter(|(inv, s, b)| {
                inv.chain_id == chain_id && *s == InvState::Confirmed && b.is_none()
            })
            .take(limit)
            .map(|(inv, _, _)| inv.id.clone())
            .collect();
        let mut out = vec![];
        for id in ids {
            let entry = g.invoices.get_mut(&id).unwrap();
            entry.2 = Some(batch_id.to_string());
            out.push(entry.0.clone());
        }
        Ok(out)
    }
    async fn claimed_invoices(&self, batch_id: &str) -> Result<Vec<ClaimedInvoice>, String> {
        let g = self.inner.lock().unwrap();
        Ok(g.invoices
            .values()
            .filter(|(_, _, b)| b.as_deref() == Some(batch_id))
            .map(|(inv, _, _)| inv.clone())
            .collect())
    }
    async fn delete_batch_if_empty(&self, batch_id: &str) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap();
        if !g
            .invoices
            .values()
            .any(|(_, _, b)| b.as_deref() == Some(batch_id))
        {
            g.batches.remove(batch_id);
        }
        Ok(())
    }
    async fn save_calldata(
        &self,
        batch_id: &str,
        invoice_ids: &[String],
        calldata: &str,
        now: u64,
    ) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap();
        let b = g.batches.get_mut(batch_id).ok_or("batch not found")?;
        b.invoice_ids = invoice_ids.to_vec();
        b.calldata = Some(calldata.to_string());
        b.status = BatchStatus::Queued;
        b.updated_at_unix = now;
        Ok(())
    }
    async fn mark_submitting(&self, batch_id: &str, now: u64) -> Result<bool, String> {
        let mut g = self.inner.lock().unwrap();
        let b = g.batches.get_mut(batch_id).ok_or("batch not found")?;
        let lease_free = matches!(
            b.status,
            BatchStatus::Queued | BatchStatus::SubmissionUnknown
        ) || (b.status == BatchStatus::Submitting
            && now.saturating_sub(b.updated_at_unix) >= 120);
        if !lease_free {
            return Ok(false);
        }
        b.status = BatchStatus::Submitting;
        b.attempts += 1;
        b.updated_at_unix = now;
        Ok(true)
    }
    async fn record_submitted(
        &self,
        batch_id: &str,
        tx_hash: &str,
        now: u64,
    ) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap();
        // Unique tx hash across batches, like the D1 unique index.
        if g.batches
            .values()
            .any(|b| b.id != batch_id && b.tx_hash.as_deref() == Some(tx_hash))
        {
            return Err("duplicate tx_hash".to_string());
        }
        let b = g.batches.get_mut(batch_id).ok_or("batch not found")?;
        b.status = BatchStatus::Submitted;
        b.tx_hash = Some(tx_hash.to_string());
        b.last_error = None;
        b.updated_at_unix = now;
        Ok(())
    }
    async fn record_submission_unknown(
        &self,
        batch_id: &str,
        error: &str,
        now: u64,
    ) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap();
        let b = g.batches.get_mut(batch_id).ok_or("batch not found")?;
        b.status = BatchStatus::SubmissionUnknown;
        b.last_error = Some(error.to_string());
        b.updated_at_unix = now;
        Ok(())
    }
    async fn record_rejected(&self, batch_id: &str, error: &str, now: u64) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap();
        let b = g.batches.get_mut(batch_id).ok_or("batch not found")?;
        b.status = BatchStatus::Queued;
        b.last_error = Some(error.to_string());
        b.updated_at_unix = now;
        Ok(())
    }
    async fn record_confirmed(&self, batch_id: &str, now: u64) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap();
        for (_, s, b) in g.invoices.values_mut() {
            if b.as_deref() == Some(batch_id) && *s == InvState::Confirmed {
                *s = InvState::Swept;
            }
        }
        let b = g.batches.get_mut(batch_id).ok_or("batch not found")?;
        b.status = BatchStatus::Confirmed;
        b.last_error = None;
        b.updated_at_unix = now;
        Ok(())
    }
    async fn record_reverted(&self, batch_id: &str, error: &str, now: u64) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap();
        for (_, s, b) in g.invoices.values_mut() {
            if b.as_deref() == Some(batch_id) && *s == InvState::Confirmed {
                *b = None;
            }
        }
        let b = g.batches.get_mut(batch_id).ok_or("batch not found")?;
        b.status = BatchStatus::Failed;
        b.last_error = Some(error.to_string());
        b.updated_at_unix = now;
        Ok(())
    }
    async fn record_failed(&self, batch_id: &str, error: &str, now: u64) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap();
        let b = g.batches.get_mut(batch_id).ok_or("batch not found")?;
        b.status = BatchStatus::Failed;
        b.last_error = Some(error.to_string());
        b.updated_at_unix = now;
        Ok(())
    }
}

#[derive(Default)]
struct FakeRelayer {
    /// idempotency_key -> tx_hash (relayer dedupes, never rebroadcasts)
    by_key: Mutex<BTreeMap<String, String>>,
    requests: Mutex<Vec<RelayerRequest>>,
    /// queued scripted outcomes consumed before the dedupe path
    script: Mutex<Vec<RelayerOutcome>>,
    broadcasts: Mutex<usize>,
}
impl FakeRelayer {
    fn script(&self, outcomes: Vec<RelayerOutcome>) {
        *self.script.lock().unwrap() = outcomes;
    }
}
#[allow(clippy::unused_async_trait_impl)] // trait signatures require async; the in-memory doubles never await
impl Relayer for FakeRelayer {
    async fn submit(&self, req: &RelayerRequest) -> RelayerOutcome {
        self.requests.lock().unwrap().push(req.clone());
        if let Some(tx) = self.by_key.lock().unwrap().get(&req.idempotency_key) {
            return RelayerOutcome::Submitted {
                tx_hash: tx.clone(),
            };
        }
        let scripted = {
            let mut s = self.script.lock().unwrap();
            if s.is_empty() {
                None
            } else {
                Some(s.remove(0))
            }
        };
        match scripted {
            Some(RelayerOutcome::Submitted { tx_hash }) => {
                *self.broadcasts.lock().unwrap() += 1;
                self.by_key
                    .lock()
                    .unwrap()
                    .insert(req.idempotency_key.clone(), tx_hash.clone());
                RelayerOutcome::Submitted { tx_hash }
            }
            Some(RelayerOutcome::Unknown { error }) => {
                // Ambiguous: the relayer DID broadcast but the reply was lost.
                *self.broadcasts.lock().unwrap() += 1;
                let tx = format!("0x{}", "ab".repeat(32));
                self.by_key
                    .lock()
                    .unwrap()
                    .insert(req.idempotency_key.clone(), tx);
                RelayerOutcome::Unknown { error }
            }
            Some(other) => other,
            None => {
                *self.broadcasts.lock().unwrap() += 1;
                let n = *self.broadcasts.lock().unwrap();
                let tx = format!("0x{n:064x}");
                self.by_key
                    .lock()
                    .unwrap()
                    .insert(req.idempotency_key.clone(), tx.clone());
                RelayerOutcome::Submitted { tx_hash: tx }
            }
        }
    }
}

struct FakeReceipts {
    outcome: Mutex<ReceiptOutcome>,
}
impl FakeReceipts {
    fn success() -> Self {
        Self {
            outcome: Mutex::new(ReceiptOutcome::Success {
                to: format!("0x{}", hex_lower(&FACTORY)),
            }),
        }
    }
}
fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut acc, b| {
        use std::fmt::Write as _;
        let _ = write!(acc, "{b:02x}");
        acc
    })
}
#[allow(clippy::unused_async_trait_impl)] // trait signatures require async; the in-memory doubles never await
impl ReceiptSource for FakeReceipts {
    async fn receipt(&self, _chain_id: u64, _tx_hash: &str) -> Result<ReceiptOutcome, String> {
        Ok(self.outcome.lock().unwrap().clone())
    }
}

fn cfg() -> SweepCycleConfig {
    SweepCycleConfig::new(CHAIN, FACTORY, NOW)
}

#[tokio::test]
async fn test_cloud_confirmed_payment_swept_exactly_once_production_cycle() {
    let store = MemStore::default();
    store.add_confirmed(invoice("inv1"));
    let relayer = FakeRelayer::default();
    let receipts = FakeReceipts::success();

    let report = run_sweep_cycle(&store, &relayer, &receipts, &cfg())
        .await
        .unwrap();
    assert_eq!(report.claimed_invoices, 1);
    assert_eq!(report.submitted, 1);
    assert_eq!(report.confirmed, 1);
    assert_eq!(store.invoice_state("inv1").0, InvState::Swept);
    assert_eq!(*relayer.broadcasts.lock().unwrap(), 1);
    let req = relayer.requests.lock().unwrap()[0].clone();
    assert_eq!(req.chain_id, CHAIN);
    assert!(
        req.data.starts_with("0xde7b4662"),
        "sweepMany calldata: {}",
        req.data
    );
    assert_eq!(req.idempotency_key, req.batch_id);

    // Second cron run: nothing re-claimed, nothing resubmitted.
    let report2 = run_sweep_cycle(&store, &relayer, &receipts, &cfg())
        .await
        .unwrap();
    assert_eq!(report2.claimed_invoices, 0);
    assert_eq!(report2.submitted, 0);
    assert_eq!(*relayer.broadcasts.lock().unwrap(), 1);
    assert_eq!(store.batches().len(), 1);
}

#[tokio::test]
async fn test_concurrent_sweep_claim_one_winner() {
    let store = MemStore::default();
    store.add_confirmed(invoice("inv1"));
    store.add_confirmed(invoice("inv2"));
    let relayer = FakeRelayer::default();
    let receipts = FakeReceipts::success();

    let c = cfg();
    let (a, b) = tokio::join!(
        run_sweep_cycle(&store, &relayer, &receipts, &c),
        run_sweep_cycle(&store, &relayer, &receipts, &c),
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(
        a.claimed_invoices + b.claimed_invoices,
        2,
        "each invoice claimed once total"
    );
    assert_eq!(
        *relayer.broadcasts.lock().unwrap(),
        1,
        "one batch broadcast"
    );
    let live: Vec<_> = store
        .batches()
        .into_iter()
        .filter(|x| x.status != BatchStatus::Failed)
        .collect();
    assert_eq!(live.len(), 1, "exactly one live batch: {live:?}");
    assert_eq!(store.invoice_state("inv1").0, InvState::Swept);
    assert_eq!(store.invoice_state("inv2").0, InvState::Swept);
}

#[tokio::test]
async fn test_sweep_retry_same_idempotency_key_returns_same_tx() {
    // HTTP classification: only 2xx + valid tx hash is submitted.
    assert!(matches!(
        classify_relayer_http(200, Some(&format!("0x{}", "11".repeat(32)))),
        RelayerOutcome::Submitted { .. }
    ));
    assert!(matches!(
        classify_relayer_http(200, None),
        RelayerOutcome::Unknown { .. }
    ));
    assert!(matches!(
        classify_relayer_http(200, Some("0x1234")),
        RelayerOutcome::Unknown { .. }
    ));
    assert!(matches!(
        classify_relayer_http(500, None),
        RelayerOutcome::Unknown { .. }
    ));
    assert!(matches!(
        classify_relayer_http(408, None),
        RelayerOutcome::Unknown { .. }
    ));
    assert!(matches!(
        classify_relayer_http(429, None),
        RelayerOutcome::Unknown { .. }
    ));
    assert!(matches!(
        classify_relayer_http(401, None),
        RelayerOutcome::Rejected { .. }
    ));
    assert!(matches!(
        classify_relayer_http(400, None),
        RelayerOutcome::Rejected { .. }
    ));

    let store = MemStore::default();
    store.add_confirmed(invoice("inv1"));
    let relayer = FakeRelayer::default();
    relayer.script(vec![RelayerOutcome::Rejected {
        error: "401 bad relayer auth".to_string(),
    }]);
    let receipts = FakeReceipts::success();

    let r1 = run_sweep_cycle(&store, &relayer, &receipts, &cfg())
        .await
        .unwrap();
    assert_eq!(r1.rejected, 1);
    assert_eq!(store.invoice_state("inv1").0, InvState::Confirmed);
    assert!(
        store.invoice_state("inv1").1.is_some(),
        "claim kept while queued"
    );

    let r2 = run_sweep_cycle(&store, &relayer, &receipts, &cfg())
        .await
        .unwrap();
    assert_eq!(r2.confirmed, 1);
    assert_eq!(store.invoice_state("inv1").0, InvState::Swept);
    let reqs = relayer.requests.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    assert_eq!(
        reqs[0].idempotency_key, reqs[1].idempotency_key,
        "same key on retry"
    );
    assert_eq!(reqs[0].data, reqs[1].data, "same calldata on retry");
    assert_eq!(*relayer.broadcasts.lock().unwrap(), 1);
    assert_eq!(
        store.batches().len(),
        1,
        "retry never creates a second batch"
    );
}

#[tokio::test]
async fn test_ambiguous_relayer_timeout_goes_submission_unknown_never_requeued() {
    let store = MemStore::default();
    store.add_confirmed(invoice("inv1"));
    let relayer = FakeRelayer::default();
    relayer.script(vec![RelayerOutcome::Unknown {
        error: "timeout after POST".to_string(),
    }]);
    let receipts = FakeReceipts::success();

    let r1 = run_sweep_cycle(&store, &relayer, &receipts, &cfg())
        .await
        .unwrap();
    assert_eq!(r1.submission_unknown, 1);
    let batch = &store.batches()[0];
    assert_eq!(batch.status, BatchStatus::SubmissionUnknown);
    assert!(batch.last_error.as_deref().unwrap().contains("timeout"));
    // Never back to the payable queue: still claimed, not re-claimable.
    assert_eq!(
        store.invoice_state("inv1"),
        (InvState::Confirmed, Some(batch.id.clone()))
    );
    assert_eq!(r1.stuck_batch_ids, vec![batch.id.clone()]);

    // Retry reuses the same key; relayer returns the original tx; one broadcast.
    let r2 = run_sweep_cycle(&store, &relayer, &receipts, &cfg())
        .await
        .unwrap();
    assert_eq!(r2.confirmed, 1);
    assert_eq!(store.invoice_state("inv1").0, InvState::Swept);
    assert_eq!(
        *relayer.broadcasts.lock().unwrap(),
        1,
        "no duplicate broadcast"
    );
    assert_eq!(store.batches().len(), 1);
    assert_eq!(
        store.batches()[0].tx_hash.as_deref(),
        Some(format!("0x{}", "ab".repeat(32)).as_str())
    );
}

#[tokio::test]
async fn test_reverted_sweep_is_reclaimable() {
    let store = MemStore::default();
    store.add_confirmed(invoice("inv1"));
    let relayer = FakeRelayer::default();
    let receipts = FakeReceipts {
        outcome: Mutex::new(ReceiptOutcome::Reverted {
            to: Some(format!("0x{}", hex_lower(&FACTORY))),
        }),
    };

    let r1 = run_sweep_cycle(&store, &relayer, &receipts, &cfg())
        .await
        .unwrap();
    assert_eq!(r1.reverted, 1);
    assert_eq!(
        store.invoice_state("inv1"),
        (InvState::Confirmed, None),
        "released for re-claim"
    );
    assert_eq!(store.batches()[0].status, BatchStatus::Failed);

    *receipts.outcome.lock().unwrap() = ReceiptOutcome::Success {
        to: format!("0x{}", hex_lower(&FACTORY)),
    };
    let r2 = run_sweep_cycle(&store, &relayer, &receipts, &cfg())
        .await
        .unwrap();
    assert_eq!(r2.confirmed, 1);
    assert_eq!(store.invoice_state("inv1").0, InvState::Swept);
    assert_eq!(store.batches().len(), 2, "new batch after revert");
    assert_ne!(
        store.batches()[0].idempotency_key,
        store.batches()[1].idempotency_key
    );
}

#[tokio::test]
async fn test_restart_after_confirmation_still_sweeps_once() {
    // Simulate: payment confirmed, process dies before any sweep; a fresh
    // cycle (new relayer/receipt clients, same persisted store) sweeps it.
    let store = MemStore::default();
    store.add_confirmed(invoice("inv1"));
    {
        let relayer = FakeRelayer::default();
        let receipts = FakeReceipts {
            outcome: Mutex::new(ReceiptOutcome::Pending),
        };
        let r = run_sweep_cycle(&store, &relayer, &receipts, &cfg())
            .await
            .unwrap();
        assert_eq!(r.submitted, 1);
        assert_eq!(r.confirmed, 0);
        assert_eq!(store.invoice_state("inv1").0, InvState::Confirmed);
    }
    // Restart: known tx hash must be receipt-polled, never resubmitted.
    let relayer2 = FakeRelayer::default();
    let receipts2 = FakeReceipts::success();
    let r2 = run_sweep_cycle(&store, &relayer2, &receipts2, &cfg())
        .await
        .unwrap();
    assert_eq!(r2.confirmed, 1);
    assert_eq!(r2.submitted, 0);
    assert_eq!(
        relayer2.requests.lock().unwrap().len(),
        0,
        "no resubmission after restart"
    );
    assert_eq!(store.invoice_state("inv1").0, InvState::Swept);
    assert_eq!(store.batches().len(), 1);
}

#[tokio::test]
async fn test_restart_after_claim_resumes_same_batch_once() {
    let store = MemStore::default();
    store.add_confirmed(invoice("inv1"));
    let claimed_batch = store.create_claiming_batch(CHAIN, NOW).await.unwrap();
    assert_eq!(
        store
            .claim_confirmed(CHAIN, &claimed_batch.id, 50)
            .await
            .unwrap()
            .len(),
        1
    );

    // Simulate process death after the atomic claim but before calldata or
    // submission was persisted; the next scheduled cycle resumes this row.
    let relayer = FakeRelayer::default();
    let receipts = FakeReceipts::success();
    let report = run_sweep_cycle(&store, &relayer, &receipts, &cfg())
        .await
        .unwrap();

    assert_eq!(report.claimed_invoices, 0, "existing claim is reused");
    assert_eq!(report.submitted, 1);
    assert_eq!(report.confirmed, 1);
    assert_eq!(store.invoice_state("inv1").0, InvState::Swept);
    assert_eq!(*relayer.broadcasts.lock().unwrap(), 1);
    let batches = store.batches();
    assert_eq!(batches.len(), 1, "restart must not create another batch");
    assert_eq!(batches[0].id, claimed_batch.id);
    assert_eq!(batches[0].idempotency_key, claimed_batch.id);
}

#[tokio::test]
async fn test_receipt_for_wrong_factory_never_confirms() {
    let store = MemStore::default();
    store.add_confirmed(invoice("inv1"));
    let relayer = FakeRelayer::default();
    let receipts = FakeReceipts {
        outcome: Mutex::new(ReceiptOutcome::Success {
            to: "0x000000000000000000000000000000000000dEaD".to_string(),
        }),
    };
    let r = run_sweep_cycle(&store, &relayer, &receipts, &cfg())
        .await
        .unwrap();
    assert_eq!(r.confirmed, 0);
    assert_eq!(
        store.invoice_state("inv1").0,
        InvState::Confirmed,
        "never falsely swept"
    );
    let batch = &store.batches()[0];
    assert_eq!(batch.status, BatchStatus::SubmissionUnknown);
    assert_eq!(
        store.invoice_state("inv1").1.as_deref(),
        Some(batch.id.as_str()),
        "wrong-factory receipt must not release the claim"
    );
    assert!(batch.last_error.as_deref().unwrap().contains("factory"));
    assert_eq!(r.stuck_batch_ids, vec![batch.id.clone()]);
}

#[tokio::test]
async fn test_reverted_receipt_without_factory_target_keeps_claim() {
    let store = MemStore::default();
    store.add_confirmed(invoice("inv1"));
    let relayer = FakeRelayer::default();
    let receipts = FakeReceipts {
        outcome: Mutex::new(ReceiptOutcome::Reverted { to: None }),
    };

    let report = run_sweep_cycle(&store, &relayer, &receipts, &cfg())
        .await
        .unwrap();

    assert_eq!(report.reverted, 0);
    assert_eq!(report.submission_unknown, 1);
    let batch = &store.batches()[0];
    assert_eq!(batch.status, BatchStatus::SubmissionUnknown);
    assert!(batch.last_error.as_deref().unwrap().contains("<missing>"));
    assert_eq!(
        store.invoice_state("inv1"),
        (InvState::Confirmed, Some(batch.id.clone())),
        "an unverified revert must not make the invoice re-claimable"
    );
    assert_eq!(report.stuck_batch_ids, vec![batch.id.clone()]);
}

#[tokio::test]
async fn test_reverted_receipt_for_wrong_factory_keeps_claim() {
    let store = MemStore::default();
    store.add_confirmed(invoice("inv1"));
    let relayer = FakeRelayer::default();
    let receipts = FakeReceipts {
        outcome: Mutex::new(ReceiptOutcome::Reverted {
            to: Some("0x000000000000000000000000000000000000dEaD".to_string()),
        }),
    };

    let report = run_sweep_cycle(&store, &relayer, &receipts, &cfg())
        .await
        .unwrap();

    assert_eq!(report.reverted, 0);
    assert_eq!(report.submission_unknown, 1);
    let batch = &store.batches()[0];
    assert_eq!(batch.status, BatchStatus::SubmissionUnknown);
    assert_eq!(
        store.invoice_state("inv1"),
        (InvState::Confirmed, Some(batch.id.clone())),
        "a different factory's revert must not release the claim"
    );
}

#[tokio::test]
async fn test_stuck_sweep_batch_is_visible() {
    let store = MemStore::default();
    store.add_confirmed(invoice("inv1"));
    let relayer = FakeRelayer::default();
    relayer.script(vec![
        RelayerOutcome::Rejected {
            error: "401".to_string(),
        },
        RelayerOutcome::Rejected {
            error: "401".to_string(),
        },
        RelayerOutcome::Rejected {
            error: "401".to_string(),
        },
    ]);
    let receipts = FakeReceipts::success();
    let mut third_report = None;
    for attempt in 0..3 {
        let report = run_sweep_cycle(&store, &relayer, &receipts, &cfg())
            .await
            .unwrap();
        if attempt == 2 {
            third_report = Some(report);
        }
    }
    let batch = &store.batches()[0];
    assert_eq!(batch.attempts, 3);
    assert_eq!(batch.status, BatchStatus::Queued);
    assert!(batch.is_stuck(NOW, 3600), "attempts>=3 is stuck-visible");
    assert!(batch.last_error.is_some());
    assert_eq!(
        third_report.unwrap().stuck_batch_ids,
        vec![batch.id.clone()],
        "the production-cycle report must surface repeated failures"
    );
    let r = run_sweep_cycle(&store, &relayer, &receipts, &cfg())
        .await
        .unwrap();
    // 4th attempt succeeds (script exhausted) and confirms.
    assert_eq!(r.confirmed, 1);
    assert_eq!(r.stuck_batch_ids.len(), 0);
}

#[test]
fn test_duplicate_items_in_sweep_batch_rejected() {
    let inv = invoice("inv-dup");
    let err = build_sweep_calldata(CHAIN, &FACTORY, &[inv.clone(), inv]).unwrap_err();
    assert!(err.contains("duplicate invoice"), "got: {err}");
}

#[tokio::test]
async fn test_tampered_snapshot_salt_fails_closed_never_submitted() {
    // C6.E5/F3: persisted terms that do not recompute to the funded
    // salt/deposit must never reach the relayer.
    let store = MemStore::default();
    let mut inv = invoice("inv-tampered");
    inv.salt = format!("0x{}", "00".repeat(32));
    store.add_confirmed(inv);
    let relayer = FakeRelayer::default();
    let receipts = FakeReceipts::success();
    let report = run_sweep_cycle(&store, &relayer, &receipts, &cfg())
        .await
        .unwrap();
    assert_eq!(report.failed, 1);
    assert_eq!(report.submitted, 0);
    assert_eq!(*relayer.broadcasts.lock().unwrap(), 0);
    let batch = &store.batches()[0];
    assert_eq!(batch.status, BatchStatus::Failed);
    assert!(
        batch.last_error.as_deref().unwrap().contains("salt"),
        "got: {:?}",
        batch.last_error
    );
}
