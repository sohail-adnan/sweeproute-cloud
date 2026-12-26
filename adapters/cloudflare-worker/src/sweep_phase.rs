//! P0-2 exactly-once sweep phase for the Worker scheduled handler
//! (node issue #3): confirmed payments are claimed once in D1, submitted
//! once to the configured relayer under a stable idempotency key, and
//! marked swept only after a factory receipt verifies. Ambiguous relayer
//! outcomes go to `submission_unknown`, never requeued. Zero signing keys
//! here: the relayer is an external gas-only submitter.
//!
//! CAVEAT (recorded, not claimed proven): exactly-once rests on the
//! external relayer honouring `Idempotency-Key` (same key -> same txHash,
//! no second broadcast). No such relayer is proven in this repo, and the
//! receipt check verifies the factory `to` only, not swept-count logs.

use sweeproute_core::SUPPORTED_CHAINS;
use worker::*;

use crate::auth::resolve_factory;
use crate::watcher::{rpc_url_for_chain, validate_outbound_url, worker_rpc_call};

use sweeproute_sweep::{
    classify_relayer_http, run_sweep_cycle, BatchStatus, ClaimedInvoice, ReceiptOutcome,
    ReceiptSource, Relayer, RelayerOutcome, RelayerRequest, SweepBatchRecord, SweepCycleConfig,
    SweepStore, CLAIM_CONFIRMED_SQL, CONFIRM_BATCH_SQL, CONFIRM_INVOICES_SQL, CREATE_BATCH_SQL,
    RELEASE_INVOICES_SQL, REVERT_BATCH_SQL,
};

/// Permanent explicit outbound identity (C22.E4): edge bot filters have
/// rejected runtime-default user agents in front of the relayer tunnel,
/// so every relayer submission (and webhook) carries this in code.
pub(crate) const RELAYER_USER_AGENT: &str = "sweeproute-cloud-worker/1.0";

const BATCH_COLS: &str = "id, chain_id, idempotency_key, invoice_ids, calldata, tx_hash, status, \
                          attempts, last_error, created_at_unix, updated_at_unix";
const INVOICE_COLS: &str = "id, chain_id, order_id, recipient, operator_collector, token_address, \
                            token_decimals, expected_amount, received_amount, \
                            flat_fee_usd_micros, platform_fee_bps, operator_fee_bps, deposit_address, salt";

#[derive(serde::Deserialize)]
struct BatchRow {
    id: String,
    chain_id: i64,
    idempotency_key: String,
    invoice_ids: String,
    calldata: Option<String>,
    tx_hash: Option<String>,
    status: String,
    attempts: i64,
    last_error: Option<String>,
    created_at_unix: i64,
    updated_at_unix: i64,
}

impl BatchRow {
    fn into_record(self) -> std::result::Result<SweepBatchRecord, String> {
        Ok(SweepBatchRecord {
            status: BatchStatus::parse_status(&self.status)?,
            invoice_ids: serde_json::from_str(&self.invoice_ids).unwrap_or_default(),
            id: self.id,
            chain_id: self.chain_id.max(0) as u64,
            idempotency_key: self.idempotency_key,
            calldata: self.calldata,
            tx_hash: self.tx_hash,
            attempts: self.attempts.max(0) as u32,
            last_error: self.last_error,
            created_at_unix: self.created_at_unix.max(0) as u64,
            updated_at_unix: self.updated_at_unix.max(0) as u64,
        })
    }
}

#[derive(serde::Deserialize)]
struct ClaimedRow {
    id: String,
    chain_id: i64,
    order_id: String,
    recipient: String,
    operator_collector: String,
    token_address: String,
    token_decimals: i64,
    expected_amount: String,
    received_amount: String,
    flat_fee_usd_micros: i64,
    platform_fee_bps: i64,
    operator_fee_bps: i64,
    deposit_address: String,
    salt: String,
}

impl ClaimedRow {
    fn into_invoice(self) -> std::result::Result<ClaimedInvoice, String> {
        Ok(ClaimedInvoice {
            expected_amount: self
                .expected_amount
                .parse()
                .map_err(|_| "bad expected_amount")?,
            received_amount: self
                .received_amount
                .parse()
                .map_err(|_| "bad received_amount")?,
            id: self.id,
            chain_id: self.chain_id.max(0) as u64,
            order_id: self.order_id,
            recipient: self.recipient,
            operator_collector: self.operator_collector,
            token_address: self.token_address,
            token_decimals: self.token_decimals.clamp(0, 255) as u8,
            flat_fee_usd_micros: self.flat_fee_usd_micros.max(0) as u32,
            platform_fee_bps: self.platform_fee_bps.max(0) as u16,
            operator_fee_bps: self.operator_fee_bps.max(0) as u16,
            deposit_address: self.deposit_address,
            salt: self.salt,
        })
    }
}

struct D1SweepStore<'a> {
    db: &'a D1Database,
}

fn d1_err(e: Error) -> String {
    format!("D1 error: {e}")
}

impl D1SweepStore<'_> {
    async fn run(
        &self,
        sql: &str,
        binds: &[worker::wasm_bindgen::JsValue],
    ) -> std::result::Result<D1Result, String> {
        self.db
            .prepare(sql)
            .bind(binds)
            .map_err(d1_err)?
            .run()
            .await
            .map_err(d1_err)
    }
    async fn update_status(
        &self,
        batch_id: &str,
        status: &str,
        error: Option<&str>,
        now_unix: u64,
    ) -> std::result::Result<(), String> {
        self.run(
            "UPDATE sweep_batches SET status = ?2, last_error = ?3, updated_at_unix = ?4 WHERE id = ?1",
            &[
                batch_id.into(),
                status.into(),
                error.map(|e| e.into()).unwrap_or(worker::wasm_bindgen::JsValue::NULL),
                (now_unix as f64).into(),
            ],
        )
        .await?;
        Ok(())
    }
}

impl SweepStore for D1SweepStore<'_> {
    async fn open_batches(
        &self,
        chain_id: u64,
        limit: usize,
    ) -> std::result::Result<Vec<SweepBatchRecord>, String> {
        let res = self
            .db
            .prepare(format!(
                "SELECT {BATCH_COLS} FROM sweep_batches WHERE chain_id = ?1 \
                 AND status IN ('claiming','queued','submitting','submitted','submission_unknown') \
                 ORDER BY created_at_unix, id LIMIT ?2"
            ))
            .bind(&[(chain_id as f64).into(), (limit as f64).into()])
            .map_err(d1_err)?
            .all()
            .await
            .map_err(d1_err)?;
        res.results::<BatchRow>()
            .map_err(d1_err)?
            .into_iter()
            .map(|r| r.into_record())
            .collect()
    }

    async fn create_claiming_batch(
        &self,
        chain_id: u64,
        now_unix: u64,
    ) -> std::result::Result<SweepBatchRecord, String> {
        let res = self
            .db
            .prepare(CREATE_BATCH_SQL)
            .bind(&[(chain_id as f64).into(), (now_unix as f64).into()])
            .map_err(d1_err)?
            .all()
            .await
            .map_err(d1_err)?;
        let row = res
            .results::<BatchRow>()
            .map_err(d1_err)?
            .into_iter()
            .next()
            .ok_or("create sweep batch returned no row")?;
        row.into_record()
    }

    async fn claim_confirmed(
        &self,
        chain_id: u64,
        batch_id: &str,
        limit: usize,
    ) -> std::result::Result<Vec<ClaimedInvoice>, String> {
        let res = self
            .db
            .prepare(CLAIM_CONFIRMED_SQL)
            .bind(&[
                batch_id.into(),
                (chain_id as f64).into(),
                (limit as f64).into(),
            ])
            .map_err(d1_err)?
            .all()
            .await
            .map_err(d1_err)?;
        res.results::<ClaimedRow>()
            .map_err(d1_err)?
            .into_iter()
            .map(|r| r.into_invoice())
            .collect()
    }

    async fn claimed_invoices(
        &self,
        batch_id: &str,
    ) -> std::result::Result<Vec<ClaimedInvoice>, String> {
        let res = self
            .db
            .prepare(format!(
                "SELECT {INVOICE_COLS} FROM invoices WHERE sweep_batch_id = ?1 ORDER BY id"
            ))
            .bind(&[batch_id.into()])
            .map_err(d1_err)?
            .all()
            .await
            .map_err(d1_err)?;
        res.results::<ClaimedRow>()
            .map_err(d1_err)?
            .into_iter()
            .map(|r| r.into_invoice())
            .collect()
    }

    async fn delete_batch_if_empty(&self, batch_id: &str) -> std::result::Result<(), String> {
        self.run(
            "DELETE FROM sweep_batches WHERE id = ?1 AND status = 'claiming' \
             AND NOT EXISTS (SELECT 1 FROM invoices WHERE sweep_batch_id = ?1)",
            &[batch_id.into()],
        )
        .await?;
        Ok(())
    }

    async fn save_calldata(
        &self,
        batch_id: &str,
        invoice_ids: &[String],
        calldata: &str,
        now_unix: u64,
    ) -> std::result::Result<(), String> {
        let ids_json = serde_json::to_string(invoice_ids).unwrap_or_else(|_| "[]".to_string());
        self.run(
            "UPDATE sweep_batches SET invoice_ids = ?2, calldata = ?3, status = 'queued', \
             updated_at_unix = ?4 WHERE id = ?1 AND calldata IS NULL",
            &[
                batch_id.into(),
                ids_json.into(),
                calldata.into(),
                (now_unix as f64).into(),
            ],
        )
        .await?;
        Ok(())
    }

    async fn mark_submitting(
        &self,
        batch_id: &str,
        now_unix: u64,
    ) -> std::result::Result<bool, String> {
        // Submission lease: queued/unknown always; a crashed 'submitting'
        // only after 120s, so concurrent cron runs cannot both POST.
        let res = self
            .run(
                "UPDATE sweep_batches SET status = 'submitting', attempts = attempts + 1, \
                 updated_at_unix = ?2 WHERE id = ?1 AND (status IN ('queued','submission_unknown') \
                 OR (status = 'submitting' AND updated_at_unix <= ?2 - 120))",
                &[batch_id.into(), (now_unix as f64).into()],
            )
            .await?;
        Ok(res
            .meta()
            .map_err(d1_err)?
            .and_then(|m| m.changes)
            .unwrap_or(0)
            > 0)
    }

    async fn record_submitted(
        &self,
        batch_id: &str,
        tx_hash: &str,
        now_unix: u64,
    ) -> std::result::Result<(), String> {
        self.run(
            "UPDATE sweep_batches SET status = 'submitted', tx_hash = ?2, last_error = NULL, \
             updated_at_unix = ?3 WHERE id = ?1",
            &[batch_id.into(), tx_hash.into(), (now_unix as f64).into()],
        )
        .await?;
        Ok(())
    }

    async fn record_submission_unknown(
        &self,
        batch_id: &str,
        error: &str,
        now_unix: u64,
    ) -> std::result::Result<(), String> {
        self.update_status(batch_id, "submission_unknown", Some(error), now_unix)
            .await
    }

    async fn record_rejected(
        &self,
        batch_id: &str,
        error: &str,
        now_unix: u64,
    ) -> std::result::Result<(), String> {
        self.update_status(batch_id, "queued", Some(error), now_unix)
            .await
    }

    async fn record_confirmed(
        &self,
        batch_id: &str,
        now_unix: u64,
    ) -> std::result::Result<(), String> {
        let stmts = vec![
            self.db
                .prepare(CONFIRM_BATCH_SQL)
                .bind(&[batch_id.into(), (now_unix as f64).into()])
                .map_err(d1_err)?,
            self.db
                .prepare(CONFIRM_INVOICES_SQL)
                .bind(&[batch_id.into()])
                .map_err(d1_err)?,
        ];
        self.db.batch(stmts).await.map_err(d1_err)?;
        Ok(())
    }

    async fn record_reverted(
        &self,
        batch_id: &str,
        error: &str,
        now_unix: u64,
    ) -> std::result::Result<(), String> {
        let stmts = vec![
            self.db
                .prepare(REVERT_BATCH_SQL)
                .bind(&[batch_id.into(), error.into(), (now_unix as f64).into()])
                .map_err(d1_err)?,
            self.db
                .prepare(RELEASE_INVOICES_SQL)
                .bind(&[batch_id.into()])
                .map_err(d1_err)?,
        ];
        self.db.batch(stmts).await.map_err(d1_err)?;
        Ok(())
    }

    async fn record_failed(
        &self,
        batch_id: &str,
        error: &str,
        now_unix: u64,
    ) -> std::result::Result<(), String> {
        self.update_status(batch_id, "failed", Some(error), now_unix)
            .await
    }
}

struct HttpRelayer {
    url: String,
    auth_token: String,
}

impl Relayer for HttpRelayer {
    async fn submit(&self, req: &RelayerRequest) -> RelayerOutcome {
        let headers = Headers::new();
        let setup = (|| -> Result<()> {
            headers.set("Content-Type", "application/json")?;
            headers.set("User-Agent", RELAYER_USER_AGENT)?;
            headers.set("Authorization", &format!("Bearer {}", self.auth_token))?;
            headers.set("Idempotency-Key", &req.idempotency_key)?;
            Ok(())
        })();
        if let Err(e) = setup {
            return RelayerOutcome::Rejected {
                error: format!("relayer header setup: {e}"),
            };
        }
        let body = serde_json::json!({
            "batchId": req.batch_id,
            "idempotencyKey": req.idempotency_key,
            "chainId": req.chain_id,
            "to": req.to,
            "value": "0",
            "data": req.data,
        })
        .to_string();
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_redirect(RequestRedirect::Manual)
            .with_body(Some(body.into()));
        let request = match Request::new_with_init(&self.url, &init) {
            Ok(r) => r,
            Err(e) => {
                return RelayerOutcome::Rejected {
                    error: format!("bad relayer URL: {e}"),
                };
            }
        };
        // Any transport failure after this point is ambiguous: the relayer
        // may have broadcast. Never requeue; retry reuses the same key.
        let mut resp = match Fetch::Request(request).send().await {
            Ok(r) => r,
            Err(e) => {
                return RelayerOutcome::Unknown {
                    error: format!("relayer transport error (may have broadcast): {e}"),
                };
            }
        };
        let status = resp.status_code();
        let tx_hash = resp.json::<serde_json::Value>().await.ok().and_then(|v| {
            v.get("txHash")
                .or_else(|| v.get("tx_hash"))
                .and_then(|t| t.as_str())
                .map(|s| s.to_string())
        });
        classify_relayer_http(status, tx_hash.as_deref())
    }
}

struct RpcReceipts {
    rpc_url: String,
}

impl ReceiptSource for RpcReceipts {
    async fn receipt(
        &self,
        _chain_id: u64,
        tx_hash: &str,
    ) -> std::result::Result<ReceiptOutcome, String> {
        let val = worker_rpc_call(
            &self.rpc_url,
            "eth_getTransactionReceipt",
            serde_json::json!([tx_hash]),
        )
        .await
        .map_err(|e| format!("receipt RPC: {e}"))?;
        if val.is_null() {
            return Ok(ReceiptOutcome::Pending);
        }
        let to = val
            .get("to")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        match val.get("status").and_then(|v| v.as_str()) {
            Some("0x1") => Ok(ReceiptOutcome::Success {
                to: to.ok_or("receipt success without to")?,
            }),
            Some("0x0") => Ok(ReceiptOutcome::Reverted { to }),
            other => Err(format!("receipt with unknown status: {other:?}")),
        }
    }
}

pub(crate) async fn run_sweep_phase(env: &Env, db: &D1Database, now_unix: u64) {
    let relayer_url = env
        .var("RELAYER_URL")
        .ok()
        .map(|v| v.to_string())
        .filter(|s| !s.trim().is_empty());
    let relayer_token = env
        .secret("RELAYER_AUTH_TOKEN")
        .ok()
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty());
    let (Some(relayer_url), Some(relayer_token)) = (relayer_url, relayer_token) else {
        // Fail visible, never claim what we cannot submit: confirmed
        // invoices stay confirmed and listed until a relayer is configured.
        console_log!(
            "sweep phase skipped: RELAYER_URL / RELAYER_AUTH_TOKEN not configured; \
             confirmed invoices remain unswept and visible via /v1/invoices + /v1/sweeps"
        );
        return;
    };
    if !validate_outbound_url(&relayer_url) {
        console_log!(
            "sweep phase skipped: RELAYER_URL must be public https (or exact local testnet http)"
        );
        return;
    }
    let store = D1SweepStore { db };
    let relayer = HttpRelayer {
        url: relayer_url,
        auth_token: relayer_token,
    };
    for chain in SUPPORTED_CHAINS {
        let Ok(factory) = resolve_factory(env, chain.chain_id) else {
            continue;
        };
        let Some(rpc_url) = rpc_url_for_chain(env, chain.chain_id) else {
            continue;
        };
        let receipts = RpcReceipts { rpc_url };
        let cfg = SweepCycleConfig::new(chain.chain_id, factory, now_unix);
        match run_sweep_cycle(&store, &relayer, &receipts, &cfg).await {
            Ok(report) => {
                if report.batches_processed > 0 || !report.stuck_batch_ids.is_empty() {
                    console_log!(
                        "sweep cycle chain {}: claimed={} submitted={} confirmed={} \
                         reverted={} unknown={} rejected={} failed={} stuck={:?}",
                        chain.chain_id,
                        report.claimed_invoices,
                        report.submitted,
                        report.confirmed,
                        report.reverted,
                        report.submission_unknown,
                        report.rejected,
                        report.failed,
                        report.stuck_batch_ids
                    );
                }
            }
            Err(e) => console_log!("sweep cycle chain {} failed: {}", chain.chain_id, e),
        }
    }
}

/// `GET /v1/sweeps`: batch list with stuck flag (auth enforced by caller).
pub(crate) async fn list_sweeps(env: &Env) -> Result<serde_json::Value> {
    let db = env.d1("DB")?;
    let stmt = db.prepare(
        "SELECT id, chain_id, idempotency_key, invoice_ids, tx_hash, status, attempts, \
                last_error, created_at_unix, updated_at_unix \
         FROM sweep_batches \
         ORDER BY CASE WHEN status IN ('confirmed', 'failed') THEN 1 ELSE 0 END, \
                  created_at_unix DESC, id DESC LIMIT 100",
    );
    let res = stmt.all().await?;
    let now_unix = (worker::Date::now().as_millis() / 1000) as i64;
    let mut batches = res.results::<serde_json::Value>()?;
    for b in batches.iter_mut() {
        let status = b.get("status").and_then(|v| v.as_str()).unwrap_or("");
        let attempts = b.get("attempts").and_then(|v| v.as_i64()).unwrap_or(0);
        let created = b
            .get("created_at_unix")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let open = !matches!(status, "confirmed" | "failed");
        let stuck = open
            && (status == "submission_unknown"
                || attempts >= 3
                || now_unix.saturating_sub(created) >= 3600);
        if let Some(obj) = b.as_object_mut() {
            obj.insert("stuck".to_string(), serde_json::json!(stuck));
        }
    }
    Ok(serde_json::json!({ "sweeps": batches }))
}

#[cfg(test)]
mod tests {
    use super::RELAYER_USER_AGENT;

    #[test]
    fn test_relayer_user_agent_is_permanent_browser_safe() {
        assert_eq!(RELAYER_USER_AGENT, "sweeproute-cloud-worker/1.0");
        assert!(!RELAYER_USER_AGENT.to_ascii_lowercase().contains("python"));
        assert!(!RELAYER_USER_AGENT.is_empty());
    }
}
