//! Portable non-custodial payment control plane primitives shared by server & Cloudflare Worker.
//! Zero cloud SDK dependencies, zero private keys, strict idempotency & dust/rate-limit guards.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::secret_util::{sign_webhook_hmac_secret, SecretString};
use crate::{CoreError, FeePolicyConfig, SplitQuote};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvoiceStatus {
    Pending,
    Confirming,
    Confirmed,
    Swept,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InvoiceRecord {
    pub id: String,
    pub chain_id: u64,
    pub order_id: String,
    pub deposit_address: String,
    pub recipient: String,
    pub operator_collector: String,
    pub expected_amount: u128,
    pub received_amount: u128,
    pub confirmations_required: u64,
    pub confirmations: u64,
    pub status: InvoiceStatus,
    pub sweep_batch_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferLog {
    pub chain_id: u64,
    pub tx_hash: String,
    pub log_index: u32,
    pub block_number: u64,
    pub to_address: String,
    pub amount: u128,
    pub removed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SweepBatch {
    pub id: String,
    pub chain_id: u64,
    pub invoice_ids: Vec<String>,
    pub tx_hash: Option<String>,
    pub confirmed: bool,
    pub failed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookEvent {
    pub event_id: String,
    pub event_type: String,
    pub invoice_id: String,
    pub payload_json: String,
    pub signature_header: String,
}

/// Deterministic RFC 2104 HMAC-SHA256 webhook signature header (`t=<ts>,v1=<hex>`).
/// Delegates to the one `secret_util` implementation (subtle/secrecy/zeroize);
/// there is no second hand-rolled HMAC in the workspace.
pub fn sign_webhook_hmac(secret: &SecretString, timestamp: u64, body: &str) -> String {
    sign_webhook_hmac_secret(secret, timestamp, body)
}

pub const ERC20_TRANSFER_TOPIC: &str =
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

pub fn parse_hex_u64(s: &str) -> Result<u64, String> {
    let h = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or(s.trim());
    if h.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(h, 16).map_err(|e| format!("invalid hex u64 '{s}': {e}"))
}

pub fn parse_hex_u128(s: &str) -> Result<u128, String> {
    let h = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or(s.trim());
    let trimmed = h.trim_start_matches('0');
    if trimmed.is_empty() {
        return Ok(0);
    }
    if trimmed.len() > 32 {
        return Err(format!("uint256 overflows u128: {s}"));
    }
    u128::from_str_radix(trimmed, 16).map_err(|e| format!("invalid hex u128 '{s}': {e}"))
}

pub fn address_to_topic(addr_hex: &str) -> String {
    let clean = addr_hex
        .trim()
        .strip_prefix("0x")
        .or_else(|| addr_hex.trim().strip_prefix("0X"))
        .unwrap_or(addr_hex.trim())
        .to_lowercase();
    format!("0x{clean:0>64}")
}

pub fn parse_erc20_transfer_fields(
    chain_id: u64,
    topic0: &str,
    topic2: &str,
    data_hex: &str,
    tx_hash: &str,
    log_index_hex: &str,
    block_number_hex: &str,
    removed: bool,
) -> Option<TransferLog> {
    if !topic0.eq_ignore_ascii_case(ERC20_TRANSFER_TOPIC) {
        return None;
    }
    let clean_t2 = topic2
        .trim()
        .strip_prefix("0x")
        .or_else(|| topic2.trim().strip_prefix("0X"))?;
    if clean_t2.len() != 64 {
        return None;
    }
    let to_address = format!("0x{}", clean_t2[24..64].to_lowercase());
    let amount = parse_hex_u128(data_hex).ok()?;
    let log_index = parse_hex_u64(log_index_hex).ok()? as u32;
    let block_number = parse_hex_u64(block_number_hex).ok()?;
    let tx_clean = tx_hash.trim().to_lowercase();
    if tx_clean.len() != 66 || !tx_clean.starts_with("0x") {
        return None;
    }
    Some(TransferLog {
        chain_id,
        tx_hash: tx_clean,
        log_index,
        block_number,
        to_address,
        amount,
        removed,
    })
}

pub fn compute_confirmations(latest_block: u64, log_block: u64) -> u64 {
    if log_block == 0 || latest_block < log_block {
        0
    } else {
        latest_block - log_block + 1
    }
}

pub fn sum_transfer_amounts(amounts: impl IntoIterator<Item = u128>) -> Option<u128> {
    amounts.into_iter().try_fold(0_u128, u128::checked_add)
}

pub fn next_invoice_status(
    received: u128,
    expected: u128,
    confirmations: u64,
    required_confirmations: u64,
) -> InvoiceStatus {
    if received == 0 || received < expected {
        if received == 0 {
            InvoiceStatus::Pending
        } else {
            InvoiceStatus::Confirming
        }
    } else if confirmations >= required_confirmations {
        InvoiceStatus::Confirmed
    } else {
        InvoiceStatus::Confirming
    }
}

pub fn build_webhook_delivery(
    event_type: &str,
    invoice_id: &str,
    chain_id: u64,
    received: u128,
    confirmations: u64,
    secret: &str,
    timestamp: u64,
) -> WebhookEvent {
    let event_id = format!("{event_type}:{invoice_id}");
    let payload_json = serde_json::json!({
        "eventId": event_id,
        "event": event_type,
        "invoiceId": invoice_id,
        "chainId": chain_id,
        "receivedAmount": received.to_string(),
        "confirmations": confirmations
    })
    .to_string();
    let signature_header = sign_webhook_hmac(
        &SecretString::from(secret.to_string()),
        timestamp,
        &payload_json,
    );
    WebhookEvent {
        event_id,
        event_type: event_type.to_string(),
        invoice_id: invoice_id.to_string(),
        payload_json,
        signature_header,
    }
}

/// Refuses dust/unsweepable quotes, zero minGrossAmount, and zero minNetAmount in calldata builders.
pub fn validate_calldata_guard(
    quote: &SplitQuote,
    min_gross_amount: u128,
    min_net_amount: u128,
) -> Result<(), CoreError> {
    if min_gross_amount == 0 {
        return Err(CoreError::InvalidInteger(
            "minGrossAmount must be > 0".to_string(),
        ));
    }
    if min_net_amount == 0 {
        return Err(CoreError::InvalidInteger(
            "minNetAmount must be > 0".to_string(),
        ));
    }
    if !quote.sweepable {
        let gross = quote.gross_amount.clone();
        let total = (quote.platform_fee.parse::<u128>().unwrap_or(0))
            .saturating_add(quote.operator_fee.parse::<u128>().unwrap_or(0))
            .to_string();
        return Err(CoreError::InsufficientForFees {
            gross,
            total_fees: total,
        });
    }
    let net: u128 = quote.net_amount.parse().unwrap_or(0);
    if net == 0 || min_net_amount > net {
        return Err(CoreError::InsufficientForFees {
            gross: quote.gross_amount.clone(),
            total_fees: quote.platform_fee.clone(),
        });
    }
    Ok(())
}

/// Resolves API_AUTH_TOKEN strictly separate from ADMIN_API_TOKEN (fail-closed).
pub fn resolve_api_token(api_env: Option<&str>, admin_env: &str) -> Result<String, &'static str> {
    let api = api_env
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("API_AUTH_TOKEN must be configured (never defaults to ADMIN_API_TOKEN)")?;
    if api == admin_env.trim() {
        return Err("API_AUTH_TOKEN must differ from ADMIN_API_TOKEN");
    }
    Ok(api.to_string())
}

/// Enforces strictly monotonic policy epoch updates.
pub fn enforce_monotonic_epoch(previous_epoch: u64, next_epoch: u64) -> Result<(), &'static str> {
    if next_epoch <= previous_epoch {
        return Err("policy epoch must strictly increase");
    }
    Ok(())
}

/// Returns the stored policy if present, otherwise the protocol default for `chain_id`.
pub fn select_effective_policy(
    stored: Option<FeePolicyConfig>,
    chain_id: u64,
) -> Result<FeePolicyConfig, CoreError> {
    let p = stored.unwrap_or_else(|| FeePolicyConfig::default_launch(chain_id));
    p.validate()?;
    Ok(p)
}

/// Append-only in-memory audit log enforcing no update/delete mutation.
#[derive(Debug, Default, Clone)]
pub struct AuditTrail {
    entries: Vec<(u64, String)>,
}

impl AuditTrail {
    pub fn append(&mut self, epoch: u64, actor: &str) {
        self.entries.push((epoch, actor.to_string()));
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn try_delete(&mut self, _idx: usize) -> Result<(), &'static str> {
        Err("fee_policy_audit_log is append-only")
    }
}

/// Fixed-window per-key rate limiter: shared core's policy math
/// (`ratelimit::RateLimiter`, CORE-8, with stale-bucket eviction),
/// re-exported so Worker/Axum callers keep one import path. The local
/// copy is deleted (C12.E5, #63 lane).
pub use sweeproute_shared_core::ratelimit::RateLimiter;

/// Idempotent payment ledger implementing invoice -> watch -> confirm -> webhook -> exact-once sweep.
#[derive(Debug, Default)]
pub struct PaymentLedger {
    pub invoices: BTreeMap<String, InvoiceRecord>,
    pub events: BTreeMap<(u64, String, u32), TransferLog>,
    pub batches: BTreeMap<String, SweepBatch>,
    pub webhooks: Vec<WebhookEvent>,
    swept_invoices: HashSet<String>,
}

impl PaymentLedger {
    pub fn create_invoice(&mut self, inv: InvoiceRecord) -> Result<(), &'static str> {
        if self.invoices.contains_key(&inv.id) {
            return Err("duplicate invoice id");
        }
        self.invoices.insert(inv.id.clone(), inv);
        Ok(())
    }

    /// Idempotent on `(chain_id, tx_hash, log_index)`. Returns `true` if newly applied.
    pub fn record_transfer_log(&mut self, log: TransferLog) -> bool {
        let key = (log.chain_id, log.tx_hash.to_lowercase(), log.log_index);
        if let Some(existing) = self.events.get_mut(&key) {
            if existing.removed == log.removed {
                return false; // Replay ignored!
            }
            existing.removed = log.removed;
        } else {
            self.events.insert(key, log);
        }
        self.recompute_totals();
        true
    }

    fn recompute_totals(&mut self) {
        for inv in self.invoices.values_mut() {
            let total: u128 = self
                .events
                .values()
                .filter(|e| {
                    e.chain_id == inv.chain_id
                        && !e.removed
                        && e.to_address.eq_ignore_ascii_case(&inv.deposit_address)
                })
                .map(|e| e.amount)
                .sum();
            inv.received_amount = total;
            if inv.status != InvoiceStatus::Swept {
                if total == 0 {
                    inv.status = InvoiceStatus::Pending;
                    inv.confirmations = 0;
                } else if total >= inv.expected_amount && inv.status == InvoiceStatus::Pending {
                    inv.status = InvoiceStatus::Confirming;
                }
            }
        }
    }

    /// Updates confirmations from a real RPC block height. RPC errors (`Err`) never mark invoices paid.
    pub fn reconcile_confirmations(
        &mut self,
        chain_id: u64,
        latest_block_result: Result<u64, &str>,
        webhook_secret: &str,
        now_ts: u64,
    ) -> Result<usize, String> {
        let latest_block = latest_block_result.map_err(|e| e.to_string())?;
        let mut confirmed_now = 0usize;
        for inv in self.invoices.values_mut() {
            if inv.chain_id != chain_id || inv.status == InvoiceStatus::Swept {
                continue;
            }
            let min_block = self
                .events
                .values()
                .filter(|e| {
                    e.chain_id == chain_id
                        && !e.removed
                        && e.to_address.eq_ignore_ascii_case(&inv.deposit_address)
                })
                .map(|e| e.block_number)
                .max();
            let Some(b) = min_block else {
                inv.confirmations = 0;
                inv.status = InvoiceStatus::Pending;
                continue;
            };
            if latest_block < b || inv.received_amount < inv.expected_amount {
                continue;
            }
            let confs = latest_block - b + 1;
            inv.confirmations = confs;
            if confs >= inv.confirmations_required && inv.status != InvoiceStatus::Confirmed {
                inv.status = InvoiceStatus::Confirmed;
                self.webhooks.push(build_webhook_delivery(
                    "payment.confirmed",
                    &inv.id,
                    chain_id,
                    inv.received_amount,
                    confs,
                    webhook_secret,
                    now_ts,
                ));
                confirmed_now += 1;
            }
        }
        Ok(confirmed_now)
    }

    /// Queues confirmed, unswept invoices exactly once into a sweep batch.
    pub fn queue_sweep_once(&mut self, batch_id: &str, chain_id: u64) -> Option<SweepBatch> {
        let ids: Vec<String> = self
            .invoices
            .values()
            .filter(|i| {
                i.chain_id == chain_id
                    && i.status == InvoiceStatus::Confirmed
                    && i.sweep_batch_id.is_none()
                    && !self.swept_invoices.contains(&i.id)
            })
            .map(|i| i.id.clone())
            .collect();
        if ids.is_empty() {
            return None;
        }
        for id in &ids {
            if let Some(inv) = self.invoices.get_mut(id) {
                inv.sweep_batch_id = Some(batch_id.to_string());
            }
        }
        let batch = SweepBatch {
            id: batch_id.to_string(),
            chain_id,
            invoice_ids: ids,
            tx_hash: None,
            confirmed: false,
            failed: false,
        };
        self.batches.insert(batch_id.to_string(), batch.clone());
        Some(batch)
    }

    /// Marks batch confirmed ONLY when supplied a valid non-empty tx hash AND verified receipt success.
    pub fn confirm_sweep_receipt(
        &mut self,
        batch_id: &str,
        tx_hash: &str,
        receipt_ok: bool,
    ) -> Result<(), &'static str> {
        if tx_hash.trim().is_empty() || !tx_hash.starts_with("0x") || tx_hash.len() != 66 {
            return Err("valid 32-byte txHash required");
        }
        let batch = self.batches.get_mut(batch_id).ok_or("batch not found")?;
        if !receipt_ok {
            batch.failed = true;
            for id in &batch.invoice_ids {
                if let Some(inv) = self.invoices.get_mut(id) {
                    inv.sweep_batch_id = None;
                }
            }
            return Err("on-chain receipt reverted; batch requeued");
        }
        batch.tx_hash = Some(tx_hash.to_string());
        batch.confirmed = true;
        for id in &batch.invoice_ids {
            self.swept_invoices.insert(id.clone());
            if let Some(inv) = self.invoices.get_mut(id) {
                inv.status = InvoiceStatus::Swept;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{quote_split, SplitRequest};

    fn sample_invoice(id: &str, addr: &str) -> InvoiceRecord {
        InvoiceRecord {
            id: id.to_string(),
            chain_id: 84532,
            order_id: format!("ord-{id}"),
            deposit_address: addr.to_string(),
            recipient: "0x000000000000000000000000000000000000A001".to_string(),
            operator_collector: "0x00000000000000000000000000000000000009E2".to_string(),
            expected_amount: 50_000_000,
            received_amount: 0,
            confirmations_required: 2,
            confirmations: 0,
            status: InvoiceStatus::Pending,
            sweep_batch_id: None,
        }
    }

    #[test]
    fn test_invoice_watcher_webhook_end_to_end() {
        let mut ledger = PaymentLedger::default();
        ledger
            .create_invoice(sample_invoice(
                "inv1",
                "0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB",
            ))
            .unwrap();
        assert!(ledger.record_transfer_log(TransferLog {
            chain_id: 84532,
            tx_hash: format!("0x{}", "11".repeat(32)),
            log_index: 0,
            block_number: 100,
            to_address: "0x886720a23db65b9bb1bc49e7cc6096f024cb97ab".to_string(),
            amount: 50_000_000,
            removed: false,
        }));
        assert_eq!(
            ledger
                .reconcile_confirmations(84532, Ok(100), "whsec_test", 1_700_000_000)
                .unwrap(),
            0
        );
        assert_eq!(ledger.invoices["inv1"].status, InvoiceStatus::Confirming);
        assert_eq!(
            ledger
                .reconcile_confirmations(84532, Ok(101), "whsec_test", 1_700_000_010)
                .unwrap(),
            1
        );
        assert_eq!(ledger.invoices["inv1"].status, InvoiceStatus::Confirmed);
        assert_eq!(ledger.webhooks.len(), 1);
        assert!(ledger.webhooks[0]
            .signature_header
            .starts_with("t=1700000010,v1="));
    }

    #[test]
    fn test_payment_replay_is_idempotent() {
        let mut ledger = PaymentLedger::default();
        ledger
            .create_invoice(sample_invoice(
                "inv1",
                "0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB",
            ))
            .unwrap();
        let ev = TransferLog {
            chain_id: 84532,
            tx_hash: format!("0x{}", "22".repeat(32)),
            log_index: 3,
            block_number: 50,
            to_address: "0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB".to_string(),
            amount: 50_000_000,
            removed: false,
        };
        assert!(ledger.record_transfer_log(ev.clone()));
        assert!(!ledger.record_transfer_log(ev));
        assert_eq!(ledger.invoices["inv1"].received_amount, 50_000_000);
    }

    #[test]
    fn test_confirmed_payment_swept_exactly_once() {
        let mut ledger = PaymentLedger::default();
        ledger
            .create_invoice(sample_invoice(
                "inv1",
                "0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB",
            ))
            .unwrap();
        ledger.record_transfer_log(TransferLog {
            chain_id: 84532,
            tx_hash: format!("0x{}", "33".repeat(32)),
            log_index: 0,
            block_number: 10,
            to_address: "0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB".to_string(),
            amount: 50_000_000,
            removed: false,
        });
        ledger
            .reconcile_confirmations(84532, Ok(12), "sec", 100)
            .unwrap();
        let b1 = ledger
            .queue_sweep_once("b1", 84532)
            .expect("first batch queued");
        assert_eq!(b1.invoice_ids, vec!["inv1"]);
        assert!(ledger.queue_sweep_once("b2", 84532).is_none());
        assert!(ledger.confirm_sweep_receipt("b1", "", true).is_err());
        ledger
            .confirm_sweep_receipt("b1", &format!("0x{}", "44".repeat(32)), true)
            .unwrap();
        assert_eq!(ledger.invoices["inv1"].status, InvoiceStatus::Swept);
        assert!(ledger.queue_sweep_once("b3", 84532).is_none());
    }

    #[test]
    fn test_watcher_failure_never_marks_paid() {
        let mut ledger = PaymentLedger::default();
        ledger
            .create_invoice(sample_invoice(
                "inv1",
                "0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB",
            ))
            .unwrap();
        let res = ledger.reconcile_confirmations(84532, Err("rpc timeout"), "sec", 100);
        assert!(res.is_err());
        assert_eq!(ledger.invoices["inv1"].status, InvoiceStatus::Pending);
        assert!(ledger.webhooks.is_empty());
    }

    #[test]
    fn test_api_token_never_defaults_to_admin() {
        assert!(resolve_api_token(None, "admin-secret").is_err());
        assert!(resolve_api_token(Some(""), "admin-secret").is_err());
        assert!(resolve_api_token(Some("admin-secret"), "admin-secret").is_err());
        assert_eq!(
            resolve_api_token(Some("api-only-secret"), "admin-secret").unwrap(),
            "api-only-secret"
        );
    }

    #[test]
    fn test_rate_limit_enforced() {
        let mut rl = RateLimiter::new(2, 60);
        assert!(rl.allow("client-1", 100));
        assert!(rl.allow("client-1", 101));
        assert!(!rl.allow("client-1", 102));
        assert!(rl.allow("client-2", 102));
        assert!(rl.allow("client-1", 160));
    }

    #[test]
    fn test_calldata_refuses_dust() {
        let dust = quote_split(&SplitRequest {
            chain_id: 8453,
            amount: "500000".to_string(),
            has_operator: false,
            flat_fee_usd_micros: 1_000_000,
            platform_fee_bps: 100,
            operator_fee_bps: 0,
        })
        .unwrap();
        assert!(validate_calldata_guard(&dust, 500_000, 1).is_err());
        let ok = quote_split(&SplitRequest {
            chain_id: 8453,
            amount: "50000000".to_string(),
            has_operator: false,
            flat_fee_usd_micros: 1_000_000,
            platform_fee_bps: 100,
            operator_fee_bps: 0,
        })
        .unwrap();
        assert!(validate_calldata_guard(&ok, 50_000_000, 0).is_err());
        assert!(validate_calldata_guard(&ok, 0, 1).is_err());
        let exact_net: u128 = ok.net_amount.parse().unwrap();
        assert_eq!(exact_net, 48_500_000);
        assert!(validate_calldata_guard(&ok, 50_000_000, exact_net).is_ok());
        assert!(validate_calldata_guard(&ok, 50_000_000, exact_net + 1).is_err());
    }

    #[test]
    fn test_epoch_monotonic_and_audit_append_only() {
        assert!(enforce_monotonic_epoch(1, 2).is_ok());
        assert!(enforce_monotonic_epoch(2, 2).is_err());
        // A regression attempt is rejected just like a duplicate epoch.
        assert!(enforce_monotonic_epoch(3, 1).is_err());
        let mut audit = AuditTrail::default();
        audit.append(1, "admin-bearer");
        assert!(audit.try_delete(0).is_err());
        assert_eq!(audit.len(), 1);
    }

    #[test]
    fn test_stored_policy_is_consumed() {
        let stored = FeePolicyConfig {
            chain_id: 8453,
            operator_collector: "0x00000000000000000000000000000000000009E2".to_string(),
            recipient: "0x000000000000000000000000000000000000A001".to_string(),
            flat_fee_usd_micros: 500_000,
            platform_fee_bps: 50,
            operator_fee_bps: 150,
            epoch: 2,
        };
        let eff = select_effective_policy(Some(stored.clone()), 8453).unwrap();
        assert_eq!(eff.flat_fee_usd_micros, 500_000);
        assert_eq!(eff.platform_fee_bps, 50);
        assert_eq!(eff.operator_fee_bps, 150);
        assert_eq!(eff.epoch, 2);
    }

    #[test]
    fn test_worker_watcher_log_parsing_and_hmac_webhook() {
        let tx = format!("0x{}", "ab".repeat(32));
        let log = parse_erc20_transfer_fields(
            84532,
            ERC20_TRANSFER_TOPIC,
            &address_to_topic("0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB"),
            "0x0000000000000000000000000000000000000000000000000000000002faf080",
            &tx,
            "0x2",
            "0x64",
            false,
        )
        .unwrap();
        assert_eq!(log.amount, 50_000_000);
        assert_eq!(log.log_index, 2);
        assert_eq!(log.block_number, 100);
        assert_eq!(log.to_address, "0x886720a23db65b9bb1bc49e7cc6096f024cb97ab");
        assert!(!log.removed);

        // Non-Transfer topic ignored.
        assert!(parse_erc20_transfer_fields(
            84532,
            "0x0000000000000000000000000000000000000000000000000000000000000000",
            &address_to_topic("0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB"),
            "0x1",
            &tx,
            "0x0",
            "0x64",
            false,
        )
        .is_none());

        assert_eq!(compute_confirmations(101, 100), 2);
        assert_eq!(sum_transfer_amounts([5, 7, 11]), Some(23));
        assert_eq!(sum_transfer_amounts([u128::MAX, 1]), None);
        assert_eq!(
            next_invoice_status(0, 50_000_000, 10, 2),
            InvoiceStatus::Pending
        );
        assert_eq!(
            next_invoice_status(50_000_000, 50_000_000, 1, 2),
            InvoiceStatus::Confirming
        );
        assert_eq!(
            next_invoice_status(50_000_000, 50_000_000, 2, 2),
            InvoiceStatus::Confirmed
        );

        let wh = build_webhook_delivery(
            "payment.confirmed",
            "inv-1",
            84532,
            50_000_000,
            2,
            "sec",
            1_700_000_000,
        );
        assert!(wh.signature_header.starts_with("t=1700000000,v1="));
        assert_eq!(wh.signature_header.len(), "t=1700000000,v1=".len() + 64);
        let payload: serde_json::Value = serde_json::from_str(&wh.payload_json).unwrap();
        assert_eq!(payload["eventId"], "payment.confirmed:inv-1");
        assert_eq!(payload["invoiceId"], "inv-1");
        assert_eq!(payload["receivedAmount"], "50000000");
        let webhook_secret = SecretString::from("sec".to_string());
        assert!(crate::secret_util::verify_webhook_hmac(
            &webhook_secret,
            &wh.signature_header,
            &wh.payload_json,
            1_700_000_000,
            0
        ));
        assert!(!crate::secret_util::verify_webhook_hmac(
            &webhook_secret,
            &wh.signature_header,
            &format!("{} ", wh.payload_json),
            1_700_000_000,
            0
        ));
        let retry = build_webhook_delivery(
            "payment.confirmed",
            "inv-1",
            84532,
            50_000_000,
            2,
            "sec",
            1_700_000_001,
        );
        assert_eq!(retry.event_id, wh.event_id);
        assert_eq!(retry.payload_json, wh.payload_json);

        let escaped = build_webhook_delivery(
            "payment.confirmed\"",
            "invoice\n1",
            84532,
            50_000_000,
            2,
            "sec",
            1_700_000_000,
        );
        let escaped_payload: serde_json::Value =
            serde_json::from_str(&escaped.payload_json).unwrap();
        assert_eq!(escaped_payload["invoiceId"], "invoice\n1");
        assert_eq!(escaped_payload["event"], "payment.confirmed\"");
    }
}
