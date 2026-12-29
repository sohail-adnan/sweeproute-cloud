//! Portable non-custodial payment control plane primitives shared by server & Cloudflare Worker.
//! Zero cloud SDK dependencies, zero private keys, strict idempotency & dust/rate-limit guards.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::secret_util::{SecretString, sign_webhook_hmac_secret};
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

/// Parse exactly 20 hex bytes into the primitive-types address
/// type. (The crate's FromStr needs its std feature, whose
/// getrandom chain does not build for wasm32-unknown-unknown;
/// the hex decode is the hex crate's, the type is the library's.)
fn parse_h160(clean_hex: &str) -> Option<primitive_types::H160> {
    let bytes = hex::decode(clean_hex).ok()?;
    if bytes.len() != 20 {
        return None;
    }
    Some(primitive_types::H160::from_slice(&bytes))
}

/// The one lenient address check for RPC-returned values: a 0x
/// prefix is required, then the H160 type decides (exactly 20
/// bytes of hex, any case, no checksum rule).
pub fn is_valid_evm_address(value: &str) -> bool {
    let Some(digits) = strip_hex_prefix_strict(value) else {
        return false;
    };
    parse_h160(digits).is_some()
}

fn strip_hex_prefix_strict(s: &str) -> Option<&str> {
    s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
}

fn strip_hex_prefix(s: &str) -> &str {
    let trimmed = s.trim();
    trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed)
}

pub fn parse_hex_u64(s: &str) -> Result<u64, String> {
    let h = strip_hex_prefix(s);
    if h.is_empty() {
        return Ok(0);
    }
    let value = primitive_types::U256::from_str_radix(h, 16)
        .map_err(|e| format!("invalid hex u64 '{s}': {e}"))?;
    if value > primitive_types::U256::from(u64::MAX) {
        return Err(format!("invalid hex u64 '{s}': overflows u64"));
    }
    Ok(value.as_u64())
}

pub fn parse_hex_u128(s: &str) -> Result<u128, String> {
    let h = strip_hex_prefix(s);
    if h.trim_start_matches('0').is_empty() {
        return Ok(0);
    }
    let value = primitive_types::U256::from_str_radix(h, 16)
        .map_err(|e| format!("invalid hex u128 '{s}': {e}"))?;
    if value > primitive_types::U256::from(u128::MAX) {
        return Err(format!("uint256 overflows u128: {s}"));
    }
    Ok(value.as_u128())
}

pub fn address_to_topic(addr_hex: &str) -> String {
    let clean = strip_hex_prefix(addr_hex).to_lowercase();
    // A valid address goes through the primitive-types H160
    // type and its word conversion. The legacy left-pad remains
    // only for inputs that are not valid addresses at all;
    // production callers pass validated addresses.
    if let Some(address) = parse_h160(&clean) {
        return format!(
            "0x{:064x}",
            primitive_types::U256::from_big_endian(address.as_bytes())
        );
    }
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
    // The one shared bytes32 parser validates the topic and the
    // transaction hash (the old hand slicing never checked the
    // topic was hex at all). It also tolerates a bare 64-hex or
    // 0X-prefixed value, which the hand checks rejected.
    let topic2_bytes = crate::evm::parse_bytes32(topic2).ok()?;
    let to_address = format!("0x{}", hex::encode(&topic2_bytes[12..]));
    let amount = parse_hex_u128(data_hex).ok()?;
    let log_index = parse_hex_u64(log_index_hex).ok()? as u32;
    let block_number = parse_hex_u64(block_number_hex).ok()?;
    if crate::evm::parse_bytes32(tx_hash).is_err() {
        return None;
    }
    let tx_clean = tx_hash.trim().to_lowercase();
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
/// re-exported so Worker callers keep one import path. The local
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
