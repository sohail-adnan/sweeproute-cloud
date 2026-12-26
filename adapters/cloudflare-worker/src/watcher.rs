//! Scheduled-watcher RPC and HMAC webhook helpers for the Worker.

use std::collections::{BTreeMap, BTreeSet};

use sweeproute_core::payment_plane::{self, TransferLog};
use worker::*;

pub(crate) const ENQUEUE_WEBHOOK_DELIVERY_SQL: &str = r#"
    INSERT INTO webhook_deliveries
        (id, invoice_id, destination_url, event_type, payload_json, signature_header,
         status, attempts, next_attempt_at_unix, created_at_unix)
    SELECT ?1, ?2, ?3, ?4, ?5, ?6, 'pending', 0, ?7, ?7
    FROM invoices WHERE id = ?2 AND status IN ('pending', 'confirming')
    ON CONFLICT(id) DO NOTHING
"#;
const SELECT_WEBHOOK_DELIVERIES_SQL: &str = r#"
    SELECT id, invoice_id, destination_url, event_type, payload_json, signature_header, attempts
    FROM webhook_deliveries
    WHERE (status = 'pending' AND next_attempt_at_unix <= ?1)
       OR (status = 'sending' AND lease_until_unix <= ?1)
    ORDER BY next_attempt_at_unix, created_at_unix, id LIMIT 100
"#;
const CLAIM_WEBHOOK_DELIVERY_SQL: &str = r#"
    UPDATE webhook_deliveries
    SET status = 'sending', attempts = attempts + 1, lease_until_unix = ?2
    WHERE id = ?1 AND ((status = 'pending' AND next_attempt_at_unix <= ?3)
       OR (status = 'sending' AND lease_until_unix <= ?3))
"#;
const MARK_WEBHOOK_DELIVERY_SENT_SQL: &str = r#"
    UPDATE webhook_deliveries SET status = 'delivered',
        lease_until_unix = NULL, delivered_at_unix = ?2
    WHERE id = ?1 AND status = 'sending'
"#;
const RETRY_WEBHOOK_DELIVERY_SQL: &str = r#"
    UPDATE webhook_deliveries SET status = 'pending',
        lease_until_unix = NULL, next_attempt_at_unix = ?2
    WHERE id = ?1 AND status = 'sending'
"#;
const UPDATE_INVOICE_RECONCILIATION_SQL: &str = r#"
    UPDATE invoices SET received_amount = ?1, confirmations = ?2, status = ?3
    WHERE id = ?4 AND status = ?5
"#;

const INVOICE_PAGE_SIZE: usize = 100;
const LOG_ADDRESS_BATCH_SIZE: usize = 100;
const MAX_LOG_BLOCKS: u64 = 200;
const REORG_OVERLAP_BLOCKS: u64 = 200;

pub(crate) fn rpc_url_for_chain(env: &Env, chain_id: u64) -> Option<String> {
    let key = match chain_id {
        8453 => "BASE_RPC_URL",
        84532 => "BASE_SEPOLIA_RPC_URL",
        56 => "BSC_RPC_URL",
        97 => "BSC_TESTNET_RPC_URL",
        _ => return None,
    };
    // Secret first: an RPC URL carrying an API key belongs in
    // `wrangler secret put <CHAIN>_RPC_URL`, not in wrangler.toml [vars].
    // The deploy gate (scripts/verify_wrangler_config.py) attests the
    // secret name when the [vars] value is empty.
    let raw = env
        .secret(key)
        .ok()
        .map(|v| v.to_string())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            env.var(key)
                .ok()
                .map(|v| v.to_string())
                .filter(|s| !s.trim().is_empty())
        })?;
    validate_outbound_url(&raw).then_some(raw)
}

/// Outbound RPC/relayer endpoints use the same shared SSRF policy as
/// webhooks (public HTTPS, no obfuscated/internal hosts). The only
/// exception is an exact local testnet endpoint: `http://127.0.0.1[:port]`
/// or `http://localhost[:port]` with no userinfo — prefix lookalikes such
/// as `http://localhost.evil.example` do not match.
pub(crate) fn validate_outbound_url(raw: &str) -> bool {
    if sweeproute_core::webhook_url::validate_webhook_url(raw).is_ok() {
        return true;
    }
    for prefix in ["http://127.0.0.1", "http://localhost"] {
        if let Some(rest) = raw.strip_prefix(prefix) {
            let rest = rest.strip_prefix(':').map_or(rest, |after_colon| {
                let digits = after_colon
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>();
                if digits.is_empty() {
                    rest
                } else {
                    &after_colon[digits.len()..]
                }
            });
            return rest.is_empty() || rest.starts_with('/');
        }
    }
    false
}

pub(crate) async fn worker_rpc_call(
    rpc_url: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value> {
    let headers = Headers::new();
    headers.set("Content-Type", "application/json")?;
    let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })
        .to_string();
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body.into()));
    let req = Request::new_with_init(rpc_url, &init)
        .map_err(|_| Error::RustError(format!("RPC request setup failed ({method})")))?;
    let mut resp = Fetch::Request(req)
        .send()
        .await
        .map_err(|_| Error::RustError(format!("RPC transport failure ({method})")))?;
    let status = resp.status_code();
    if !(200..300).contains(&status) {
        return Err(Error::RustError(format!(
            "RPC HTTP failure ({method}): {status}"
        )));
    }
    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|_| Error::RustError(format!("invalid RPC JSON response ({method})")))?;
    rpc_result(&val, method).map_err(Error::RustError)
}

fn rpc_result(
    val: &serde_json::Value,
    method: &str,
) -> std::result::Result<serde_json::Value, String> {
    if val.get("jsonrpc").and_then(serde_json::Value::as_str) != Some("2.0")
        || val.get("id").and_then(serde_json::Value::as_i64) != Some(1)
    {
        return Err(format!("malformed JSON-RPC response ({method})"));
    }
    if val.get("error").is_some() {
        return Err(format!("RPC error response ({method})"));
    }
    val.get("result")
        .cloned()
        .ok_or_else(|| format!("RPC missing result ({method})"))
}

fn rpc_logs(value: &serde_json::Value) -> std::result::Result<&[serde_json::Value], String> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| "eth_getLogs result is not an array".to_string())
}

fn parse_rpc_hex_u64(raw: &str, field: &str) -> std::result::Result<u64, String> {
    let digits = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .filter(|digits| !digits.is_empty())
        .ok_or_else(|| format!("malformed RPC {field}"))?;
    if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("malformed RPC {field}"));
    }
    payment_plane::parse_hex_u64(raw).map_err(|_| format!("malformed RPC {field}"))
}

fn valid_evm_address(value: &str) -> bool {
    value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .is_some_and(|digits| {
            digits.len() == 40 && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

struct BlockRanges {
    next_start: Option<u64>,
    latest: u64,
}

impl Iterator for BlockRanges {
    type Item = (u64, u64);

    fn next(&mut self) -> Option<Self::Item> {
        let start = self.next_start?;
        if start > self.latest {
            self.next_start = None;
            return None;
        }
        let end = start.saturating_add(MAX_LOG_BLOCKS - 1).min(self.latest);
        self.next_start = if end < self.latest {
            Some(end + 1)
        } else {
            None
        };
        Some((start, end))
    }
}

fn scan_ranges(from: u64, to: u64) -> BlockRanges {
    BlockRanges {
        next_start: (from <= to).then_some(from),
        latest: to,
    }
}

fn scan_start(next_block: Option<u64>, latest_block: u64) -> u64 {
    let recent_start = latest_block.saturating_sub(REORG_OVERLAP_BLOCKS);
    next_block
        .map(|next| next.saturating_sub(REORG_OVERLAP_BLOCKS).min(recent_start))
        .unwrap_or(recent_start)
}

fn parse_watcher_log(
    raw: &serde_json::Value,
    chain_id: u64,
) -> std::result::Result<(TransferLog, String), String> {
    let topics = raw
        .get("topics")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "RPC log missing topics array".to_string())?;
    if topics.len() != 3 {
        return Err("RPC Transfer log has malformed topics".to_string());
    }
    let topic0 = topics[0]
        .as_str()
        .ok_or_else(|| "RPC log has malformed topic0".to_string())?;
    let topic1 = topics[1]
        .as_str()
        .ok_or_else(|| "RPC log has malformed topic1".to_string())?;
    let topic2 = topics[2]
        .as_str()
        .ok_or_else(|| "RPC log has malformed topic2".to_string())?;
    let data = raw
        .get("data")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "RPC log missing data".to_string())?;
    let tx_hash = raw
        .get("transactionHash")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "RPC log missing transactionHash".to_string())?;
    let log_index = raw
        .get("logIndex")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "RPC log missing logIndex".to_string())?;
    let block_number = raw
        .get("blockNumber")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "RPC log missing blockNumber".to_string())?;
    let token_address = raw
        .get("address")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "RPC log missing token address".to_string())?;
    if !valid_evm_address(token_address) {
        return Err("RPC log has malformed token address".to_string());
    }
    let removed = match raw.get("removed") {
        None => false,
        Some(value) => value
            .as_bool()
            .ok_or_else(|| "RPC log has malformed removed flag".to_string())?,
    };
    let topic0_hex = topic0
        .strip_prefix("0x")
        .or_else(|| topic0.strip_prefix("0X"));
    let topic1_hex = topic1
        .strip_prefix("0x")
        .or_else(|| topic1.strip_prefix("0X"));
    let topic2_hex = topic2
        .strip_prefix("0x")
        .or_else(|| topic2.strip_prefix("0X"));
    if !topic0_hex.is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        || !topic1_hex.is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        || !topic2_hex.is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("RPC log has malformed indexed topic".to_string());
    }
    if !topic1_hex.is_some_and(|s| s[..24].bytes().all(|b| b == b'0'))
        || !topic2_hex.is_some_and(|s| s[..24].bytes().all(|b| b == b'0'))
    {
        return Err("RPC log has malformed indexed address".to_string());
    }
    if !data
        .strip_prefix("0x")
        .or_else(|| data.strip_prefix("0X"))
        .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("RPC log has malformed data".to_string());
    }
    if !tx_hash
        .strip_prefix("0x")
        .or_else(|| tx_hash.strip_prefix("0X"))
        .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("RPC log has malformed transactionHash".to_string());
    }
    let parsed_index = parse_rpc_hex_u64(log_index, "logIndex")?;
    if parsed_index > u64::from(u32::MAX) {
        return Err("RPC logIndex exceeds supported range".to_string());
    }
    parse_rpc_hex_u64(block_number, "log blockNumber")?;
    let parsed = payment_plane::parse_erc20_transfer_fields(
        chain_id,
        topic0,
        topic2,
        data,
        tx_hash,
        log_index,
        block_number,
        removed,
    )
    .ok_or_else(|| "RPC log is not a valid ERC20 Transfer".to_string())?;
    Ok((parsed, token_address.to_ascii_lowercase()))
}

async fn load_pending_invoices(
    db: &D1Database,
) -> std::result::Result<Vec<ScheduledInvoiceRow>, String> {
    let mut invoices = Vec::new();
    let mut last_id: Option<String> = None;
    loop {
        let mut statement = if last_id.is_some() {
            db.prepare(
                "SELECT id, chain_id, deposit_address, token_address, expected_amount, \
                        confirmations_required, status, webhook_url, webhook_secret \
                 FROM invoices WHERE status IN ('pending', 'confirming') AND id > ?1 \
                 ORDER BY id LIMIT ?2",
            )
        } else {
            db.prepare(
                "SELECT id, chain_id, deposit_address, token_address, expected_amount, \
                        confirmations_required, status, webhook_url, webhook_secret \
                 FROM invoices WHERE status IN ('pending', 'confirming') \
                 ORDER BY id LIMIT ?1",
            )
        };
        statement = match last_id.as_deref() {
            Some(id) => statement
                .bind(&[id.into(), (INVOICE_PAGE_SIZE as f64).into()])
                .map_err(|e| format!("D1 invoice page bind failed: {e}"))?,
            None => statement
                .bind(&[(INVOICE_PAGE_SIZE as f64).into()])
                .map_err(|e| format!("D1 invoice page bind failed: {e}"))?,
        };
        let result = statement
            .all()
            .await
            .map_err(|e| format!("D1 invoice page query failed: {e}"))?;
        let page = result
            .results::<ScheduledInvoiceRow>()
            .map_err(|e| format!("D1 invoice page decode failed: {e}"))?;
        if page.is_empty() {
            break;
        }
        let next_id = page
            .last()
            .map(|invoice| invoice.id.clone())
            .ok_or_else(|| "D1 invoice page unexpectedly empty".to_string())?;
        if last_id
            .as_deref()
            .is_some_and(|previous| next_id.as_str() <= previous)
        {
            return Err("D1 invoice pagination did not advance".to_string());
        }
        let page_is_full = page.len() == INVOICE_PAGE_SIZE;
        last_id = Some(next_id);
        invoices.extend(page);
        if !page_is_full {
            break;
        }
    }
    Ok(invoices)
}

async fn load_next_block(
    db: &D1Database,
    chain_id: u64,
) -> std::result::Result<Option<u64>, String> {
    #[derive(serde::Deserialize)]
    struct CursorRow {
        next_block: i64,
    }
    let result = db
        .prepare("SELECT next_block FROM watcher_cursors WHERE chain_id = ?1")
        .bind(&[(chain_id as f64).into()])
        .map_err(|e| format!("D1 watcher cursor bind failed: {e}"))?
        .all()
        .await
        .map_err(|e| format!("D1 watcher cursor query failed: {e}"))?;
    let rows = result
        .results::<CursorRow>()
        .map_err(|e| format!("D1 watcher cursor decode failed: {e}"))?;
    match rows.as_slice() {
        [] => Ok(None),
        [row] => u64::try_from(row.next_block)
            .map(Some)
            .map_err(|_| "D1 watcher cursor is negative".to_string()),
        _ => Err("D1 watcher cursor is not unique".to_string()),
    }
}

async fn save_next_block(
    db: &D1Database,
    chain_id: u64,
    next_block: u64,
) -> std::result::Result<(), String> {
    let next_block = i64::try_from(next_block)
        .map_err(|_| "watcher cursor exceeds D1 integer range".to_string())?;
    db.prepare(
        "INSERT INTO watcher_cursors (chain_id, next_block, updated_at) \
         VALUES (?1, ?2, datetime('now')) \
         ON CONFLICT (chain_id) DO UPDATE SET \
           next_block = MAX(watcher_cursors.next_block, excluded.next_block), \
           updated_at = datetime('now')",
    )
    .bind(&[(chain_id as f64).into(), (next_block as f64).into()])
    .map_err(|e| format!("D1 watcher cursor bind failed: {e}"))?
    .run()
    .await
    .map_err(|e| format!("D1 watcher cursor update failed: {e}"))?;
    Ok(())
}

async fn process_chain(
    db: &D1Database,
    rpc_url: &str,
    chain_id: u64,
    invoices: &[ScheduledInvoiceRow],
    now_ts: u64,
) -> std::result::Result<(), String> {
    let chain_value = worker_rpc_call(rpc_url, "eth_chainId", serde_json::json!([]))
        .await
        .map_err(|e| format!("chain ID RPC failed: {e}"))?;
    let chain_hex = chain_value
        .as_str()
        .ok_or_else(|| "RPC eth_chainId result is not a string".to_string())?;
    if parse_rpc_hex_u64(chain_hex, "chain ID")? != chain_id {
        return Err("RPC chain ID does not match invoice chain".to_string());
    }
    let latest_value = worker_rpc_call(rpc_url, "eth_blockNumber", serde_json::json!([]))
        .await
        .map_err(|e| format!("block number RPC failed: {e}"))?;
    let latest_hex = latest_value
        .as_str()
        .ok_or_else(|| "RPC eth_blockNumber result is not a string".to_string())?;
    let latest_block = parse_rpc_hex_u64(latest_hex, "blockNumber")?;
    let from_block = scan_start(load_next_block(db, chain_id).await?, latest_block);
    let address_topics = invoices
        .iter()
        .scan(BTreeSet::new(), |seen, invoice| {
            if !valid_evm_address(&invoice.deposit_address) {
                return Some(Err(format!(
                    "invoice {} has malformed deposit address",
                    invoice.id
                )));
            }
            if !valid_evm_address(&invoice.token_address) {
                return Some(Err(format!(
                    "invoice {} has malformed token address",
                    invoice.id
                )));
            }
            let key = (
                invoice.deposit_address.to_ascii_lowercase(),
                invoice.token_address.to_ascii_lowercase(),
            );
            if !seen.insert(key) {
                return Some(Err(
                    "multiple active invoices share a deposit address and token".to_string(),
                ));
            }
            Some(Ok(payment_plane::address_to_topic(
                &invoice.deposit_address,
            )))
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;

    for (start, end) in scan_ranges(from_block, latest_block) {
        for (invoice_batch, topic_batch) in invoices
            .chunks(LOG_ADDRESS_BATCH_SIZE)
            .zip(address_topics.chunks(LOG_ADDRESS_BATCH_SIZE))
        {
            let filter = serde_json::json!([{
                "fromBlock": format!("0x{start:x}"),
                "toBlock": format!("0x{end:x}"),
                "topics": [payment_plane::ERC20_TRANSFER_TOPIC, serde_json::Value::Null, topic_batch]
            }]);
            let logs = worker_rpc_call(rpc_url, "eth_getLogs", filter)
                .await
                .map_err(|e| format!("eth_getLogs failed for blocks {start}-{end}: {e}"))?;
            let logs = rpc_logs(&logs).map_err(|e| format!("{e} for blocks {start}-{end}"))?;
            for raw in logs {
                let (parsed, token_address) = parse_watcher_log(raw, chain_id)
                    .map_err(|e| format!("malformed eth_getLogs entry: {e}"))?;
                if !(start..=end).contains(&parsed.block_number) {
                    return Err(format!(
                        "eth_getLogs returned block {} outside requested range {start}-{end}",
                        parsed.block_number
                    ));
                }
                let mut matching = invoice_batch.iter().filter(|invoice| {
                    invoice
                        .deposit_address
                        .eq_ignore_ascii_case(&parsed.to_address)
                        && invoice.token_address.eq_ignore_ascii_case(&token_address)
                });
                let Some(invoice) = matching.next() else {
                    continue;
                };
                if matching.next().is_some() {
                    return Err("Transfer log matches multiple invoices".to_string());
                }
                let event_id = format!(
                    "{}-{}-{}",
                    parsed.chain_id, parsed.tx_hash, parsed.log_index
                );
                db.prepare(
                    "INSERT INTO deposit_events \
                     (id, invoice_id, chain_id, tx_hash, log_index, block_number, amount, removed) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                     ON CONFLICT (chain_id, tx_hash, log_index) DO UPDATE SET \
                       block_number = excluded.block_number, removed = excluded.removed",
                )
                .bind(&[
                    event_id.into(),
                    invoice.id.clone().into(),
                    (parsed.chain_id as f64).into(),
                    parsed.tx_hash.into(),
                    (parsed.log_index as f64).into(),
                    (parsed.block_number as f64).into(),
                    parsed.amount.to_string().into(),
                    (if parsed.removed { 1 } else { 0 }).into(),
                ])
                .map_err(|e| format!("D1 deposit event bind failed: {e}"))?
                .run()
                .await
                .map_err(|e| format!("D1 deposit event write failed: {e}"))?;
            }
        }
        save_next_block(db, chain_id, end.saturating_add(1)).await?;
    }

    let mut reconciliations = Vec::with_capacity(invoices.len());
    for invoice in invoices {
        let result = db
            .prepare(
                "SELECT amount, block_number FROM deposit_events \
                 WHERE invoice_id = ?1 AND chain_id = ?2 AND removed = 0",
            )
            .bind(&[invoice.id.clone().into(), (chain_id as f64).into()])
            .map_err(|e| format!("D1 active event bind failed: {e}"))?
            .all()
            .await
            .map_err(|e| format!("D1 active event query failed: {e}"))?;
        let events = result
            .results::<ActiveEventRow>()
            .map_err(|e| format!("D1 active event decode failed: {e}"))?;
        let mut amounts = Vec::with_capacity(events.len());
        let mut max_block = 0_u64;
        for event in events {
            amounts.push(
                event
                    .amount
                    .parse::<u128>()
                    .map_err(|_| format!("invoice {} has malformed event amount", invoice.id))?,
            );
            let block = u64::try_from(event.block_number)
                .map_err(|_| format!("invoice {} has invalid event block", invoice.id))?;
            max_block = max_block.max(block);
        }
        let total = payment_plane::sum_transfer_amounts(amounts)
            .ok_or_else(|| format!("invoice {} received amount overflows u128", invoice.id))?;
        let expected = invoice
            .expected_amount
            .parse::<u128>()
            .map_err(|_| format!("invoice {} has malformed expected amount", invoice.id))?;
        let required_confirmations = u64::try_from(invoice.confirmations_required)
            .ok()
            .filter(|confirmations| *confirmations > 0)
            .ok_or_else(|| format!("invoice {} has invalid required confirmations", invoice.id))?;
        let confirmations = payment_plane::compute_confirmations(latest_block, max_block);
        let status = match payment_plane::next_invoice_status(
            total,
            expected,
            confirmations,
            required_confirmations,
        ) {
            payment_plane::InvoiceStatus::Pending => "pending",
            payment_plane::InvoiceStatus::Confirming => "confirming",
            payment_plane::InvoiceStatus::Confirmed => "confirmed",
            payment_plane::InvoiceStatus::Swept => "swept",
        };
        reconciliations.push((invoice, total, confirmations, status));
    }

    for (invoice, total, confirmations, status) in reconciliations {
        // Durable outbox: on the transition to confirmed, enqueue the signed
        // delivery and update the invoice in one D1 batch (transaction), so
        // a crash or failed send can never lose the webhook. The enqueue
        // SELECT guards on the pre-transition status, so it must run first
        // in the batch. dispatch_webhook_outbox delivers it at least once.
        let delivery = if status == "confirmed" && invoice.status != "confirmed" {
            match (
                invoice.webhook_url.as_deref(),
                invoice.webhook_secret.as_deref(),
            ) {
                (Some(webhook_url), Some(webhook_secret))
                    if !webhook_url.trim().is_empty() && !webhook_secret.trim().is_empty() =>
                {
                    Some((
                        webhook_url.to_string(),
                        payment_plane::build_webhook_delivery(
                            "payment.confirmed",
                            &invoice.id,
                            chain_id,
                            total,
                            confirmations,
                            webhook_secret,
                            now_ts,
                        ),
                    ))
                }
                _ => None,
            }
        } else {
            None
        };
        let update_stmt = db
            .prepare(UPDATE_INVOICE_RECONCILIATION_SQL)
            .bind(&[
                total.to_string().into(),
                (confirmations as f64).into(),
                status.into(),
                invoice.id.clone().into(),
                invoice.status.clone().into(),
            ])
            .map_err(|e| format!("D1 invoice update bind failed: {e}"))?;
        let result = if let Some((webhook_url, delivery)) = delivery {
            let enqueue_stmt = db
                .prepare(ENQUEUE_WEBHOOK_DELIVERY_SQL)
                .bind(&[
                    delivery.event_id.clone().into(),
                    invoice.id.clone().into(),
                    webhook_url.into(),
                    delivery.event_type.clone().into(),
                    delivery.payload_json.clone().into(),
                    delivery.signature_header.clone().into(),
                    (now_ts as f64).into(),
                ])
                .map_err(|e| format!("D1 webhook enqueue bind failed: {e}"))?;
            let mut results = db
                .batch(vec![enqueue_stmt, update_stmt])
                .await
                .map_err(|e| format!("D1 invoice update failed: {e}"))?;
            if results.len() != 2 {
                return Err("D1 invoice update batch omitted results".to_string());
            }
            results.remove(1)
        } else {
            update_stmt
                .run()
                .await
                .map_err(|e| format!("D1 invoice update failed: {e}"))?
        };
        let changed = result
            .meta()
            .map_err(|e| format!("D1 invoice update metadata failed: {e}"))?
            .and_then(|meta| meta.changes)
            .ok_or_else(|| "D1 invoice update omitted change count".to_string())?;
        if changed == 0 && status == "confirmed" && invoice.status != "confirmed" {
            console_log!(
                "confirmation transition raced for invoice {}; outbox row deduplicated by event id",
                invoice.id
            );
        }
    }

    Ok(())
}

pub(crate) async fn run_payment_watcher(env: &Env, db: &D1Database, now_ts: u64) {
    let invoices = match load_pending_invoices(db).await {
        Ok(invoices) => invoices,
        Err(error) => {
            console_log!("scheduled watcher invoice pagination failed: {}", error);
            return;
        }
    };
    let mut by_chain: BTreeMap<u64, Vec<ScheduledInvoiceRow>> = BTreeMap::new();
    for invoice in invoices {
        let Ok(chain_id) = u64::try_from(invoice.chain_id) else {
            console_log!(
                "scheduled watcher skipped invoice {} with invalid chain ID",
                invoice.id
            );
            continue;
        };
        if !matches!(chain_id, 8453 | 84532 | 56 | 97) {
            console_log!(
                "scheduled watcher skipped invoice {} with unsupported chain ID",
                invoice.id
            );
            continue;
        }
        by_chain.entry(chain_id).or_default().push(invoice);
    }
    for (chain_id, invoices) in by_chain {
        let Some(rpc_url) = rpc_url_for_chain(env, chain_id) else {
            console_log!(
                "scheduled watcher skipped chain {}: RPC URL is not configured",
                chain_id
            );
            continue;
        };
        if let Err(error) = process_chain(db, &rpc_url, chain_id, &invoices, now_ts).await {
            console_log!("scheduled watcher chain {} failed: {}", chain_id, error);
        }
    }
}

pub(crate) async fn post_hmac_webhook(
    url: &str,
    delivery: &sweeproute_core::payment_plane::WebhookEvent,
) -> Result<()> {
    // The one outbound webhook sender: strict shared SSRF validator,
    // manual redirects, non-2xx is a failed delivery (never follow a
    // redirect into an unvalidated destination).
    let parsed = sweeproute_core::webhook_url::validate_webhook_url(url)
        .map_err(|e| Error::RustError(format!("refusing unsafe webhook URL: {e}")))?;
    let url = parsed.as_str();
    let headers = Headers::new();
    headers.set("Content-Type", "application/json")?;
    headers.set("X-SweepRoute-Signature", &delivery.signature_header)?;
    headers.set("X-SweepRoute-Event", &delivery.event_type)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_redirect(RequestRedirect::Manual)
        .with_body(Some(delivery.payload_json.clone().into()));
    let req = Request::new_with_init(url, &init)?;
    let resp = Fetch::Request(req).send().await?;
    let status = resp.status_code();
    if !webhook_response_is_success(status) {
        return Err(Error::RustError(format!(
            "webhook rejected or redirected (HTTP {status})"
        )));
    }
    Ok(())
}

fn webhook_response_is_success(status: u16) -> bool {
    (200..300).contains(&status)
}

#[cfg(test)]
mod webhook_tests {
    use super::webhook_response_is_success;

    #[test]
    fn redirects_and_non_2xx_statuses_are_failed_deliveries() {
        for status in [199, 300, 301, 302, 307, 308, 400, 500] {
            assert!(!webhook_response_is_success(status), "status {status}");
        }
        assert!(webhook_response_is_success(200));
        assert!(webhook_response_is_success(299));
    }
}

#[derive(serde::Deserialize)]
struct WebhookDeliveryRow {
    id: String,
    invoice_id: String,
    destination_url: String,
    event_type: String,
    payload_json: String,
    signature_header: String,
    attempts: i64,
}

/// Sends persisted events at least once; receivers deduplicate by the signed event ID.
pub(crate) async fn dispatch_webhook_outbox(db: &D1Database, now_unix: u64) -> Result<()> {
    let rows = db
        .prepare(SELECT_WEBHOOK_DELIVERIES_SQL)
        .bind(&[(now_unix as f64).into()])?
        .all()
        .await?
        .results::<WebhookDeliveryRow>()?;

    for row in rows {
        let lease_until = now_unix.saturating_add(300);
        let claim = db
            .prepare(CLAIM_WEBHOOK_DELIVERY_SQL)
            .bind(&[
                row.id.clone().into(),
                (lease_until as f64).into(),
                (now_unix as f64).into(),
            ])?
            .run()
            .await?;
        if claim.meta()?.and_then(|meta| meta.changes).unwrap_or(0) == 0 {
            continue;
        }

        let delivery = sweeproute_core::payment_plane::WebhookEvent {
            event_id: row.id.clone(),
            event_type: row.event_type,
            invoice_id: row.invoice_id,
            payload_json: row.payload_json,
            signature_header: row.signature_header,
        };
        match post_hmac_webhook(&row.destination_url, &delivery).await {
            Ok(()) => {
                db.prepare(MARK_WEBHOOK_DELIVERY_SENT_SQL)
                    .bind(&[row.id.into(), (now_unix as f64).into()])?
                    .run()
                    .await?;
            }
            Err(_) => {
                let attempt = (row.attempts.max(0) as u32).saturating_add(1);
                let shift = attempt.saturating_sub(1).min(11);
                let retry_delay = 60u64.saturating_mul(1u64 << shift).min(86_400);
                db.prepare(RETRY_WEBHOOK_DELIVERY_SQL)
                    .bind(&[
                        row.id.into(),
                        (now_unix.saturating_add(retry_delay) as f64).into(),
                    ])?
                    .run()
                    .await?;
                console_log!("webhook delivery failed; retry scheduled");
            }
        }
    }
    Ok(())
}

#[derive(serde::Deserialize)]
pub(crate) struct ScheduledInvoiceRow {
    pub(crate) id: String,
    pub(crate) chain_id: i64,
    pub(crate) deposit_address: String,
    pub(crate) token_address: String,
    pub(crate) expected_amount: String,
    pub(crate) confirmations_required: i64,
    pub(crate) status: String,
    pub(crate) webhook_url: Option<String>,
    pub(crate) webhook_secret: Option<String>,
}

#[derive(serde::Deserialize)]
pub(crate) struct ActiveEventRow {
    pub(crate) amount: String,
    pub(crate) block_number: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_ranges_cover_more_than_two_hundred_blocks_without_gaps() {
        assert_eq!(
            scan_ranges(10, 459).collect::<Vec<_>>(),
            vec![(10, 209), (210, 409), (410, 459)]
        );
        assert!(scan_ranges(5, 4).next().is_none());
        assert_eq!(scan_start(Some(1), 1000), 0);
        assert_eq!(scan_start(Some(900), 1000), 700);
        assert_eq!(scan_start(None, 1000), 800);
        assert_eq!(scan_start(Some(1000), 500), 300);
    }

    #[test]
    fn malformed_json_rpc_envelopes_fail_closed() {
        let valid = serde_json::json!({"jsonrpc":"2.0","id":1,"result":null});
        assert_eq!(rpc_result(&valid, "test"), Ok(serde_json::Value::Null));
        for invalid in [
            serde_json::json!({"jsonrpc":"1.0","id":1,"result":"0x1"}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"result":"0x1"}),
            serde_json::json!({"jsonrpc":"2.0","id":1}),
            serde_json::json!({"jsonrpc":"2.0","id":1,"error":null,"result":"0x1"}),
        ] {
            assert!(rpc_result(&invalid, "test").is_err());
        }
        let error_response =
            serde_json::json!({"jsonrpc":"2.0","id":1,"error":{"message":"secret-value"}});
        assert_eq!(
            rpc_result(&error_response, "test").unwrap_err(),
            "RPC error response (test)"
        );
    }

    #[test]
    fn rpc_hex_and_log_decoding_reject_malformed_values() {
        assert_eq!(parse_rpc_hex_u64("0x10", "test"), Ok(16));
        assert!(parse_rpc_hex_u64("0x", "test").is_err());
        assert!(parse_rpc_hex_u64("10", "test").is_err());
        assert!(parse_rpc_hex_u64("0xzz", "test").is_err());
        assert!(parse_watcher_log(&serde_json::json!({}), 84532).is_err());
        assert!(rpc_logs(&serde_json::json!({"logs":[]})).is_err());
        assert!(matches!(rpc_logs(&serde_json::json!([])), Ok(logs) if logs.is_empty()));

        let mut log = serde_json::json!({
            "topics": [
                payment_plane::ERC20_TRANSFER_TOPIC,
                payment_plane::address_to_topic("0x1111111111111111111111111111111111111111"),
                payment_plane::address_to_topic("0x2222222222222222222222222222222222222222")
            ],
            "data": format!("0x{}01", "00".repeat(31)),
            "transactionHash": format!("0x{}", "aa".repeat(32)),
            "logIndex": "0x1",
            "blockNumber": "0x10",
            "address": "0x3333333333333333333333333333333333333333",
            "removed": false
        });
        assert_eq!(
            parse_watcher_log(&log, 84532).map(|(parsed, _)| (parsed.amount, parsed.block_number)),
            Ok((1, 16))
        );
        log["data"] = serde_json::json!("0x1");
        assert!(parse_watcher_log(&log, 84532).is_err());
    }

    #[test]
    fn invoice_address_batches_cover_more_than_one_hundred_addresses() {
        let addresses = vec![(); 201];
        let batches = addresses.chunks(LOG_ADDRESS_BATCH_SIZE).collect::<Vec<_>>();
        assert_eq!(
            batches.iter().map(|batch| batch.len()).collect::<Vec<_>>(),
            vec![100, 100, 1]
        );
    }
}
