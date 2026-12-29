//! Scheduled-watcher RPC and HMAC webhook helpers for the Worker.

use std::collections::{BTreeMap, BTreeSet};

use sweeproute_core::payment_plane::{self, TransferLog};
use worker::*;

use crate::webhook_outbox::ENQUEUE_WEBHOOK_DELIVERY_SQL;

#[path = "watcher_plan.rs"]
mod plan;
use plan::{plan_scan_segments, scan_ranges};
#[cfg(test)]
use plan::{scan_start, scan_start_with_creation};

const UPDATE_INVOICE_RECONCILIATION_SQL: &str = r#"
    UPDATE invoices SET received_amount = ?1, confirmations = ?2, status = ?3
    WHERE id = ?4 AND status = ?5
"#;

const LOOKBACK_PROGRESS_SQL: &str = r#"
    UPDATE invoices SET watcher_lookback_next_block =
      MAX(COALESCE(watcher_lookback_next_block, 0), ?1)
    WHERE chain_id = ?2 AND status IN ('pending', 'confirming')
      AND watcher_lookback_done = 0 AND created_block IS NOT NULL
      AND COALESCE(watcher_lookback_next_block, MAX(created_block - 5000, 0)) >= ?3
      AND COALESCE(watcher_lookback_next_block, MAX(created_block - 5000, 0)) <= ?1
"#;

const INVOICE_PAGE_SIZE: usize = 100;
const LOG_ADDRESS_BATCH_SIZE: usize = 100;
const MAX_LOG_BLOCKS: u64 = 200;
const REORG_OVERLAP_BLOCKS: u64 = 200;
/// Lookback before an invoice's creation block (C22.E3): a payment sent
/// to a predicted deposit shortly before invoice creation must still be
/// found. 5,000 blocks is ~2.8 hours on Base (2s blocks).
const CREATION_LOOKBACK_BLOCKS: u64 = 5_000;
/// Bounded scan per segment per cron run (C22.E6): 2,000 blocks is ten
/// 200-block eth_getLogs ranges, so recent plus lookback segments stay
/// well inside the Worker subrequest budget. The persisted cursor and
/// per-invoice lookback progress carry progress to the next run.
const MAX_SCAN_BLOCKS_PER_RUN: u64 = 2_000;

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
    // Local-testnet exception, parsed as values with the url
    // crate, never by prefix: exactly http on 127.0.0.1 or
    // localhost, no userinfo, a numeric port if one is written,
    // and nothing after the authority but a path. Url::parse also
    // normalizes case and loopback spellings such as 127.1 to the
    // same host; the exception rule itself is unchanged.
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    if parsed.scheme() != "http" || !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let host_ok = match parsed.host() {
        Some(url::Host::Ipv4(ip)) => ip == std::net::Ipv4Addr::LOCALHOST,
        Some(url::Host::Domain(domain)) => domain == "localhost",
        _ => false,
    };
    if !host_ok {
        return false;
    }
    let Some(authority) = raw.split("://").nth(1) else {
        return false;
    };
    let tail_at = authority
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(authority.len());
    let (authority, tail) = authority.split_at(tail_at);
    if let Some((_, port)) = authority.rsplit_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    tail.is_empty() || tail.starts_with('/')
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
        .with_redirect(RequestRedirect::Manual)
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
    // RPC quantities are strict: a 0x prefix and at least one
    // digit are required (the shared parser alone would accept a
    // bare or empty value). The numeric parse itself is the one
    // shared parser; the old hand hex-digit scan duplicated it.
    let strict = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .is_some_and(|digits| !digits.is_empty());
    if !strict {
        return Err(format!("malformed RPC {field}"));
    }
    payment_plane::parse_hex_u64(raw).map_err(|_| format!("malformed RPC {field}"))
}

fn valid_evm_address(value: &str) -> bool {
    // A 0x prefix is required, then the alloy parser decides:
    // exactly 20 bytes of hex, any case (no checksum rule, as
    // before — RPC-returned addresses are not user input).
    let Some(digits) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    else {
        return false;
    };
    hex::decode(digits)
        .is_ok_and(|bytes| alloy_primitives::Address::try_from(bytes.as_slice()).is_ok())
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
    // Every 32-byte field is validated by the one shared bytes32
    // parser (it also tolerates whitespace padding and a bare
    // 64-hex value, which the hand checks rejected). The indexed
    // address check reads the parsed bytes, not string slices.
    if sweeproute_core::evm::parse_bytes32(topic0).is_err() {
        return Err("RPC log has malformed indexed topic".to_string());
    }
    let topic1_bytes = sweeproute_core::evm::parse_bytes32(topic1)
        .map_err(|_| "RPC log has malformed indexed topic".to_string())?;
    let topic2_bytes = sweeproute_core::evm::parse_bytes32(topic2)
        .map_err(|_| "RPC log has malformed indexed topic".to_string())?;
    if topic1_bytes[..12].iter().any(|b| *b != 0) || topic2_bytes[..12].iter().any(|b| *b != 0) {
        return Err("RPC log has malformed indexed address".to_string());
    }
    if sweeproute_core::evm::parse_bytes32(data).is_err() {
        return Err("RPC log has malformed data".to_string());
    }
    if sweeproute_core::evm::parse_bytes32(tx_hash).is_err() {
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
                        confirmations_required, status, webhook_url, webhook_secret, created_block, watcher_lookback_done, watcher_lookback_next_block \
                 FROM invoices WHERE status IN ('pending', 'confirming') AND id > ?1 \
                 ORDER BY id LIMIT ?2",
            )
        } else {
            db.prepare(
                "SELECT id, chain_id, deposit_address, token_address, expected_amount, \
                        confirmations_required, status, webhook_url, webhook_secret, created_block, watcher_lookback_done, watcher_lookback_next_block \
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
    let pending_lookback: Vec<(u64, Option<u64>)> = invoices
        .iter()
        .filter(|invoice| invoice.watcher_lookback_done == 0)
        .filter_map(|invoice| {
            let created = u64::try_from(invoice.created_block?).ok()?;
            let next = invoice
                .watcher_lookback_next_block
                .and_then(|block| u64::try_from(block).ok());
            Some((created, next))
        })
        .collect();
    let segments = plan_scan_segments(
        load_next_block(db, chain_id).await?,
        latest_block,
        &pending_lookback,
    );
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

    // C22.E6: recorded events confirm before scanning, and again after
    // a partial scan failure, so RPC trouble can never trap them.
    reconcile_invoices(db, chain_id, invoices, latest_block, now_ts).await?;
    let scan_result =
        scan_segments(db, rpc_url, chain_id, invoices, &address_topics, &segments).await;
    let reconcile_result = reconcile_invoices(db, chain_id, invoices, latest_block, now_ts).await;
    scan_result?;
    return reconcile_result;
}

async fn scan_segments(
    db: &D1Database,
    rpc_url: &str,
    chain_id: u64,
    invoices: &[ScheduledInvoiceRow],
    address_topics: &[String],
    segments: &[(u64, u64)],
) -> std::result::Result<(), String> {
    for &(segment_start, segment_end) in segments {
        for (start, end) in scan_ranges(segment_start, segment_end) {
            for (invoice_batch, topic_batch) in invoices
                .chunks(LOG_ADDRESS_BATCH_SIZE)
                .zip(address_topics.chunks(LOG_ADDRESS_BATCH_SIZE))
            {
                let token_batch: Vec<String> = invoice_batch
                    .iter()
                    .map(|invoice| invoice.token_address.to_ascii_lowercase())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                let filter = serde_json::json!([{
                    "fromBlock": format!("0x{start:x}"),
                    "toBlock": format!("0x{end:x}"),
                    "address": token_batch,
                    "topics": [payment_plane::ERC20_TRANSFER_TOPIC, serde_json::Value::Null, topic_batch]
                }]);
                // One bounded retry per range (C22.E6): public RPCs drop
                // connections and rate-limit transiently.
                let logs = match worker_rpc_call(rpc_url, "eth_getLogs", filter.clone()).await {
                    Ok(logs) => logs,
                    Err(_) => worker_rpc_call(rpc_url, "eth_getLogs", filter)
                        .await
                        .map_err(|e| format!("eth_getLogs failed for blocks {start}-{end}: {e}"))?,
                };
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
            // Persist lookback progress per finished range (C22.E6) so the
            // next run resumes instead of restarting the lookback window.
            db.prepare(LOOKBACK_PROGRESS_SQL)
                .bind(&[
                    (end.saturating_add(1) as f64).into(),
                    (chain_id as f64).into(),
                    (segment_start as f64).into(),
                ])
                .map_err(|e| format!("D1 lookback progress bind failed: {e}"))?
                .run()
                .await
                .map_err(|e| format!("D1 lookback progress update failed: {e}"))?;
        }
    }
    Ok(())
}

async fn reconcile_invoices(
    db: &D1Database,
    chain_id: u64,
    invoices: &[ScheduledInvoiceRow],
    latest_block: u64,
    now_ts: u64,
) -> std::result::Result<(), String> {
    // One-time lookback completion once progress passed creation.
    db.prepare(
        "UPDATE invoices SET watcher_lookback_done = 1 \
         WHERE chain_id = ?1 AND status IN ('pending', 'confirming') \
           AND watcher_lookback_done = 0 AND created_block IS NOT NULL \
           AND watcher_lookback_next_block IS NOT NULL \
           AND watcher_lookback_next_block > created_block",
    )
    .bind(&[(chain_id as f64).into()])
    .map_err(|e| format!("D1 lookback-done bind failed: {e}"))?
    .run()
    .await
    .map_err(|e| format!("D1 lookback-done update failed: {e}"))?;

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
    pub(crate) created_block: Option<i64>,
    pub(crate) watcher_lookback_done: i64,
    pub(crate) watcher_lookback_next_block: Option<i64>,
}

#[derive(serde::Deserialize)]
pub(crate) struct ActiveEventRow {
    pub(crate) amount: String,
    pub(crate) block_number: i64,
}

#[cfg(test)]
#[path = "watcher_tests.rs"]
mod tests;
