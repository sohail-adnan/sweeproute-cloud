//! Typed JSON-RPC shapes and parsing for the watcher and the
//! sweep phase (hand-rolled list row 12). `jsonrpsee` is not
//! wasm-safe for the Worker target, so the envelope, log and
//! receipt shapes are typed structs over the existing `worker`
//! Fetch call. Split out of watcher.rs for the file-size gate.

use sweeproute_core::payment_plane::{self, TransferLog};

/// Deserialize a value only when its key is present, mapping
/// an explicit `null` to `Value::Null`: presence itself is the
/// signal, exactly as the old `Value::get` checks behaved
/// (hand-rolled list row 12).
pub(crate) fn value_if_present<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    <serde_json::Value as serde::Deserialize>::deserialize(deserializer).map(Some)
}

/// A string field that tolerates a non-string value by reading
/// as `None`, exactly as the old `.and_then(as_str)` extraction
/// behaved (row 12).
pub(crate) fn value_as_str<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(
        <serde_json::Value as serde::Deserialize>::deserialize(deserializer)?
            .as_str()
            .map(str::to_string),
    )
}

/// Typed JSON-RPC response envelope (row 12). `jsonrpsee` is
/// not wasm-safe for the Worker target, so the envelope, log
/// and receipt shapes are typed structs over the existing
/// `worker` Fetch call.
#[derive(serde::Deserialize)]
struct RpcEnvelope {
    jsonrpc: String,
    id: i64,
    #[serde(default, deserialize_with = "value_if_present")]
    error: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "value_if_present")]
    result: Option<serde_json::Value>,
}

pub(crate) fn rpc_result(
    val: &serde_json::Value,
    method: &str,
) -> std::result::Result<serde_json::Value, String> {
    let envelope: RpcEnvelope = serde_json::from_value(val.clone())
        .map_err(|_| format!("malformed JSON-RPC response ({method})"))?;
    if envelope.jsonrpc != "2.0" || envelope.id != 1 {
        return Err(format!("malformed JSON-RPC response ({method})"));
    }
    if envelope.error.is_some() {
        return Err(format!("RPC error response ({method})"));
    }
    envelope
        .result
        .ok_or_else(|| format!("RPC missing result ({method})"))
}

pub(crate) fn rpc_logs(
    value: &serde_json::Value,
) -> std::result::Result<Vec<serde_json::Value>, String> {
    serde_json::from_value::<Vec<serde_json::Value>>(value.clone())
        .map_err(|_| "eth_getLogs result is not an array".to_string())
}

pub(crate) fn parse_rpc_hex_u64(raw: &str, field: &str) -> std::result::Result<u64, String> {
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

/// Typed JSON-RPC log shape (row 12).
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcLog {
    topics: Vec<String>,
    data: String,
    transaction_hash: String,
    log_index: String,
    block_number: String,
    address: String,
    #[serde(default)]
    removed: bool,
}

/// The per-field message for a log-shape error, from the field
/// name (the old hand extraction had one message per field;
/// they are the watcher's contract with its tests and logs).
fn rpc_log_field_error(field: &str) -> String {
    match field {
        "topics" => "RPC log missing topics array".to_string(),
        "data" => "RPC log missing data".to_string(),
        "transactionHash" => "RPC log missing transactionHash".to_string(),
        "logIndex" => "RPC log missing logIndex".to_string(),
        "blockNumber" => "RPC log missing blockNumber".to_string(),
        "address" => "RPC log missing token address".to_string(),
        "removed" => "RPC log has malformed removed flag".to_string(),
        _ => "RPC log missing topics array".to_string(),
    }
}

pub(crate) fn parse_watcher_log(
    raw: &serde_json::Value,
    chain_id: u64,
) -> std::result::Result<(TransferLog, String), String> {
    let log: RpcLog = serde_path_to_error::deserialize(raw.clone()).map_err(|e| {
        let path = e.path().to_string();
        if path.is_empty() || path == "." {
            // A missing-field error reports the parent path; the
            // field name is only in serde's message (the same
            // narrow read as fee-terms row 7).
            let raw_msg = e.inner().to_string();
            if let Some(field) = raw_msg.split('`').nth(1) {
                return rpc_log_field_error(field);
            }
            return rpc_log_field_error("");
        }
        // A topic element error names the exact topic.
        let mut parts = path.split(['.', '[']);
        if parts.next() == Some("topics") {
            if let Some(idx) = parts.next() {
                let idx = idx.trim_end_matches(']');
                if !idx.is_empty() {
                    return format!("RPC log has malformed topic{idx}");
                }
            }
        }
        let field = path.split(['.', '[']).next().unwrap_or("");
        rpc_log_field_error(field)
    })?;
    if log.topics.len() != 3 {
        return Err("RPC Transfer log has malformed topics".to_string());
    }
    let topic0 = log.topics[0].as_str();
    let topic1 = log.topics[1].as_str();
    let topic2 = log.topics[2].as_str();
    let data = log.data.as_str();
    let tx_hash = log.transaction_hash.as_str();
    let log_index = log.log_index.as_str();
    let block_number = log.block_number.as_str();
    if !crate::watcher::valid_evm_address(&log.address) {
        return Err("RPC log has malformed token address".to_string());
    }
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
        log.removed,
    )
    .ok_or_else(|| "RPC log is not a valid ERC20 Transfer".to_string())?;
    Ok((parsed, log.address.to_ascii_lowercase()))
}
