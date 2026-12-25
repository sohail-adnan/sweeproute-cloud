//! EVM CREATE2, EIP-55, EIP-712 `FeePolicy`, and ABI encoding matching `SweepFactory.sol` byte-for-byte.

pub mod signer;

use serde::{Deserialize, Serialize};
use tiny_keccak::{Hasher, Keccak};

pub const ZERO_ADDRESS: [u8; 20] = [0u8; 20];
pub const ZERO_ADDRESS_STR: &str = "0x0000000000000000000000000000000000000000";

/// EIP-712 domain matching `SweepFactory.sol`: `EIP712("SweepRouteSweepFactory", "1")`.
pub const EIP712_NAME: &str = "SweepRouteSweepFactory";
pub const EIP712_VERSION: &str = "1";

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut output = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut output);
    output
}

pub fn parse_address(input: &str) -> Result<[u8; 20], String> {
    let trimmed = input.trim();
    let hex_str = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_str.len() != 40 {
        return Err(format!("invalid address length: expected 40 hex chars, got {}", hex_str.len()));
    }
    let bytes = hex::decode(hex_str).map_err(|e| format!("invalid address hex: {e}"))?;
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn parse_bytes32(input: &str) -> Result<[u8; 32], String> {
    let trimmed = input.trim();
    let hex_str = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_str.len() != 64 {
        return Err(format!("invalid bytes32 length: expected 64 hex chars, got {}", hex_str.len()));
    }
    let bytes = hex::decode(hex_str).map_err(|e| format!("invalid bytes32 hex: {e}"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn parse_hex_bytes(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed == "0x" || trimmed == "0X" {
        return Ok(Vec::new());
    }
    let hex_str = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    hex::decode(hex_str).map_err(|e| format!("invalid hex bytes: {e}"))
}

pub fn normalize_order_id(input: &str) -> Result<[u8; 32], String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("orderId cannot be empty".to_string());
    }
    if (trimmed.starts_with("0x") || trimmed.starts_with("0X")) && trimmed.len() == 66 {
        return parse_bytes32(trimmed);
    }
    Ok(keccak256(trimmed.as_bytes()))
}

pub fn format_eip55(addr: &[u8; 20]) -> String {
    let lower = hex::encode(addr);
    let hash = keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, ch) in lower.chars().enumerate() {
        if ch.is_ascii_alphabetic() {
            let nibble = if i % 2 == 0 {
                (hash[i / 2] >> 4) & 0x0f
            } else {
                hash[i / 2] & 0x0f
            };
            if nibble >= 8 {
                out.push(ch.to_ascii_uppercase());
            } else {
                out.push(ch);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn format_bytes32(v: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(v))
}

fn push_addr(buf: &mut Vec<u8>, addr: &[u8; 20]) {
    buf.extend_from_slice(&[0u8; 12]);
    buf.extend_from_slice(addr);
}

fn push_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&[0u8; 24]);
    buf.extend_from_slice(&v.to_be_bytes());
}

fn push_u128(buf: &mut Vec<u8>, v: u128) {
    buf.extend_from_slice(&[0u8; 16]);
    buf.extend_from_slice(&v.to_be_bytes());
}

/// Matches `SweepFactory.deriveSalt(recipient, operatorCollector, orderId)`.
pub fn derive_salt(
    recipient: &[u8; 20],
    operator_collector: &[u8; 20],
    order_id: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(96);
    push_addr(&mut buf, recipient);
    push_addr(&mut buf, operator_collector);
    buf.extend_from_slice(order_id);
    keccak256(&buf)
}

/// Matches OpenZeppelin `Create2.computeAddress(salt, initCodeHash, factory)`.
pub fn compute_create2_address(
    factory: &[u8; 20],
    salt: &[u8; 32],
    init_code_hash: &[u8; 32],
) -> [u8; 20] {
    let mut buf = [0u8; 85];
    buf[0] = 0xff;
    buf[1..21].copy_from_slice(factory);
    buf[21..53].copy_from_slice(salt);
    buf[53..85].copy_from_slice(init_code_hash);
    let digest = keccak256(&buf);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&digest[12..32]);
    addr
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FeePolicyRaw {
    pub recipient: [u8; 20],
    pub flat_fee_usd_micros: u32,
    pub platform_fee_bps: u16,
    pub operator_fee_bps: u16,
    pub epoch: u64,
    pub valid_until: u64,
    pub signature: Vec<u8>,
}

impl Default for FeePolicyRaw {
    fn default() -> Self {
        Self {
            recipient: ZERO_ADDRESS,
            flat_fee_usd_micros: 0,
            platform_fee_bps: 0,
            operator_fee_bps: 0,
            epoch: 0,
            valid_until: 0,
            signature: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SweepItemRaw {
    pub recipient: [u8; 20],
    pub operator_collector: [u8; 20],
    pub order_id: [u8; 32],
    pub token: [u8; 20],
    pub min_net_amount: u128,
    pub policy: FeePolicyRaw,
}

/// Computes the exact EIP-712 digest verified by `SweepFactory.hashFeePolicy`.
pub fn hash_fee_policy_digest(
    chain_id: u64,
    factory: &[u8; 20],
    operator_collector: &[u8; 20],
    policy: &FeePolicyRaw,
) -> [u8; 32] {
    let domain_typehash = keccak256(
        b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    );
    let name_hash = keccak256(EIP712_NAME.as_bytes());
    let version_hash = keccak256(EIP712_VERSION.as_bytes());

    let mut dom = Vec::with_capacity(160);
    dom.extend_from_slice(&domain_typehash);
    dom.extend_from_slice(&name_hash);
    dom.extend_from_slice(&version_hash);
    push_u64(&mut dom, chain_id);
    push_addr(&mut dom, factory);
    let domain_separator = keccak256(&dom);

    let policy_typehash = keccak256(
        b"FeePolicy(uint256 chainId,address operatorCollector,address recipient,uint32 flatFeeUsdMicros,uint16 platformFeeBps,uint16 operatorFeeBps,uint64 epoch,uint256 validUntil)",
    );
    let mut s = Vec::with_capacity(288);
    s.extend_from_slice(&policy_typehash);
    push_u64(&mut s, chain_id);
    push_addr(&mut s, operator_collector);
    push_addr(&mut s, &policy.recipient);
    push_u64(&mut s, u64::from(policy.flat_fee_usd_micros));
    push_u64(&mut s, u64::from(policy.platform_fee_bps));
    push_u64(&mut s, u64::from(policy.operator_fee_bps));
    push_u64(&mut s, policy.epoch);
    push_u64(&mut s, policy.valid_until);
    let struct_hash = keccak256(&s);

    let mut payload = [0u8; 66];
    payload[0] = 0x19;
    payload[1] = 0x01;
    payload[2..34].copy_from_slice(&domain_separator);
    payload[34..66].copy_from_slice(&struct_hash);
    keccak256(&payload)
}

fn selector(sig: &str) -> [u8; 4] {
    let h = keccak256(sig.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

fn encode_sweep_item_dynamic(item: &SweepItemRaw) -> Vec<u8> {
    // Static head of SweepItem tuple = 6 words (192 bytes):
    // 0: recipient, 1: operatorCollector, 2: orderId, 3: token, 4: minNetAmount, 5: offset to FeePolicy
    let mut buf = Vec::with_capacity(192 + 256 + item.policy.signature.len() + 32);
    push_addr(&mut buf, &item.recipient);
    push_addr(&mut buf, &item.operator_collector);
    buf.extend_from_slice(&item.order_id);
    push_addr(&mut buf, &item.token);
    push_u128(&mut buf, item.min_net_amount);
    push_u64(&mut buf, 192); // offset of dynamic FeePolicy tuple from start of SweepItem

    // FeePolicy head = 7 words (224 bytes):
    // 0: recipient, 1: flatFeeUsdMicros, 2: platformFeeBps, 3: operatorFeeBps,
    // 4: epoch, 5: validUntil, 6: offset to signature bytes
    push_addr(&mut buf, &item.policy.recipient);
    push_u64(&mut buf, u64::from(item.policy.flat_fee_usd_micros));
    push_u64(&mut buf, u64::from(item.policy.platform_fee_bps));
    push_u64(&mut buf, u64::from(item.policy.operator_fee_bps));
    push_u64(&mut buf, item.policy.epoch);
    push_u64(&mut buf, item.policy.valid_until);
    push_u64(&mut buf, 224); // offset of `bytes signature` from start of FeePolicy

    // Dynamic `bytes signature`
    push_u64(&mut buf, item.policy.signature.len() as u64);
    buf.extend_from_slice(&item.policy.signature);
    let rem = item.policy.signature.len() % 32;
    if rem != 0 {
        buf.extend(std::iter::repeat(0u8).take(32 - rem));
    }
    buf
}

const SWEEP_ITEM_SIG: &str = "(address,address,bytes32,address,uint256,(address,uint32,uint16,uint16,uint64,uint256,bytes))";

/// Encodes `SweepFactory.sweep(SweepItem)`.
pub fn encode_sweep(item: &SweepItemRaw) -> String {
    let sig = format!("sweep({SWEEP_ITEM_SIG})");
    let mut out = Vec::new();
    out.extend_from_slice(&selector(&sig));
    push_u64(&mut out, 32); // offset to dynamic SweepItem tuple
    out.extend_from_slice(&encode_sweep_item_dynamic(item));
    format!("0x{}", hex::encode(out))
}

/// Encodes `SweepFactory.sweepMany(SweepItem[])`.
pub fn encode_sweep_many(items: &[SweepItemRaw]) -> String {
    let sig = format!("sweepMany({SWEEP_ITEM_SIG}[])");
    let mut out = Vec::new();
    out.extend_from_slice(&selector(&sig));
    push_u64(&mut out, 32); // offset to array
    push_u64(&mut out, items.len() as u64);

    let encoded_items: Vec<Vec<u8>> = items.iter().map(encode_sweep_item_dynamic).collect();
    let mut next_offset = (items.len() * 32) as u64;
    for enc in &encoded_items {
        push_u64(&mut out, next_offset);
        next_offset += enc.len() as u64;
    }
    for enc in encoded_items {
        out.extend_from_slice(&enc);
    }
    format!("0x{}", hex::encode(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eip55_base_usdc() {
        let addr = parse_address("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913").unwrap();
        assert_eq!(format_eip55(&addr), "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    }

    #[test]
    fn create2_distinct_for_operator_vs_direct() {
        let factory = parse_address("0x1111111111111111111111111111111111111111").unwrap();
        let init_hash =
            parse_bytes32("0xe36f04ca5250ef9eccb0265ec3cc53c7d73fa215fb5f42790704b23cce5067de")
                .unwrap();
        let merch = parse_address("0x000000000000000000000000000000000000A001").unwrap();
        let op = parse_address("0x00000000000000000000000000000000000009E2").unwrap();
        let order = normalize_order_id("inv-1").unwrap();

        let s_direct = derive_salt(&merch, &ZERO_ADDRESS, &order);
        let s_op = derive_salt(&merch, &op, &order);
        assert_ne!(
            compute_create2_address(&factory, &s_direct, &init_hash),
            compute_create2_address(&factory, &s_op, &init_hash)
        );
    }

    #[test]
    fn encodes_dynamic_sweep_and_sweep_many() {
        let item = SweepItemRaw {
            recipient: parse_address("0x000000000000000000000000000000000000A001").unwrap(),
            operator_collector: ZERO_ADDRESS,
            order_id: [7u8; 32],
            token: parse_address("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913").unwrap(),
            min_net_amount: 48_500_000,
            policy: FeePolicyRaw::default(),
        };
        let s = encode_sweep(&item);
        let m = encode_sweep_many(&[item.clone(), item]);
        assert!(s.starts_with("0x"));
        assert!(m.starts_with("0x"));
        assert_eq!((s.len() - 2) % 64, 8); // 4-byte selector + exact 32-byte ABI words
        assert_eq!((m.len() - 2) % 64, 8);
    }
}
