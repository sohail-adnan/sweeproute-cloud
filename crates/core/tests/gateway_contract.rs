//! Clause tests ported from the deleted cloud Axum adapter
//! (owner-approved removal 2026-12-26): the caps they pin are shared-core
//! constants the live Cloudflare Worker enforces, so the proof stays.

use sweeproute_core::{
    MAX_BATCH_SIZE, MAX_OPERATOR_FEE_BPS, MAX_PLATFORM_FEE_BPS, MAX_PLATFORM_FLAT_USD_MICROS,
};

#[test]
fn batch_size_cap_and_fee_caps_match_solidity() {
    assert_eq!(MAX_BATCH_SIZE, 50);
    assert_eq!(MAX_PLATFORM_FLAT_USD_MICROS, 1_000_000);
    assert_eq!(MAX_PLATFORM_FEE_BPS, 100);
    assert_eq!(MAX_OPERATOR_FEE_BPS, 1_500);
}
