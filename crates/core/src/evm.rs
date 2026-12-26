//! EVM primitives: shared core's `evm` module, re-exported (C12.E2/E3).
//!
//! Salt/CREATE2/EIP-55/ABI encoding used to live in local `crates/evm`;
//! it was adopted into `sweeproute-core` and is now consumed, not
//! duplicated. Golden tests below stay as cloud's regression set: salt
//! and calldata bytes are identical to the pre-migration vectors, the
//! deposit address follows core's final init-code hash pin, and
//! mixed-case addresses now require a valid EIP-55 checksum.

pub use sweeproute_shared_core::evm::{
    compute_create2_address, derive_deposit_address, derive_invoice_order_id, derive_salt,
    encode_sweep_calldata, encode_sweep_many_calldata, format_bytes32, format_eip55, keccak256,
    normalize_order_id, parse_address, parse_bytes32, validate_sweep_batch, Address, Bytes32,
    DepositTerms, SweepItem, SWEEP_TERMS_SIG, ZERO_ADDRESS,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VERIFIED_INIT_CODE_HASH;

    fn golden_terms() -> DepositTerms {
        DepositTerms {
            recipient: parse_address("0x000000000000000000000000000000000000A001").unwrap(),
            operator_collector: parse_address("0x00000000000000000000000000000000000009E2")
                .unwrap(),
            order_id: normalize_order_id("golden-order-1").unwrap(),
            token: parse_address("0xa0Cb889707d426A7A386870A03bc70d1b0697598").unwrap(),
            expected_decimals: 6,
            flat_fee_usd_micros: 1_000_000,
            platform_fee_bps: 100,
            operator_fee_bps: 200,
            min_gross_amount: 50_000_000,
        }
    }

    #[test]
    fn golden_vector_matches_solidity_byte_for_byte() {
        // Salt and calldata: byte-identical to the pre-migration cloud
        // golden vector (contracts Foundry parity). Deposit address:
        // under core's final init-code hash pin (C12.E2), not the stale
        // pin that produced 0x886720A2...97AB.
        let factory = parse_address("0x1d1499e622D69689cdf9004d05Ec547d650Ff211").unwrap();
        let terms = golden_terms();
        let salt = derive_salt(8453, &factory, &terms);
        assert_eq!(
            format_bytes32(&salt),
            "0x545cb0d85983f3ccbbac5736bf40fd8b61c46400a8399acedcb56044105cdfa5"
        );
        let init_hash = parse_bytes32(VERIFIED_INIT_CODE_HASH).unwrap();
        let deposit = compute_create2_address(&factory, &salt, &init_hash);
        assert_eq!(
            format_eip55(&deposit),
            "0xd236E1DC5e7Af453357ba92711b7f58C319b909E"
        );
        let calldata = encode_sweep_many_calldata(&[SweepItem {
            terms,
            min_net_amount: 0,
        }]);
        assert_eq!(
            calldata,
            "0xde7b466200000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000a00100000000000000000000000000000000000000000000000000000000000009e2f6abcee61f40318133e4923c1b9779e013fcc05f3b827ed187b2989b744ec146000000000000000000000000a0cb889707d426a7a386870a03bc70d1b0697598000000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000f4240000000000000000000000000000000000000000000000000000000000000006400000000000000000000000000000000000000000000000000000000000000c80000000000000000000000000000000000000000000000000000000002faf0800000000000000000000000000000000000000000000000000000000000000000"
        );
    }

    #[test]
    fn test_shared_core_pin_is_the_only_hash_source() {
        // Final contracts pin, carried only by shared core (C12.R1/E2).
        // Cloud PR #60's intermediate value and the stale pin are both
        // superseded; this facade must not re-declare the literal.
        assert_eq!(
            VERIFIED_INIT_CODE_HASH,
            sweeproute_shared_core::constants::VERIFIED_INIT_CODE_HASH
        );
        assert_eq!(
            VERIFIED_INIT_CODE_HASH,
            "0x546f5b5cfb1555857b797e65f501e94e08a7437872a57de88f7156b3673493f2"
        );
    }

    #[test]
    fn test_eip55_mixed_case_checksum_enforced() {
        // Valid checksum, all-lower and all-upper forms accepted.
        assert!(parse_address("0x1d1499e622D69689cdf9004d05Ec547d650Ff211").is_ok());
        assert!(parse_address("0x1d1499e622d69689cdf9004d05ec547d650ff211").is_ok());
        assert!(parse_address("0x1D1499E622D69689CDF9004D05EC547D650FF211").is_ok());
        // One case flipped: cloud accepted this before core, now refused.
        assert!(parse_address("0x1D1499e622D69689cdf9004d05Ec547d650Ff211").is_err());
        // The pre-migration test token spelling was not a valid checksum.
        assert!(parse_address("0x036CbD53842c5426634e7929541ec2318f3dcf7e").is_err());
        assert!(parse_address("0x036CbD53842c5426634e7929541eC2318f3dCF7e").is_ok());
    }

    #[test]
    fn salt_binds_chain_factory_recipient_operator_fee_and_min_gross() {
        let factory = parse_address("0x1d1499e622D69689cdf9004d05Ec547d650Ff211").unwrap();
        let base = DepositTerms {
            order_id: normalize_order_id("ord-1").unwrap(),
            ..golden_terms()
        };
        let s0 = derive_salt(8453, &factory, &base);
        assert_ne!(s0, derive_salt(84532, &factory, &base));
        let mut t = base;
        t.recipient = parse_address("0x000000000000000000000000000000000000B002").unwrap();
        assert_ne!(s0, derive_salt(8453, &factory, &t));
        let mut t2 = base;
        t2.operator_fee_bps = 0;
        assert_ne!(s0, derive_salt(8453, &factory, &t2));
        let mut t3 = base;
        t3.min_gross_amount = 10_000_000;
        assert_ne!(s0, derive_salt(8453, &factory, &t3));
    }

    #[test]
    fn rejects_invalid_addresses_and_bytes32() {
        assert!(parse_address("0x1234").is_err());
        assert!(parse_bytes32("0xabcd").is_err());
        assert!(normalize_order_id("   ").is_err());
    }

    #[test]
    fn test_c3_malformed_hex_and_empty_order_id_err() {
        assert!(parse_address("0xzzzz").is_err());
        assert!(parse_address("0x1234").is_err());
        assert!(parse_address("").is_err());
        assert!(parse_bytes32("0xnothex").is_err());
        assert!(parse_bytes32("0xabcd").is_err());
        assert!(parse_bytes32("").is_err());
        assert!(normalize_order_id("").is_err());
        assert!(normalize_order_id("   ").is_err());
    }
}
