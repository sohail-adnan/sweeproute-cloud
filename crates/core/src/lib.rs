//! Cloud facade over the shared pure core, plus cloud-only domain types.
//!
//! Shared logic (SSRF, EVM, fee math, constants) lives in the
//! `sweeproute-core` repo and is consumed through the
//! `sweeproute-shared-core` alias (see CONTRACTS.md C12.R1 for the
//! package-rename + alias decision). This crate
//! re-exports it under the paths downstream cloud crates already use and
//! keeps only cloud wire shapes and cloud-only policy types.
//! Zero cloud SDK dependencies, zero private keys, zero custody.

/// The shared pure core, for callers that need a module this facade does
/// not re-export under a legacy path.
pub use sweeproute_shared_core as shared;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const BPS_DENOMINATOR: u128 = 10_000;
pub const USD_MICROS_SCALE: u128 = 1_000_000; // $1.00

/// Hard protocol caps mirrored in `SweepFactory.sol`.
pub const MAX_PLATFORM_FLAT_USD_MICROS: u32 = 1_000_000; // $1.00 USDT/USDC
pub const MAX_PLATFORM_FEE_BPS: u16 = 100; // 1.00%
pub const MAX_OPERATOR_FEE_BPS: u16 = 1_500; // 15.00%
pub const MAX_BATCH_SIZE: usize = 50;

pub mod cors;
pub mod evm;
pub mod invoice_idempotency;
pub mod payment_plane;
pub mod webhook_url;

/// Final contracts init-code hash pin, from shared core only (C12.E2).
/// Never re-declare the literal in cloud.
pub use sweeproute_shared_core::constants::VERIFIED_INIT_CODE_HASH;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CoreError {
    #[error("flat fee {provided} exceeds cap {max_cap} ($1.00 = 1_000_000 micros)")]
    FlatFeeExceedsCap { provided: u32, max_cap: u32 },
    #[error("platform fee {provided} bps exceeds cap {max_cap} bps (1.00%)")]
    PlatformBpsExceedsCap { provided: u16, max_cap: u16 },
    #[error("operator fee {provided} bps exceeds cap {max_cap} bps (15.00%)")]
    OperatorBpsExceedsCap { provided: u16, max_cap: u16 },
    #[error("operator fee requires a non-zero operatorCollector")]
    OperatorFeeWithoutCollector,
    #[error("deposit amount {gross} is insufficient to cover total fees {total_fees}; merchant net must be > 0")]
    InsufficientForFees { gross: String, total_fees: String },
    #[error("invalid token {provided} for chainId {chain_id}")]
    InvalidToken { chain_id: u64, provided: String },
    #[error("batch size {size} exceeds MAX_BATCH_SIZE {max_size}")]
    BatchTooLarge { size: usize, max_size: usize },
    #[error("integer overflow during fee computation")]
    MathOverflow,
    #[error("invalid integer input: {0}")]
    InvalidInteger(String),
    #[error("unsupported chainId: {0}")]
    UnsupportedChain(u64),
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainConfig {
    pub chain_id: u64,
    pub name: &'static str,
    pub standard: &'static str,
    pub token_symbol: &'static str,
    pub token_address: &'static str, // Empty on BSC Testnet until env-pinned
    pub token_decimals: u8,
    pub factory_env_var: &'static str,
}

/// Strictly pinned v1 stablecoin scope: Base USDC (6 dec) + BSC Binance-Peg USDT (18 dec).
pub const SUPPORTED_CHAINS: &[ChainConfig] = &[
    ChainConfig {
        chain_id: 8453,
        name: "Base Mainnet",
        standard: "ERC-20",
        token_symbol: "USDC",
        token_address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        token_decimals: 6,
        factory_env_var: "BASE_FACTORY",
    },
    ChainConfig {
        chain_id: 84532,
        name: "Base Sepolia",
        standard: "ERC-20",
        token_symbol: "USDC",
        token_address: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
        token_decimals: 6,
        factory_env_var: "BASE_SEPOLIA_FACTORY",
    },
    ChainConfig {
        chain_id: 56,
        name: "BNB Smart Chain Mainnet",
        standard: "BEP-20",
        token_symbol: "USDT",
        token_address: "0x55d398326f99059fF775485246999027B3197955",
        token_decimals: 18,
        factory_env_var: "BSC_FACTORY",
    },
    ChainConfig {
        chain_id: 97,
        name: "BNB Smart Chain Testnet",
        standard: "BEP-20",
        token_symbol: "USDT",
        token_address: "",
        token_decimals: 18,
        factory_env_var: "BSC_TESTNET_FACTORY",
    },
];

pub fn find_chain(chain_id: u64) -> Option<&'static ChainConfig> {
    SUPPORTED_CHAINS.iter().find(|c| c.chain_id == chain_id)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FeePolicyConfig {
    pub chain_id: u64,
    pub operator_collector: String,
    pub recipient: String,
    pub flat_fee_usd_micros: u32,
    pub platform_fee_bps: u16,
    pub operator_fee_bps: u16,
    pub epoch: u64,
}

impl FeePolicyConfig {
    pub fn default_launch(chain_id: u64) -> Self {
        Self {
            chain_id,
            operator_collector: "0x0000000000000000000000000000000000000000".to_string(),
            recipient: "0x0000000000000000000000000000000000000000".to_string(),
            flat_fee_usd_micros: MAX_PLATFORM_FLAT_USD_MICROS,
            platform_fee_bps: MAX_PLATFORM_FEE_BPS,
            operator_fee_bps: 0,
            epoch: 0,
        }
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        if find_chain(self.chain_id).is_none() {
            return Err(CoreError::UnsupportedChain(self.chain_id));
        }
        if self.flat_fee_usd_micros > MAX_PLATFORM_FLAT_USD_MICROS {
            return Err(CoreError::FlatFeeExceedsCap {
                provided: self.flat_fee_usd_micros,
                max_cap: MAX_PLATFORM_FLAT_USD_MICROS,
            });
        }
        if self.platform_fee_bps > MAX_PLATFORM_FEE_BPS {
            return Err(CoreError::PlatformBpsExceedsCap {
                provided: self.platform_fee_bps,
                max_cap: MAX_PLATFORM_FEE_BPS,
            });
        }
        if self.operator_fee_bps > MAX_OPERATOR_FEE_BPS {
            return Err(CoreError::OperatorBpsExceedsCap {
                provided: self.operator_fee_bps,
                max_cap: MAX_OPERATOR_FEE_BPS,
            });
        }
        let op_zero = self.operator_collector.trim().to_lowercase()
            == "0x0000000000000000000000000000000000000000";
        if op_zero && self.operator_fee_bps != 0 {
            return Err(CoreError::OperatorFeeWithoutCollector);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SplitRequest {
    pub chain_id: u64,
    pub amount: String,
    #[serde(default)]
    pub has_operator: bool,
    #[serde(default = "default_flat_micros")]
    pub flat_fee_usd_micros: u32,
    #[serde(default = "default_platform_bps")]
    pub platform_fee_bps: u16,
    #[serde(default)]
    pub operator_fee_bps: u16,
}

fn default_flat_micros() -> u32 {
    MAX_PLATFORM_FLAT_USD_MICROS
}
fn default_platform_bps() -> u16 {
    MAX_PLATFORM_FEE_BPS
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SplitQuote {
    pub chain_id: u64,
    pub token_symbol: &'static str,
    pub token_decimals: u8,
    pub gross_amount: String,
    pub platform_flat_fee: String,
    pub platform_bps_fee: String,
    pub platform_fee: String,
    pub operator_fee: String,
    pub net_amount: String,
    pub sweepable: bool,
}

/// Exact integer split matching `SweepFactory.quoteSplit(...)`.
/// Never seizes 100% of a deposit: sets `sweepable = false` when `total_fees >= amount`.
pub fn quote_split(req: &SplitRequest) -> Result<SplitQuote, CoreError> {
    let chain = find_chain(req.chain_id).ok_or(CoreError::UnsupportedChain(req.chain_id))?;

    if req.flat_fee_usd_micros > MAX_PLATFORM_FLAT_USD_MICROS {
        return Err(CoreError::FlatFeeExceedsCap {
            provided: req.flat_fee_usd_micros,
            max_cap: MAX_PLATFORM_FLAT_USD_MICROS,
        });
    }
    if req.platform_fee_bps > MAX_PLATFORM_FEE_BPS {
        return Err(CoreError::PlatformBpsExceedsCap {
            provided: req.platform_fee_bps,
            max_cap: MAX_PLATFORM_FEE_BPS,
        });
    }
    if req.operator_fee_bps > MAX_OPERATOR_FEE_BPS {
        return Err(CoreError::OperatorBpsExceedsCap {
            provided: req.operator_fee_bps,
            max_cap: MAX_OPERATOR_FEE_BPS,
        });
    }
    if !req.has_operator && req.operator_fee_bps != 0 {
        return Err(CoreError::OperatorFeeWithoutCollector);
    }

    let amount: u128 = req
        .amount
        .trim()
        .parse()
        .map_err(|_| CoreError::InvalidInteger(req.amount.clone()))?;

    let scale = 10u128
        .checked_pow(u32::from(chain.token_decimals))
        .ok_or(CoreError::MathOverflow)?;
    let platform_flat_fee = u128::from(req.flat_fee_usd_micros)
        .checked_mul(scale)
        .ok_or(CoreError::MathOverflow)?
        / USD_MICROS_SCALE;

    let platform_bps_fee = mul_div_bps(amount, u128::from(req.platform_fee_bps));
    let platform_fee = platform_flat_fee.saturating_add(platform_bps_fee);
    let operator_fee = mul_div_bps(amount, u128::from(req.operator_fee_bps));
    let total_fees = platform_fee.saturating_add(operator_fee);

    let (net_amount, sweepable) = if amount == 0 || total_fees >= amount {
        (0, false)
    } else {
        (amount - total_fees, true)
    };

    Ok(SplitQuote {
        chain_id: chain.chain_id,
        token_symbol: chain.token_symbol,
        token_decimals: chain.token_decimals,
        gross_amount: amount.to_string(),
        platform_flat_fee: platform_flat_fee.to_string(),
        platform_bps_fee: platform_bps_fee.to_string(),
        platform_fee: platform_fee.to_string(),
        operator_fee: operator_fee.to_string(),
        net_amount: net_amount.to_string(),
        sweepable,
    })
}

fn mul_div_bps(amount: u128, bps: u128) -> u128 {
    if bps == 0 {
        return 0;
    }
    if let Some(prod) = amount.checked_mul(bps) {
        return prod / BPS_DENOMINATOR;
    }
    (amount / BPS_DENOMINATOR) * bps + ((amount % BPS_DENOMINATOR) * bps) / BPS_DENOMINATOR
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_deposit_is_marked_unsweepable_never_seized() {
        let q = quote_split(&SplitRequest {
            chain_id: 8453,
            amount: "500000".to_string(), // $0.50 USDC
            has_operator: false,
            flat_fee_usd_micros: 1_000_000,
            platform_fee_bps: 100,
            operator_fee_bps: 0,
        })
        .unwrap();
        assert!(!q.sweepable);
        assert_eq!(q.net_amount, "0");
    }

    #[test]
    fn base_usdc_50_dollars_and_bsc_usdt_100_dollars() {
        let q_base = quote_split(&SplitRequest {
            chain_id: 8453,
            amount: "50000000".to_string(),
            has_operator: false,
            flat_fee_usd_micros: 1_000_000,
            platform_fee_bps: 100,
            operator_fee_bps: 0,
        })
        .unwrap();
        assert!(q_base.sweepable);
        assert_eq!(q_base.platform_fee, "1500000");
        assert_eq!(q_base.net_amount, "48500000");

        let q_bsc = quote_split(&SplitRequest {
            chain_id: 56,
            amount: "100000000000000000000".to_string(),
            has_operator: true,
            flat_fee_usd_micros: 1_000_000,
            platform_fee_bps: 100,
            operator_fee_bps: 250,
        })
        .unwrap();
        assert!(q_bsc.sweepable);
        assert_eq!(q_bsc.platform_fee, "2000000000000000000");
        assert_eq!(q_bsc.operator_fee, "2500000000000000000");
        assert_eq!(q_bsc.net_amount, "95500000000000000000");
    }

    #[test]
    fn rejects_operator_bps_without_operator() {
        assert_eq!(
            quote_split(&SplitRequest {
                chain_id: 8453,
                amount: "50000000".to_string(),
                has_operator: false,
                flat_fee_usd_micros: 1_000_000,
                platform_fee_bps: 100,
                operator_fee_bps: 100,
            })
            .unwrap_err(),
            CoreError::OperatorFeeWithoutCollector
        );
    }

    #[test]
    fn fee_caps_reject_excess_flat_platform_and_operator_fees() {
        assert_eq!(
            quote_split(&SplitRequest {
                chain_id: 8453,
                amount: "50000000".to_string(),
                has_operator: true,
                flat_fee_usd_micros: 1_000_001,
                platform_fee_bps: 100,
                operator_fee_bps: 0,
            })
            .unwrap_err(),
            CoreError::FlatFeeExceedsCap {
                provided: 1_000_001,
                max_cap: 1_000_000
            }
        );
        assert_eq!(
            quote_split(&SplitRequest {
                chain_id: 8453,
                amount: "50000000".to_string(),
                has_operator: true,
                flat_fee_usd_micros: 1_000_000,
                platform_fee_bps: 101,
                operator_fee_bps: 0,
            })
            .unwrap_err(),
            CoreError::PlatformBpsExceedsCap {
                provided: 101,
                max_cap: 100
            }
        );
        assert_eq!(
            quote_split(&SplitRequest {
                chain_id: 56,
                amount: "50000000000000000000".to_string(),
                has_operator: true,
                flat_fee_usd_micros: 1_000_000,
                platform_fee_bps: 100,
                operator_fee_bps: 1_501,
            })
            .unwrap_err(),
            CoreError::OperatorBpsExceedsCap {
                provided: 1_501,
                max_cap: 1_500
            }
        );
    }

    #[test]
    fn pinned_v1_chains_only_base_and_bsc() {
        let ids: Vec<u64> = SUPPORTED_CHAINS.iter().map(|c| c.chain_id).collect();
        assert_eq!(ids, vec![8453, 84532, 56, 97]);
        assert!(find_chain(1).is_none());
        assert_eq!(find_chain(8453).unwrap().token_decimals, 6);
        assert_eq!(find_chain(56).unwrap().token_decimals, 18);
        assert_eq!(MAX_BATCH_SIZE, 50);
    }

    #[test]
    fn policy_validate_rejects_zero_operator_with_bps_and_caps() {
        let mut p = FeePolicyConfig::default_launch(8453);
        assert!(p.validate().is_ok());
        p.operator_fee_bps = 100;
        assert_eq!(
            p.validate().unwrap_err(),
            CoreError::OperatorFeeWithoutCollector
        );
        p.operator_collector = "0x00000000000000000000000000000000000009E2".to_string();
        assert!(p.validate().is_ok());
        p.flat_fee_usd_micros = 2_000_000;
        assert!(matches!(
            p.validate().unwrap_err(),
            CoreError::FlatFeeExceedsCap { .. }
        ));
    }

    #[test]
    fn test_c2_invalid_inputs_return_core_error() {
        assert_eq!(
            quote_split(&SplitRequest {
                chain_id: 1,
                amount: "50000000".to_string(),
                has_operator: false,
                flat_fee_usd_micros: 1_000_000,
                platform_fee_bps: 100,
                operator_fee_bps: 0,
            })
            .unwrap_err(),
            CoreError::UnsupportedChain(1)
        );
        assert_eq!(
            quote_split(&SplitRequest {
                chain_id: 8453,
                amount: "50000000".to_string(),
                has_operator: false,
                flat_fee_usd_micros: 1_000_001,
                platform_fee_bps: 100,
                operator_fee_bps: 0,
            })
            .unwrap_err(),
            CoreError::FlatFeeExceedsCap {
                provided: 1_000_001,
                max_cap: 1_000_000
            }
        );
        assert_eq!(
            quote_split(&SplitRequest {
                chain_id: 8453,
                amount: "50000000".to_string(),
                has_operator: false,
                flat_fee_usd_micros: 1_000_000,
                platform_fee_bps: 101,
                operator_fee_bps: 0,
            })
            .unwrap_err(),
            CoreError::PlatformBpsExceedsCap {
                provided: 101,
                max_cap: 100
            }
        );
        assert_eq!(
            quote_split(&SplitRequest {
                chain_id: 56,
                amount: "50000000000000000000".to_string(),
                has_operator: true,
                flat_fee_usd_micros: 1_000_000,
                platform_fee_bps: 100,
                operator_fee_bps: 1_501,
            })
            .unwrap_err(),
            CoreError::OperatorBpsExceedsCap {
                provided: 1_501,
                max_cap: 1_500
            }
        );
        assert_eq!(
            quote_split(&SplitRequest {
                chain_id: 8453,
                amount: "50000000".to_string(),
                has_operator: false,
                flat_fee_usd_micros: 1_000_000,
                platform_fee_bps: 100,
                operator_fee_bps: 50,
            })
            .unwrap_err(),
            CoreError::OperatorFeeWithoutCollector
        );
    }
}
