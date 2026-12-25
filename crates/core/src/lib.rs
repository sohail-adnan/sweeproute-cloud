//! Platform-agnostic domain types, fee math, and ports for SweepRoute.
//! Contains zero Cloudflare, AWS, or Azure dependencies.

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const BPS_DENOMINATOR: u128 = 10_000;
pub const USD_MICROS_SCALE: u128 = 1_000_000; // $1.00

/// Hard protocol caps mirrored in `SweepFactory.sol`.
pub const MAX_PLATFORM_FLAT_USD_MICROS: u32 = 1_000_000; // $1.00 USDT/USDC
pub const MAX_PLATFORM_FEE_BPS: u16 = 100;               // 1.00%
pub const MAX_OPERATOR_FEE_BPS: u16 = 1_500;             // 15.00%
pub const MAX_TOKEN_DECIMALS: u8 = 36;
pub const MAX_FEED_DECIMALS: u8 = 18;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CoreError {
    #[error("flat fee {provided} exceeds cap {max_cap} ($1.00 = 1_000_000 micros)")]
    FlatFeeExceedsCap { provided: u32, max_cap: u32 },
    #[error("platform fee {provided} bps exceeds cap {max_cap} bps (1.00%)")]
    PlatformBpsExceedsCap { provided: u16, max_cap: u16 },
    #[error("operator fee {provided} bps exceeds cap {max_cap} bps (15.00%)")]
    OperatorBpsExceedsCap { provided: u16, max_cap: u16 },
    #[error("unsupported token decimals: {0}")]
    InvalidDecimals(u8),
    #[error("unsupported feed decimals: {0}")]
    InvalidFeedDecimals(u8),
    #[error("oracle price must be > 0")]
    InvalidOraclePrice,
    #[error("integer overflow during fee computation")]
    MathOverflow,
    #[error("invalid integer input: {0}")]
    InvalidInteger(String),
    #[error("unsupported chainId: {0}")]
    UnsupportedChain(u64),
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
    pub valid_until: u64,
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
            valid_until: 0,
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
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SplitRequest {
    pub amount: String,
    pub token_decimals: u8,
    pub is_usd_stablecoin: bool,
    #[serde(default)]
    pub has_operator: bool,
    #[serde(default = "default_flat_micros")]
    pub flat_fee_usd_micros: u32,
    #[serde(default = "default_platform_bps")]
    pub platform_fee_bps: u16,
    #[serde(default)]
    pub operator_fee_bps: u16,
    #[serde(default)]
    pub price_usd: Option<String>,
    #[serde(default)]
    pub price_feed_decimals: Option<u8>,
    #[serde(default)]
    pub min_net_amount: Option<String>,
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
    pub gross_amount: String,
    pub platform_flat_fee: String,
    pub platform_bps_fee: String,
    pub platform_fee: String,
    pub operator_fee: String,
    pub net_amount: String,
    pub token_decimals: u8,
    pub dust_capped: bool,
    pub below_min_net: bool,
}

/// Exact integer split matching `SweepFactory.quoteSplit(...)` down to 1 wei.
pub fn quote_split(req: &SplitRequest) -> Result<SplitQuote, CoreError> {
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
    if req.token_decimals > MAX_TOKEN_DECIMALS {
        return Err(CoreError::InvalidDecimals(req.token_decimals));
    }

    let amount: u128 = req
        .amount
        .trim()
        .parse()
        .map_err(|_| CoreError::InvalidInteger(req.amount.clone()))?;
    let min_net: u128 = match &req.min_net_amount {
        Some(s) if !s.trim().is_empty() => s
            .trim()
            .parse()
            .map_err(|_| CoreError::InvalidInteger(s.clone()))?,
        _ => 0,
    };

    if amount == 0 {
        return Ok(SplitQuote {
            gross_amount: "0".to_string(),
            platform_flat_fee: "0".to_string(),
            platform_bps_fee: "0".to_string(),
            platform_fee: "0".to_string(),
            operator_fee: "0".to_string(),
            net_amount: "0".to_string(),
            token_decimals: req.token_decimals,
            dust_capped: false,
            below_min_net: min_net > 0,
        });
    }

    let platform_flat_fee = compute_flat_fee(
        req.token_decimals,
        req.is_usd_stablecoin,
        req.flat_fee_usd_micros,
        req.price_usd.as_deref(),
        req.price_feed_decimals.unwrap_or(8),
    )?;

    let platform_bps_fee = mul_div_bps(amount, u128::from(req.platform_fee_bps))?;
    let raw_platform_fee = platform_flat_fee.saturating_add(platform_bps_fee);
    let raw_operator_fee = if req.has_operator {
        mul_div_bps(amount, u128::from(req.operator_fee_bps))?
    } else {
        0
    };

    let (platform_fee, operator_fee, net_amount, dust_capped) = if raw_platform_fee >= amount {
        (amount, 0, 0, true)
    } else if raw_platform_fee.saturating_add(raw_operator_fee) >= amount {
        (raw_platform_fee, amount - raw_platform_fee, 0, true)
    } else {
        (raw_platform_fee, raw_operator_fee, amount - raw_platform_fee - raw_operator_fee, false)
    };

    Ok(SplitQuote {
        gross_amount: amount.to_string(),
        platform_flat_fee: platform_flat_fee.to_string(),
        platform_bps_fee: platform_bps_fee.to_string(),
        platform_fee: platform_fee.to_string(),
        operator_fee: operator_fee.to_string(),
        net_amount: net_amount.to_string(),
        token_decimals: req.token_decimals,
        dust_capped,
        below_min_net: min_net > 0 && net_amount < min_net,
    })
}

fn mul_div_bps(amount: u128, bps: u128) -> Result<u128, CoreError> {
    if bps == 0 {
        return Ok(0);
    }
    if let Some(prod) = amount.checked_mul(bps) {
        return Ok(prod / BPS_DENOMINATOR);
    }
    Ok((amount / BPS_DENOMINATOR) * bps + ((amount % BPS_DENOMINATOR) * bps) / BPS_DENOMINATOR)
}

fn compute_flat_fee(
    token_decimals: u8,
    is_usd_stablecoin: bool,
    flat_fee_usd_micros: u32,
    price_usd: Option<&str>,
    feed_decimals: u8,
) -> Result<u128, CoreError> {
    if flat_fee_usd_micros == 0 {
        return Ok(0);
    }
    let micros = u128::from(flat_fee_usd_micros);

    if let Some(price_str) = price_usd.map(str::trim).filter(|s| !s.is_empty()) {
        if feed_decimals > MAX_FEED_DECIMALS {
            return Err(CoreError::InvalidFeedDecimals(feed_decimals));
        }
        let price: u128 = price_str
            .parse()
            .map_err(|_| CoreError::InvalidInteger(price_str.to_string()))?;
        if price == 0 {
            return Err(CoreError::InvalidOraclePrice);
        }
        let tok_scale = 10u128.checked_pow(u32::from(token_decimals)).ok_or(CoreError::MathOverflow)?;
        let feed_scale = 10u128.checked_pow(u32::from(feed_decimals)).ok_or(CoreError::MathOverflow)?;
        let numerator = micros
            .checked_mul(tok_scale)
            .and_then(|v| v.checked_mul(feed_scale))
            .ok_or(CoreError::MathOverflow)?;
        let denominator = price.checked_mul(USD_MICROS_SCALE).ok_or(CoreError::MathOverflow)?;
        return Ok(numerator / denominator);
    }

    if is_usd_stablecoin {
        let tok_scale = 10u128.checked_pow(u32::from(token_decimals)).ok_or(CoreError::MathOverflow)?;
        let num = micros.checked_mul(tok_scale).ok_or(CoreError::MathOverflow)?;
        return Ok(num / USD_MICROS_SCALE);
    }

    Ok(0)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenConfig {
    pub symbol: &'static str,
    pub address: &'static str,
    pub decimals: u8,
    pub is_usd_stablecoin: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainConfig {
    pub chain_id: u64,
    pub name: &'static str,
    pub native_symbol: &'static str,
    pub standard: &'static str,
    pub native_usd_feed: Option<&'static str>,
    pub factory_env_var: &'static str,
    pub stablecoins: &'static [TokenConfig],
}

pub const BASE_MAINNET_TOKENS: &[TokenConfig] = &[
    TokenConfig { symbol: "USDC", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", decimals: 6, is_usd_stablecoin: true },
    TokenConfig { symbol: "USDbC", address: "0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA", decimals: 6, is_usd_stablecoin: true },
    TokenConfig { symbol: "USDT", address: "0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2", decimals: 6, is_usd_stablecoin: true },
];

pub const BSC_MAINNET_TOKENS: &[TokenConfig] = &[
    TokenConfig { symbol: "USDT", address: "0x55d398326f99059fF775485246999027B3197955", decimals: 18, is_usd_stablecoin: true },
    TokenConfig { symbol: "USDC", address: "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d", decimals: 18, is_usd_stablecoin: true },
    TokenConfig { symbol: "FDUSD", address: "0xc5f0f7b66764F6ec8C8Dff7BA683102295E16409", decimals: 18, is_usd_stablecoin: true },
];

pub const SUPPORTED_CHAINS: &[ChainConfig] = &[
    ChainConfig {
        chain_id: 8453,
        name: "Base Mainnet",
        native_symbol: "ETH",
        standard: "ERC-20",
        native_usd_feed: Some("0x71041dddad3595F9CEd3DcCFBe3D1F4b0a16Bb70"),
        factory_env_var: "BASE_FACTORY",
        stablecoins: BASE_MAINNET_TOKENS,
    },
    ChainConfig {
        chain_id: 84532,
        name: "Base Sepolia",
        native_symbol: "ETH",
        standard: "ERC-20",
        native_usd_feed: None,
        factory_env_var: "BASE_SEPOLIA_FACTORY",
        stablecoins: &[],
    },
    ChainConfig {
        chain_id: 56,
        name: "BNB Smart Chain Mainnet",
        native_symbol: "BNB",
        standard: "BEP-20",
        native_usd_feed: Some("0x0567F2323251f0Aab15c8dFb1967E4e8A7D42aeE"),
        factory_env_var: "BSC_FACTORY",
        stablecoins: BSC_MAINNET_TOKENS,
    },
    ChainConfig {
        chain_id: 97,
        name: "BNB Smart Chain Testnet",
        native_symbol: "tBNB",
        standard: "BEP-20",
        native_usd_feed: None,
        factory_env_var: "BSC_TESTNET_FACTORY",
        stablecoins: &[],
    },
];

pub fn find_chain(chain_id: u64) -> Option<&'static ChainConfig> {
    SUPPORTED_CHAINS.iter().find(|c| c.chain_id == chain_id)
}

/// Port trait for swapping storage backends (PostgreSQL, D1, DynamoDB, Cosmos).
pub trait PolicyStore {
    fn get_policy(&self, chain_id: u64, operator_collector: &str) -> Option<FeePolicyConfig>;
    fn upsert_policy(&mut self, policy: FeePolicyConfig) -> Result<(), CoreError>;
}

/// Port trait for swapping KMS backends (AWS KMS, Azure Key Vault, Cloudflare Secret / HSM).
pub trait PolicySigner {
    fn sign_digest(&self, digest: &[u8; 32]) -> Result<Vec<u8>, CoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_base_usdc_50_dollars() {
        let q = quote_split(&SplitRequest {
            amount: "50000000".to_string(),
            token_decimals: 6,
            is_usd_stablecoin: true,
            has_operator: false,
            flat_fee_usd_micros: 1_000_000,
            platform_fee_bps: 100,
            operator_fee_bps: 0,
            price_usd: None,
            price_feed_decimals: None,
            min_net_amount: Some("48500000".to_string()),
        })
        .unwrap();
        assert_eq!(q.platform_fee, "1500000");
        assert_eq!(q.operator_fee, "0");
        assert_eq!(q.net_amount, "48500000");
        assert!(!q.below_min_net);
    }

    #[test]
    fn two_tier_bsc_usdt_with_vip_discount_and_operator_markup() {
        let q = quote_split(&SplitRequest {
            amount: "100000000000000000000".to_string(), // $100
            token_decimals: 18,
            is_usd_stablecoin: true,
            has_operator: true,
            flat_fee_usd_micros: 500_000, // $0.50
            platform_fee_bps: 50,         // 0.50%
            operator_fee_bps: 200,        // 2.00%
            price_usd: None,
            price_feed_decimals: None,
            min_net_amount: None,
        })
        .unwrap();
        assert_eq!(q.platform_fee, "1000000000000000000"); // $1.00
        assert_eq!(q.operator_fee, "2000000000000000000"); // $2.00
        assert_eq!(q.net_amount, "97000000000000000000");  // $97.00
    }

    #[test]
    fn rejects_caps_above_onchain_limits() {
        let err = quote_split(&SplitRequest {
            amount: "10000000".to_string(),
            token_decimals: 6,
            is_usd_stablecoin: true,
            has_operator: false,
            flat_fee_usd_micros: 1_000_001,
            platform_fee_bps: 100,
            operator_fee_bps: 0,
            price_usd: None,
            price_feed_decimals: None,
            min_net_amount: None,
        })
        .unwrap_err();
        assert_eq!(
            err,
            CoreError::FlatFeeExceedsCap {
                provided: 1_000_001,
                max_cap: 1_000_000
            }
        );
    }

    #[test]
    fn native_eth_oracle_fee() {
        let q = quote_split(&SplitRequest {
            amount: "1000000000000000000".to_string(), // 1 ETH
            token_decimals: 18,
            is_usd_stablecoin: false,
            has_operator: false,
            flat_fee_usd_micros: 1_000_000,
            platform_fee_bps: 100,
            operator_fee_bps: 0,
            price_usd: Some("250000000000".to_string()), // $2,500
            price_feed_decimals: Some(8),
            min_net_amount: None,
        })
        .unwrap();
        assert_eq!(q.platform_flat_fee, "400000000000000");
        assert_eq!(q.platform_bps_fee, "10000000000000000");
        assert_eq!(q.platform_fee, "10400000000000000");
    }
}
