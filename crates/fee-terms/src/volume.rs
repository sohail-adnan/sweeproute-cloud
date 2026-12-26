//! Volume tiers remain cloud-owned: shared core has no volume-tier or
//! fee-terms resolution API at the pinned revision (CONTRACTS.md
//! C12.F1). Tier values are unchanged by core consumption.

use sweeproute_core::FeePolicyConfig;

/// One automatic volume-pricing tier. The flat fee is fixed at $1.00 at
/// every tier; only the platform percentage falls with daily volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeTier {
    pub tier: u8,
    /// Floor of previous-UTC-day settled volume, in USD micros.
    pub min_daily_settled_volume_usd_micros: u64,
    pub flat_fee_usd_micros: u32,
    pub platform_fee_bps: u16,
}

/// T0-T9 by previous-UTC-day settled volume (design 2026-12-25):
/// flat $1.00 fixed, platform 1.00% down to 0.10%.
pub const VOLUME_TIERS: [VolumeTier; 10] = [
    VolumeTier {
        tier: 0,
        min_daily_settled_volume_usd_micros: 0,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 100,
    },
    VolumeTier {
        tier: 1,
        min_daily_settled_volume_usd_micros: 10_000_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 90,
    },
    VolumeTier {
        tier: 2,
        min_daily_settled_volume_usd_micros: 50_000_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 80,
    },
    VolumeTier {
        tier: 3,
        min_daily_settled_volume_usd_micros: 100_000_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 70,
    },
    VolumeTier {
        tier: 4,
        min_daily_settled_volume_usd_micros: 250_000_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 60,
    },
    VolumeTier {
        tier: 5,
        min_daily_settled_volume_usd_micros: 500_000_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 50,
    },
    VolumeTier {
        tier: 6,
        min_daily_settled_volume_usd_micros: 1_000_000_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 40,
    },
    VolumeTier {
        tier: 7,
        min_daily_settled_volume_usd_micros: 5_000_000_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 30,
    },
    VolumeTier {
        tier: 8,
        min_daily_settled_volume_usd_micros: 10_000_000_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 20,
    },
    VolumeTier {
        tier: 9,
        min_daily_settled_volume_usd_micros: 50_000_000_000_000,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 10,
    },
];

pub fn volume_tier_for_daily_settled_volume_usd_micros(volume_usd_micros: u64) -> VolumeTier {
    VOLUME_TIERS
        .iter()
        .rev()
        .find(|t| volume_usd_micros >= t.min_daily_settled_volume_usd_micros)
        .copied()
        .unwrap_or(VOLUME_TIERS[0])
}

/// Derive the stored policy for a daily volume epoch from a base policy
/// identity: flat fixed at $1.00, platform bps from the tier, operator
/// percentage and epoch preserved unchanged. Caller flat/platform values
/// in `base` are discarded.
pub fn volume_tier_policy(
    mut base: FeePolicyConfig,
    previous_day_settled_volume_usd_micros: u64,
) -> FeePolicyConfig {
    let tier =
        volume_tier_for_daily_settled_volume_usd_micros(previous_day_settled_volume_usd_micros);
    base.flat_fee_usd_micros = tier.flat_fee_usd_micros;
    base.platform_fee_bps = tier.platform_fee_bps;
    base
}
