//! Sweep fee model (CONTRACTS.md C26, Sohail 2026-12-27).
//!
//! SweepRoute controls the platform sweep fee on the cloud control
//! plane. The default is USD 1.00 flat plus 1.00 percent, taken
//! from shared-core constants, and every configurable value is
//! bounded by those same shared-core caps. Weekly settled-volume
//! tiers lower only the platform percentage. A per-operator
//! override beats the tier, and a per-merchant override beats the
//! operator override only where the operator mapping allows it.
//! The operator markup is a separate percentage, set by the
//! operator, and a platform draft can never change it.
//!
//! Changes move draft, preview, second approval, apply, audit.
//! The rate resolved at invoice creation is locked into the
//! deposit salt terms, old deposits are never repriced, and the
//! operator enforces the cached signed schedule locally during a
//! cloud outage. Admin has no route that moves funds, traps a
//! deposit, or reads a secret.

use crate::{Result, ShadowError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use sweeproute_core::constants::{
    MAX_OPERATOR_FEE_BPS, MAX_PLATFORM_FEE_BPS, MAX_PLATFORM_FLAT_USD_MICROS,
};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlatformFee {
    pub flat_fee_usd_micros: u32,
    pub platform_fee_bps: u16,
}

impl PlatformFee {
    /// USD 1.00 plus 1.00 percent, from shared core only.
    pub fn default_fee() -> Self {
        Self {
            flat_fee_usd_micros: MAX_PLATFORM_FLAT_USD_MICROS,
            platform_fee_bps: MAX_PLATFORM_FEE_BPS,
        }
    }
    pub fn validate(&self) -> Result<()> {
        if self.flat_fee_usd_micros > MAX_PLATFORM_FLAT_USD_MICROS
            || self.platform_fee_bps > MAX_PLATFORM_FEE_BPS
        {
            return Err(ShadowError::Invalid(
                "platform fee exceeds shared-core bounds".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WeeklyTier {
    pub tier: u8,
    /// Floor of previous-week settled volume, in USD micros.
    pub min_weekly_settled_volume_usd_micros: u64,
    pub platform_fee_bps: u16,
}

/// The built-in tier table, used when a stored schedule predates
/// editable tiers (serde default) and as the default schedule's
/// table.
pub fn default_weekly_tiers() -> Vec<WeeklyTier> {
    WEEKLY_TIERS.to_vec()
}

/// Validate an editable tier table: tiers are numbered from 0 in
/// order, volume floors start at 0 and strictly increase, and the
/// platform percentage never rises as volume grows (tiers lower
/// only the platform percentage) and never exceeds the shared-core
/// platform cap.
pub fn validate_weekly_tiers(tiers: &[WeeklyTier]) -> Result<()> {
    if tiers.is_empty() {
        return Err(ShadowError::Invalid("weekly tiers are empty".into()));
    }
    let mut previous: Option<&WeeklyTier> = None;
    for (index, tier) in tiers.iter().enumerate() {
        if usize::from(tier.tier) != index {
            return Err(ShadowError::Invalid(
                "weekly tiers must be numbered from 0 in order".into(),
            ));
        }
        if tier.platform_fee_bps > MAX_PLATFORM_FEE_BPS {
            return Err(ShadowError::Invalid(
                "weekly tier fee exceeds shared-core bounds".into(),
            ));
        }
        if let Some(previous) = previous {
            if tier.min_weekly_settled_volume_usd_micros
                <= previous.min_weekly_settled_volume_usd_micros
            {
                return Err(ShadowError::Invalid(
                    "weekly tier volume floors must strictly increase".into(),
                ));
            }
            if tier.platform_fee_bps > previous.platform_fee_bps {
                return Err(ShadowError::Invalid(
                    "weekly tier fee must not rise as volume grows".into(),
                ));
            }
        } else if tier.min_weekly_settled_volume_usd_micros != 0 {
            return Err(ShadowError::Invalid(
                "first weekly tier must start at zero volume".into(),
            ));
        }
        previous = Some(tier);
    }
    Ok(())
}

/// Weekly tiers: flat fee stays at the schedule default, only the
/// platform percentage falls, 1.00 percent down to 0.10 percent.
pub const WEEKLY_TIERS: [WeeklyTier; 10] = [
    WeeklyTier {
        tier: 0,
        min_weekly_settled_volume_usd_micros: 0,
        platform_fee_bps: 100,
    },
    WeeklyTier {
        tier: 1,
        min_weekly_settled_volume_usd_micros: 70_000_000_000,
        platform_fee_bps: 90,
    },
    WeeklyTier {
        tier: 2,
        min_weekly_settled_volume_usd_micros: 350_000_000_000,
        platform_fee_bps: 80,
    },
    WeeklyTier {
        tier: 3,
        min_weekly_settled_volume_usd_micros: 700_000_000_000,
        platform_fee_bps: 70,
    },
    WeeklyTier {
        tier: 4,
        min_weekly_settled_volume_usd_micros: 1_750_000_000_000,
        platform_fee_bps: 60,
    },
    WeeklyTier {
        tier: 5,
        min_weekly_settled_volume_usd_micros: 3_500_000_000_000,
        platform_fee_bps: 50,
    },
    WeeklyTier {
        tier: 6,
        min_weekly_settled_volume_usd_micros: 7_000_000_000_000,
        platform_fee_bps: 40,
    },
    WeeklyTier {
        tier: 7,
        min_weekly_settled_volume_usd_micros: 35_000_000_000_000,
        platform_fee_bps: 30,
    },
    WeeklyTier {
        tier: 8,
        min_weekly_settled_volume_usd_micros: 70_000_000_000_000,
        platform_fee_bps: 20,
    },
    WeeklyTier {
        tier: 9,
        min_weekly_settled_volume_usd_micros: 350_000_000_000_000,
        platform_fee_bps: 10,
    },
];

pub fn weekly_tier(weekly_settled_volume_usd_micros: u64) -> WeeklyTier {
    weekly_tier_in(&WEEKLY_TIERS, weekly_settled_volume_usd_micros)
}

/// The tier a settled volume falls into, within an explicit
/// (possibly admin-edited) table.
pub fn weekly_tier_in(tiers: &[WeeklyTier], weekly_settled_volume_usd_micros: u64) -> WeeklyTier {
    tiers
        .iter()
        .rev()
        .find(|t| weekly_settled_volume_usd_micros >= t.min_weekly_settled_volume_usd_micros)
        .copied()
        .unwrap_or(WEEKLY_TIERS[0])
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum FeeSource {
    Default,
    WeeklyTier,
    OperatorOverride,
    MerchantOverride,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FeeSchedule {
    pub epoch: u64,
    pub default: PlatformFee,
    pub operator_override: Option<PlatformFee>,
    /// Per-merchant platform overrides. Honoured only when
    /// `merchant_overrides_allowed` is set by the operator mapping
    /// and the merchant is in `mapped_merchants`.
    pub merchant_overrides: BTreeMap<String, PlatformFee>,
    pub merchant_overrides_allowed: bool,
    pub mapped_merchants: Vec<String>,
    /// Operator markup, separate from the platform fee, set by the
    /// operator only. Bounded by shared core.
    pub operator_markup_bps: u16,
    /// Weekly volume tiers for this schedule, edited through the
    /// fee-draft approval flow like every other schedule field.
    /// Schedules stored before editable tiers deserialize with the
    /// built-in table.
    #[serde(default = "default_weekly_tiers")]
    pub weekly_tiers: Vec<WeeklyTier>,
}

impl Default for FeeSchedule {
    fn default() -> Self {
        Self::default_schedule()
    }
}

impl FeeSchedule {
    pub fn default_schedule() -> Self {
        Self {
            epoch: 0,
            default: PlatformFee::default_fee(),
            operator_override: None,
            merchant_overrides: BTreeMap::new(),
            merchant_overrides_allowed: false,
            mapped_merchants: Vec::new(),
            operator_markup_bps: 0,
            weekly_tiers: default_weekly_tiers(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.default.validate()?;
        if let Some(fee) = self.operator_override {
            fee.validate()?;
        }
        for fee in self.merchant_overrides.values() {
            fee.validate()?;
        }
        if self.operator_markup_bps > MAX_OPERATOR_FEE_BPS {
            return Err(ShadowError::Invalid(
                "operator markup exceeds shared-core bounds".into(),
            ));
        }
        validate_weekly_tiers(&self.weekly_tiers)?;
        Ok(())
    }

    pub fn resolve(
        &self,
        merchant_id: Option<&str>,
        weekly_settled_volume_usd_micros: u64,
    ) -> ResolvedFee {
        let tier = weekly_tier_in(&self.weekly_tiers, weekly_settled_volume_usd_micros);
        let (platform, source) = if let Some(merchant) = merchant_id.filter(|m| {
            self.merchant_overrides_allowed
                && self.mapped_merchants.iter().any(|mapped| mapped == m)
        }) {
            match self.merchant_overrides.get(merchant) {
                Some(fee) => (*fee, FeeSource::MerchantOverride),
                None => self.operator_or_tier(tier),
            }
        } else {
            self.operator_or_tier(tier)
        };
        ResolvedFee {
            epoch: self.epoch,
            platform,
            operator_markup_bps: self.operator_markup_bps,
            source,
            tier: tier.tier,
        }
    }

    fn operator_or_tier(&self, tier: WeeklyTier) -> (PlatformFee, FeeSource) {
        if let Some(fee) = self.operator_override {
            (fee, FeeSource::OperatorOverride)
        } else if tier.tier == 0 {
            (self.default, FeeSource::Default)
        } else {
            (
                PlatformFee {
                    flat_fee_usd_micros: self.default.flat_fee_usd_micros,
                    platform_fee_bps: tier.platform_fee_bps,
                },
                FeeSource::WeeklyTier,
            )
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedFee {
    pub epoch: u64,
    pub platform: PlatformFee,
    pub operator_markup_bps: u16,
    pub source: FeeSource,
    pub tier: u8,
}

/// Exact preview math from shared core, never reimplemented here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeePreview {
    pub gross_amount: u128,
    pub platform_fee: u128,
    pub operator_fee: u128,
    pub net_amount: u128,
    pub sweepable: bool,
}

pub fn preview(resolved: &ResolvedFee, amount: u128, token_decimals: u8) -> Result<FeePreview> {
    let quote = sweeproute_core::fees::quote_split(&sweeproute_core::fees::SplitRequest {
        amount,
        token_decimals,
        flat_fee_usd_micros: resolved.platform.flat_fee_usd_micros,
        platform_fee_bps: resolved.platform.platform_fee_bps,
        operator_fee_bps: resolved.operator_markup_bps,
        has_operator: resolved.operator_markup_bps > 0,
        customer_pays: false,
    })
    .map_err(|e| ShadowError::Invalid(e.to_string()))?;
    Ok(FeePreview {
        gross_amount: quote.gross_amount,
        platform_fee: quote.platform_fee,
        operator_fee: quote.operator_fee,
        net_amount: quote.net_amount,
        sweepable: quote.sweepable,
    })
}

/// Rate locked at invoice creation. The snapshot is what the
/// deposit salt commits to; later schedule changes never reprice
/// an existing deposit.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LockedFee {
    pub deposit_id: String,
    pub resolved: ResolvedFee,
    /// Hash of the canonical locked terms, bound into the salt
    /// preimage by the operator container at invoice creation.
    pub terms_hash: String,
}

pub fn lock_fee(deposit_id: &str, resolved: ResolvedFee) -> LockedFee {
    // RFC 8785 canonical JSON: the hashed bytes are a defined
    // canonical form, never whatever field order the struct
    // happens to serialize in today.
    let canonical = serde_json_canonicalizer::to_vec(&resolved).unwrap_or_default();
    LockedFee {
        deposit_id: deposit_id.to_string(),
        resolved,
        terms_hash: crate::sha256_hex(&canonical),
    }
}

/// Settling an existing deposit always uses its locked terms, in
/// every licence state and whatever the current schedule says.
pub fn settle_terms<'a>(locked: &'a LockedFee, _current: &FeeSchedule) -> &'a ResolvedFee {
    &locked.resolved
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DraftStatus {
    Draft,
    PendingApproval,
    Approved,
    Rejected,
    Applied,
}

/// Fee change workflow: draft, preview, second approval, apply,
/// audit. The proposer can never approve their own draft, and a
/// platform draft can never change the operator markup.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FeeDraft {
    pub id: String,
    pub proposer: String,
    pub schedule: FeeSchedule,
    pub status: DraftStatus,
    pub approver: Option<String>,
}

impl FeeDraft {
    pub fn new(
        id: &str,
        proposer: &str,
        schedule: FeeSchedule,
        current: &FeeSchedule,
    ) -> Result<Self> {
        schedule.validate()?;
        if schedule.operator_markup_bps != current.operator_markup_bps {
            return Err(ShadowError::Forbidden(
                "platform draft cannot change operator markup".into(),
            ));
        }
        if schedule.epoch <= current.epoch {
            return Err(ShadowError::Conflict("fee epoch must increase".into()));
        }
        Ok(Self {
            id: id.to_string(),
            proposer: proposer.to_string(),
            schedule,
            status: DraftStatus::Draft,
            approver: None,
        })
    }

    pub fn submit(&mut self) {
        self.status = DraftStatus::PendingApproval;
    }

    pub fn approve(&mut self, approver: &str) -> Result<()> {
        if self.status != DraftStatus::PendingApproval {
            return Err(ShadowError::Conflict(
                "draft is not pending approval".into(),
            ));
        }
        if approver == self.proposer {
            return Err(ShadowError::Forbidden(
                "second approval must come from another admin".into(),
            ));
        }
        self.approver = Some(approver.to_string());
        self.status = DraftStatus::Approved;
        Ok(())
    }

    pub fn apply(&mut self) -> Result<FeeSchedule> {
        if self.status != DraftStatus::Approved {
            return Err(ShadowError::Conflict(
                "only an approved draft applies".into(),
            ));
        }
        self.status = DraftStatus::Applied;
        Ok(self.schedule.clone())
    }
}
