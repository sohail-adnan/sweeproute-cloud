//! Signed config wire form (node format, core canonical bytes).
use crate::{LicenceState, Result, ShadowError};
use serde::{Deserialize, Serialize};

/// Signed config wire form: exactly the node `WireConfig` JSON.
/// Conversion only; canonical bytes, verification, licence state
/// and fee resolution all come from shared `sweeproute-core`
/// (never sign JSON). Grace revocation travels inside the signed
/// fields: new invoices until `revocation_effective_at`, then
/// pause; existing paid deposits always settle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireFeeTerms {
    pub flat_micros: u32,
    pub platform_bps: u16,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireVolumeTier {
    pub min_weekly_volume_usd_micros: u64,
    pub terms: WireFeeTerms,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireMerchantOverride {
    pub merchant_id: String,
    pub terms: WireFeeTerms,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireFeePolicy {
    pub default_terms: WireFeeTerms,
    pub tiers: Vec<WireVolumeTier>,
    #[serde(default)]
    pub operator_override: Option<WireFeeTerms>,
    #[serde(default)]
    pub merchant_overrides: Vec<WireMerchantOverride>,
    pub operator_markup_bps: u16,
    pub operator_bps_cap: u16,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedConfig {
    pub key_id: String,
    pub operator_id: String,
    pub epoch: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub grace_secs: u64,
    pub revoked_at: u64,
    pub revocation_mode: String,
    pub revocation_grace_days: u32,
    pub revocation_reason_code: u16,
    pub revocation_effective_at: u64,
    pub revocation_requested_by: String,
    pub revocation_second_approver: String,
    pub fee_policy: WireFeePolicy,
    pub flags: u64,
    pub signature_hex: String,
}

impl SignedConfig {
    pub fn to_core(&self) -> Result<sweeproute_core::signedconfig::SignedConfig> {
        use sweeproute_core::signedconfig as core;
        let terms = |t: &WireFeeTerms| core::FeeTerms {
            flat_micros: t.flat_micros,
            platform_bps: t.platform_bps,
        };
        Ok(core::SignedConfig {
            key_id: self.key_id.clone(),
            operator_id: self.operator_id.clone(),
            epoch: self.epoch,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            grace_secs: self.grace_secs,
            revoked_at: self.revoked_at,
            revocation_mode: match self.revocation_mode.as_str() {
                "immediate" => core::RevocationMode::Immediate,
                "grace" => core::RevocationMode::Grace,
                other => {
                    return Err(ShadowError::Invalid(format!(
                        "unknown revocationMode {other}"
                    )))
                }
            },
            revocation_grace_days: self.revocation_grace_days,
            revocation_reason_code: self.revocation_reason_code,
            revocation_effective_at: self.revocation_effective_at,
            revocation_requested_by: self.revocation_requested_by.clone(),
            revocation_second_approver: self.revocation_second_approver.clone(),
            fee_policy: core::FeePolicy {
                default_terms: terms(&self.fee_policy.default_terms),
                tiers: self
                    .fee_policy
                    .tiers
                    .iter()
                    .map(|t| core::VolumeTier {
                        min_weekly_volume_usd_micros: t.min_weekly_volume_usd_micros,
                        terms: terms(&t.terms),
                    })
                    .collect(),
                operator_override: self.fee_policy.operator_override.as_ref().map(terms),
                merchant_overrides: self
                    .fee_policy
                    .merchant_overrides
                    .iter()
                    .map(|o| core::MerchantOverride {
                        merchant_id: o.merchant_id.clone(),
                        terms: terms(&o.terms),
                    })
                    .collect(),
                operator_markup_bps: self.fee_policy.operator_markup_bps,
                operator_bps_cap: self.fee_policy.operator_bps_cap,
            },
            flags: self.flags,
        })
    }
    pub fn canonical_bytes(&self) -> Vec<u8> {
        self.to_core()
            .map(|c| sweeproute_core::signedconfig::canonical_bytes(&c))
            .unwrap_or_default()
    }
    pub fn licence_state_at(&self, now: u64) -> LicenceState {
        use sweeproute_core::signedconfig::LicenceState as Core;
        match self
            .to_core()
            .map(|c| sweeproute_core::signedconfig::licence_state(Some(&c), now))
        {
            Ok(Core::Active) => LicenceState::Active,
            Ok(Core::Grace) => LicenceState::Grace,
            Ok(Core::RevocationGrace) => LicenceState::RevocationGrace,
            Ok(Core::Revoked) => LicenceState::RevokedPausedNew,
            _ => LicenceState::ExpiredPausedNew,
        }
    }
    #[cfg(feature = "mod-signed-config")]
    pub fn verify(
        &self,
        pinned_key_id: &str,
        platform_public_key: &[u8; 32],
        last_epoch: u64,
    ) -> Result<()> {
        if self.epoch <= last_epoch {
            return Err(ShadowError::Invalid("config epoch must increase".into()));
        }
        let core = self.to_core()?;
        let sig = hex::decode(&self.signature_hex)
            .map_err(|_| ShadowError::Invalid("bad signature encoding".into()))?;
        let public = *platform_public_key;
        sweeproute_core::signedconfig::verify_config(
            &core,
            &sig,
            &|id| (id == pinned_key_id && !pinned_key_id.is_empty()).then_some(public),
            &self.operator_id,
            last_epoch
                .saturating_sub(1)
                .min(self.epoch.saturating_sub(1)),
        )
        .map_err(|_| ShadowError::Forbidden("config signature verification failed".into()))
    }
}
