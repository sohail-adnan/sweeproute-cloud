//! Signed config wire form: the one shared shape from
//! `sweeproute-core` (`signedconfig::wire`). This module only adds
//! shadow-side helpers; it defines no wire fields of its own, so the
//! publish shape and the node sync shape cannot drift apart.

use crate::{LicenceState, Result, ShadowError};

pub use sweeproute_core::signedconfig::wire::{
    WireFeePolicy, WireFeeTerms, WireMerchantOverride, WireVolumeTier,
};

/// Exactly the node `WireConfig` JSON, from shared core.
pub type SignedConfig = sweeproute_core::signedconfig::wire::WireConfig;

/// Shadow-side helpers over the shared wire config. Conversion,
/// canonical bytes and verification all come from shared core;
/// never sign JSON. Grace revocation travels inside the signed
/// fields: new invoices until `revocation_effective_at`, then
/// pause; existing paid deposits always settle.
pub trait SignedConfigExt {
    fn to_core(&self) -> Result<sweeproute_core::signedconfig::SignedConfig>;
    fn canonical_bytes(&self) -> Vec<u8>;
    fn licence_state_at(&self, now: u64) -> LicenceState;
    #[cfg(feature = "mod-signed-config")]
    fn verify(
        &self,
        pinned_key_id: &str,
        platform_public_key: &[u8; 32],
        last_epoch: u64,
    ) -> Result<()>;
}

impl SignedConfigExt for SignedConfig {
    fn to_core(&self) -> Result<sweeproute_core::signedconfig::SignedConfig> {
        self.to_signed().map_err(ShadowError::Invalid)
    }
    fn canonical_bytes(&self) -> Vec<u8> {
        self.to_core()
            .map(|c| sweeproute_core::signedconfig::canonical_bytes(&c))
            .unwrap_or_default()
    }
    fn licence_state_at(&self, now: u64) -> LicenceState {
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
    fn verify(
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
            last_epoch,
        )
        .map_err(|_| ShadowError::Forbidden("config signature verification failed".into()))
    }
}
