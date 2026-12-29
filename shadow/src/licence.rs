//! Licence types, split from lib.rs for the 800-line quality
//! gate. Re-exported from the crate root, so the public path is
//! unchanged.

use serde::{Deserialize, Serialize};

/// Licence state for one operator. A signed revocation pauses new
/// invoices immediately. Expiry pauses new invoices only after the
/// grace window. Existing paid deposits settle in every state, and
/// a cloud outage by itself is never revocation: the operator keeps
/// using its last verified cached config through grace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicenceState {
    Active,
    Grace,
    ExpiredPausedNew,
    RevokedPausedNew,
    RevocationGrace,
}

impl LicenceState {
    pub fn can_create_new_invoice(self) -> bool {
        matches!(
            self,
            LicenceState::Active | LicenceState::Grace | LicenceState::RevocationGrace
        )
    }
    pub fn can_settle_existing(self) -> bool {
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Licence {
    pub operator_id: String,
    pub epoch: u64,
    pub expires_at: u64,
    pub grace_secs: u64,
    pub revoked_at: Option<u64>,
    #[serde(default = "default_revocation_mode")]
    pub revocation_mode: String,
    #[serde(default)]
    pub revocation_grace_days: u32,
    #[serde(default)]
    pub revocation_effective_at: u64,
}

fn default_revocation_mode() -> String {
    "immediate".into()
}

impl Licence {
    pub fn state_at(&self, now: u64) -> LicenceState {
        if let Some(at) = self.revoked_at {
            if self.revocation_mode == "grace" {
                return if now < self.revocation_effective_at {
                    LicenceState::RevocationGrace
                } else {
                    LicenceState::RevokedPausedNew
                };
            }
            if now >= at {
                return LicenceState::RevokedPausedNew;
            }
        }
        if now <= self.expires_at {
            LicenceState::Active
        } else if now <= self.expires_at.saturating_add(self.grace_secs) {
            LicenceState::Grace
        } else {
            LicenceState::ExpiredPausedNew
        }
    }
}
