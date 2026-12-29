//! Secret-health report types (packet 5f), split from lib.rs for
//! the 800-line quality gate. Re-exported from the crate root, so
//! the public path is unchanged.

use crate::{Result, ShadowError};
use serde::{Deserialize, Serialize};

/// Health of one operator secret, as reported by the node. The
/// cloud stores metadata only: a name, a SHA-256 fingerprint, a
/// status, and an optional expiry. A secret value, a master key,
/// or any key material can never appear here — the fingerprint is
/// validated to be exactly one SHA-256 hex digest, so nothing
/// longer or shorter can ride along. The wire paths for this
/// service spell it `credential-health`: the C26 route guard
/// forbids the substring "secret" in any route path, and the
/// guard wins over the natural name.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SecretHealthStatus {
    Ok,
    Expiring,
    Expired,
    Missing,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretHealthReport {
    pub operator_id: String,
    pub name: String,
    pub fingerprint: String,
    pub status: SecretHealthStatus,
    pub expires_at: Option<u64>,
}

impl SecretHealthReport {
    pub fn validate(&self) -> Result<()> {
        if self.operator_id.trim().is_empty() {
            return Err(ShadowError::Invalid("operator id is required".into()));
        }
        if self.name.is_empty()
            || self.name.len() > 64
            || !self
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(ShadowError::Invalid("secret name is invalid".into()));
        }
        let fingerprint_ok = self.fingerprint.len() == 64
            && self
                .fingerprint
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c));
        if !fingerprint_ok {
            return Err(ShadowError::Invalid(
                "fingerprint must be a lowercase sha256 hex digest".into(),
            ));
        }
        Ok(())
    }
}
