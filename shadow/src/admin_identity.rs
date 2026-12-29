//! Named admin identities for the shadow control plane.
//!
//! Approval flows (C26.E1) need two different named admins, so
//! only a `named` identity can propose or approve: the legacy
//! single shared token resolves to one unnamed identity that can
//! never prove a second person and is fenced off approvals.

use std::collections::BTreeMap;

use subtle::ConstantTimeEq;

use crate::sha256_hex;

/// A platform admin identity, resolved from the presented token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminIdentity {
    pub id: String,
    pub named: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminAuthOutcome {
    Allow(AdminIdentity),
    /// No usable admin credential configured: fail closed.
    NotConfigured,
    Denied,
}

/// Resolve a presented bearer token to an admin identity.
///
/// `identities_json` is a JSON object mapping each admin's token
/// to their admin id, for example `{"token-a": "alice"}`. Token
/// values live only in the Worker secret store; nothing credential
/// shaped is stored in D1. When the identities map is configured
/// it is the ONLY admin credential and the legacy shared token
/// stops working (fenced). When it is absent, the legacy token
/// still works but resolves to the unnamed `legacy-admin`
/// identity, which approval routes refuse. A malformed identities
/// map fails closed as `NotConfigured`. Comparisons are
/// constant-time over SHA-256 hashes, so neither length nor
/// prefix leaks.
pub fn resolve_admin_identity(
    presented: Option<&str>,
    identities_json: Option<&str>,
    legacy_token: Option<&str>,
) -> AdminAuthOutcome {
    let presented = presented.filter(|s| !s.is_empty());
    if let Some(map) = identities_json.map(str::trim).filter(|s| !s.is_empty()) {
        let Ok(map) = serde_json::from_str::<BTreeMap<String, String>>(map) else {
            return AdminAuthOutcome::NotConfigured;
        };
        if !map.is_empty() {
            let Some(presented) = presented else {
                return AdminAuthOutcome::Denied;
            };
            let presented_hash = sha256_hex(presented.as_bytes());
            let mut matched: Option<String> = None;
            for (token, id) in &map {
                let token_hash = sha256_hex(token.as_bytes());
                if presented_hash
                    .as_bytes()
                    .ct_eq(token_hash.as_bytes())
                    .unwrap_u8()
                    == 1
                {
                    matched = Some(id.clone());
                }
            }
            return match matched {
                Some(id) if !id.trim().is_empty() => {
                    AdminAuthOutcome::Allow(AdminIdentity { id, named: true })
                }
                _ => AdminAuthOutcome::Denied,
            };
        }
    }
    let Some(legacy) = legacy_token.filter(|s| !s.is_empty()) else {
        return AdminAuthOutcome::NotConfigured;
    };
    let Some(presented) = presented else {
        return AdminAuthOutcome::Denied;
    };
    let a = sha256_hex(presented.as_bytes());
    let b = sha256_hex(legacy.as_bytes());
    if a.as_bytes().ct_eq(b.as_bytes()).unwrap_u8() == 1 {
        AdminAuthOutcome::Allow(AdminIdentity {
            id: "legacy-admin".into(),
            named: false,
        })
    } else {
        AdminAuthOutcome::Denied
    }
}
