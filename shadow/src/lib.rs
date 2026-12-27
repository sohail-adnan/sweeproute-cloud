//! Shadow clean SweepRoute cloud control plane (CONTRACTS.md C25).
//!
//! Operator control only: operator registry and identity, scoped
//! revocable keys, signed config and licence, heartbeat and catch-up
//! audit, factory deployment registry, fee policy, admin panel.
//! There is no merchant invoice, watcher, sweep, or webhook
//! capability here, no merchant table, and no credential value is
//! stored: operator keys exist in storage as SHA-256 hashes only.
//! Merchant work lives in the self-hosted operator container, which
//! keeps settling existing deposits in every licence state and
//! through any cloud outage. This crate is not deployed and nothing
//! in the live workspace depends on it; cutover needs shadow proof
//! plus export and scratch-restore proof first (C25.E1).
//!
//! Every module is behind its own Cargo feature flag. A disabled
//! module's routes answer 404 exactly like an unknown route, and
//! merchant paths answer 410 naming the operator container.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
#[cfg(feature = "mod-reconciliation")]
use std::collections::BTreeSet;
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Shared-core revision pin, identical to live cloud and node.
pub const SHARED_CORE_REV: &str = "93b3fd824fae051dcf7ff8d5a2d660b9bf984011";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ShadowError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("invalid: {0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, ShadowError>;

/// SHA-256 hex digest, for operator key hashes and export hashes.
/// The Worker adapter reuses this instead of reimplementing it.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// One flaggable operator-control module and its routes.
pub struct Module {
    pub name: &'static str,
    pub feature: &'static str,
    pub routes: &'static [(&'static str, &'static str)],
    pub tables: &'static [&'static str],
}

pub const MODULES: &[Module] = &[
    Module {
        name: "operators",
        feature: "mod-operators",
        routes: &[("GET", "/admin/operators"), ("POST", "/admin/operators")],
        tables: &["operators"],
    },
    Module {
        name: "keys",
        feature: "mod-keys",
        routes: &[
            ("POST", "/admin/operators/keys"),
            ("DELETE", "/admin/operators/keys"),
        ],
        tables: &["operator_keys"],
    },
    Module {
        name: "signed-config",
        feature: "mod-signed-config",
        routes: &[
            ("GET", "/operator/config"),
            ("POST", "/admin/signed-config"),
            ("POST", "/admin/licence/revoke"),
        ],
        tables: &["licence_state", "signed_config_versions"],
    },
    Module {
        name: "heartbeat",
        feature: "mod-heartbeat",
        routes: &[
            ("POST", "/operator/heartbeat"),
            ("POST", "/operator/catchup"),
        ],
        tables: &["heartbeats", "catchup_events"],
    },
    Module {
        name: "reconciliation",
        feature: "mod-reconciliation",
        routes: &[("POST", "/operator/heartbeat/reconcile")],
        tables: &[],
    },
    Module {
        name: "deployments",
        feature: "mod-deployments",
        routes: &[("GET", "/admin/deployments"), ("PUT", "/admin/deployments")],
        tables: &["factory_deployments"],
    },
    Module {
        name: "fee-policy",
        feature: "mod-fee-policy",
        routes: &[
            ("GET", "/admin/policies"),
            ("PUT", "/admin/policies"),
            ("GET", "/admin/audit-log"),
        ],
        tables: &["fee_policies", "fee_policy_audit_log"],
    },
    Module {
        name: "admin-ui",
        feature: "mod-admin-ui",
        routes: &[
            ("GET", "/admin"),
            ("GET", "/admin.css"),
            ("GET", "/admin.js"),
        ],
        tables: &[],
    },
];

// Each arm is a different cfg flag, so this is not a matches! test.
#[allow(clippy::match_like_matches_macro)]
pub fn compiled_in(module: &Module) -> bool {
    match module.name {
        "operators" => cfg!(feature = "mod-operators"),
        "keys" => cfg!(feature = "mod-keys"),
        "signed-config" => cfg!(feature = "mod-signed-config"),
        "heartbeat" => cfg!(feature = "mod-heartbeat"),
        "reconciliation" => cfg!(feature = "mod-reconciliation"),
        "deployments" => cfg!(feature = "mod-deployments"),
        "fee-policy" => cfg!(feature = "mod-fee-policy"),
        "admin-ui" => cfg!(feature = "mod-admin-ui"),
        _ => false,
    }
}

/// Merchant paths: tombstones only, in every flag combination.
pub const MERCHANT_TOMBSTONES: &[(&str, &str)] = &[
    ("POST", "/v1/invoices"),
    ("GET", "/v1/invoices"),
    ("GET", "/v1/sweeps"),
    ("POST", "/predict"),
    ("POST", "/fee-preview"),
    ("POST", "/calldata/sweep"),
    ("POST", "/calldata/sweep-many"),
];

#[derive(Debug, PartialEq, Eq)]
pub enum RouteDecision {
    Health,
    Module(&'static str),
    MerchantTombstone,
    NotFound,
}

/// Pure router decision: health is core, merchant paths are 410,
/// disabled or unknown modules are 404 before any authentication.
pub fn route(method: &str, path: &str) -> RouteDecision {
    if method == "GET" && (path == "/health" || path == "/") {
        return RouteDecision::Health;
    }
    if MERCHANT_TOMBSTONES.contains(&(method, path)) {
        return RouteDecision::MerchantTombstone;
    }
    for module in MODULES {
        if module.routes.contains(&(method, path)) {
            return if compiled_in(module) {
                RouteDecision::Module(module.name)
            } else {
                RouteDecision::NotFound
            };
        }
    }
    RouteDecision::NotFound
}

// ---------------------------------------------------------------- operators

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Operator {
    pub id: String,
    pub name: String,
    pub collector: String,
    pub status: OperatorStatus,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OperatorStatus {
    Active,
    Suspended,
}

// ---------------------------------------------------------------- keys

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    ConfigRead,
    HeartbeatWrite,
    CatchupWrite,
}

/// Stored key row. The secret value is never stored, only its hash.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OperatorKey {
    pub id: String,
    pub operator_id: String,
    pub key_hash: String,
    pub scopes: Vec<Scope>,
    pub revoked: bool,
}

/// Authenticated identity. The operator comes from the key row,
/// never from a request body, so cross-operator writes are refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub operator_id: String,
    pub scopes: Vec<Scope>,
}

impl Identity {
    pub fn require(&self, scope: Scope) -> Result<()> {
        if self.scopes.contains(&scope) {
            Ok(())
        } else {
            Err(ShadowError::Forbidden(format!("missing scope {scope:?}")))
        }
    }
    pub fn require_self(&self, operator_id: &str) -> Result<()> {
        if self.operator_id == operator_id {
            Ok(())
        } else {
            Err(ShadowError::Forbidden(
                "cross-operator access refused".into(),
            ))
        }
    }
}

// ---------------------------------------------------------------- fee policy

/// Stored fee policy. Caps and chain validity come from shared core
/// constants and registry only; fee math is never reimplemented here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FeePolicy {
    pub chain_id: u64,
    pub operator_collector: String,
    pub recipient: String,
    pub flat_fee_usd_micros: u32,
    pub platform_fee_bps: u16,
    pub operator_fee_bps: u16,
    pub epoch: u64,
}

impl FeePolicy {
    pub fn validate(&self) -> Result<()> {
        use sweeproute_core::constants::{
            find_chain, MAX_OPERATOR_FEE_BPS, MAX_PLATFORM_FEE_BPS, MAX_PLATFORM_FLAT_USD_MICROS,
        };
        if find_chain(self.chain_id).is_none() {
            return Err(ShadowError::Invalid(format!(
                "unsupported chainId {}",
                self.chain_id
            )));
        }
        if self.flat_fee_usd_micros > MAX_PLATFORM_FLAT_USD_MICROS
            || self.platform_fee_bps > MAX_PLATFORM_FEE_BPS
            || self.operator_fee_bps > MAX_OPERATOR_FEE_BPS
        {
            return Err(ShadowError::Invalid("fee cap exceeded".into()));
        }
        let zero = "0x0000000000000000000000000000000000000000";
        if self.operator_collector.trim().eq_ignore_ascii_case(zero) && self.operator_fee_bps != 0 {
            return Err(ShadowError::Invalid(
                "operator fee requires a collector".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub seq: u64,
    pub actor: String,
    pub action: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Deployment {
    pub chain_id: u64,
    pub factory: String,
    pub token: String,
}

// ---------------------------------------------------------------- licence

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
    pub fn verify(&self, platform_public_key: &[u8; 32], last_epoch: u64) -> Result<()> {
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
            &|_| Some(public),
            &self.operator_id,
            last_epoch
                .saturating_sub(1)
                .min(self.epoch.saturating_sub(1)),
        )
        .map_err(|_| ShadowError::Forbidden("config signature verification failed".into()))
    }
}

/// Operator-side cached signed config. During a cloud outage the
/// operator enforces fees and licence locally from this cache:
/// new invoices follow the licence state, existing deposits always
/// settle on their locked terms, and no cloud call is needed.
#[cfg(feature = "mod-fee-policy")]
#[derive(Debug, Clone)]
pub struct CachedConfig {
    pub config: SignedConfig,
}

#[cfg(feature = "mod-fee-policy")]
impl CachedConfig {
    pub fn resolve_new_invoice_fee(
        &self,
        now: u64,
        merchant_id: Option<&str>,
        weekly_settled_volume_usd_micros: u64,
    ) -> Result<fee::ResolvedFee> {
        if !self.config.licence_state_at(now).can_create_new_invoice() {
            return Err(ShadowError::Forbidden(
                "licence pauses new invoices; existing deposits still settle".into(),
            ));
        }
        let core = self.config.to_core()?;
        let r = sweeproute_core::signedconfig::resolve_fee_terms(
            &core.fee_policy,
            weekly_settled_volume_usd_micros,
            merchant_id,
        );
        use sweeproute_core::signedconfig::FeeSource as CoreSource;
        Ok(fee::ResolvedFee {
            epoch: self.config.epoch,
            platform: fee::PlatformFee {
                flat_fee_usd_micros: r.flat_micros,
                platform_fee_bps: r.platform_bps,
            },
            operator_markup_bps: r.operator_markup_bps,
            source: match r.source {
                CoreSource::Default => fee::FeeSource::Default,
                CoreSource::VolumeTier => fee::FeeSource::WeeklyTier,
                CoreSource::OperatorOverride => fee::FeeSource::OperatorOverride,
                CoreSource::MerchantOverride => fee::FeeSource::MerchantOverride,
            },
            tier: core
                .fee_policy
                .tiers
                .iter()
                .filter(|t| weekly_settled_volume_usd_micros >= t.min_weekly_volume_usd_micros)
                .count() as u8,
        })
    }
}

// ---------------------------------------------------------------- heartbeat

/// Allowlisted heartbeat: operator, version, epoch, licence state,
/// health, counts. Unknown fields are rejected, so no funds, key,
/// secret, or merchant field can ride along.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Heartbeat {
    pub operator_id: String,
    pub node_version: String,
    pub config_epoch: u64,
    pub licence_state: String,
    pub healthy: bool,
    pub settled_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatchupEvent {
    pub operator_id: String,
    pub seq: u64,
    pub kind: String,
    pub detail: String,
}

// ---------------------------------------------------------------- store

/// In-memory store proving the shadow logic. The D1 schema in
/// `migrations/0001_shadow_init.sql` mirrors these tables exactly;
/// the Worker adapter is a cutover slice, not this shadow slice.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct Store {
    pub operators: BTreeMap<String, Operator>,
    pub keys: BTreeMap<String, OperatorKey>,
    pub policies: BTreeMap<String, FeePolicy>,
    pub audit: Vec<AuditEntry>,
    pub deployments: BTreeMap<u64, Deployment>,
    pub licences: BTreeMap<String, Licence>,
    pub heartbeats: BTreeMap<String, Heartbeat>,
    pub catchup: BTreeMap<(String, u64), CatchupEvent>,
    #[cfg(feature = "mod-reconciliation")]
    pub last_reconciliation_seq: BTreeMap<String, u64>,
    #[cfg(feature = "mod-reconciliation")]
    pub last_reconciliation_hash: BTreeMap<String, String>,
    #[cfg(feature = "mod-reconciliation")]
    pub seen_chain_events: BTreeSet<String>,
    #[cfg(feature = "mod-reconciliation")]
    pub reconciliation_alerts: Vec<crate::reconciliation::MismatchAlert>,
    #[cfg(feature = "mod-fee-policy")]
    pub fee_schedule: fee::FeeSchedule,
    #[cfg(feature = "mod-fee-policy")]
    pub fee_drafts: BTreeMap<String, fee::FeeDraft>,
}

impl Store {
    pub fn register_operator(&mut self, operator: Operator) -> Result<()> {
        if operator.id.trim().is_empty() || operator.name.trim().is_empty() {
            return Err(ShadowError::Invalid(
                "operator id and name are required".into(),
            ));
        }
        if self.operators.contains_key(&operator.id) {
            return Err(ShadowError::Conflict(format!(
                "operator {} exists",
                operator.id
            )));
        }
        self.operators.insert(operator.id.clone(), operator);
        Ok(())
    }

    /// Issue a scoped key. `secret_material` comes from the adapter's
    /// CSPRNG and is returned to the operator once by the caller;
    /// only its hash is stored here.
    pub fn issue_key(
        &mut self,
        key_id: &str,
        operator_id: &str,
        scopes: Vec<Scope>,
        secret_material: &[u8],
    ) -> Result<()> {
        if !self.operators.contains_key(operator_id) {
            return Err(ShadowError::NotFound(format!("operator {operator_id}")));
        }
        if secret_material.len() < 32 {
            return Err(ShadowError::Invalid("key material too short".into()));
        }
        if self.keys.contains_key(key_id) {
            return Err(ShadowError::Conflict(format!("key {key_id} exists")));
        }
        self.keys.insert(
            key_id.to_string(),
            OperatorKey {
                id: key_id.to_string(),
                operator_id: operator_id.to_string(),
                key_hash: sha256_hex(secret_material),
                scopes,
                revoked: false,
            },
        );
        Ok(())
    }

    pub fn authenticate(&self, key_id: &str, secret_material: &[u8]) -> Result<Identity> {
        let key = self
            .keys
            .get(key_id)
            .ok_or_else(|| ShadowError::Forbidden("unknown key".into()))?;
        if key.revoked {
            return Err(ShadowError::Forbidden("key revoked".into()));
        }
        let presented = sha256_hex(secret_material);
        if presented
            .as_bytes()
            .ct_eq(key.key_hash.as_bytes())
            .unwrap_u8()
            != 1
        {
            return Err(ShadowError::Forbidden("bad key".into()));
        }
        let operator = self
            .operators
            .get(&key.operator_id)
            .ok_or_else(|| ShadowError::Forbidden("operator gone".into()))?;
        if operator.status != OperatorStatus::Active {
            return Err(ShadowError::Forbidden("operator suspended".into()));
        }
        Ok(Identity {
            operator_id: key.operator_id.clone(),
            scopes: key.scopes.clone(),
        })
    }

    pub fn revoke_key(&mut self, key_id: &str) -> Result<()> {
        let key = self
            .keys
            .get_mut(key_id)
            .ok_or_else(|| ShadowError::NotFound(format!("key {key_id}")))?;
        key.revoked = true;
        Ok(())
    }

    pub fn upsert_policy(&mut self, actor: &str, policy: FeePolicy) -> Result<()> {
        policy.validate()?;
        let slot = format!(
            "{}:{}:{}",
            policy.chain_id,
            policy.operator_collector.to_lowercase(),
            policy.recipient.to_lowercase()
        );
        if let Some(existing) = self.policies.get(&slot) {
            if policy.epoch <= existing.epoch {
                return Err(ShadowError::Conflict("policy epoch must increase".into()));
            }
        }
        let seq = self.audit.len() as u64 + 1;
        self.audit.push(AuditEntry {
            seq,
            actor: actor.to_string(),
            action: "policy.upsert".into(),
            detail: format!("chain {} epoch {}", policy.chain_id, policy.epoch),
        });
        self.policies.insert(slot, policy);
        Ok(())
    }

    pub fn upsert_deployment(&mut self, deployment: Deployment) -> Result<()> {
        if deployment.factory.trim().is_empty() || deployment.token.trim().is_empty() {
            return Err(ShadowError::Invalid(
                "factory and token are required".into(),
            ));
        }
        self.deployments.insert(deployment.chain_id, deployment);
        Ok(())
    }

    pub fn revoke_licence(&mut self, operator_id: &str, at: u64) -> Result<()> {
        self.revoke_licence_mode(operator_id, at, "immediate", 0)
    }
    pub fn revoke_licence_mode(
        &mut self,
        operator_id: &str,
        at: u64,
        mode: &str,
        grace_days: u32,
    ) -> Result<()> {
        if mode != "immediate" && mode != "grace" {
            return Err(ShadowError::Invalid(
                "revocation mode must be immediate or grace".into(),
            ));
        }
        if grace_days > 90 {
            return Err(ShadowError::Invalid(
                "revocation grace exceeds 90 days".into(),
            ));
        }
        let licence = self
            .licences
            .get_mut(operator_id)
            .ok_or_else(|| ShadowError::NotFound(format!("licence {operator_id}")))?;
        licence.revoked_at = Some(at);
        licence.revocation_mode = mode.into();
        licence.revocation_grace_days = if mode == "grace" { grace_days } else { 0 };
        licence.revocation_effective_at = if mode == "grace" {
            at.saturating_add(u64::from(grace_days) * 86_400)
        } else {
            at
        };
        licence.epoch += 1;
        Ok(())
    }

    pub fn heartbeat(&mut self, identity: &Identity, beat: Heartbeat) -> Result<()> {
        identity.require(Scope::HeartbeatWrite)?;
        identity.require_self(&beat.operator_id)?;
        self.heartbeats.insert(beat.operator_id.clone(), beat);
        Ok(())
    }

    /// Catch-up inbox: deduplicates on operator plus sequence, so a
    /// replay after an outage applies nothing twice. Returns true
    /// when the event was newly applied.
    pub fn catchup(&mut self, identity: &Identity, event: CatchupEvent) -> Result<bool> {
        identity.require(Scope::CatchupWrite)?;
        identity.require_self(&event.operator_id)?;
        let slot = (event.operator_id.clone(), event.seq);
        if self.catchup.contains_key(&slot) {
            return Ok(false);
        }
        self.catchup.insert(slot, event);
        Ok(true)
    }

    #[cfg(feature = "mod-fee-policy")]
    pub fn apply_fee_draft(&mut self, draft_id: &str) -> Result<()> {
        let draft = self
            .fee_drafts
            .get_mut(draft_id)
            .ok_or_else(|| ShadowError::NotFound(format!("fee draft {draft_id}")))?;
        let schedule = draft.apply()?;
        let seq = self.audit.len() as u64 + 1;
        self.audit.push(AuditEntry {
            seq,
            actor: draft.approver.clone().unwrap_or_default(),
            action: "fee.apply".into(),
            detail: format!(
                "draft {} proposer {} epoch {}",
                draft.id, draft.proposer, schedule.epoch
            ),
        });
        self.fee_schedule = schedule;
        Ok(())
    }

    /// Export only operator, policy, and audit data for migration.
    /// Keys, licences, heartbeats, and catch-up are re-issued or
    /// re-synced at cutover, never copied as credential material.
    pub fn export_migration(&self) -> String {
        let value = serde_json::json!({
            "operators": self.operators,
            "policies": self.policies,
            "audit": self.audit,
            "deployments": self.deployments,
        });
        let body = serde_json::to_string(&value).unwrap_or_default();
        serde_json::json!({ "sha256": sha256_hex(body.as_bytes()), "body": body }).to_string()
    }

    pub fn restore_migration(export: &str) -> Result<Store> {
        let envelope: serde_json::Value =
            serde_json::from_str(export).map_err(|e| ShadowError::Invalid(e.to_string()))?;
        let body = envelope["body"].as_str().unwrap_or_default();
        if envelope["sha256"].as_str() != Some(&sha256_hex(body.as_bytes())) {
            return Err(ShadowError::Invalid("export hash mismatch".into()));
        }
        let value: serde_json::Value =
            serde_json::from_str(body).map_err(|e| ShadowError::Invalid(e.to_string()))?;
        let store = Store {
            operators: serde_json::from_value(value["operators"].clone())
                .map_err(|e| ShadowError::Invalid(e.to_string()))?,
            policies: serde_json::from_value(value["policies"].clone())
                .map_err(|e| ShadowError::Invalid(e.to_string()))?,
            audit: serde_json::from_value(value["audit"].clone())
                .map_err(|e| ShadowError::Invalid(e.to_string()))?,
            deployments: serde_json::from_value(value["deployments"].clone())
                .map_err(|e| ShadowError::Invalid(e.to_string()))?,
            ..Store::default()
        };
        Ok(store)
    }
}

#[cfg(feature = "mod-admin-ui")]
pub const ADMIN_HTML: &str = include_str!("admin.html");

#[cfg(feature = "mod-fee-policy")]
pub mod fee;
#[cfg(feature = "mod-gateway")]
pub mod gateway;
#[cfg(feature = "mod-module-registry")]
pub mod module_registry;
#[cfg(feature = "mod-reconciliation")]
pub mod reconciliation;

#[cfg(test)]
mod tests;
