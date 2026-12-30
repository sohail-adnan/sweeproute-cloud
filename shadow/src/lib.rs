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
pub const SHARED_CORE_REV: &str = "106890a7f1c0e3eaa6ea2845e1637278b37d3f5c";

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
            ("GET", "/admin/operators/keys"),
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
            ("GET", "/admin/licences"),
            ("GET", "/admin/revoked-count"),
            ("POST", "/admin/approvals"),
            ("GET", "/admin/approvals"),
            ("POST", "/admin/approvals/approve"),
            ("GET", "/admin/region-switches"),
            ("PUT", "/admin/region-switches"),
            ("DELETE", "/admin/region-switches"),
        ],
        tables: &[
            "licence_state",
            "signed_config_versions",
            "pending_actions",
            "operator_region_switches",
        ],
    },
    Module {
        name: "heartbeat",
        feature: "mod-heartbeat",
        routes: &[
            ("POST", "/operator/heartbeat"),
            ("POST", "/operator/catchup"),
            ("GET", "/admin/heartbeats"),
            ("POST", "/operator/credential-health"),
            ("GET", "/admin/credential-health"),
        ],
        tables: &["heartbeats", "catchup_events", "credential_health"],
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
            ("GET", "/admin/policies/tiers"),
            ("PUT", "/admin/policies"),
            ("GET", "/admin/audit-log"),
            ("POST", "/admin/policies/drafts"),
            ("GET", "/admin/policies/drafts"),
            ("POST", "/admin/policies/drafts/preview"),
            ("POST", "/admin/policies/drafts/submit"),
            ("POST", "/admin/policies/drafts/approve"),
            ("POST", "/admin/policies/drafts/apply"),
        ],
        tables: &[
            "fee_policies",
            "fee_policy_audit_log",
            "fee_drafts",
            "fee_schedule",
        ],
    },
    Module {
        name: "search",
        feature: "mod-search",
        routes: &[("GET", "/admin/search")],
        tables: &["audit_search"],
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
        "search" => cfg!(feature = "mod-search"),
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
            MAX_OPERATOR_FEE_BPS, MAX_PLATFORM_FEE_BPS, MAX_PLATFORM_FLAT_USD_MICROS, find_chain,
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

pub mod licence;
pub use licence::{Licence, LicenceState};

pub mod region_switches;
pub use region_switches::{
    RailRegion, RegionSwitches, region_switches_match, stored_switches, validate_region_name,
};

pub mod admin_identity;
pub use admin_identity::{AdminAuthOutcome, AdminIdentity, resolve_admin_identity};

pub mod secret_health;
pub use secret_health::{SecretHealthReport, SecretHealthStatus};

pub mod wire;
pub use sweeproute_core::signedconfig::MAX_REVOCATION_GRACE_DAYS;
pub use wire::{
    SignedConfig, SignedConfigExt, WireFeePolicy, WireFeeTerms, WireMerchantOverride,
    WireVolumeTier,
};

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
    /// Latest secret-health report per operator and secret name,
    /// keyed `operator_id/name` (names cannot contain `/`).
    /// Metadata only; re-reported after a restore, not exported.
    #[serde(default)]
    pub secret_health: BTreeMap<String, SecretHealthReport>,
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
    /// Central wallet registry mirror (MVP2 item H), keyed
    /// `operator_id/wallet_id`. Public identifiers, status,
    /// limits and pauses only — never secrets, keys or funds.
    #[cfg(feature = "mod-wallet-registry")]
    #[serde(default)]
    pub wallet_mirror: crate::wallet_mirror::WalletMirrorTable,
}

/// The typed migration export body (row 11): exactly the four
/// collections an export carries, nothing else from the store.
#[derive(Serialize)]
struct MigrationBody<'a> {
    audit: &'a Vec<AuditEntry>,
    deployments: &'a BTreeMap<u64, Deployment>,
    operators: &'a BTreeMap<String, Operator>,
    policies: &'a BTreeMap<String, FeePolicy>,
}

/// Owned form of [`MigrationBody`] for restore.
#[derive(Deserialize)]
struct MigrationBodyOwned {
    audit: Vec<AuditEntry>,
    deployments: BTreeMap<u64, Deployment>,
    operators: BTreeMap<String, Operator>,
    policies: BTreeMap<String, FeePolicy>,
}

/// The typed migration export envelope (row 11): the body as a
/// string plus the SHA-256 of its bytes.
#[derive(Serialize, Deserialize)]
struct MigrationEnvelope {
    body: String,
    sha256: String,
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
        if mode == "grace" && grace_days == 0 {
            return Err(ShadowError::Invalid(
                "grace revocation needs at least 1 grace day".into(),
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
            at.saturating_add(u64::from(grace_days) * crate::edge::SECONDS_PER_DAY)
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

    /// Record one secret-health report. Same caller rules as the
    /// heartbeat: the operator key needs the heartbeat-write scope
    /// and can only report its own secrets' health.
    pub fn report_secret_health(
        &mut self,
        identity: &Identity,
        report: SecretHealthReport,
    ) -> Result<()> {
        identity.require(Scope::HeartbeatWrite)?;
        identity.require_self(&report.operator_id)?;
        report.validate()?;
        let key = format!("{}/{}", report.operator_id, report.name);
        self.secret_health.insert(key, report);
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
        // Typed envelope and body (hand-rolled list row 11): the
        // old code hand-built a JSON body, hashed it, and wrapped
        // it in a second hand-made object with the body as a
        // string, then pulled fields back out by string index.
        // Field order in these structs matches the old `json!`
        // key order (serde_json sorts map keys), so the exported
        // bytes — and therefore the hash — are unchanged.
        let body = MigrationBody {
            audit: &self.audit,
            deployments: &self.deployments,
            operators: &self.operators,
            policies: &self.policies,
        };
        let body = serde_json::to_string(&body).unwrap_or_default();
        let envelope = MigrationEnvelope {
            sha256: sha256_hex(body.as_bytes()),
            body,
        };
        serde_json::to_string(&envelope).unwrap_or_default()
    }

    pub fn restore_migration(export: &str) -> Result<Store> {
        let envelope: MigrationEnvelope =
            serde_json::from_str(export).map_err(|e| ShadowError::Invalid(e.to_string()))?;
        if envelope.sha256 != sha256_hex(envelope.body.as_bytes()) {
            return Err(ShadowError::Invalid("export hash mismatch".into()));
        }
        let body: MigrationBodyOwned = serde_json::from_str(&envelope.body)
            .map_err(|e| ShadowError::Invalid(e.to_string()))?;
        Ok(Store {
            operators: body.operators,
            policies: body.policies,
            audit: body.audit,
            deployments: body.deployments,
            ..Store::default()
        })
    }
}

#[cfg(feature = "mod-admin-ui")]
pub const ADMIN_HTML: &str = include_str!("admin.html");
#[cfg(feature = "mod-admin-ui")]
pub const ADMIN_CSS: &str = include_str!("admin.css");
#[cfg(feature = "mod-admin-ui")]
pub const ADMIN_JS: &str = include_str!("admin.js");

#[cfg(feature = "mod-fee-policy")]
pub mod fee;
#[cfg(feature = "mod-gateway")]
pub mod gateway;
#[cfg(feature = "mod-module-registry")]
pub mod module_registry;
#[cfg(feature = "mod-reconciliation")]
pub mod reconciliation;
#[cfg(feature = "mod-search")]
pub mod search;
pub mod security_headers;
#[cfg(feature = "mod-wallet-registry")]
pub mod wallet_mirror;
pub use sweeproute_edge as edge;

#[cfg(test)]
mod tests;
