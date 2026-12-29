//! Central wallet registry mirror (MVP2 item H), feature
//! `mod-wallet-registry`.
//!
//! The cloud control plane mirrors the operator wallet registry:
//! public identifiers, rails, status, verification label, limits
//! and pause states — across operators — so platform admins can
//! see wallet health and set limits or pauses centrally.
//!
//! Boundary rule, enforced by the types themselves: the mirror
//! NEVER holds a secret value, a private key, seed material or
//! funds. Every wire struct uses `deny_unknown_fields`, so a
//! payload smuggling a `privateKey`, `seedPhrase` or `secret`
//! field is rejected instead of stored. There is no field in
//! this module that could carry key material, and no operation
//! here moves funds: admin writes only produce a
//! [`SignedWalletPolicy`] for the existing signed-config channel,
//! which the node verifies and enforces locally.
//!
//! Admin writes follow the existing named-admin pattern: the
//! caller must be a named [`AdminIdentity`] (the legacy unnamed
//! shared-token identity is fenced off), and every write appends
//! an audit entry naming the real admin actor.
//!
//! Fee auto-sweep caps (`wallet.set_fee_sweep_caps`) travel in
//! the same policy payload. On the node, a one-minute timer
//! checks accrued platform fees against these caps: the check
//! is near-continuous, the on-chain sweep is not — a sweep runs
//! only when the threshold is reached, because per-second
//! on-chain sweeps would burn gas for nothing.

use crate::{AdminIdentity, AuditEntry, Identity, Result, Scope, ShadowError, Store};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Lifecycle status of a mirrored wallet. Same vocabulary as the
/// node registry.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum WalletMirrorStatus {
    /// Registered, not yet verified.
    Unverified,
    /// Verified, not yet enabled.
    Verified,
    /// Enabled for payments, subject to limits.
    Active,
    /// Paused by the operator or by cloud policy.
    Paused,
}

impl WalletMirrorStatus {
    /// Stable wire name of the status.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::Verified => "verified",
            Self::Active => "active",
            Self::Paused => "paused",
        }
    }
}

/// One wallet health report inside a signed heartbeat. Allowance
/// amounts are present ONLY when the operator enabled allowance
/// reporting for that wallet; otherwise the report carries
/// status only. Ingest validation refuses allowance amounts that
/// arrive while reporting is disabled, so amounts can never
/// appear in the mirror by accident. There is no separate fee
/// wallet in this design: each party has ONE main stablecoin
/// wallet, and fiat fees are pulled from it against the owner's
/// capped allowance — the cap and remaining amounts below are
/// that allowance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WalletHealthReport {
    /// Wallet id in the operator's registry.
    pub wallet_id: String,
    /// Owning merchant id when the wallet is merchant-scoped;
    /// absent for operator-scope wallets. Health is reported
    /// per merchant wallet (not aggregated), so cloud admins see
    /// exactly which merchant a wallet belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merchant_id: Option<String>,
    /// Rail or chain wire name, for example `upi` or `base`.
    pub rail_or_chain: String,
    /// Public identifier: VPA, IBAN, Pix key, QR identifier or
    /// public address. Never a secret.
    pub identifier: String,
    /// Currency or token symbol.
    pub currency: String,
    /// Current lifecycle status.
    pub status: WalletMirrorStatus,
    /// Honest verification label from the node registry:
    /// `unverified`, `attested` or `bankVerified`. Attestation is
    /// never relabelled bank-verified here either.
    pub verification_label: String,
    /// Whether the operator enabled allowance reporting for
    /// this wallet. Amounts below travel only when this is true.
    pub allowance_reporting_enabled: bool,
    /// The owner's approved allowance cap on the main wallet, in
    /// minor units, present only when reporting is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowance_cap_minor: Option<u64>,
    /// Remaining allowance on the main wallet, in minor units,
    /// present only when reporting is enabled. At zero, new fiat
    /// invoices pause at the node until a fresh approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowance_remaining_minor: Option<u64>,
}

impl WalletHealthReport {
    /// Validate one report before it enters the mirror.
    pub fn validate(&self) -> Result<()> {
        if self.wallet_id.trim().is_empty() || self.wallet_id.len() > 64 {
            return Err(ShadowError::Invalid(
                "wallet health walletId must be 1-64 characters".into(),
            ));
        }
        if self.identifier.trim().is_empty() || self.identifier.len() > 128 {
            return Err(ShadowError::Invalid(
                "wallet health identifier must be 1-128 characters".into(),
            ));
        }
        if !self.allowance_reporting_enabled
            && (self.allowance_cap_minor.is_some() || self.allowance_remaining_minor.is_some())
        {
            return Err(ShadowError::Invalid(
                "allowance amounts reported for a wallet with allowance reporting disabled".into(),
            ));
        }
        if let (Some(cap), Some(remaining)) =
            (self.allowance_cap_minor, self.allowance_remaining_minor)
        {
            if remaining > cap {
                return Err(ShadowError::Invalid(
                    "allowance remaining exceeds the approved cap".into(),
                ));
            }
        }
        if let Some(merchant_id) = &self.merchant_id {
            if merchant_id.trim().is_empty() || merchant_id.len() > 64 {
                return Err(ShadowError::Invalid(
                    "wallet health merchantId must be 1-64 characters".into(),
                ));
            }
        }
        if !matches!(
            self.verification_label.as_str(),
            "unverified" | "attested" | "bankVerified"
        ) {
            return Err(ShadowError::Invalid(
                "wallet health verificationLabel is not an honest label".into(),
            ));
        }
        Ok(())
    }
}

/// One mirrored wallet row: the health report plus the cloud-side
/// policy state (limit, pause, policy epoch). No secret, key or
/// fund field exists in this struct.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WalletMirrorEntry {
    /// Operator that owns the wallet.
    pub operator_id: String,
    /// Latest health report for the wallet.
    pub health: WalletHealthReport,
    /// Per-payment limit in minor units set by cloud policy, when
    /// one is set.
    pub limit_minor: Option<u64>,
    /// Platform fee auto-sweep threshold cap set by cloud
    /// policy, in minor units; set together with the hard cap
    /// or both `None` (feature disabled at the node).
    pub fee_sweep_threshold_minor: Option<u64>,
    /// Platform fee auto-sweep hard cap set by cloud policy,
    /// in minor units: at or above it the node pauses new
    /// invoices until a fee sweep lands.
    pub fee_sweep_hard_cap_minor: Option<u64>,
    /// Whether cloud policy currently pauses this wallet.
    pub policy_paused: bool,
    /// Highest signed-config policy epoch issued for this wallet.
    pub policy_epoch: u64,
}

/// Wallet policy payload carried by the existing signed-config
/// channel (the fee/policy terms flow). The cloud emits exactly
/// this shape inside the signed config; the node applies it only
/// after signature verification in shared core. Field shape is
/// identical to the node registry's policy struct. It carries a
/// limit and a pause flag only — no secret, no key, no funds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedWalletPolicy {
    /// Wallet the policy applies to.
    pub wallet_id: String,
    /// Owning merchant id when the wallet is merchant-scoped;
    /// absent for operator-scope wallets. The node binds the
    /// policy only when this matches the entry's scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merchant_id: Option<String>,
    /// New per-payment limit in minor units; `null` clears it.
    pub limit_minor: Option<u64>,
    /// Whether the wallet is paused by cloud policy.
    pub paused: bool,
    /// Policy epoch; strictly increases per wallet.
    pub epoch: u64,
    /// Platform fee auto-sweep threshold cap in minor units.
    /// Both cap fields are set together or both `null`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_sweep_threshold_minor: Option<u64>,
    /// Platform fee auto-sweep hard cap in minor units.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_sweep_hard_cap_minor: Option<u64>,
}

/// Mirror key: operator, then merchant (or the literal
/// `operator` for operator-scope wallets), then wallet id — so
/// two merchants of one operator can hold wallets without their
/// rows ever colliding, and an operator-scope row can never be
/// confused with a merchant-scope one.
fn mirror_key(operator_id: &str, merchant_id: Option<&str>, wallet_id: &str) -> String {
    format!(
        "{}/{}/{}",
        operator_id,
        merchant_id.unwrap_or("operator"),
        wallet_id
    )
}

fn require_named_admin(admin: &AdminIdentity) -> Result<()> {
    if admin.named && !admin.id.trim().is_empty() {
        Ok(())
    } else {
        Err(ShadowError::Forbidden(
            "wallet admin writes require a named admin identity".into(),
        ))
    }
}

impl Store {
    /// Ingest wallet health reports from an operator heartbeat.
    /// Same caller rules as the plain heartbeat: the operator key
    /// needs the heartbeat-write scope and can only report its
    /// own wallets. Existing cloud policy state (limit, pause,
    /// epoch) is preserved; health never overwrites policy.
    pub fn ingest_wallet_health(
        &mut self,
        identity: &Identity,
        operator_id: &str,
        reports: Vec<WalletHealthReport>,
    ) -> Result<()> {
        identity.require(Scope::HeartbeatWrite)?;
        identity.require_self(operator_id)?;
        for report in reports {
            report.validate()?;
            let key = mirror_key(
                operator_id,
                report.merchant_id.as_deref(),
                &report.wallet_id,
            );
            match self.wallet_mirror.get_mut(&key) {
                Some(entry) => entry.health = report,
                None => {
                    self.wallet_mirror.insert(
                        key,
                        WalletMirrorEntry {
                            operator_id: operator_id.to_string(),
                            health: report,
                            limit_minor: None,
                            fee_sweep_threshold_minor: None,
                            fee_sweep_hard_cap_minor: None,
                            policy_paused: false,
                            policy_epoch: 0,
                        },
                    );
                }
            }
        }
        Ok(())
    }

    /// List mirrored wallets across all operators, ordered by
    /// operator then wallet id. Read-only; any named admin may
    /// list. Returns identifiers and status only — the mirror
    /// holds nothing more sensitive to return.
    pub fn list_wallets(&self, admin: &AdminIdentity) -> Result<Vec<WalletMirrorEntry>> {
        require_named_admin(admin)?;
        Ok(self.wallet_mirror.values().cloned().collect())
    }

    /// List mirrored wallets for ONE operator (item K): the
    /// operator's own tenant view of the mirror — his operator
    /// wallets plus his merchants' wallets, and nothing from
    /// any other operator. The caller must hold the config-read
    /// scope and must be that operator (`require_self`); a
    /// cross-operator read is refused with the store's existing
    /// fail-closed `Forbidden`. Cross-operator listing stays
    /// with named platform admins only (`list_wallets` above,
    /// audited admin paths).
    pub fn list_wallets_for_operator(
        &self,
        identity: &Identity,
        operator_id: &str,
    ) -> Result<Vec<WalletMirrorEntry>> {
        identity.require(Scope::ConfigRead)?;
        identity.require_self(operator_id)?;
        Ok(self
            .wallet_mirror
            .values()
            .filter(|entry| entry.operator_id == operator_id)
            .cloned()
            .collect())
    }

    fn wallet_policy_write(
        &mut self,
        admin: &AdminIdentity,
        operator_id: &str,
        merchant_id: Option<&str>,
        wallet_id: &str,
        limit_minor: Option<u64>,
        paused: bool,
        fee_sweep_threshold_minor: Option<u64>,
        fee_sweep_hard_cap_minor: Option<u64>,
        action: &str,
    ) -> Result<SignedWalletPolicy> {
        require_named_admin(admin)?;
        let key = mirror_key(operator_id, merchant_id, wallet_id);
        let entry = self
            .wallet_mirror
            .get_mut(&key)
            .ok_or_else(|| ShadowError::NotFound(format!("wallet {key}")))?;
        entry.policy_epoch += 1;
        entry.limit_minor = limit_minor;
        entry.policy_paused = paused;
        entry.fee_sweep_threshold_minor = fee_sweep_threshold_minor;
        entry.fee_sweep_hard_cap_minor = fee_sweep_hard_cap_minor;
        if paused {
            entry.health.status = WalletMirrorStatus::Paused;
        }
        let policy = SignedWalletPolicy {
            wallet_id: wallet_id.to_string(),
            merchant_id: merchant_id.map(str::to_string),
            limit_minor,
            paused,
            epoch: entry.policy_epoch,
            fee_sweep_threshold_minor,
            fee_sweep_hard_cap_minor,
        };
        let seq = self.audit.len() as u64 + 1;
        self.audit.push(AuditEntry {
            seq,
            actor: admin.id.clone(),
            action: action.to_string(),
            detail: format!(
                "operator {operator_id} merchant {:?} wallet {wallet_id} epoch {} limit {limit_minor:?} paused {paused} feeSweepThreshold {fee_sweep_threshold_minor:?} feeSweepHardCap {fee_sweep_hard_cap_minor:?}",
                policy.merchant_id, policy.epoch
            ),
        });
        Ok(policy)
    }

    /// Set (or clear) a wallet's per-payment limit. Returns the
    /// signed-config policy payload to send to the node; the
    /// mirror's pause state is carried along so one policy never
    /// silently unpauses a wallet.
    pub fn set_wallet_limit(
        &mut self,
        admin: &AdminIdentity,
        operator_id: &str,
        merchant_id: Option<&str>,
        wallet_id: &str,
        limit_minor: Option<u64>,
    ) -> Result<SignedWalletPolicy> {
        let existing = self
            .wallet_mirror
            .get(&mirror_key(operator_id, merchant_id, wallet_id));
        let paused = existing.map(|entry| entry.policy_paused).unwrap_or(false);
        let (threshold, hard_cap) = existing
            .map(|entry| {
                (
                    entry.fee_sweep_threshold_minor,
                    entry.fee_sweep_hard_cap_minor,
                )
            })
            .unwrap_or((None, None));
        self.wallet_policy_write(
            admin,
            operator_id,
            merchant_id,
            wallet_id,
            limit_minor,
            paused,
            threshold,
            hard_cap,
            "wallet.set_limit",
        )
    }

    /// Pause or unpause a wallet by cloud policy. Returns the
    /// signed-config policy payload to send to the node; the
    /// mirror's current limit is carried along so a pause never
    /// silently clears a limit. A pause is an admin write and is
    /// audited with the real admin actor.
    pub fn set_wallet_paused(
        &mut self,
        admin: &AdminIdentity,
        operator_id: &str,
        merchant_id: Option<&str>,
        wallet_id: &str,
        paused: bool,
    ) -> Result<SignedWalletPolicy> {
        let existing = self
            .wallet_mirror
            .get(&mirror_key(operator_id, merchant_id, wallet_id));
        let limit = existing.and_then(|entry| entry.limit_minor);
        let (threshold, hard_cap) = existing
            .map(|entry| {
                (
                    entry.fee_sweep_threshold_minor,
                    entry.fee_sweep_hard_cap_minor,
                )
            })
            .unwrap_or((None, None));
        self.wallet_policy_write(
            admin,
            operator_id,
            merchant_id,
            wallet_id,
            limit,
            paused,
            threshold,
            hard_cap,
            if paused {
                "wallet.pause"
            } else {
                "wallet.unpause"
            },
        )
    }
}

impl Store {
    /// Set (or clear) a wallet's platform fee auto-sweep caps.
    /// Named-admin, audited with the real actor, same pattern
    /// as `wallet.set_limit` / `wallet.pause`. The caps bind
    /// as a pair: both set with a positive threshold at or
    /// below the hard cap, or both `None` to disable the
    /// auto-sweep at the node. Returns the signed-config
    /// policy payload; the mirror's limit and pause state are
    /// carried along so setting caps never silently clears
    /// either. The node enforces only these signed values.
    pub fn set_fee_sweep_caps(
        &mut self,
        admin: &AdminIdentity,
        operator_id: &str,
        merchant_id: Option<&str>,
        wallet_id: &str,
        fee_sweep_threshold_minor: Option<u64>,
        fee_sweep_hard_cap_minor: Option<u64>,
    ) -> Result<SignedWalletPolicy> {
        match (fee_sweep_threshold_minor, fee_sweep_hard_cap_minor) {
            (Some(threshold), Some(hard_cap)) => {
                if threshold == 0 || hard_cap < threshold {
                    return Err(ShadowError::Invalid(
                        "fee sweep caps need a positive threshold at or below the hard cap"
                            .into(),
                    ));
                }
            }
            (None, None) => {}
            _ => {
                return Err(ShadowError::Invalid(
                    "fee sweep threshold and hard cap must be set together".into(),
                ));
            }
        }
        let existing = self
            .wallet_mirror
            .get(&mirror_key(operator_id, merchant_id, wallet_id));
        let limit = existing.and_then(|entry| entry.limit_minor);
        let paused = existing.map(|entry| entry.policy_paused).unwrap_or(false);
        self.wallet_policy_write(
            admin,
            operator_id,
            merchant_id,
            wallet_id,
            limit,
            paused,
            fee_sweep_threshold_minor,
            fee_sweep_hard_cap_minor,
            "wallet.set_fee_sweep_caps",
        )
    }
}

/// The mirror table type, exported for the store definition.
pub type WalletMirrorTable = BTreeMap<String, WalletMirrorEntry>;

#[cfg(test)]
mod tests;
