//! Heartbeat reconciliation (CONTRACTS.md C28).
//!
//! Signed heartbeats report on-chain settlement counts and token
//! units. Chain events enter as fixtures only; no RPC calls or
//! invoice rows are consulted. The module verifies the operator
//! signature, reconciles SweepExecuted and Transfer fixtures
//! against the reported values, and emits mismatch alerts.
//! All state is in-memory; D1 persistence is a later Worker adapter
//! slice.

use crate::{Heartbeat, Identity, Result, Scope, ShadowError, Store};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Signed heartbeat carrying both the operator heartbeat fields and
/// a windowed reconciliation report. Unknown fields are rejected so
/// no extra fields can ride along.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedHeartbeat {
    pub operator_id: String,
    pub node_version: String,
    pub config_epoch: u64,
    pub licence_state: String,
    pub healthy: bool,
    pub seq: u64,
    pub chain_id: u64,
    pub window_start_block: u64,
    pub window_end_block: u64,
    pub reported_settled_count: u64,
    pub reported_platform_units: u64,
    pub reported_operator_units: u64,
    pub signature_hex: String,
    /// Wallet health reports (MVP2 item H): status per wallet,
    /// plus allowance cap/remaining amounts only where the
    /// operator enabled allowance reporting for that wallet.
    /// Empty when the wallet mirror feature is
    /// off or the node reports no wallets; canonical bytes are
    /// unchanged for an empty list so older signatures still
    /// verify.
    #[cfg(feature = "mod-wallet-registry")]
    #[serde(default)]
    pub wallets: Vec<crate::wallet_mirror::WalletHealthReport>,
}

impl SignedHeartbeat {
    /// Canonical bytes used for signature verification. The prefix
    /// namespaces the heartbeat and the JSON omits the signature so
    /// the payload signed by the operator never includes its own
    /// proof.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut value = serde_json::json!({
            "operatorId": self.operator_id,
            "nodeVersion": self.node_version,
            "configEpoch": self.config_epoch,
            "licenceState": self.licence_state,
            "healthy": self.healthy,
            "seq": self.seq,
            "chainId": self.chain_id,
            "windowStartBlock": self.window_start_block,
            "windowEndBlock": self.window_end_block,
            "reportedSettledCount": self.reported_settled_count,
            "reportedPlatformUnits": self.reported_platform_units,
            "reportedOperatorUnits": self.reported_operator_units,
        });
        // Wallet health enters the signed payload only when the
        // node actually reports wallets, so heartbeats without
        // wallet reports keep their pre-existing canonical bytes.
        #[cfg(feature = "mod-wallet-registry")]
        if !self.wallets.is_empty() {
            if let Ok(wallets) = serde_json::to_value(&self.wallets) {
                value["wallets"] = wallets;
            }
        }
        // RFC 8785 canonical JSON: signing must never depend on
        // hand-built serialization. For this flat scalar payload
        // the canonical bytes match the previous sorted-key output,
        // so signatures made before this change still verify; the
        // golden-bytes test in tests.rs pins that.
        let mut out = b"sweeproute-heartbeat-v1\n".to_vec();
        out.extend_from_slice(&serde_json_canonicalizer::to_vec(&value).unwrap_or_default());
        out
    }

    /// Verify the operator signature using ed25519-dalek.
    pub fn verify(&self, operator_public_key: &[u8; 32]) -> Result<()> {
        use ed25519_dalek::{Signature, VerifyingKey};
        let key = VerifyingKey::from_bytes(operator_public_key)
            .map_err(|_| ShadowError::Invalid("bad operator public key".into()))?;
        let sig_bytes = hex::decode(&self.signature_hex)
            .map_err(|_| ShadowError::Invalid("bad signature encoding".into()))?;
        let signature = Signature::from_slice(&sig_bytes)
            .map_err(|_| ShadowError::Invalid("bad signature length".into()))?;
        key.verify_strict(&self.canonical_bytes(), &signature)
            .map_err(|_| ShadowError::Forbidden("heartbeat signature verification failed".into()))
    }
}

/// On-chain event fixtures used for reconciliation. Tagged by
/// `kind`; unknown fields are rejected.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(
    tag = "kind",
    rename_all = "PascalCase",
    rename_all_fields = "camelCase"
)]
pub enum ChainEvent {
    SweepExecuted {
        chain_id: u64,
        tx_hash: String,
        log_index: u64,
        block_number: u64,
        platform_collector: String,
        operator_collector: String,
        platform_units: u64,
        operator_units: u64,
    },
    Transfer {
        chain_id: u64,
        tx_hash: String,
        log_index: u64,
        block_number: u64,
        token: String,
        from: String,
        to: String,
        units: u64,
    },
}

impl ChainEvent {
    fn chain_id(&self) -> u64 {
        match self {
            ChainEvent::SweepExecuted { chain_id, .. } => *chain_id,
            ChainEvent::Transfer { chain_id, .. } => *chain_id,
        }
    }

    fn block_number(&self) -> u64 {
        match self {
            ChainEvent::SweepExecuted { block_number, .. } => *block_number,
            ChainEvent::Transfer { block_number, .. } => *block_number,
        }
    }

    fn tx_hash(&self) -> &str {
        match self {
            ChainEvent::SweepExecuted { tx_hash, .. } => tx_hash,
            ChainEvent::Transfer { tx_hash, .. } => tx_hash,
        }
    }

    fn log_index(&self) -> u64 {
        match self {
            ChainEvent::SweepExecuted { log_index, .. } => *log_index,
            ChainEvent::Transfer { log_index, .. } => *log_index,
        }
    }

    fn dedupe_key(&self) -> String {
        format!("{}:{}", self.tx_hash().to_lowercase(), self.log_index())
    }
}

/// Result of ingesting a signed heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestOutcome {
    pub applied: bool,
    pub report: Option<ReconciliationReport>,
}

/// Reconciliation outcome comparing expected chain totals to the
/// operator-reported totals.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReconciliationReport {
    pub operator_id: String,
    pub seq: u64,
    pub chain_id: u64,
    pub expected_settled_count: u64,
    pub expected_platform_units: u64,
    pub expected_operator_units: u64,
    pub reported_settled_count: u64,
    pub reported_platform_units: u64,
    pub reported_operator_units: u64,
    pub platform_delta: i64,
    pub operator_delta: i64,
    pub count_delta: i64,
    pub status: ReconciliationStatus,
    pub alert: Option<MismatchAlert>,
}

/// High-level reconciliation status.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub enum ReconciliationStatus {
    Match,
    Mismatch,
}

/// Alert raised when the operator report does not match the
/// expected chain totals within the caller-supplied tolerance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MismatchAlert {
    pub operator_id: String,
    pub seq: u64,
    pub chain_id: u64,
    pub platform_delta: i64,
    pub operator_delta: i64,
    pub count_delta: i64,
    pub message: String,
}

/// Checked addition for reconciliation totals; overflow is a typed
/// error naming the total that overflowed.
fn add_checked(total: u64, amount: u64, label: &str) -> Result<u64> {
    total
        .checked_add(amount)
        .ok_or_else(|| ShadowError::Invalid(format!("{label} overflow")))
}

/// Pure reconciliation of a signed heartbeat against event fixtures.
/// Returns the report and the set of newly seen chain-event keys.
/// Events already present in `already_seen` are ignored, so catch-up
/// replay never double counts. Arithmetic overflow is a typed error.
pub fn reconcile(
    beat: &SignedHeartbeat,
    events: &[ChainEvent],
    platform_collector: &str,
    operator_collector: &str,
    tolerance_units: u64,
    already_seen: &BTreeSet<String>,
) -> Result<(ReconciliationReport, BTreeSet<String>)> {
    let expected_platform_lower = platform_collector.to_lowercase();
    let expected_operator_lower = operator_collector.to_lowercase();

    let mut settled_count: u64 = 0;
    let mut platform_units: u64 = 0;
    let mut operator_units: u64 = 0;
    let mut newly_seen = BTreeSet::new();

    // A sweep transaction emits both SweepExecuted and the Transfer
    // legs to the collectors. Counting both would double the volume,
    // so Transfer legs of a counted sweep transaction are skipped;
    // standalone Transfers (no SweepExecuted) still count.
    let sweep_txs: BTreeSet<String> = events
        .iter()
        .filter_map(|event| match event {
            ChainEvent::SweepExecuted {
                platform_collector,
                operator_collector,
                ..
            } if event.chain_id() == beat.chain_id
                && event.block_number() >= beat.window_start_block
                && event.block_number() <= beat.window_end_block
                && !already_seen.contains(&event.dedupe_key())
                && platform_collector.to_lowercase() == expected_platform_lower
                && operator_collector.to_lowercase() == expected_operator_lower =>
            {
                Some(event.tx_hash().to_lowercase())
            }
            _ => None,
        })
        .collect();

    for event in events {
        if event.chain_id() != beat.chain_id {
            continue;
        }
        if event.block_number() < beat.window_start_block
            || event.block_number() > beat.window_end_block
        {
            continue;
        }

        let key = event.dedupe_key();
        if already_seen.contains(&key) || newly_seen.contains(&key) {
            continue;
        }

        match event {
            ChainEvent::SweepExecuted {
                platform_collector,
                operator_collector,
                platform_units: p,
                operator_units: o,
                ..
            } => {
                let pc_match = platform_collector.to_lowercase() == expected_platform_lower;
                let oc_match = operator_collector.to_lowercase() == expected_operator_lower;
                if !pc_match || !oc_match {
                    continue;
                }
                settled_count = add_checked(settled_count, 1, "settled count")?;
                platform_units = add_checked(platform_units, *p, "platform units")?;
                operator_units = add_checked(operator_units, *o, "operator units")?;
                newly_seen.insert(key);
            }
            ChainEvent::Transfer { to, units, .. } => {
                if sweep_txs.contains(&event.tx_hash().to_lowercase()) {
                    continue;
                }
                let to_lower = to.to_lowercase();
                if to_lower == expected_platform_lower {
                    platform_units = add_checked(platform_units, *units, "platform units")?;
                    newly_seen.insert(key);
                } else if to_lower == expected_operator_lower {
                    operator_units = add_checked(operator_units, *units, "operator units")?;
                    newly_seen.insert(key);
                }
            }
        }
    }

    // Deltas are i64 for JSON: 9.2e18 base units is far beyond any
    // real window, and clamping keeps a hostile fixture from
    // overflowing the report instead of merely alerting.
    let delta = |expected: u64, reported: u64| {
        (i128::from(expected) - i128::from(reported))
            .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
    };
    let platform_delta = delta(platform_units, beat.reported_platform_units);
    let operator_delta = delta(operator_units, beat.reported_operator_units);
    let count_delta = delta(settled_count, beat.reported_settled_count);

    // unsigned_abs: delta can clamp to i64::MIN, whose abs() overflows.
    let mismatched = count_delta != 0
        || platform_delta.unsigned_abs() > tolerance_units
        || operator_delta.unsigned_abs() > tolerance_units;

    let status = if mismatched {
        ReconciliationStatus::Mismatch
    } else {
        ReconciliationStatus::Match
    };

    let alert = if mismatched {
        Some(MismatchAlert {
            operator_id: beat.operator_id.clone(),
            seq: beat.seq,
            chain_id: beat.chain_id,
            platform_delta,
            operator_delta,
            count_delta,
            message: format!(
                "heartbeat {}/{} mismatch: count_delta={}, platform_delta={}, operator_delta={}",
                beat.operator_id, beat.seq, count_delta, platform_delta, operator_delta
            ),
        })
    } else {
        None
    };

    let report = ReconciliationReport {
        operator_id: beat.operator_id.clone(),
        seq: beat.seq,
        chain_id: beat.chain_id,
        expected_settled_count: settled_count,
        expected_platform_units: platform_units,
        expected_operator_units: operator_units,
        reported_settled_count: beat.reported_settled_count,
        reported_platform_units: beat.reported_platform_units,
        reported_operator_units: beat.reported_operator_units,
        platform_delta,
        operator_delta,
        count_delta,
        status,
        alert,
    };

    Ok((report, newly_seen))
}

impl Store {
    /// Ingest a signed heartbeat, verify it, reconcile it against
    /// event fixtures, and update in-memory state. The signature is
    /// verified before any state change. Duplicate heartbeats return
    /// `applied: false`; stale or conflicting heartbeats return an
    /// error.
    pub fn ingest_signed_heartbeat(
        &mut self,
        identity: &Identity,
        beat: SignedHeartbeat,
        operator_public_key: &[u8; 32],
        events: &[ChainEvent],
        platform_collector: &str,
        operator_collector: &str,
        tolerance_units: u64,
    ) -> Result<IngestOutcome> {
        identity.require(Scope::HeartbeatWrite)?;
        identity.require_self(&beat.operator_id)?;

        // Verify before any state change so a bad signature is free.
        beat.verify(operator_public_key)?;

        let last_seq = self.last_reconciliation_seq.get(&beat.operator_id).copied();

        if last_seq.is_some_and(|last| beat.seq < last) {
            return Err(ShadowError::Conflict("stale heartbeat sequence".into()));
        }

        let canonical = beat.canonical_bytes();
        let canonical_hash = crate::sha256_hex(&canonical);

        if last_seq == Some(beat.seq) {
            let last_hash = self
                .last_reconciliation_hash
                .get(&beat.operator_id)
                .cloned()
                .unwrap_or_default();
            if canonical_hash == last_hash {
                return Ok(IngestOutcome {
                    applied: false,
                    report: None,
                });
            }
            return Err(ShadowError::Conflict("heartbeat sequence conflict".into()));
        }

        let (report, newly_seen) = reconcile(
            &beat,
            events,
            platform_collector,
            operator_collector,
            tolerance_units,
            &self.seen_chain_events,
        )?;

        // Store the latest heartbeat as the unsigned allowlisted shape.
        self.heartbeats.insert(
            beat.operator_id.clone(),
            Heartbeat {
                operator_id: beat.operator_id.clone(),
                node_version: beat.node_version.clone(),
                config_epoch: beat.config_epoch,
                licence_state: beat.licence_state.clone(),
                healthy: beat.healthy,
                settled_count: beat.reported_settled_count,
            },
        );

        self.last_reconciliation_seq
            .insert(beat.operator_id.clone(), beat.seq);
        self.last_reconciliation_hash
            .insert(beat.operator_id.clone(), canonical_hash);
        self.seen_chain_events.extend(newly_seen);
        if let Some(alert) = report.alert.clone() {
            self.reconciliation_alerts.push(alert);
        }

        // Wallet health rides the same verified heartbeat into
        // the central mirror; ingest re-checks the operator scope
        // and refuses allowance amounts reported without opt-in.
        #[cfg(feature = "mod-wallet-registry")]
        if !beat.wallets.is_empty() {
            self.ingest_wallet_health(identity, &beat.operator_id, beat.wallets.clone())?;
        }

        Ok(IngestOutcome {
            applied: true,
            report: Some(report),
        })
    }
}

#[cfg(test)]
mod tests;
