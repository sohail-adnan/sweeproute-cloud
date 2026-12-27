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
}

impl SignedHeartbeat {
    /// Canonical bytes used for signature verification. The prefix
    /// namespaces the heartbeat and the JSON omits the signature so
    /// the payload signed by the operator never includes its own
    /// proof.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let value = serde_json::json!({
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
        let mut out = b"sweeproute-heartbeat-v1\n".to_vec();
        out.extend_from_slice(&serde_json::to_vec(&value).unwrap_or_default());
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
        if already_seen.contains(&key) {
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
                settled_count = settled_count
                    .checked_add(1)
                    .ok_or_else(|| ShadowError::Invalid("settled count overflow".into()))?;
                platform_units = platform_units
                    .checked_add(*p)
                    .ok_or_else(|| ShadowError::Invalid("platform units overflow".into()))?;
                operator_units = operator_units
                    .checked_add(*o)
                    .ok_or_else(|| ShadowError::Invalid("operator units overflow".into()))?;
                newly_seen.insert(key);
            }
            ChainEvent::Transfer { to, units, .. } => {
                if sweep_txs.contains(&event.tx_hash().to_lowercase()) {
                    continue;
                }
                let to_lower = to.to_lowercase();
                if to_lower == expected_platform_lower {
                    platform_units = platform_units
                        .checked_add(*units)
                        .ok_or_else(|| ShadowError::Invalid("platform units overflow".into()))?;
                    newly_seen.insert(key);
                } else if to_lower == expected_operator_lower {
                    operator_units = operator_units
                        .checked_add(*units)
                        .ok_or_else(|| ShadowError::Invalid("operator units overflow".into()))?;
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

    let tolerance = i64::try_from(tolerance_units).unwrap_or(i64::MAX);
    let mismatched =
        count_delta != 0 || platform_delta.abs() > tolerance || operator_delta.abs() > tolerance;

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

        Ok(IngestOutcome {
            applied: true,
            report: Some(report),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Operator, OperatorStatus, Scope};
    use ed25519_dalek::{Signer, SigningKey};

    fn op_a() -> Operator {
        Operator {
            id: "op-a".into(),
            name: "Operator A".into(),
            collector: "0x1111111111111111111111111111111111111111".into(),
            status: OperatorStatus::Active,
        }
    }

    fn identity() -> Identity {
        Identity {
            operator_id: "op-a".into(),
            scopes: vec![Scope::HeartbeatWrite],
        }
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn platform_collector() -> String {
        "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()
    }

    fn operator_collector() -> String {
        "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()
    }

    fn base_heartbeat(seq: u64) -> SignedHeartbeat {
        SignedHeartbeat {
            operator_id: "op-a".into(),
            node_version: "0.1.0".into(),
            config_epoch: 1,
            licence_state: "active".into(),
            healthy: true,
            seq,
            chain_id: 84532,
            window_start_block: 100,
            window_end_block: 200,
            reported_settled_count: 1,
            reported_platform_units: 1_000,
            reported_operator_units: 500,
            signature_hex: String::new(),
        }
    }

    fn sign(beat: &mut SignedHeartbeat) {
        let key = signing_key();
        beat.signature_hex = hex::encode(key.sign(&beat.canonical_bytes()).to_bytes());
    }

    #[test]
    fn test_ext03_exact_match_sweep_and_transfer() {
        let mut store = Store::default();
        store.register_operator(op_a()).unwrap();
        let mut beat = base_heartbeat(1);
        sign(&mut beat);

        let events = vec![
            ChainEvent::SweepExecuted {
                chain_id: 84532,
                tx_hash: "0xcafe".into(),
                log_index: 0,
                block_number: 150,
                platform_collector: platform_collector(),
                operator_collector: operator_collector(),
                platform_units: 1_000,
                operator_units: 500,
            },
            ChainEvent::Transfer {
                chain_id: 84532,
                tx_hash: "0xbeef".into(),
                log_index: 0,
                block_number: 151,
                token: "0xusdc".into(),
                from: "0xfrom".into(),
                to: platform_collector(),
                units: 0,
            },
        ];

        let outcome = store
            .ingest_signed_heartbeat(
                &identity(),
                beat.clone(),
                &signing_key().verifying_key().to_bytes(),
                &events,
                &platform_collector(),
                &operator_collector(),
                0,
            )
            .unwrap();

        assert!(outcome.applied);
        let report = outcome.report.expect("report present");
        assert_eq!(report.status, ReconciliationStatus::Match);
        assert_eq!(report.expected_settled_count, 1);
        assert_eq!(report.expected_platform_units, 1_000);
        assert_eq!(report.expected_operator_units, 500);
        assert!(report.alert.is_none());
    }

    #[test]
    fn test_ext03_mismatch_produces_alert() {
        let mut store = Store::default();
        store.register_operator(op_a()).unwrap();
        let mut beat = base_heartbeat(1);
        beat.reported_platform_units = 2_000;
        beat.reported_settled_count = 2;
        sign(&mut beat);

        let events = vec![ChainEvent::SweepExecuted {
            chain_id: 84532,
            tx_hash: "0xcafe".into(),
            log_index: 0,
            block_number: 150,
            platform_collector: platform_collector(),
            operator_collector: operator_collector(),
            platform_units: 1_000,
            operator_units: 500,
        }];

        let outcome = store
            .ingest_signed_heartbeat(
                &identity(),
                beat,
                &signing_key().verifying_key().to_bytes(),
                &events,
                &platform_collector(),
                &operator_collector(),
                0,
            )
            .unwrap();

        assert!(outcome.applied);
        let report = outcome.report.expect("report present");
        assert_eq!(report.status, ReconciliationStatus::Mismatch);
        assert_eq!(report.platform_delta, -1_000);
        assert_eq!(report.count_delta, -1);
        assert!(report.alert.is_some());
        assert!(!store.reconciliation_alerts.is_empty());
    }

    #[test]
    fn test_ext03_tampered_amount_rejected_state_unchanged() {
        let mut store = Store::default();
        store.register_operator(op_a()).unwrap();
        let mut beat = base_heartbeat(1);
        sign(&mut beat);
        let public = signing_key().verifying_key().to_bytes();

        // Tamper after signing.
        beat.reported_platform_units = 9_999_999;

        let events: Vec<ChainEvent> = vec![];
        let result = store.ingest_signed_heartbeat(
            &identity(),
            beat,
            &public,
            &events,
            &platform_collector(),
            &operator_collector(),
            0,
        );

        assert!(result.is_err());
        assert!(store.reconciliation_alerts.is_empty());
        assert!(!store.last_reconciliation_seq.contains_key("op-a"));
    }

    #[test]
    fn test_ext03_catchup_dedupe_no_double_count() {
        let mut store = Store::default();
        store.register_operator(op_a()).unwrap();
        let public = signing_key().verifying_key().to_bytes();

        let mut beat1 = base_heartbeat(1);
        sign(&mut beat1);
        let events = vec![ChainEvent::SweepExecuted {
            chain_id: 84532,
            tx_hash: "0xcafe".into(),
            log_index: 0,
            block_number: 150,
            platform_collector: platform_collector(),
            operator_collector: operator_collector(),
            platform_units: 1_000,
            operator_units: 500,
        }];

        let outcome1 = store
            .ingest_signed_heartbeat(
                &identity(),
                beat1,
                &public,
                &events,
                &platform_collector(),
                &operator_collector(),
                0,
            )
            .unwrap();
        assert!(outcome1.applied);
        assert_eq!(outcome1.report.unwrap().expected_settled_count, 1);
        assert_eq!(store.seen_chain_events.len(), 1);

        // Higher seq replaying the same event in catch-up must not
        // double count: the replayed event contributes zero to the
        // new window, so the operator reports zero for it.
        let mut beat2 = base_heartbeat(2);
        beat2.reported_settled_count = 0;
        beat2.reported_platform_units = 0;
        beat2.reported_operator_units = 0;
        sign(&mut beat2);
        let outcome2 = store
            .ingest_signed_heartbeat(
                &identity(),
                beat2.clone(),
                &public,
                &events,
                &platform_collector(),
                &operator_collector(),
                0,
            )
            .unwrap();
        assert!(outcome2.applied);
        let report2 = outcome2.report.unwrap();
        assert_eq!(report2.expected_settled_count, 0);
        assert_eq!(report2.status, ReconciliationStatus::Match);
        assert_eq!(store.seen_chain_events.len(), 1);

        // Exact duplicate of the latest beat returns applied=false
        // with no state change.
        let outcome3 = store
            .ingest_signed_heartbeat(
                &identity(),
                beat2,
                &public,
                &events,
                &platform_collector(),
                &operator_collector(),
                0,
            )
            .unwrap();
        assert!(!outcome3.applied);
        assert!(outcome3.report.is_none());
    }

    #[test]
    fn test_ext03_transfer_to_unrelated_collector_ignored() {
        let mut store = Store::default();
        store.register_operator(op_a()).unwrap();
        let mut beat = base_heartbeat(1);
        beat.reported_platform_units = 0;
        beat.reported_operator_units = 0;
        beat.reported_settled_count = 0;
        sign(&mut beat);

        let events = vec![ChainEvent::Transfer {
            chain_id: 84532,
            tx_hash: "0xunrelated".into(),
            log_index: 0,
            block_number: 150,
            token: "0xusdc".into(),
            from: "0xfrom".into(),
            to: "0xcccccccccccccccccccccccccccccccccccccccccccc".into(),
            units: 1_000,
        }];

        let outcome = store
            .ingest_signed_heartbeat(
                &identity(),
                beat,
                &signing_key().verifying_key().to_bytes(),
                &events,
                &platform_collector(),
                &operator_collector(),
                0,
            )
            .unwrap();

        let report = outcome.report.unwrap();
        assert_eq!(report.expected_settled_count, 0);
        assert_eq!(report.expected_platform_units, 0);
        assert_eq!(report.expected_operator_units, 0);
    }

    #[test]
    fn test_ext03_cross_operator_identity_refused() {
        let mut store = Store::default();
        store.register_operator(op_a()).unwrap();
        let mut beat = base_heartbeat(1);
        beat.operator_id = "op-b".into();
        sign(&mut beat);

        let result = store.ingest_signed_heartbeat(
            &identity(),
            beat,
            &signing_key().verifying_key().to_bytes(),
            &[],
            &platform_collector(),
            &operator_collector(),
            0,
        );

        assert!(matches!(result, Err(ShadowError::Forbidden(_))));
    }

    #[test]
    fn test_ext03_same_seq_different_content_conflict() {
        let mut store = Store::default();
        store.register_operator(op_a()).unwrap();
        let public = signing_key().verifying_key().to_bytes();

        let mut beat1 = base_heartbeat(1);
        sign(&mut beat1);
        store
            .ingest_signed_heartbeat(
                &identity(),
                beat1,
                &public,
                &[],
                &platform_collector(),
                &operator_collector(),
                0,
            )
            .unwrap();

        let mut beat2 = base_heartbeat(1);
        beat2.reported_platform_units = 9_999;
        sign(&mut beat2);
        let result = store.ingest_signed_heartbeat(
            &identity(),
            beat2,
            &public,
            &[],
            &platform_collector(),
            &operator_collector(),
            0,
        );

        assert!(matches!(result, Err(ShadowError::Conflict(_))));
    }

    #[test]
    fn test_ext03_transfer_leg_of_sweep_not_double_counted() {
        let mut store = Store::default();
        store.register_operator(op_a()).unwrap();
        let mut beat = base_heartbeat(1);
        sign(&mut beat);
        // One sweep tx: SweepExecuted plus its two Transfer legs.
        let events = vec![
            ChainEvent::SweepExecuted {
                chain_id: 84532,
                tx_hash: "0xcafe".into(),
                log_index: 2,
                block_number: 150,
                platform_collector: platform_collector(),
                operator_collector: operator_collector(),
                platform_units: 1_000,
                operator_units: 500,
            },
            ChainEvent::Transfer {
                chain_id: 84532,
                tx_hash: "0xcafe".into(),
                log_index: 0,
                block_number: 150,
                token: "0xusdc".into(),
                from: "0xdeposit".into(),
                to: platform_collector(),
                units: 1_000,
            },
            ChainEvent::Transfer {
                chain_id: 84532,
                tx_hash: "0xcafe".into(),
                log_index: 1,
                block_number: 150,
                token: "0xusdc".into(),
                from: "0xdeposit".into(),
                to: operator_collector(),
                units: 500,
            },
        ];
        let outcome = store
            .ingest_signed_heartbeat(
                &identity(),
                beat,
                &signing_key().verifying_key().to_bytes(),
                &events,
                &platform_collector(),
                &operator_collector(),
                0,
            )
            .unwrap();
        let report = outcome.report.unwrap();
        assert_eq!(report.status, ReconciliationStatus::Match);
        assert_eq!(report.expected_platform_units, 1_000);
        assert_eq!(report.expected_operator_units, 500);
    }
}
