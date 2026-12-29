use super::*;
use crate::{Operator, OperatorStatus, Scope};
use ed25519_dalek::{Signer, SigningKey};

fn store_with_op() -> Store {
    let mut store = Store::default();
    store.register_operator(op_a()).unwrap();
    store
}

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
        #[cfg(feature = "mod-wallet-registry")]
        wallets: Vec::new(),
    }
}

fn sign(beat: &mut SignedHeartbeat) {
    let key = signing_key();
    beat.signature_hex = hex::encode(key.sign(&beat.canonical_bytes()).to_bytes());
}

#[test]
fn test_heartbeat_canonical_bytes_are_golden() {
    // Pins the exact signed bytes. The RFC 8785 canonicalizer
    // replaced the hand-built serde_json output; for this flat
    // scalar payload the bytes are unchanged, so signatures made
    // before the swap still verify.
    let beat = base_heartbeat(1);
    let expected = concat!(
        "sweeproute-heartbeat-v1\n",
        "{\"chainId\":84532,\"configEpoch\":1,\"healthy\":true,",
        "\"licenceState\":\"active\",\"nodeVersion\":\"0.1.0\",\"operatorId\":\"op-a\",",
        "\"reportedOperatorUnits\":500,\"reportedPlatformUnits\":1000,",
        "\"reportedSettledCount\":1,\"seq\":1,\"windowEndBlock\":200,\"windowStartBlock\":100}"
    );
    assert_eq!(beat.canonical_bytes(), expected.as_bytes());
}

#[test]
fn test_ext03_exact_match_sweep_and_transfer() {
    let mut store = store_with_op();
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
    let mut store = store_with_op();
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
    let mut store = store_with_op();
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
    let mut store = store_with_op();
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
    let mut store = store_with_op();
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
    let mut store = store_with_op();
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
    let mut store = store_with_op();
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
    let mut store = store_with_op();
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

#[test]
fn test_ext03_huge_reported_units_mismatch_not_overflow() {
    // Delta clamps to i64::MIN; mismatch check must not abs() it.
    let mut beat = base_heartbeat(1);
    beat.reported_settled_count = 0;
    beat.reported_platform_units = u64::MAX;
    beat.reported_operator_units = 0;
    let (report, _) = reconcile(
        &beat,
        &[],
        &platform_collector(),
        &operator_collector(),
        0,
        &BTreeSet::new(),
    )
    .unwrap();
    assert_eq!(report.status, ReconciliationStatus::Mismatch);
    assert!(report.alert.is_some());
}

#[test]
fn test_ext03_duplicate_event_in_same_batch_counted_once() {
    let beat = base_heartbeat(1);
    let event = ChainEvent::SweepExecuted {
        chain_id: 84532,
        tx_hash: "0xcafe".into(),
        log_index: 0,
        block_number: 150,
        platform_collector: platform_collector(),
        operator_collector: operator_collector(),
        platform_units: 1_000,
        operator_units: 500,
    };
    let (report, _) = reconcile(
        &beat,
        &[event.clone(), event],
        &platform_collector(),
        &operator_collector(),
        0,
        &BTreeSet::new(),
    )
    .unwrap();
    assert_eq!(report.expected_settled_count, 1);
    assert_eq!(report.expected_platform_units, 1_000);
    assert_eq!(report.status, ReconciliationStatus::Match);
}
