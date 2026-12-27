use super::*;

fn operator(id: &str) -> Operator {
    Operator {
        id: id.into(),
        name: format!("Operator {id}"),
        collector: "0x1111111111111111111111111111111111111111".into(),
        status: OperatorStatus::Active,
    }
}

fn policy(epoch: u64) -> FeePolicy {
    FeePolicy {
        chain_id: 84532,
        operator_collector: "0x1111111111111111111111111111111111111111".into(),
        recipient: "0x0000000000000000000000000000000000000000".into(),
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 100,
        operator_fee_bps: 50,
        epoch,
    }
}

#[test]
fn test_c25_shadow_has_no_merchant_surface_or_credential_columns() {
    for module in MODULES {
        for forbidden in ["merchant", "invoice", "watcher", "sweep", "webhook"] {
            assert!(!module.name.contains(forbidden), "{}", module.name);
            assert!(!module.feature.contains(forbidden), "{}", module.feature);
            for table in module.tables {
                assert!(!table.contains(forbidden), "{table}");
            }
        }
        assert!(module.feature.starts_with("mod-"));
    }
    for (method, path) in MERCHANT_TOMBSTONES {
        assert_eq!(route(method, path), RouteDecision::MerchantTombstone);
    }
    assert_eq!(route("GET", "/health"), RouteDecision::Health);
    assert_eq!(route("GET", "/nope"), RouteDecision::NotFound);
    let schema = include_str!("../migrations/0001_shadow_init.sql").to_lowercase();
    for forbidden in [
        "invoices",
        "sweep_batches",
        "watcher_cursors",
        "webhook_deliveries",
        "deposit_events",
        "webhook_secret",
        "api_key ",
        "secret_value",
        "private_key",
    ] {
        assert!(!schema.contains(forbidden), "schema contains {forbidden}");
    }
    assert!(schema.contains("key_hash"));
    // Same shared-core pin as live cloud and node.
    let cargo = include_str!("../Cargo.toml");
    assert!(cargo.contains(SHARED_CORE_REV));
}

#[test]
fn test_c25_operator_key_hash_only_scoped_and_revocable() {
    let mut store = Store::default();
    store.register_operator(operator("op-a")).unwrap();
    store.register_operator(operator("op-b")).unwrap();
    let secret = [7u8; 32];
    store
        .issue_key("k1", "op-a", vec![Scope::HeartbeatWrite], &secret)
        .unwrap();
    // Stored row holds a hash, never the secret material.
    let row = &store.keys["k1"];
    assert_eq!(row.key_hash.len(), 64);
    assert_ne!(row.key_hash, hex::encode(secret));
    let identity = store.authenticate("k1", &secret).unwrap();
    assert_eq!(identity.operator_id, "op-a");
    assert!(identity.require(Scope::HeartbeatWrite).is_ok());
    assert!(identity.require(Scope::CatchupWrite).is_err());
    assert!(identity.require_self("op-b").is_err());
    assert!(store.authenticate("k1", &[9u8; 32]).is_err());
    store.revoke_key("k1").unwrap();
    assert!(store.authenticate("k1", &secret).is_err());
}

#[cfg(feature = "mod-signed-config")]
#[test]
fn test_c25_signed_config_tamper_epoch_revocation_and_grace() {
    use ed25519_dalek::{Signer, SigningKey};
    // Test-only signer: production signing is external (offline or
    // managed key service); the shadow stores no signing key.
    let signing = SigningKey::from_bytes(&[3u8; 32]);
    let public = signing.verifying_key().to_bytes();
    let licence = Licence {
        operator_id: "op-a".into(),
        epoch: 5,
        expires_at: 1_000,
        grace_secs: 2_592_000,
        revoked_at: None,
    };
    let mut config = SignedConfig {
        licence: licence.clone(),
        policy: policy(1),
        signature_hex: String::new(),
    };
    config.signature_hex = hex::encode(signing.sign(&config.canonical_bytes()).to_bytes());
    assert!(config.verify(&public, 5).is_ok());
    // Epoch rollback refused even with a valid signature.
    assert!(config.verify(&public, 6).is_err());
    // Tamper refused.
    let mut tampered = config.clone();
    tampered.policy.platform_fee_bps = 0;
    assert!(tampered.verify(&public, 5).is_err());
    // Outage is not revocation: grace keeps new invoices open, then
    // expiry pauses only new invoices; settling always continues.
    assert_eq!(licence.state_at(1_000), LicenceState::Active);
    assert_eq!(licence.state_at(2_000), LicenceState::Grace);
    assert!(licence.state_at(2_000).can_create_new_invoice());
    let expired = licence.state_at(1_000 + 2_592_000 + 1);
    assert_eq!(expired, LicenceState::ExpiredPausedNew);
    assert!(!expired.can_create_new_invoice());
    assert!(expired.can_settle_existing());
    // Signed revocation pauses new invoices immediately.
    let mut revoked = licence;
    revoked.revoked_at = Some(500);
    assert_eq!(revoked.state_at(500), LicenceState::RevokedPausedNew);
    assert!(!revoked.state_at(500).can_create_new_invoice());
    assert!(revoked.state_at(500).can_settle_existing());
}

#[test]
fn test_c25_heartbeat_allowlist_and_catchup_dedupe_isolation() {
    let mut store = Store::default();
    store.register_operator(operator("op-a")).unwrap();
    let secret = [5u8; 32];
    store
        .issue_key(
            "k1",
            "op-a",
            vec![Scope::HeartbeatWrite, Scope::CatchupWrite],
            &secret,
        )
        .unwrap();
    let identity = store.authenticate("k1", &secret).unwrap();
    let beat: Heartbeat = serde_json::from_str(
        r#"{"operatorId":"op-a","nodeVersion":"0.1.0","configEpoch":5,"licenceState":"active","healthy":true,"settledCount":3}"#,
    )
    .unwrap();
    store.heartbeat(&identity, beat).unwrap();
    // A merchant or secret field cannot ride the heartbeat.
    assert!(serde_json::from_str::<Heartbeat>(
        r#"{"operatorId":"op-a","nodeVersion":"0.1.0","configEpoch":5,"licenceState":"active","healthy":true,"settledCount":3,"webhookSecret":"x"}"#
    )
    .is_err());
    let event = CatchupEvent {
        operator_id: "op-a".into(),
        seq: 1,
        kind: "settled".into(),
        detail: "count 1".into(),
    };
    assert!(store.catchup(&identity, event.clone()).unwrap());
    assert!(
        !store.catchup(&identity, event).unwrap(),
        "replay applies nothing twice"
    );
    let foreign = CatchupEvent {
        operator_id: "op-b".into(),
        seq: 1,
        kind: "settled".into(),
        detail: "count 1".into(),
    };
    assert!(store.catchup(&identity, foreign).is_err());
}

#[test]
fn test_c25_export_restore_round_trip_operator_policy_audit() {
    let mut store = Store::default();
    store.register_operator(operator("op-a")).unwrap();
    store.upsert_policy("admin", policy(1)).unwrap();
    assert!(
        store.upsert_policy("admin", policy(1)).is_err(),
        "epoch must increase"
    );
    store
        .upsert_deployment(Deployment {
            chain_id: 84532,
            factory: "0x2222222222222222222222222222222222222222".into(),
            token: "0x3333333333333333333333333333333333333333".into(),
        })
        .unwrap();
    let export = store.export_migration();
    let restored = Store::restore_migration(&export).unwrap();
    assert_eq!(restored.operators, store.operators);
    assert_eq!(restored.policies, store.policies);
    assert_eq!(restored.audit, store.audit);
    assert_eq!(restored.deployments, store.deployments);
    // No key material in the export.
    assert!(!export.contains("key_hash"));
    // Tampered export refused.
    assert!(Store::restore_migration(&export.replace("op-a", "op-z")).is_err());
    // Fee caps come from shared core.
    let mut bad = policy(2);
    bad.flat_fee_usd_micros = 1_000_001;
    assert!(bad.validate().is_err());
}
