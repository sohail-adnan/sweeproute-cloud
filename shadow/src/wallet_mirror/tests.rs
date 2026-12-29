use super::*;
use crate::Store;

fn named_admin() -> AdminIdentity {
    AdminIdentity {
        id: "alice".into(),
        named: true,
    }
}

fn operator_identity() -> Identity {
    Identity {
        operator_id: "op-a".into(),
        scopes: vec![Scope::HeartbeatWrite],
    }
}

fn upi_health() -> WalletHealthReport {
    WalletHealthReport {
        wallet_id: "upi-main".into(),
        rail_or_chain: "upi".into(),
        identifier: "operator@okbank".into(),
        currency: "INR".into(),
        status: WalletMirrorStatus::Active,
        verification_label: "attested".into(),
        balance_reporting_enabled: false,
        balance_minor: None,
    }
}

fn store_with_wallet() -> Store {
    let mut store = Store::default();
    store
        .ingest_wallet_health(&operator_identity(), "op-a", vec![upi_health()])
        .expect("ingest");
    store
}

#[test]
fn ingest_stores_status_only_when_reporting_disabled() {
    let store = store_with_wallet();
    let wallets = store.list_wallets(&named_admin()).expect("list");
    assert_eq!(wallets.len(), 1);
    assert_eq!(wallets[0].operator_id, "op-a");
    assert_eq!(wallets[0].health.status, WalletMirrorStatus::Active);
    assert_eq!(wallets[0].health.balance_minor, None);
    // A balance smuggled in while reporting is disabled is refused.
    let mut store = Store::default();
    let mut bad = upi_health();
    bad.balance_minor = Some(123);
    assert!(
        store
            .ingest_wallet_health(&operator_identity(), "op-a", vec![bad])
            .is_err()
    );
    // With reporting enabled the balance is carried.
    let mut enabled = upi_health();
    enabled.balance_reporting_enabled = true;
    enabled.balance_minor = Some(123);
    store
        .ingest_wallet_health(&operator_identity(), "op-a", vec![enabled])
        .expect("ingest enabled");
    assert_eq!(
        store.wallet_mirror["op-a/upi-main"].health.balance_minor,
        Some(123)
    );
}

#[test]
fn ingest_requires_operator_scope_and_self() {
    let mut store = Store::default();
    let no_scope = Identity {
        operator_id: "op-a".into(),
        scopes: vec![],
    };
    assert!(
        store
            .ingest_wallet_health(&no_scope, "op-a", vec![upi_health()])
            .is_err()
    );
    assert!(
        store
            .ingest_wallet_health(&operator_identity(), "op-b", vec![upi_health()])
            .is_err()
    );
}

#[test]
fn admin_limit_and_pause_are_audited_with_real_actor() {
    let mut store = store_with_wallet();
    let policy = store
        .set_wallet_limit(&named_admin(), "op-a", "upi-main", Some(50_000))
        .expect("set limit");
    assert_eq!(
        policy,
        SignedWalletPolicy {
            wallet_id: "upi-main".into(),
            limit_minor: Some(50_000),
            paused: false,
            epoch: 1,
        }
    );
    let pause = store
        .set_wallet_paused(&named_admin(), "op-a", "upi-main", true)
        .expect("pause");
    // The pause policy carries the existing limit along.
    assert_eq!(pause.limit_minor, Some(50_000));
    assert!(pause.paused);
    assert_eq!(pause.epoch, 2);
    assert_eq!(
        store.wallet_mirror["op-a/upi-main"].health.status,
        WalletMirrorStatus::Paused
    );
    let unpause = store
        .set_wallet_paused(&named_admin(), "op-a", "upi-main", false)
        .expect("unpause");
    assert!(!unpause.paused);
    assert_eq!(unpause.epoch, 3);
    let actions: Vec<(&str, &str)> = store
        .audit
        .iter()
        .map(|a| (a.actor.as_str(), a.action.as_str()))
        .collect();
    assert_eq!(
        actions,
        vec![
            ("alice", "wallet.set_limit"),
            ("alice", "wallet.pause"),
            ("alice", "wallet.unpause"),
        ]
    );
}

#[test]
fn unnamed_admin_is_fenced_off_wallet_writes() {
    let mut store = store_with_wallet();
    let legacy = AdminIdentity {
        id: "legacy-admin".into(),
        named: false,
    };
    assert!(
        store
            .set_wallet_paused(&legacy, "op-a", "upi-main", true)
            .is_err()
    );
    assert!(store.list_wallets(&legacy).is_err());
    assert!(
        store
            .set_wallet_limit(&named_admin(), "op-a", "missing", Some(1))
            .is_err()
    );
}

#[test]
fn secret_shaped_fields_are_rejected_on_the_wire() {
    // deny_unknown_fields: a payload carrying key material has no
    // representation in the mirror and fails to deserialize.
    let forged_health = "{\"walletId\":\"w1\",\"railOrChain\":\"base\",\"identifier\":\"0x1111111111111111111111111111111111111111\",\"currency\":\"USDC\",\"status\":\"active\",\"verificationLabel\":\"attested\",\"balanceReportingEnabled\":false,\"privateKey\":\"deadbeef\"}";
    assert!(serde_json::from_str::<WalletHealthReport>(forged_health).is_err());
    let forged_policy =
        "{\"walletId\":\"w1\",\"limitMinor\":1,\"paused\":false,\"epoch\":1,\"seedPhrase\":\"x\"}";
    assert!(serde_json::from_str::<SignedWalletPolicy>(forged_policy).is_err());
    // The honest shapes round-trip.
    let ok = serde_json::to_string(&upi_health()).expect("serialize");
    let back: WalletHealthReport = serde_json::from_str(&ok).expect("round trip");
    assert_eq!(back, upi_health());
}

#[test]
fn health_ingest_preserves_cloud_policy() {
    let mut store = store_with_wallet();
    store
        .set_wallet_limit(&named_admin(), "op-a", "upi-main", Some(10))
        .expect("limit");
    // A later health report updates status but never policy.
    let mut again = upi_health();
    again.status = WalletMirrorStatus::Verified;
    store
        .ingest_wallet_health(&operator_identity(), "op-a", vec![again])
        .expect("ingest");
    let entry = &store.wallet_mirror["op-a/upi-main"];
    assert_eq!(entry.limit_minor, Some(10));
    assert_eq!(entry.policy_epoch, 1);
    assert_eq!(entry.health.status, WalletMirrorStatus::Verified);
}
