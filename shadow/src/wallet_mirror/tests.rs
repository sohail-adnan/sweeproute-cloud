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
        merchant_id: None,
        rail_or_chain: "upi".into(),
        identifier: "operator@okbank".into(),
        currency: "INR".into(),
        status: WalletMirrorStatus::Active,
        verification_label: "attested".into(),
        allowance_reporting_enabled: false,
        allowance_cap_minor: None,
        allowance_remaining_minor: None,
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
    assert_eq!(wallets[0].health.allowance_remaining_minor, None);
    // Allowance amounts smuggled in while reporting is disabled
    // are refused.
    let mut store = Store::default();
    let mut bad = upi_health();
    bad.allowance_remaining_minor = Some(123);
    assert!(
        store
            .ingest_wallet_health(&operator_identity(), "op-a", vec![bad])
            .is_err()
    );
    // With reporting enabled, cap and remaining are carried; a
    // remaining above the cap is refused.
    let mut enabled = upi_health();
    enabled.allowance_reporting_enabled = true;
    enabled.allowance_cap_minor = Some(1_000);
    enabled.allowance_remaining_minor = Some(400);
    store
        .ingest_wallet_health(&operator_identity(), "op-a", vec![enabled])
        .expect("ingest enabled");
    let health = &store.wallet_mirror["op-a/operator/upi-main"].health;
    assert_eq!(health.allowance_cap_minor, Some(1_000));
    assert_eq!(health.allowance_remaining_minor, Some(400));
    let mut over = upi_health();
    over.allowance_reporting_enabled = true;
    over.allowance_cap_minor = Some(10);
    over.allowance_remaining_minor = Some(11);
    assert!(
        store
            .ingest_wallet_health(&operator_identity(), "op-a", vec![over])
            .is_err()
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
        .set_wallet_limit(&named_admin(), "op-a", None, "upi-main", Some(50_000))
        .expect("set limit");
    assert_eq!(
        policy,
        SignedWalletPolicy {
            wallet_id: "upi-main".into(),
            merchant_id: None,
            limit_minor: Some(50_000),
            paused: false,
            epoch: 1,
            fee_sweep_threshold_minor: None,
            fee_sweep_hard_cap_minor: None,
        }
    );
    let pause = store
        .set_wallet_paused(&named_admin(), "op-a", None, "upi-main", true)
        .expect("pause");
    // The pause policy carries the existing limit along.
    assert_eq!(pause.limit_minor, Some(50_000));
    assert!(pause.paused);
    assert_eq!(pause.epoch, 2);
    assert_eq!(
        store.wallet_mirror["op-a/operator/upi-main"].health.status,
        WalletMirrorStatus::Paused
    );
    let unpause = store
        .set_wallet_paused(&named_admin(), "op-a", None, "upi-main", false)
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
            .set_wallet_paused(&legacy, "op-a", None, "upi-main", true)
            .is_err()
    );
    assert!(store.list_wallets(&legacy).is_err());
    assert!(
        store
            .set_wallet_limit(&named_admin(), "op-a", None, "missing", Some(1))
            .is_err()
    );
}

#[test]
fn secret_shaped_fields_are_rejected_on_the_wire() {
    // deny_unknown_fields: a payload carrying key material has no
    // representation in the mirror and fails to deserialize.
    let forged_health = "{\"walletId\":\"w1\",\"railOrChain\":\"base\",\"identifier\":\"0x1111111111111111111111111111111111111111\",\"currency\":\"USDC\",\"status\":\"active\",\"verificationLabel\":\"attested\",\"allowanceReportingEnabled\":false,\"privateKey\":\"deadbeef\"}";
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
        .set_wallet_limit(&named_admin(), "op-a", None, "upi-main", Some(10))
        .expect("limit");
    // A later health report updates status but never policy.
    let mut again = upi_health();
    again.status = WalletMirrorStatus::Verified;
    store
        .ingest_wallet_health(&operator_identity(), "op-a", vec![again])
        .expect("ingest");
    let entry = &store.wallet_mirror["op-a/operator/upi-main"];
    assert_eq!(entry.limit_minor, Some(10));
    assert_eq!(entry.policy_epoch, 1);
    assert_eq!(entry.health.status, WalletMirrorStatus::Verified);
}

#[test]
fn merchant_scope_wallets_are_keyed_and_managed_per_merchant() {
    let mut store = Store::default();
    let mut merchant_health = upi_health();
    merchant_health.wallet_id = "m-upi".into();
    merchant_health.merchant_id = Some("merchant-a".into());
    store
        .ingest_wallet_health(
            &operator_identity(),
            "op-a",
            vec![merchant_health, upi_health()],
        )
        .expect("ingest both scopes");
    // Same operator, two scopes, two distinct rows; the admin
    // listing shows which merchant each wallet belongs to.
    let wallets = store.list_wallets(&named_admin()).expect("list");
    assert_eq!(wallets.len(), 2);
    let merchant_row = wallets
        .iter()
        .find(|w| w.health.wallet_id == "m-upi")
        .expect("merchant row");
    assert_eq!(
        merchant_row.health.merchant_id.as_deref(),
        Some("merchant-a")
    );
    assert!(store.wallet_mirror.contains_key("op-a/merchant-a/m-upi"));
    assert!(store.wallet_mirror.contains_key("op-a/operator/upi-main"));
    // A policy addressed at the operator scope cannot reach the
    // merchant wallet, and vice versa.
    assert!(
        store
            .set_wallet_paused(&named_admin(), "op-a", None, "m-upi", true)
            .is_err()
    );
    assert!(
        store
            .set_wallet_paused(&named_admin(), "op-a", Some("merchant-b"), "m-upi", true)
            .is_err()
    );
    // The matching merchant scope pauses it, with merchantId in
    // the signed-config policy payload.
    let policy = store
        .set_wallet_paused(&named_admin(), "op-a", Some("merchant-a"), "m-upi", true)
        .expect("pause merchant wallet");
    assert_eq!(policy.merchant_id.as_deref(), Some("merchant-a"));
    assert!(policy.paused);
    let json = serde_json::to_string(&policy).expect("serialize policy");
    assert!(json.contains("\"merchantId\":\"merchant-a\""));
    // The operator-scope wallet is untouched.
    assert_eq!(
        store.wallet_mirror["op-a/operator/upi-main"].health.status,
        WalletMirrorStatus::Active
    );
}

#[test]
fn merchant_wallet_allowance_amounts_follow_the_same_reporting_rule() {
    let mut store = Store::default();
    // Merchant-scope wallets carry allowance amounts only under
    // the same operator-enabled reporting rule as any wallet.
    let mut bad = upi_health();
    bad.merchant_id = Some("merchant-a".into());
    bad.allowance_remaining_minor = Some(999);
    assert!(
        store
            .ingest_wallet_health(&operator_identity(), "op-a", vec![bad])
            .is_err()
    );
    let mut ok = upi_health();
    ok.merchant_id = Some("merchant-a".into());
    ok.allowance_reporting_enabled = true;
    ok.allowance_cap_minor = Some(2_000);
    ok.allowance_remaining_minor = Some(999);
    store
        .ingest_wallet_health(&operator_identity(), "op-a", vec![ok])
        .expect("ingest merchant allowance");
    assert_eq!(
        store.wallet_mirror["op-a/merchant-a/upi-main"]
            .health
            .allowance_remaining_minor,
        Some(999)
    );
}

#[test]
fn fee_sweep_caps_write_is_named_audited_and_carries_state() {
    let mut store = store_with_wallet();
    store
        .set_wallet_limit(&named_admin(), "op-a", None, "upi-main", Some(50_000))
        .expect("limit");
    let policy = store
        .set_fee_sweep_caps(
            &named_admin(),
            "op-a",
            None,
            "upi-main",
            Some(100_000),
            Some(500_000),
        )
        .expect("caps");
    assert_eq!(policy.fee_sweep_threshold_minor, Some(100_000));
    assert_eq!(policy.fee_sweep_hard_cap_minor, Some(500_000));
    // The existing limit is carried along, never silently cleared.
    assert_eq!(policy.limit_minor, Some(50_000));
    assert_eq!(policy.epoch, 2);
    let entry = &store.wallet_mirror["op-a/operator/upi-main"];
    assert_eq!(entry.fee_sweep_threshold_minor, Some(100_000));
    assert_eq!(entry.fee_sweep_hard_cap_minor, Some(500_000));
    let audit = store.audit.last().expect("audit");
    assert_eq!(audit.actor, "alice");
    assert_eq!(audit.action, "wallet.set_fee_sweep_caps");
    // A later limit write carries the caps along.
    let limit = store
        .set_wallet_limit(&named_admin(), "op-a", None, "upi-main", Some(60_000))
        .expect("limit again");
    assert_eq!(limit.fee_sweep_threshold_minor, Some(100_000));
    assert_eq!(limit.fee_sweep_hard_cap_minor, Some(500_000));
    // Clearing both caps disables the feature at the node.
    let cleared = store
        .set_fee_sweep_caps(&named_admin(), "op-a", None, "upi-main", None, None)
        .expect("clear caps");
    assert_eq!(cleared.fee_sweep_threshold_minor, None);
    assert_eq!(cleared.fee_sweep_hard_cap_minor, None);
}

#[test]
fn fee_sweep_caps_refuse_bad_pairs_and_unnamed_admins() {
    let mut store = store_with_wallet();
    // Hard cap below threshold.
    assert!(store
        .set_fee_sweep_caps(
            &named_admin(),
            "op-a",
            None,
            "upi-main",
            Some(500_000),
            Some(100_000),
        )
        .is_err());
    // Only one cap set.
    assert!(store
        .set_fee_sweep_caps(&named_admin(), "op-a", None, "upi-main", Some(100_000), None)
        .is_err());
    // Unnamed (legacy shared-token) admin is fenced off.
    let unnamed = AdminIdentity {
        id: "legacy".into(),
        named: false,
    };
    assert!(store
        .set_fee_sweep_caps(
            &unnamed,
            "op-a",
            None,
            "upi-main",
            Some(100_000),
            Some(500_000),
        )
        .is_err());
}

#[test]
fn operator_mirror_view_shows_only_its_own_tenant() {
    // Item K: the operator-scoped mirror view returns the
    // operator's own wallets and his merchants' wallets, and
    // never another operator's rows.
    let mut store = store_with_wallet();
    let op_b = Identity {
        operator_id: "op-b".into(),
        scopes: vec![Scope::HeartbeatWrite],
    };
    let mut b_health = upi_health();
    b_health.wallet_id = "upi-b".into();
    b_health.identifier = "other@okbank".into();
    store
        .ingest_wallet_health(&op_b, "op-b", vec![b_health])
        .expect("ingest op-b");
    let mut merchant_health = upi_health();
    merchant_health.wallet_id = "upi-merchant-a".into();
    merchant_health.merchant_id = Some("merchant-a".into());
    store
        .ingest_wallet_health(&operator_identity(), "op-a", vec![merchant_health])
        .expect("ingest merchant wallet");

    let reader_a = Identity {
        operator_id: "op-a".into(),
        scopes: vec![Scope::ConfigRead],
    };
    let mine = store
        .list_wallets_for_operator(&reader_a, "op-a")
        .expect("own tenant view");
    assert_eq!(mine.len(), 2);
    assert!(mine.iter().all(|entry| entry.operator_id == "op-a"));
    assert!(
        mine.iter()
            .any(|entry| entry.health.merchant_id.as_deref() == Some("merchant-a")),
        "the operator view includes his merchants' wallets"
    );

    // Cross-operator reads are refused, and a caller without
    // the read scope is refused even for its own tenant.
    assert!(store.list_wallets_for_operator(&reader_a, "op-b").is_err());
    let writer_only = Identity {
        operator_id: "op-a".into(),
        scopes: vec![Scope::HeartbeatWrite],
    };
    assert!(store.list_wallets_for_operator(&writer_only, "op-a").is_err());

    // The named-admin cross-operator list is unchanged: it is
    // the platform level's audited path, not an operator path.
    let all = store.list_wallets(&named_admin()).expect("admin list");
    assert_eq!(all.len(), 3);
}
