use super::*;

/// The shared-core pin, read from its single home: the
/// workspace root Cargo.toml. (The shadow crate used to
/// carry a hand-copied SHARED_CORE_REV constant; the
/// 2026-12-30 dedup pass deleted it — tests derive the
/// expected rev from the home instead.)
fn root_core_pin() -> String {
    let root = include_str!("../../Cargo.toml");
    let start = root.find("sweeproute-shared-core").expect("root pin line");
    let rest = &root[start..];
    let marker = "rev = \"";
    let from = rest.find(marker).expect("rev marker") + marker.len();
    rest[from..from + 40].to_string()
}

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

fn wire_config(epoch: u64) -> SignedConfig {
    serde_json::from_value(serde_json::json!({
      "keyId":"platform-1","operatorId":"op-a","epoch":epoch,
      "issuedAt":500,"expiresAt":1000,"graceSecs":2592000,
      "revokedAt":0,"revocationMode":"immediate","revocationGraceDays":0,
      "revocationReasonCode":0,"revocationEffectiveAt":0,
      "revocationRequestedBy":"","revocationSecondApprover":"",
      "feePolicy":{"defaultTerms":{"flatMicros":1000000,"platformBps":100},
        "tiers":[],"operatorOverride":null,"merchantOverrides":[],
        "operatorMarkupBps":0,"operatorBpsCap":1500},
      "flags":127,"signatureHex":""}))
    .unwrap()
}

#[test]
fn test_c25_shadow_proof_workflow_uses_exact_tombstone_methods() {
    // Regression: the proof workflow POSTed every merchant path, but
    // /v1/sweeps is a GET-only tombstone, so the deployed proof got
    // 404 instead of 410 and exited before any later check.
    let workflow = include_str!("../../.github/workflows/shadow-proof.yml");
    for (method, path) in MERCHANT_TOMBSTONES {
        assert!(
            workflow.contains(&format!("(\"{method}\",\"{path}\")")),
            "proof workflow must check exact tombstone {method} {path}"
        );
    }
    assert!(
        !workflow.contains("call(\"POST\",p,{})"),
        "proof workflow must not POST every merchant path"
    );
    // Run 52096732846: health got 403 from the runner with the default
    // Python-urllib user agent while curl got 200. Proof must send an
    // explicit user agent.
    assert!(workflow.contains("sweeproute-shadow-proof"));
    // Regression run 52105603749: fee policy upsert got 409 because
    // the proof used fixed epoch 2 and a prior proof run had already
    // stored epoch 2 for the same slot; epoch must increase per run.
    assert!(workflow.contains("\"epoch\":int(os.environ['RUN_ID'])"));
}

#[test]
fn test_revocation_backfill_is_new_migration_not_applied_0002() {
    // Migration 0002 is already applied on the deployed shadow D1, so
    // editing it would never rerun there. The backfill must live in a
    // new migration and 0002 must stay byte-identical to main.
    let applied = include_str!("../migrations/0002_revocation_grace.sql");
    assert!(
        !applied.contains("UPDATE licence_state"),
        "backfill must not be added to already-applied migration 0002"
    );
    let backfill = include_str!("../migrations/0003_revocation_effective_backfill.sql");
    assert!(backfill.contains(
        "UPDATE licence_state SET revocation_effective_at = revoked_at \
         WHERE revoked_at IS NOT NULL AND revocation_effective_at = 0;"
    ));
}

#[test]
fn test_c25_shadow_deploy_smoke_retries_admin_secret_propagation() {
    // Regression run 52095978874: health 200 and merchant 410 passed,
    // admin returned 503 seconds after secret put, then 401 once the
    // secret propagated. Smoke must retry admin until 401.
    let workflow = include_str!("../../.github/workflows/shadow-deploy.yml");
    assert!(workflow.contains("admin no credential retry"));
    assert!(workflow.contains("seq 1 12"));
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
    // Same shared-core pin as the workspace root: the shadow
    // manifest must carry the rev recorded in the single home.
    let cargo = include_str!("../Cargo.toml");
    assert!(cargo.contains(&root_core_pin()));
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
        revocation_mode: "immediate".into(),
        revocation_grace_days: 0,
        revocation_effective_at: 0,
    };
    let mut config = wire_config(5);
    config.signature_hex = hex::encode(signing.sign(&config.canonical_bytes()).to_bytes());
    assert!(config.verify("platform-1", &public, 4).is_ok());
    // Epoch rollback refused even with a valid signature.
    assert!(config.verify("platform-1", &public, 6).is_err());
    // Tamper refused.
    let mut tampered = config.clone();
    tampered.fee_policy.default_terms.platform_bps = 99;
    assert!(tampered.verify("platform-1", &public, 4).is_err());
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

#[cfg(feature = "mod-heartbeat")]
#[test]
fn test_c25_secret_health_fingerprints_only_and_self_isolated() {
    let mut store = Store::default();
    store.register_operator(operator("op-a")).unwrap();
    let secret = [5u8; 32];
    store
        .issue_key("k1", "op-a", vec![Scope::HeartbeatWrite], &secret)
        .unwrap();
    let identity = store.authenticate("k1", &secret).unwrap();
    let fingerprint = "a".repeat(64);
    let report: SecretHealthReport = serde_json::from_str(&format!(
        r#"{{"operatorId":"op-a","name":"node-master-key","fingerprint":"{fingerprint}","status":"ok","expiresAt":null}}"#
    ))
    .unwrap();
    store
        .report_secret_health(&identity, report.clone())
        .unwrap();
    assert_eq!(store.secret_health.len(), 1);
    // A secret value cannot ride along: unknown fields are refused,
    // and a fingerprint that is not one sha256 digest is refused.
    assert!(serde_json::from_str::<SecretHealthReport>(
        r#"{"operatorId":"op-a","name":"x","fingerprint":"abc","status":"ok","expiresAt":null,"secretValue":"leak"}"#
    )
    .is_err());
    let mut short = report.clone();
    short.fingerprint = "abcd".into();
    assert!(store.report_secret_health(&identity, short).is_err());
    let mut upper = report.clone();
    upper.fingerprint = "A".repeat(64);
    assert!(store.report_secret_health(&identity, upper).is_err());
    // Another operator's health is not this key's to report.
    let mut foreign = report.clone();
    foreign.operator_id = "op-b".into();
    assert!(store.report_secret_health(&identity, foreign).is_err());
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

#[cfg(feature = "mod-fee-policy")]
#[test]
fn test_c26_fee_default_tiers_overrides_and_bounds() {
    use crate::fee::*;
    let schedule = FeeSchedule::default_schedule();
    let base = schedule.resolve(None, 0);
    assert_eq!(base.platform.flat_fee_usd_micros, 1_000_000);
    assert_eq!(base.platform.platform_fee_bps, 100);
    assert_eq!(base.source, FeeSource::Default);
    // Weekly tier lowers only the percentage, flat stays USD 1.
    let tiered = schedule.resolve(None, 70_000_000_000);
    assert_eq!(tiered.platform.platform_fee_bps, 90);
    assert_eq!(tiered.platform.flat_fee_usd_micros, 1_000_000);
    assert_eq!(tiered.source, FeeSource::WeeklyTier);
    // Per-operator override beats the tier.
    let mut s = schedule.clone();
    s.operator_override = Some(PlatformFee {
        flat_fee_usd_micros: 500_000,
        platform_fee_bps: 50,
    });
    s.operator_markup_bps = 200;
    let op = s.resolve(None, 350_000_000_000_000);
    assert_eq!(op.source, FeeSource::OperatorOverride);
    assert_eq!(op.operator_markup_bps, 200);
    // Per-merchant override only where mapping allows and merchant mapped.
    s.merchant_overrides.insert(
        "m1".into(),
        PlatformFee {
            flat_fee_usd_micros: 0,
            platform_fee_bps: 10,
        },
    );
    assert_eq!(s.resolve(Some("m1"), 0).source, FeeSource::OperatorOverride);
    s.merchant_overrides_allowed = true;
    assert_eq!(s.resolve(Some("m1"), 0).source, FeeSource::OperatorOverride);
    s.mapped_merchants.push("m1".into());
    let merchant = s.resolve(Some("m1"), 0);
    assert_eq!(merchant.source, FeeSource::MerchantOverride);
    assert_eq!(merchant.platform.platform_fee_bps, 10);
    // Bounds are shared-core caps, for platform and markup alike.
    let mut bad = s.clone();
    bad.default.platform_fee_bps = 101;
    assert!(bad.validate().is_err());
    let mut bad2 = s.clone();
    bad2.operator_markup_bps = 1_501;
    assert!(bad2.validate().is_err());
}

#[cfg(feature = "mod-fee-policy")]
#[test]
fn test_c26_weekly_tiers_editable_validated_and_backward_compatible() {
    use crate::fee::*;
    // An edited table drives resolution: two tiers, cheaper sooner.
    let mut edited = FeeSchedule::default_schedule();
    edited.weekly_tiers = vec![
        WeeklyTier {
            tier: 0,
            min_weekly_settled_volume_usd_micros: 0,
            platform_fee_bps: 100,
        },
        WeeklyTier {
            tier: 1,
            min_weekly_settled_volume_usd_micros: 1_000_000_000,
            platform_fee_bps: 25,
        },
    ];
    assert!(edited.validate().is_ok());
    let resolved = edited.resolve(None, 1_000_000_000);
    assert_eq!(resolved.platform.platform_fee_bps, 25);
    assert_eq!(resolved.source, FeeSource::WeeklyTier);
    // A rising percentage is not a tier table.
    let mut rising = edited.clone();
    rising.weekly_tiers[1].platform_fee_bps = 150;
    assert!(rising.validate().is_err());
    // Floors must start at zero and strictly increase.
    let mut shifted = edited.clone();
    shifted.weekly_tiers[0].min_weekly_settled_volume_usd_micros = 5;
    assert!(shifted.validate().is_err());
    let mut flat_floors = edited.clone();
    flat_floors.weekly_tiers[1].min_weekly_settled_volume_usd_micros = 0;
    assert!(flat_floors.validate().is_err());
    // Numbering must be sequential from zero, and empty is invalid.
    let mut renumbered = edited.clone();
    renumbered.weekly_tiers[1].tier = 7;
    assert!(renumbered.validate().is_err());
    let mut empty = edited.clone();
    empty.weekly_tiers = Vec::new();
    assert!(empty.validate().is_err());
    // A schedule stored before editable tiers (no weeklyTiers in
    // the JSON) deserializes with the built-in table and resolves
    // exactly as before.
    let stored = r#"{"epoch":3,"default":{"flatFeeUsdMicros":1000000,"platformFeeBps":100},"operatorOverride":null,"merchantOverrides":{},"merchantOverridesAllowed":false,"mappedMerchants":[],"operatorMarkupBps":0}"#;
    let legacy: FeeSchedule = serde_json::from_str(stored).unwrap();
    assert_eq!(legacy.weekly_tiers, default_weekly_tiers());
    assert_eq!(
        legacy
            .resolve(None, 70_000_000_000)
            .platform
            .platform_fee_bps,
        90
    );
}

#[cfg(feature = "mod-fee-policy")]
#[test]
fn test_c26_fee_draft_preview_second_approval_audit() {
    use crate::fee::*;
    let current = FeeSchedule::default_schedule();
    let mut next = current.clone();
    next.epoch = 1;
    next.operator_override = Some(PlatformFee {
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 80,
    });
    // Preview math is exact shared-core math: USD 50 at 6 decimals,
    // USD 1 flat plus 0.80 percent of 50 is USD 1.40 platform fee.
    let resolved = next.resolve(None, 0);
    let preview = preview(&resolved, 50_000_000, 6).unwrap();
    assert_eq!(preview.platform_fee, 1_400_000);
    assert_eq!(preview.net_amount, 48_600_000);
    assert!(preview.sweepable);
    let mut draft = FeeDraft::new("d1", "admin-a", next.clone(), &current).unwrap();
    assert!(draft.apply().is_err(), "unapproved draft cannot apply");
    draft.submit();
    assert!(draft.approve("admin-a").is_err(), "no self-approval");
    draft.approve("admin-b").unwrap();
    assert_eq!(draft.apply().unwrap().epoch, 1);
    // A platform draft cannot touch the operator markup.
    let mut markup = next;
    markup.operator_markup_bps = 100;
    assert!(FeeDraft::new("d2", "admin-a", markup, &current).is_err());
}

#[cfg(feature = "mod-fee-policy")]
#[test]
fn test_c26_fee_locked_at_invoice_and_enforced_from_cache_offline() {
    use crate::fee::*;
    let schedule = FeeSchedule::default_schedule();
    let locked = lock_fee("dep-1", schedule.resolve(None, 0));
    // A later schedule change never reprices the old deposit.
    let mut changed = schedule.clone();
    changed.epoch = 9;
    changed.default = PlatformFee {
        flat_fee_usd_micros: 0,
        platform_fee_bps: 0,
    };
    assert_eq!(
        settle_terms(&locked, &changed).platform.platform_fee_bps,
        100
    );
    assert_eq!(locked.terms_hash.len(), 64);
    // Cached signed config enforces locally with no cloud call:
    // grace still resolves, revocation pauses new invoices only.
    let licence = Licence {
        operator_id: "op-a".into(),
        epoch: 1,
        expires_at: 1_000,
        grace_secs: 2_592_000,
        revoked_at: None,
        revocation_mode: "immediate".into(),
        revocation_grace_days: 0,
        revocation_effective_at: 0,
    };
    let _ = schedule;
    let cached = CachedConfig {
        config: wire_config(1),
    };
    assert!(cached.resolve_new_invoice_fee(2_000, None, 0).is_ok());
    let mut revoked = cached.clone();
    revoked.config.revoked_at = 1_500;
    revoked.config.revocation_reason_code = 1;
    revoked.config.revocation_effective_at = 1_500;
    revoked.config.revocation_requested_by = "a".into();
    revoked.config.revocation_second_approver = "b".into();
    assert!(revoked.resolve_new_invoice_fee(2_000, None, 0).is_err());
    assert!(licence.state_at(2_000).can_settle_existing());
}

#[cfg(feature = "mod-fee-policy")]
#[test]
fn test_lock_fee_terms_hash_uses_rfc8785_canonical_json() {
    use crate::fee::*;
    // Pins the exact canonical bytes the terms hash commits to:
    // RFC 8785 (keys sorted, no whitespace), not struct field order.
    let resolved = ResolvedFee {
        epoch: 3,
        platform: PlatformFee {
            flat_fee_usd_micros: 1_000_000,
            platform_fee_bps: 100,
        },
        operator_markup_bps: 250,
        source: FeeSource::WeeklyTier,
        tier: 2,
    };
    let locked = lock_fee("dep-9", resolved);
    let expected = "{\"epoch\":3,\"operatorMarkupBps\":250,\"platform\":{\"flatFeeUsdMicros\":1000000,\"platformFeeBps\":100},\"source\":\"weekly-tier\",\"tier\":2}";
    assert_eq!(locked.terms_hash, crate::sha256_hex(expected.as_bytes()));
}

#[test]
fn test_c26_admin_cannot_move_funds_trap_or_read_secrets() {
    for module in MODULES {
        for (method, path) in module.routes {
            for forbidden in [
                "sweep",
                "withdraw",
                "transfer",
                "secret",
                "key-material",
                "trap",
            ] {
                assert!(
                    !path.contains(forbidden),
                    "admin route {method} {path} must not exist"
                );
            }
        }
    }
    let schema = include_str!("../migrations/0001_shadow_init.sql").to_lowercase();
    for forbidden in ["secret", "private_key", "webhook"] {
        assert!(!schema.contains(forbidden), "schema contains {forbidden}");
    }
}

#[cfg(feature = "mod-gateway")]
#[test]
fn test_c27_gateway_path_merchant_never_calls_cloud() {
    use crate::gateway::*;
    // Merchant paths are denied at the gateway in every case.
    for (method, path) in MERCHANT_TOMBSTONES {
        assert_eq!(
            decide(
                method,
                path,
                Caller::OperatorContainer,
                &[Scope::ConfigRead],
                0
            ),
            GatewayDecision::MerchantDirectDenied
        );
    }
    // Operator container with the right scope is allowed.
    assert!(matches!(
        decide(
            "POST",
            "/operator/heartbeat",
            Caller::OperatorContainer,
            &[Scope::HeartbeatWrite],
            100
        ),
        GatewayDecision::Allow(_)
    ));
    // Wrong caller class or missing scope is forbidden.
    assert_eq!(
        decide(
            "POST",
            "/operator/heartbeat",
            Caller::Admin,
            &[Scope::HeartbeatWrite],
            100
        ),
        GatewayDecision::Forbidden
    );
    assert_eq!(
        decide(
            "POST",
            "/operator/heartbeat",
            Caller::OperatorContainer,
            &[Scope::ConfigRead],
            100
        ),
        GatewayDecision::Forbidden
    );
    // Oversized bodies and unknown routes never reach the core.
    assert_eq!(
        decide(
            "POST",
            "/operator/heartbeat",
            Caller::OperatorContainer,
            &[Scope::HeartbeatWrite],
            99_999
        ),
        GatewayDecision::TooLarge
    );
    assert_eq!(
        decide("GET", "/nope", Caller::Admin, &[], 0),
        GatewayDecision::NotFound
    );
    // Every rule carries caller, rate limit, and a body limit, and
    // operator routes carry a scope.
    for rule in GATEWAY_RULES {
        assert!(rule.rate_limit_per_minute > 0, "{}", rule.path);
        if rule.caller == Caller::OperatorContainer {
            assert!(rule.scope.is_some(), "{}", rule.path);
        }
    }
    for protection in [
        "waf-managed-rules",
        "bot-management",
        "rate-limit-per-key",
        "audit-log-every-admin-write",
    ] {
        assert!(EDGE_PROTECTIONS.contains(&protection));
    }
}

#[cfg(feature = "mod-gateway")]
#[test]
fn test_c27_gateway_rules_complete_consistent_and_edge_protections() {
    use crate::gateway::*;
    use std::collections::BTreeSet;
    let mut expected: BTreeSet<(&str, &str)> = MODULES
        .iter()
        .flat_map(|module| module.routes.iter().copied())
        .collect();
    expected.insert(("GET", "/health"));
    expected.insert(("GET", "/"));
    let actual: BTreeSet<(&str, &str)> = GATEWAY_RULES
        .iter()
        .map(|rule| (rule.method, rule.path))
        .collect();
    assert_eq!(actual, expected, "rules must cover core routes exactly");
    assert_eq!(
        actual.len(),
        GATEWAY_RULES.len(),
        "duplicate method and path gateway rule"
    );
    for (method, path) in MERCHANT_TOMBSTONES {
        assert!(
            !actual.contains(&(*method, *path)),
            "merchant path {method} {path} must have no gateway rule"
        );
    }
    for rule in GATEWAY_RULES {
        assert!(
            rule.rate_limit_per_minute > 0,
            "{} {} missing rate limit",
            rule.method,
            rule.path
        );
        if rule.caller == Caller::OperatorContainer {
            assert!(
                rule.scope.is_some(),
                "{} {} missing operator scope",
                rule.method,
                rule.path
            );
        } else {
            assert!(
                rule.scope.is_none(),
                "{} {} should not require an operator scope",
                rule.method,
                rule.path
            );
        }
        if rule.method == "GET" {
            assert_eq!(rule.max_body_bytes, 0, "{} {}", rule.method, rule.path);
        } else {
            assert!(
                rule.max_body_bytes > 0,
                "{} {} missing body limit",
                rule.method,
                rule.path
            );
        }
    }
    let required_edge = [
        "waf-managed-rules",
        "bot-management",
        "rate-limit-per-key",
        "rate-limit-per-ip",
        "request-body-size-limit",
        "schema-validation",
        "audit-log-every-admin-write",
        "tls-only",
    ];
    for protection in required_edge {
        assert!(
            EDGE_PROTECTIONS.contains(&protection),
            "missing edge protection {protection}"
        );
    }
    let unique: BTreeSet<&str> = EDGE_PROTECTIONS.iter().copied().collect();
    assert_eq!(
        unique.len(),
        EDGE_PROTECTIONS.len(),
        "duplicate edge protection"
    );
}

#[test]
fn test_c27_minimal_schema_exact_tables() {
    let schema = include_str!("../migrations/0001_shadow_init.sql").to_lowercase();
    let mut tables: Vec<&str> = schema
        .lines()
        .filter_map(|line| line.trim().strip_prefix("create table "))
        .map(|rest| rest.split_whitespace().next().unwrap_or(""))
        .collect();
    tables.sort_unstable();
    assert_eq!(
        tables,
        [
            "catchup_events",
            "factory_deployments",
            "fee_drafts",
            "fee_policies",
            "fee_policy_audit_log",
            "fee_schedule",
            "heartbeats",
            "licence_state",
            "operator_keys",
            "operators",
            "signed_config_versions",
        ]
    );
    for forbidden in [
        "wallet",
        "funds",
        "private_key",
        "webhook",
        "invoice",
        "sweep",
        "merchant",
    ] {
        assert!(!schema.contains(forbidden), "schema contains {forbidden}");
    }
}

#[cfg(feature = "mod-gateway")]
#[test]
fn test_c27_native_libraries_only_and_measured() {
    use crate::gateway::NATIVE_LIBRARIES;
    let cargo = include_str!("../Cargo.toml");
    for (name, _purpose) in NATIVE_LIBRARIES {
        assert!(cargo.contains(name), "native library {name} not declared");
    }
    // No hand-rolled crypto or encoding primitives in shadow source.
    for source in [
        include_str!("lib.rs"),
        include_str!("fee.rs"),
        include_str!("gateway.rs"),
    ] {
        for forbidden in [
            "fn sha256(",
            "fn hmac",
            "fn hex_encode",
            "wrapping_add(0x",
            "SBOX",
            "fn sign(",
        ] {
            assert!(
                !source.contains(forbidden),
                "hand-rolled primitive: {forbidden}"
            );
        }
    }
    assert!(cargo.contains(&root_core_pin()));
}

#[test]
fn test_c25_export_excludes_keys_licence_heartbeat_catchup() {
    // Lane C cutover: the migration envelope is operator/policy/audit
    // (plus deployments) only. Keys, licences, heartbeats and catch-up
    // are re-issued or re-synced, never copied as credential material.
    let mut store = Store::default();
    store.register_operator(operator("op-a")).unwrap();
    store.upsert_policy("admin", policy(1)).unwrap();
    store
        .issue_key("k1", "op-a", vec![Scope::HeartbeatWrite], &[7u8; 32])
        .unwrap();
    store.licences.insert(
        "op-a".into(),
        Licence {
            operator_id: "op-a".into(),
            epoch: 5,
            expires_at: 1_000,
            grace_secs: 60,
            revoked_at: None,
            revocation_mode: "immediate".into(),
            revocation_grace_days: 0,
            revocation_effective_at: 0,
        },
    );
    let identity = store.authenticate("k1", &[7u8; 32]).unwrap();
    store
        .heartbeat(
            &identity,
            Heartbeat {
                operator_id: "op-a".into(),
                node_version: "0.1.0".into(),
                config_epoch: 5,
                licence_state: "active".into(),
                healthy: true,
                settled_count: 3,
            },
        )
        .unwrap();
    let export = store.export_migration();
    for forbidden in [
        "key_hash",
        "licences",
        "heartbeats",
        "catchup",
        "revoked_at",
        "settledCount",
        "settled_count",
    ] {
        assert!(!export.contains(forbidden), "export leaks {forbidden}");
    }
    let restored = Store::restore_migration(&export).unwrap();
    assert!(restored.keys.is_empty());
    assert!(restored.licences.is_empty());
    assert!(restored.heartbeats.is_empty());
    assert!(restored.catchup.is_empty());
    assert_eq!(restored.operators, store.operators);
    assert_eq!(restored.audit, store.audit);
    // Revocation boundary: before revoked_at is not yet revoked, at
    // revoked_at new invoices pause immediately, settling continues.
    let licence = Licence {
        operator_id: "op-a".into(),
        epoch: 6,
        expires_at: 10_000,
        grace_secs: 60,
        revoked_at: Some(500),
        revocation_mode: "immediate".into(),
        revocation_grace_days: 0,
        revocation_effective_at: 500,
    };
    assert_eq!(licence.state_at(499), LicenceState::Active);
    assert_eq!(licence.state_at(500), LicenceState::RevokedPausedNew);
    assert!(licence.state_at(500).can_settle_existing());
    // Grace boundary is inclusive, then expiry pauses new only.
    let grace = Licence {
        revoked_at: None,
        expires_at: 1_000,
        grace_secs: 60,
        ..licence
    };
    assert_eq!(grace.state_at(1_060), LicenceState::Grace);
    assert_eq!(grace.state_at(1_061), LicenceState::ExpiredPausedNew);
}

#[cfg(feature = "mod-signed-config")]
#[test]
fn test_c25_wire_config_core_canonical_grace_revocation_golden() {
    use ed25519_dalek::{Signer, SigningKey};
    // Node wire format, signed over shared-core canonical bytes.
    let signing = SigningKey::from_bytes(&[3u8; 32]);
    let public = signing.verifying_key().to_bytes();
    let mut config: SignedConfig = serde_json::from_str(
        r#"{
      "keyId":"platform-1","operatorId":"op-a","epoch":7,
      "issuedAt":1000,"expiresAt":9000,"graceSecs":2592000,
      "revokedAt":2000,"revocationMode":"grace","revocationGraceDays":2,
      "revocationReasonCode":7,"revocationEffectiveAt":174800,
      "revocationRequestedBy":"admin-a","revocationSecondApprover":"",
      "feePolicy":{"defaultTerms":{"flatMicros":1000000,"platformBps":100},
        "tiers":[],"operatorOverride":null,"merchantOverrides":[],
        "operatorMarkupBps":0,"operatorBpsCap":1500},
      "flags":127,"signatureHex":""}"#,
    )
    .unwrap();
    // Golden vector: canonical bytes come from sweeproute-core only.
    let core = config.to_core().unwrap();
    assert_eq!(
        config.canonical_bytes(),
        sweeproute_core::signedconfig::canonical_bytes(&core)
    );
    assert!(
        config
            .canonical_bytes()
            .starts_with(b"sweeproute:signed-config:v1")
    );
    // Pinned golden vector (146 bytes): a core format change must
    // fail here, not only in core CI.
    use sha2::{Digest, Sha256};
    assert_eq!(config.canonical_bytes().len(), 146);
    assert_eq!(
        hex::encode(Sha256::digest(config.canonical_bytes())),
        "d1140eec15ad36c8f9e99bcb58d384a73505ae40aaa5022b5b99252e218108c3"
    );
    config.signature_hex = hex::encode(signing.sign(&config.canonical_bytes()).to_bytes());
    assert!(config.verify("platform-1", &public, 6).is_ok());
    assert!(config.verify("platform-1", &public, 7).is_err());
    // Grace revocation: new invoices until effective, then pause;
    // existing deposits always settle.
    assert_eq!(
        config.licence_state_at(174_799),
        LicenceState::RevocationGrace
    );
    assert!(config.licence_state_at(174_799).can_create_new_invoice());
    assert_eq!(
        config.licence_state_at(174_800),
        LicenceState::RevokedPausedNew
    );
    assert!(!config.licence_state_at(174_800).can_create_new_invoice());
    assert!(config.licence_state_at(174_800).can_settle_existing());
    // Tamper of grace days breaks core signature.
    let mut tampered = config.clone();
    tampered.revocation_grace_days = 90;
    assert!(tampered.verify("platform-1", &public, 6).is_err());
    // Unsigned fails closed.
    let mut unsigned = config.clone();
    unsigned.signature_hex = String::new();
    assert!(unsigned.verify("platform-1", &public, 6).is_err());
    // Unknown key id fails closed even when validly signed by the
    // platform key (node pins key id the same way).
    let mut wrong_key = config.clone();
    wrong_key.key_id = "platform-2".into();
    wrong_key.signature_hex = hex::encode(signing.sign(&wrong_key.canonical_bytes()).to_bytes());
    assert!(wrong_key.verify("platform-1", &public, 6).is_err());
    assert!(wrong_key.verify("", &public, 6).is_err());
    // Wrong operator fails closed in shared core (node expectation).
    let core = config.to_core().unwrap();
    let sig = hex::decode(&config.signature_hex).unwrap();
    assert!(
        sweeproute_core::signedconfig::verify_config(
            &core,
            &sig,
            &|id| (id == "platform-1").then_some(public),
            "op-other",
            6,
        )
        .is_err()
    );
}

#[test]
fn test_c25_grace_revocation_zero_days_refused() {
    let mut store = Store::default();
    store.licences.insert(
        "op-a".into(),
        Licence {
            operator_id: "op-a".into(),
            epoch: 1,
            expires_at: 9_000,
            grace_secs: 60,
            revoked_at: None,
            revocation_mode: "immediate".into(),
            revocation_grace_days: 0,
            revocation_effective_at: 0,
        },
    );
    assert!(store.revoke_licence_mode("op-a", 100, "grace", 0).is_err());
    assert!(store.revoke_licence_mode("op-a", 100, "grace", 2).is_ok());
}

#[test]
fn test_admin_identity_named_map_resolves_each_admin() {
    let map = r#"{"token-a": "alice", "token-b": "bob"}"#;
    assert_eq!(
        resolve_admin_identity(Some("token-a"), Some(map), Some("legacy")),
        AdminAuthOutcome::Allow(AdminIdentity {
            id: "alice".into(),
            named: true,
        })
    );
    assert_eq!(
        resolve_admin_identity(Some("token-b"), Some(map), None),
        AdminAuthOutcome::Allow(AdminIdentity {
            id: "bob".into(),
            named: true,
        })
    );
}

#[test]
fn test_admin_identity_map_fences_legacy_token() {
    let map = r#"{"token-a": "alice"}"#;
    // The legacy shared token stops working once named identities
    // are configured: it can never stand in for a second admin.
    assert_eq!(
        resolve_admin_identity(Some("legacy"), Some(map), Some("legacy")),
        AdminAuthOutcome::Denied
    );
    assert_eq!(
        resolve_admin_identity(Some("wrong"), Some(map), None),
        AdminAuthOutcome::Denied
    );
    assert_eq!(
        resolve_admin_identity(None, Some(map), None),
        AdminAuthOutcome::Denied
    );
}

#[test]
fn test_admin_identity_legacy_alone_is_unnamed() {
    assert_eq!(
        resolve_admin_identity(Some("legacy"), None, Some("legacy")),
        AdminAuthOutcome::Allow(AdminIdentity {
            id: "legacy-admin".into(),
            named: false,
        })
    );
    assert_eq!(
        resolve_admin_identity(Some("wrong"), None, Some("legacy")),
        AdminAuthOutcome::Denied
    );
}

#[test]
fn test_admin_identity_fails_closed_when_unconfigured_or_broken() {
    assert_eq!(
        resolve_admin_identity(Some("x"), None, None),
        AdminAuthOutcome::NotConfigured
    );
    assert_eq!(
        resolve_admin_identity(Some("x"), None, Some("")),
        AdminAuthOutcome::NotConfigured
    );
    // A malformed identities map is a configuration failure, never
    // an open door and never a silent fall back to the legacy token.
    assert_eq!(
        resolve_admin_identity(Some("legacy"), Some("{not json"), Some("legacy")),
        AdminAuthOutcome::NotConfigured
    );
    // An empty map counts as unconfigured, so the legacy path runs.
    assert_eq!(
        resolve_admin_identity(Some("legacy"), Some("{}"), Some("legacy")),
        AdminAuthOutcome::Allow(AdminIdentity {
            id: "legacy-admin".into(),
            named: false,
        })
    );
}
