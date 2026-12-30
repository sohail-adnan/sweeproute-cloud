use super::*;

#[test]
fn test_c25_worker_admin_auth_fails_closed() {
    assert_eq!(
        admin_auth_decision(Some("anything"), None),
        AdminAuth::NotConfigured
    );
    assert_eq!(
        admin_auth_decision(Some("anything"), Some("")),
        AdminAuth::NotConfigured
    );
    assert_eq!(
        admin_auth_decision(None, Some("admin-token")),
        AdminAuth::Denied
    );
    assert_eq!(
        admin_auth_decision(Some("wrong"), Some("admin-token")),
        AdminAuth::Denied
    );
    assert_eq!(
        admin_auth_decision(Some("admin-token"), Some("admin-token")),
        AdminAuth::Allow
    );
    assert_eq!(bearer_token(Some("Bearer abc")), Some("abc"));
    assert_eq!(bearer_token(Some("abc")), None);
    assert_eq!(bearer_token(None), None);
}

#[test]
fn test_c25_worker_merchant_tombstone_and_unknown_before_auth() {
    for (method, path) in sweeproute_cloud_shadow::MERCHANT_TOMBSTONES {
        assert_eq!(
            pre_auth(method, path, 0, false),
            PreAuth::MerchantTombstone,
            "{method} {path}"
        );
    }
    assert_eq!(pre_auth("GET", "/health", 0, false), PreAuth::Health);
    assert_eq!(pre_auth("GET", "/nope", 0, false), PreAuth::NotFound);
    // A runtime flag can disable a compiled module, never enable one.
    assert!(runtime_disabled(Some("false")));
    assert!(runtime_disabled(Some("0")));
    assert!(!runtime_disabled(Some("true")));
    assert!(!runtime_disabled(None));
    assert_eq!(
        module_env_var("signed-config"),
        "SHADOW_MODULE_SIGNED_CONFIG_ENABLED"
    );
    #[cfg(feature = "mod-operators")]
    assert_eq!(
        pre_auth("GET", "/admin/operators", 0, true),
        PreAuth::NotFound
    );
}

#[cfg(feature = "mod-heartbeat")]
#[test]
fn test_c27_worker_body_limit_and_caller_scope() {
    assert_eq!(
        pre_auth("POST", "/operator/heartbeat", 99_999, false),
        PreAuth::TooLarge
    );
    assert_eq!(
        required_caller("POST", "/operator/heartbeat"),
        Some((CallerKind::Operator, Some(Scope::HeartbeatWrite)))
    );
    assert_eq!(
        required_caller("GET", "/operator/config"),
        Some((CallerKind::Operator, Some(Scope::ConfigRead)))
    );
    assert_eq!(
        required_caller("POST", "/admin/operators/keys"),
        Some((CallerKind::Admin, None))
    );
    assert_eq!(
        required_caller("GET", "/admin/operators/keys"),
        Some((CallerKind::Admin, None))
    );
    assert_eq!(
        required_caller("GET", "/admin/heartbeats"),
        Some((CallerKind::Admin, None))
    );
    assert_eq!(
        required_caller("GET", "/admin/licences"),
        Some((CallerKind::Admin, None))
    );
    assert_eq!(
        required_caller("GET", "/admin/revoked-count"),
        Some((CallerKind::Admin, None))
    );
    assert_eq!(max_body_bytes("GET", "/admin/heartbeats"), 0);
    assert_eq!(
        required_caller("POST", "/operator/credential-health"),
        Some((CallerKind::Operator, Some(Scope::HeartbeatWrite)))
    );
    assert_eq!(
        required_caller("GET", "/admin/credential-health"),
        Some((CallerKind::Admin, None))
    );
    assert_eq!(
        required_caller("GET", "/admin"),
        Some((CallerKind::Public, None))
    );
    assert_eq!(max_body_bytes("GET", "/health"), 0);
}

#[cfg(feature = "mod-signed-config")]
#[test]
fn test_region_switch_routes_are_admin_signed_config_routes() {
    // The three region-switch routes classify exactly like the
    // other signed-config admin routes: admin caller, the
    // signed-config module in pre-auth, and the gateway body
    // ceilings (GET carries no body, PUT/DELETE carry a small one).
    for (method, path) in [
        ("GET", "/admin/region-switches"),
        ("PUT", "/admin/region-switches"),
        ("DELETE", "/admin/region-switches"),
    ] {
        assert_eq!(
            required_caller(method, path),
            Some((CallerKind::Admin, None)),
            "{method} {path}"
        );
        assert_eq!(
            pre_auth(method, path, 0, false),
            PreAuth::Module("signed-config"),
            "{method} {path}"
        );
    }
    assert_eq!(max_body_bytes("GET", "/admin/region-switches"), 0);
    assert_eq!(max_body_bytes("PUT", "/admin/region-switches"), 4_096);
    assert_eq!(max_body_bytes("DELETE", "/admin/region-switches"), 4_096);
    // The audit actions the write handlers record, named in the
    // handler source so the audited-API claim stays provable.
    let source = include_str!("region_switches.rs");
    assert!(source.contains("\"region-switch.set\""));
    assert!(source.contains("\"region-switch.clear\""));
    assert!(source.contains("audit_stmt"));
    // Each write batches its audit row with the change itself, so
    // a switch change never lands without its audit entry.
    assert!(source.contains("batch(vec![upsert, audit])"));
    assert!(source.contains("batch(vec![delete, audit])"));
    // The publish path refuses a config whose region switches do
    // not match the stored map (handlers.rs publish check).
    let handlers = include_str!("handlers.rs");
    assert!(handlers.contains("region_switches_match"));
    assert!(handlers.contains("region switch mismatch"));
}

#[cfg(feature = "mod-signed-config")]
#[test]
fn test_region_switch_payload_parsing_and_publish_lock_contract() {
    // PUT /admin/region-switches and DELETE /admin/region-switches
    // reject unknown fields and missing required fields with 400.
    assert!(
        parse_body::<SetRegionSwitch>(r#"{"operatorId":"op-a","region":"upi","enabled":true}"#)
            .is_ok()
    );
    assert!(parse_body::<SetRegionSwitch>(r#"{"operatorId":"op-a","region":"upi"}"#).is_err());
    assert!(
        parse_body::<SetRegionSwitch>(
            r#"{"operatorId":"op-a","region":"upi","enabled":true,"extra":1}"#
        )
        .is_err()
    );
    assert!(parse_body::<ClearRegionSwitch>(r#"{"operatorId":"op-a","region":"upi"}"#).is_ok());
    assert!(parse_body::<ClearRegionSwitch>(r#"{"operatorId":"op-a"}"#).is_err());
    assert!(
        parse_body::<ClearRegionSwitch>(r#"{"operatorId":"op-a","region":"upi","enabled":false}"#)
            .is_err()
    );

    // Handlers enforce per-operator scoping and 400 on unknown region.
    let rs = include_str!("region_switches.rs");
    assert!(rs.contains("WHERE operator_id = ?1 ORDER BY region"));
    assert!(rs.contains("WHERE operator_id = ?1 AND region = ?2"));
    assert!(rs.contains("validate_region_name(region).is_err()"));
    assert!(rs.contains("err(400, \"unknown region\")"));

    // Publish lock in handlers.rs checks region_switches_match before
    // batching the config insert, licence upsert, and audit row, and
    // returns 409 on both Ok(false) and Err(_) so a refused publish
    // writes neither a config version nor an audit row.
    let handlers = include_str!("handlers.rs");
    let match_pos = handlers
        .find("region_switches_match(&stored, &config)")
        .expect("publish check");
    let batch_pos = handlers[match_pos..]
        .find("database\n        .batch(vec![insert_config, upsert_licence, audit])")
        .expect("publish batch");
    let check_block = &handlers[match_pos..match_pos + batch_pos];
    assert!(
        check_block.contains("Ok(false) => {\n            return Err(err(\n                409,")
    );
    assert!(check_block.contains("Err(_) => {\n            return Err(err(\n                409,"));
}

#[test]
fn test_packet6_search_route_is_admin_only() {
    assert_eq!(
        required_caller("GET", "/admin/search"),
        Some((CallerKind::Admin, None))
    );
    assert_eq!(max_body_bytes("GET", "/admin/search"), 0);
}

#[test]
fn test_c25_worker_operator_key_hash_only_scoped_revocable() {
    let secret = [7u8; 32];
    let row = KeyRow {
        operator_id: "op-a".into(),
        key_hash: sha256_hex(&secret),
        scopes: scopes_json(&[Scope::HeartbeatWrite]).unwrap(),
        revoked: 0,
        status: "active".into(),
    };
    // Stored row holds a hash, never the secret material.
    assert_eq!(row.key_hash.len(), 64);
    assert_ne!(row.key_hash, hex::encode(secret));
    let identity = operator_identity(&row, &hex::encode(secret)).unwrap();
    assert_eq!(identity.operator_id, "op-a");
    assert!(identity.require(Scope::HeartbeatWrite).is_ok());
    assert!(identity.require(Scope::CatchupWrite).is_err());
    assert!(operator_identity(&row, &hex::encode([9u8; 32])).is_err());
    assert!(operator_identity(&row, "not-hex").is_err());
    assert!(operator_identity(&row, &hex::encode([7u8; 16])).is_err());
    let mut revoked = row.clone();
    revoked.revoked = 1;
    assert!(operator_identity(&revoked, &hex::encode(secret)).is_err());
    let mut suspended = row;
    suspended.status = "suspended".into();
    assert!(operator_identity(&suspended, &hex::encode(secret)).is_err());
    assert!(parse_scopes(r#"["config-read"]"#).is_ok());
    assert!(parse_scopes(r#"["merchant-write"]"#).is_err());
}

#[test]
fn test_c25_worker_signed_config_publish_fails_closed_without_public_key() {
    assert!(platform_public_key(None).is_err());
    assert!(platform_public_key(Some("")).is_err());
    assert!(platform_public_key(Some("zz")).is_err());
    assert!(platform_public_key(Some(&hex::encode([1u8; 16]))).is_err());
    assert_eq!(
        platform_public_key(Some(&hex::encode([1u8; 32]))).unwrap(),
        [1u8; 32]
    );
}

#[test]
fn test_c25_worker_wrangler_shadow_env_no_deploy_surface() {
    let wrangler = include_str!("../../wrangler.toml");
    assert!(wrangler.contains("[env.shadow]"));
    assert!(wrangler.contains("[[env.shadow.d1_databases]]"));
    assert!(wrangler.contains("binding = \"DB\""));
    assert!(wrangler.contains("database_name = \"sweeproute-shadow\""));
    assert!(wrangler.contains("migrations_dir = \"migrations\""));
    assert!(wrangler.contains("worker/build/worker/shim.mjs"));
    // Deploy workflow runs wrangler from repo root with --config
    // shadow/wrangler.toml, so the build command must find the worker
    // crate from either repo root or shadow/ (run 52092787201 failed
    // with "can't cd to worker" from repo root).
    assert!(wrangler.contains("cd shadow/worker"));
    // The cd must run in the current shell, not a subshell: with
    // `(cd shadow/worker) && worker-build` the directory change is
    // lost and worker-build runs in the original directory (repo
    // root), where there is no worker crate. Brace group keeps cd.
    assert!(
        !wrangler.contains("(cd "),
        "build cd must not be in a subshell"
    );
    assert!(wrangler.contains("cd shadow/worker"));
    let lower = wrangler.to_lowercase();
    for forbidden in [
        "crons",
        "custom_domain",
        "routes =",
        "webhook",
        "invoice",
        "sweep_batches",
        "private_key",
        "master_wallet",
        "api_auth_token",
    ] {
        assert!(!lower.contains(forbidden), "wrangler contains {forbidden}");
    }
    // Provisioned shadow id only (Sohail approval 2026-12-27): the
    // placeholder is gone and it can never point at the live database.
    assert_eq!(
        wrangler
            .matches("17036cae-8576-4aef-97af-a51534c488c1")
            .count(),
        2
    );
    assert!(!wrangler.contains("00000000-0000-0000-0000-000000000000"));
    assert!(!wrangler.contains("858473cf-c0f8-4725-aafa-a70bc43853d6"));
}

#[test]
fn test_c27_worker_native_libraries_and_no_merchant_code() {
    let cargo = include_str!("../Cargo.toml");
    for library in [
        "worker",
        "serde",
        "serde_json",
        "sha2",
        "hex",
        "subtle",
        "getrandom",
        "sweeproute-cloud-shadow",
    ] {
        assert!(cargo.contains(library), "native library {library} missing");
    }
    for feature in [
        "mod-operators",
        "mod-keys",
        "mod-signed-config",
        "mod-heartbeat",
        "mod-deployments",
        "mod-fee-policy",
        "mod-admin-ui",
        "mod-gateway",
    ] {
        assert!(cargo.contains(feature), "feature flag {feature} missing");
    }
    let source = format!(
        "{}\n{}",
        include_str!("lib.rs"),
        include_str!("handlers.rs")
    )
    .to_lowercase();
    for forbidden in [
        "create table",
        "from invoices",
        "webhook_secret",
        "master_wallet",
        "private_key",
        "signing_key",
    ] {
        assert!(!source.contains(forbidden), "adapter contains {forbidden}");
    }
    // Every control route family is wired in the dispatch table.
    for route_path in [
        "/admin/operators",
        "/admin/operators/keys",
        "/operator/config",
        "/admin/signed-config",
        "/admin/licence/revoke",
        "/admin/policies",
        "/admin/policies/drafts",
        "/admin/policies/drafts/preview",
        "/admin/policies/drafts/submit",
        "/admin/policies/drafts/approve",
        "/admin/policies/drafts/apply",
        "/admin/approvals",
        "/admin/approvals/approve",
        "/admin/audit-log",
        "/admin/deployments",
        "/operator/heartbeat",
        "/operator/catchup",
        "/admin",
    ] {
        assert!(source.contains(route_path), "route {route_path} missing");
    }
}

#[test]
fn test_c25_licence_upsert_placeholder_count_matches_columns() {
    let handlers = include_str!("handlers.rs");
    assert!(
        handlers.contains("VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"),
        "licence_state upsert lists 8 columns and binds 8 values"
    );
}

#[test]
fn test_tour_no_auth_path_is_deleted() {
    // OWASP fix 2026-12-29: the tour bypass let anyone read the
    // shadow admin routes with no credential. The code path and
    // its config flag are deleted, not just switched off, so no
    // configuration can bring the bypass back.
    let lib = include_str!("lib.rs");
    assert!(
        !lib.contains("tour_no_auth"),
        "tour bypass must stay deleted"
    );
    assert!(
        !lib.contains("SHADOW_TOUR_NO_AUTH"),
        "tour flag read must stay deleted"
    );
    let toml = include_str!("../../wrangler.toml");
    assert!(
        !toml.contains("SHADOW_TOUR_NO_AUTH"),
        "tour flag must stay out of wrangler.toml"
    );
}
