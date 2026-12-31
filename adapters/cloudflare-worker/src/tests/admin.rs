#[test]
fn test_c23_worker_admin_routes_moved_from_axum() {
    // Cloud edition UI bundle is embedded in the Worker, zero token storage.
    let (_, html_bytes) = crate::admin::resolve_ui_asset("/admin").expect("/admin asset");
    let html = std::str::from_utf8(&html_bytes).expect("utf-8 html");
    assert!(html.contains("<div id=\"root\"></div>"));
    assert!(!html.contains("localStorage"));
    assert!(!html.contains("sessionStorage"));
    // Audit limit clamping.
    assert_eq!(crate::admin::clamp_audit_limit(None), 100);
    assert_eq!(crate::admin::clamp_audit_limit(Some(0)), 1);
    assert_eq!(crate::admin::clamp_audit_limit(Some(99999)), 500);
}

#[test]
fn test_c23_admin_write_validation_rejects_bad_inputs() {
    let good = "0x1111111111111111111111111111111111111111";
    assert!(crate::admin::validate_create_operator(" Op ", good).is_ok());
    assert_eq!(
        crate::admin::validate_create_operator("  ", good)
            .unwrap_err()
            .0,
        "name"
    );
    assert_eq!(
        crate::admin::validate_create_operator("Op", "0x0000000000000000000000000000000000000000")
            .unwrap_err()
            .0,
        "operatorCollector"
    );
    assert_eq!(
        crate::admin::validate_create_operator("Op", "not-an-address")
            .unwrap_err()
            .0,
        "operatorCollector"
    );
    let rec = |chain_id: i64, factory: &str| crate::admin::FactoryDeploymentRecord {
        chain_id,
        factory_address: factory.to_string(),
        init_code_hash: format!("0x{}", "ab".repeat(32)),
        fee_policy_signer: good.to_string(),
        platform_collector: good.to_string(),
        deployed_at: None,
    };
    assert!(crate::admin::validate_deployment(rec(84532, good)).is_ok());
    assert_eq!(
        crate::admin::validate_deployment(rec(1, good))
            .unwrap_err()
            .0,
        "chainId"
    );
    assert_eq!(
        crate::admin::validate_deployment(rec(84532, "0x0000000000000000000000000000000000000000"))
            .unwrap_err()
            .0,
        "factoryAddress"
    );
}

#[test]
fn test_c23_cloud_workspace_has_no_axum_postgres_duplicate() {
    // Source-level probe: this Worker crate must not depend on the
    // removed duplicate path. Workspace-level absence is probed in CI
    // (ci_c23_cloud_worker_only_probe) against the full tree.
    let lib = include_str!("../lib.rs");
    assert!(!lib.contains("sweeproute_api_http"));
    assert!(!lib.contains("sweeproute_db_postgres"));
    let admin = include_str!("../admin.rs");
    assert!(admin.contains("/admin/operators"));
    assert!(admin.contains("/admin/deployments"));
    assert!(admin.contains("/admin/audit-log"));
    assert!(lib.contains("admin::register"));
}

#[test]
fn test_c23_deployment_validation_rejects_zero_fields() {
    use crate::admin::{FactoryDeploymentRecord, validate_deployment};
    let good = || FactoryDeploymentRecord {
        chain_id: 84532,
        factory_address: "0x1b09B1021B09C129F07267a1B3dc30c00702d7C0".into(),
        init_code_hash: format!("0x{}", "AB".repeat(32)),
        fee_policy_signer: "0x000000000000000000000000000000000000A001".into(),
        platform_collector: "0x000000000000000000000000000000000000A002".into(),
        deployed_at: Some("1999-01-01".into()),
    };
    let ok = validate_deployment(good()).unwrap();
    assert_eq!(ok.init_code_hash, format!("0x{}", "ab".repeat(32)));
    assert_eq!(ok.deployed_at, None, "server assigns deployedAt");
    let zero = "0x0000000000000000000000000000000000000000";
    let mut r = good();
    r.fee_policy_signer = zero.into();
    assert_eq!(validate_deployment(r).unwrap_err().0, "feePolicySigner");
    let mut r = good();
    r.platform_collector = zero.into();
    assert_eq!(validate_deployment(r).unwrap_err().0, "platformCollector");
    let mut r = good();
    r.init_code_hash = format!("0x{}", "00".repeat(32));
    assert_eq!(validate_deployment(r).unwrap_err().0, "initCodeHash");
}

#[test]
fn test_c23_admin_ui_matches_worker_contract() {
    // Minimal health only; no custody/caps fields, no admin token sent
    // to the API-token fee-preview route, no secret names in shell HTML.
    let (_, html_bytes) = crate::admin::resolve_ui_asset("/admin").expect("/admin asset");
    let html = std::str::from_utf8(&html_bytes).expect("utf-8 html");
    assert!(!html.contains("ADMIN_API_TOKEN"));
    assert!(!html.contains("ADMIN_AUTH_TOKEN"));
    // Duplicate operator is 409 (ApiError::Conflict), storage
    // failure is 500 (pre-check).
    let admin = include_str!("../admin.rs");
    assert!(admin.contains("ApiError::Conflict"));
    assert!(admin.contains("\"operator already exists\""));
    assert!(!admin.contains("or storage failure"));
}

#[test]
fn test_c6_credential_health_route_registered_and_admin_only() {
    // The route is in the admin API path list (so programmatic
    // requests never fall back to the SPA shell), in the module
    // registry under its own flag, and behind the same admin auth
    // wall as every other /admin route in lib.rs.
    let admin = include_str!("../admin.rs");
    assert!(admin.contains("\"/admin/credential-health\""));
    assert!(admin.contains("get_async(\"/admin/credential-health\""));
    assert!(admin.contains("credentialHealth"));
    let modules = include_str!("../modules.rs");
    assert!(modules.contains("(\"GET\", \"/admin/credential-health\")"));
    assert!(modules.contains("MODULE_ADMIN_CREDENTIAL_HEALTH_ENABLED"));
    assert!(modules.contains("\"credential_health\""));
    let lib = include_str!("../lib.rs");
    assert!(lib.contains("check_admin_auth"));
    // No secret value can ride along: the handler file names no
    // secret-bearing field for this route.
    assert!(!admin.contains("secret_value"));
}

#[test]
fn test_c6_credential_health_row_shape_matches_shadow() {
    // Shape parity with the shadow control plane's SecretHealthRow
    // (shadow/worker/src/services.rs): same seven fields, same
    // camelCase wire names, expiresAt nullable. The envelope is
    // {credentialHealth: rows}, exactly as the shadow serves it.
    let row = crate::admin::CredentialHealthRow {
        operator_id: "op-1".to_string(),
        operator_name: "Operator One".to_string(),
        name: "api-key".to_string(),
        fingerprint: "ab".repeat(32),
        status: "expiring".to_string(),
        expires_at: Some(1_800_000_000),
        reported_at: 1_799_999_000,
    };
    let value = serde_json::to_value(&row).expect("row serializes");
    assert_eq!(
        value,
        serde_json::json!({
            "operatorId": "op-1",
            "operatorName": "Operator One",
            "name": "api-key",
            "fingerprint": "ab".repeat(32),
            "status": "expiring",
            "expiresAt": 1_800_000_000,
            "reportedAt": 1_799_999_000,
        })
    );
    let envelope = serde_json::json!({ "credentialHealth": [value] });
    assert_eq!(
        envelope["credentialHealth"].as_array().map(Vec::len),
        Some(1)
    );
    // A missing expiry stays JSON null, never a fabricated date.
    let row = crate::admin::CredentialHealthRow {
        operator_id: "op-1".to_string(),
        operator_name: "Operator One".to_string(),
        name: "webhook".to_string(),
        fingerprint: "cd".repeat(32),
        status: "missing".to_string(),
        expires_at: None,
        reported_at: 1_799_999_500,
    };
    let value = serde_json::to_value(&row).expect("row serializes");
    assert_eq!(value["expiresAt"], serde_json::Value::Null);
    assert_eq!(value["status"], "missing");
    // The wire shape round-trips through the same type D1 fills.
    let back: crate::admin::CredentialHealthRow =
        serde_json::from_value(value).expect("row deserializes");
    assert_eq!(back.operator_id, "op-1");
    assert_eq!(back.expires_at, None);
}
