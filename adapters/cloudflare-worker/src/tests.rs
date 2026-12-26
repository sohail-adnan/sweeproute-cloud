use super::{health_body, worker_cache_control_header};

#[test]
fn test_worker_cache_control_policy_for_auth_and_public_routes() {
    assert_eq!(worker_cache_control_header("GET", "/health"), None);
    assert_eq!(worker_cache_control_header("GET", "/"), None);
    assert_eq!(worker_cache_control_header("GET", "/admin"), None);
    assert_eq!(worker_cache_control_header("GET", "/admin.css"), None);
    assert_eq!(worker_cache_control_header("GET", "/admin.js"), None);

    for (method, path) in [
        ("GET", "/chains"),
        ("POST", "/predict"),
        ("POST", "/fee-preview"),
        ("POST", "/calldata/sweep"),
        ("POST", "/calldata/sweep-many"),
        ("GET", "/v1/invoices"),
        ("POST", "/v1/invoices"),
        ("GET", "/v1/sweeps"),
    ] {
        assert_eq!(
            worker_cache_control_header(method, path),
            Some("no-store"),
            "worker route {method} {path} must send Cache-Control: no-store"
        );
    }
}

#[test]
fn test_admin_auth_separation_never_api_token() {
    use super::auth::{admin_auth_decision, AdminAuth};
    // Distinct admin secret configured: only it authorises.
    assert_eq!(
        admin_auth_decision("admin-secret", Some("admin-secret"), Some("api-secret")),
        AdminAuth::Authorized
    );
    assert_eq!(
        admin_auth_decision("api-secret", Some("admin-secret"), Some("api-secret")),
        AdminAuth::Forbidden
    );
    assert_eq!(
        admin_auth_decision("wrong", Some("admin-secret"), Some("api-secret")),
        AdminAuth::Forbidden
    );
    // Unset/empty admin secret fails closed even for the API token.
    assert_eq!(
        admin_auth_decision("api-secret", None, Some("api-secret")),
        AdminAuth::NotConfigured
    );
    assert_eq!(
        admin_auth_decision("anything", Some(""), None),
        AdminAuth::NotConfigured
    );
    // Admin secret accidentally equal to API secret is refused, never merged.
    assert_eq!(
        admin_auth_decision("same", Some("same"), Some("same")),
        AdminAuth::NotConfigured
    );
}

#[test]
fn bearer_auth_fails_closed_on_empty_or_wrong_token() {
    use super::auth::bearer_authorized;
    assert!(!bearer_authorized("", Some("secret")));
    assert!(!bearer_authorized("", Some("")));
    assert!(!bearer_authorized("secret", None));
    assert!(!bearer_authorized("wrong", Some("secret")));
    assert!(bearer_authorized("secret", Some("secret")));
}

#[test]
fn health_returns_minimal_body_only() {
    let body = health_body();
    assert_eq!(body, serde_json::json!({ "status": "ok" }));
    assert_eq!(body.as_object().map(serde_json::Map::len), Some(1));
}

#[test]
fn test_authenticated_responses_send_cache_control_no_store() {
    for (method, path) in [
        ("GET", "/chains"),
        ("POST", "/predict"),
        ("POST", "/v1/invoices"),
        ("PUT", "/admin/policies"),
    ] {
        assert_eq!(
            worker_cache_control_header(method, path),
            Some("no-store"),
            "authenticated route {method} {path} must send no-store"
        );
    }
    assert_eq!(worker_cache_control_header("GET", "/health"), None);
}

#[test]
fn test_admin_ui_assets_xss_free_and_no_storage() {
    use super::admin::{ADMIN_CSS, ADMIN_HTML, ADMIN_JS};
    for (name, content) in [("admin.html", ADMIN_HTML), ("admin.js", ADMIN_JS)] {
        for forbidden in [
            "innerHTML",
            "outerHTML",
            "document.write",
            "localStorage",
            "sessionStorage",
            "PolicySigner",
            "EIP-712",
        ] {
            assert!(
                !content.contains(forbidden),
                "{name} contains forbidden token: {forbidden}"
            );
        }
        let price_key = ["price", "usd"].join("_");
        assert!(
            !content.contains(&price_key),
            "{name} contains forbidden token: {price_key}"
        );
    }
    assert!(ADMIN_HTML.contains("admin-panel"));
    assert!(ADMIN_CSS.contains("--bg:"));
    assert!(ADMIN_JS.contains("/admin/operators"));
    assert!(ADMIN_JS.contains("/admin/policies"));
    assert!(ADMIN_JS.contains("/admin/audit-log"));
    assert!(ADMIN_JS.contains("/admin/deployments"));
}

#[test]
fn test_admin_operators_audit_deployments_validation() {
    use super::admin::{
        parse_audit_limit, validate_create_operator, validate_deployment, FactoryDeploymentRecord,
    };
    // Operators: trimmed name, non-zero EIP-55 collector.
    let validated = validate_create_operator(
        "  Acme Gateway  ",
        "0x00000000000000000000000000000000000009e2",
    );
    assert!(validated.is_ok(), "valid operator rejected: {validated:?}");
    let (name, collector) = validated.unwrap_or_default();
    assert_eq!(name, "Acme Gateway");
    assert_eq!(collector, "0x00000000000000000000000000000000000009E2");
    assert_eq!(
        validate_create_operator("   ", "0x00000000000000000000000000000000000009E2")
            .map_err(|(f, _)| f),
        Err("name")
    );
    assert_eq!(
        validate_create_operator("Acme", "0x0000000000000000000000000000000000000000")
            .map_err(|(f, _)| f),
        Err("operatorCollector")
    );
    assert_eq!(
        validate_create_operator("Acme", "not-an-address").map_err(|(f, _)| f),
        Err("operatorCollector")
    );
    // Audit limit: default 100, clamped 1..=500, non-numeric rejected.
    assert_eq!(parse_audit_limit(None), Ok(100));
    assert_eq!(parse_audit_limit(Some("50")), Ok(50));
    assert_eq!(parse_audit_limit(Some("0")), Ok(1));
    assert_eq!(parse_audit_limit(Some("9999")), Ok(500));
    assert_eq!(
        parse_audit_limit(Some("abc")).map_err(|(f, _)| f),
        Err("limit")
    );
    // Deployments: supported chain, non-zero factory, bytes32 hash.
    let valid = serde_json::json!({
        "chainId": 84532,
        "factoryAddress": "0x1b09b1021b09c129f07267a1b3dc30c00702d7c0",
        "initCodeHash": format!("0x{}", "ab".repeat(32)),
        "feePolicySigner": "0x00000000000000000000000000000000000009e2",
        "platformCollector": "0x0000000000000000000000000000000000000a01"
    });
    let mut rec: FactoryDeploymentRecord =
        serde_json::from_value(valid.clone()).unwrap_or_else(|_| FactoryDeploymentRecord {
            chain_id: 0,
            factory_address: String::new(),
            init_code_hash: String::new(),
            fee_policy_signer: String::new(),
            platform_collector: String::new(),
            deployed_at: None,
        });
    assert_eq!(validate_deployment(&mut rec), Ok(()));
    assert_eq!(
        rec.factory_address,
        "0x1b09B1021B09C129F07267a1B3dc30c00702d7C0"
    );
    for (patch, field) in [
        (serde_json::json!({"chainId": 1}), "chainId"),
        (
            serde_json::json!({"factoryAddress": "0x0000000000000000000000000000000000000000"}),
            "factoryAddress",
        ),
        (
            serde_json::json!({"initCodeHash": "0x1234"}),
            "initCodeHash",
        ),
        (
            serde_json::json!({"feePolicySigner": "nope"}),
            "feePolicySigner",
        ),
        (
            serde_json::json!({"platformCollector": "nope"}),
            "platformCollector",
        ),
    ] {
        let mut value = valid.clone();
        if let (Some(obj), Some(patch_obj)) = (value.as_object_mut(), patch.as_object()) {
            obj.extend(patch_obj.clone());
        }
        let parsed: std::result::Result<FactoryDeploymentRecord, _> = serde_json::from_value(value);
        assert!(parsed.is_ok(), "patched deployment must parse: {parsed:?}");
        let mut bad = parsed.unwrap_or_else(|_| rec.clone());
        assert_eq!(
            validate_deployment(&mut bad).map_err(|(f, _)| f),
            Err(field),
            "patch must fail on {field} before any write"
        );
    }
}
