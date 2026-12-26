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
fn test_c23_worker_admin_routes_moved_from_axum() {
    // Static UI assets moved into the Worker, zero token storage.
    assert!(super::admin::ADMIN_HTML.contains("admin"));
    assert!(!super::admin::ADMIN_JS.contains("localStorage"));
    assert!(!super::admin::ADMIN_JS.contains("sessionStorage"));
    for route in [
        "/admin/operators",
        "/admin/deployments",
        "/admin/audit-log",
        "/admin/policies",
    ] {
        assert!(
            super::admin::ADMIN_JS.contains(route),
            "admin UI must call Worker route {route}"
        );
    }
    // Audit limit clamping.
    assert_eq!(super::admin::clamp_audit_limit(None), 100);
    assert_eq!(super::admin::clamp_audit_limit(Some(0)), 1);
    assert_eq!(super::admin::clamp_audit_limit(Some(99999)), 500);
}

#[test]
fn test_c23_admin_write_validation_rejects_bad_inputs() {
    let good = "0x1111111111111111111111111111111111111111";
    assert!(super::admin::validate_create_operator(" Op ", good).is_ok());
    assert_eq!(
        super::admin::validate_create_operator("  ", good)
            .unwrap_err()
            .0,
        "name"
    );
    assert_eq!(
        super::admin::validate_create_operator("Op", "0x0000000000000000000000000000000000000000")
            .unwrap_err()
            .0,
        "operatorCollector"
    );
    assert_eq!(
        super::admin::validate_create_operator("Op", "not-an-address")
            .unwrap_err()
            .0,
        "operatorCollector"
    );
    let rec = |chain_id: i64, factory: &str| super::admin::FactoryDeploymentRecord {
        chain_id,
        factory_address: factory.to_string(),
        init_code_hash: format!("0x{}", "ab".repeat(32)),
        fee_policy_signer: good.to_string(),
        platform_collector: good.to_string(),
        deployed_at: None,
    };
    assert!(super::admin::validate_deployment(rec(84532, good)).is_ok());
    assert_eq!(
        super::admin::validate_deployment(rec(1, good))
            .unwrap_err()
            .0,
        "chainId"
    );
    assert_eq!(
        super::admin::validate_deployment(rec(84532, "0x0000000000000000000000000000000000000000"))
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
    let lib = include_str!("lib.rs");
    assert!(!lib.contains("sweeproute_api_http"));
    assert!(!lib.contains("sweeproute_db_postgres"));
    let admin = include_str!("admin.rs");
    assert!(admin.contains("/admin/operators"));
    assert!(admin.contains("/admin/deployments"));
    assert!(admin.contains("/admin/audit-log"));
    assert!(lib.contains("handle_admin_route"));
}

// ---- C23 ported proof tests: same rules, Worker adapter only ----
// The Axum handler tests were deleted with the duplicate path; every
// rule they proved that still binds the Worker is re-proven here
// against the Worker's pure decision/validation/builder functions.

fn c23_caller(order: &str) -> sweeproute_fee_terms::CallerTerms {
    sweeproute_fee_terms::CallerTerms {
        recipient: "0x000000000000000000000000000000000000A001".to_string(),
        operator_collector: Some("0x00000000000000000000000000000000000009E2".to_string()),
        order_id: order.to_string(),
        flat_fee_usd_micros: Some(1),
        platform_fee_bps: Some(1),
        operator_fee_bps: Some(1),
        min_gross_amount: Some("10000000".to_string()),
    }
}

fn c23_factory_token() -> ([u8; 20], [u8; 20]) {
    (
        sweeproute_core::evm::parse_address("0x1b09B1021B09C129F07267a1B3dc30c00702d7C0").unwrap(),
        sweeproute_core::evm::parse_address("0x036CbD53842c5426634e7929541eC2318f3dCF7e").unwrap(),
    )
}
