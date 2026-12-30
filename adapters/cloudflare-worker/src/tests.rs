use super::health_body;
use sweeproute_core::cache_control::no_store_header_for as worker_cache_control_header;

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
    use super::auth::{AdminAuth, admin_auth_decision};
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
    assert!(lib.contains("admin::register"));
}

#[test]
fn test_c23_deployment_validation_rejects_zero_fields() {
    use super::admin::{FactoryDeploymentRecord, validate_deployment};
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
    // to the API-token fee-preview route, correct secret name.
    assert!(!super::admin::ADMIN_JS.contains("custody"));
    assert!(!super::admin::ADMIN_JS.contains("fee-preview"));
    assert!(!super::admin::ADMIN_HTML.contains("ADMIN_API_TOKEN"));
    assert!(super::admin::ADMIN_HTML.contains("ADMIN_AUTH_TOKEN"));
    // Duplicate operator is 409 (ApiError::Conflict), storage
    // failure is 500 (pre-check).
    let admin = include_str!("admin.rs");
    assert!(admin.contains("ApiError::Conflict"));
    assert!(admin.contains("\"operator already exists\""));
    assert!(!admin.contains("or storage failure"));
}

#[test]
fn owasp_low_security_headers_include_hsts() {
    // OWASP LOW-5 (2026-12-29): the shared set the main worker
    // now applies to every JSON response carries HSTS. The
    // detached shadow copy of the set carries the same pair
    // (stated in shadow/src/security_headers.rs; the crates are
    // deliberately not linked, so equality is by the constants'
    // shared wording, checked in review).
    let live = sweeproute_core::security_headers::SECURITY_HEADERS;
    assert!(
        live.contains(&(
            "strict-transport-security",
            "max-age=31536000; includeSubDomains"
        )),
        "HSTS must be in the shared security header set"
    );
}

#[test]
fn test_p13_no_direct_env_var_or_secret_outside_config() {
    let prod_files: &[(&str, &str)] = &[
        ("admin.rs", include_str!("admin.rs")),
        ("auth.rs", include_str!("auth.rs")),
        ("d1_store.rs", include_str!("d1_store.rs")),
        ("lib.rs", include_str!("lib.rs")),
        ("modules.rs", include_str!("modules.rs")),
        ("rpc.rs", include_str!("rpc.rs")),
        ("sweep_phase.rs", include_str!("sweep_phase.rs")),
        ("validation.rs", include_str!("validation.rs")),
        ("watcher.rs", include_str!("watcher.rs")),
        ("watcher_plan.rs", include_str!("watcher_plan.rs")),
        ("webhook_outbox.rs", include_str!("webhook_outbox.rs")),
    ];
    for (name, src) in prod_files {
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(
            !prod.contains(".var(") && !prod.contains(".secret("),
            "P13: {name} must read Worker Env vars/secrets through crate::config only"
        );
    }
}

#[test]
fn test_p13_existing_auth_pinned_and_casbin_enforced() {
    use super::auth::authorize_admin_request;
    use super::policy::{AdminIdentity, Identity, Scope, admin_allowed, operator_allowed};

    // Pin existing behaviour on all 7 deployed admin routes:
    // authorised caller passes, wrong/API token is 401, unset/equal token is 503.
    for (method, path) in [
        ("GET", "/admin/operators"),
        ("POST", "/admin/operators"),
        ("GET", "/admin/policies"),
        ("PUT", "/admin/policies"),
        ("GET", "/admin/audit-log"),
        ("GET", "/admin/deployments"),
        ("PUT", "/admin/deployments"),
    ] {
        let ok = futures_lite::future::block_on(authorize_admin_request(
            "admin-secret",
            Some("admin-secret"),
            Some("api-secret"),
            method,
            path,
        ));
        assert!(ok.is_ok(), "valid admin token must pass {method} {path}");

        let wrong = futures_lite::future::block_on(authorize_admin_request(
            "api-secret",
            Some("admin-secret"),
            Some("api-secret"),
            method,
            path,
        ))
        .unwrap_err();
        assert_eq!(
            wrong.status(),
            401,
            "API token must be 401 on {method} {path}"
        );

        let unset = futures_lite::future::block_on(authorize_admin_request(
            "admin-secret",
            None,
            Some("api-secret"),
            method,
            path,
        ))
        .unwrap_err();
        assert_eq!(
            unset.status(),
            503,
            "unset admin token must be 503 on {method} {path}"
        );

        let merged = futures_lite::future::block_on(authorize_admin_request(
            "same",
            Some("same"),
            Some("same"),
            method,
            path,
        ))
        .unwrap_err();
        assert_eq!(
            merged.status(),
            503,
            "equal admin/api tokens must be 503 on {method} {path}"
        );
    }

    // Authenticated caller outside policy (legacy admin on approval/region-switch/unknown route)
    // is refused by the Casbin enforcer with 403 Forbidden.
    for (method, path) in [
        ("POST", "/admin/approvals"),
        ("GET", "/admin/region-switches"),
        ("GET", "/admin/nope"),
    ] {
        let denied = futures_lite::future::block_on(authorize_admin_request(
            "admin-secret",
            Some("admin-secret"),
            Some("api-secret"),
            method,
            path,
        ))
        .unwrap_err();
        assert_eq!(
            denied.status(),
            403,
            "authenticated legacy admin outside policy must be 403 on {method} {path}"
        );
    }

    // Direct Casbin policy matrix parity with shadow/worker/src/policy.rs.
    let named = AdminIdentity {
        id: "alice".into(),
        named: true,
    };
    let legacy = AdminIdentity {
        id: "legacy-admin".into(),
        named: false,
    };
    assert!(futures_lite::future::block_on(admin_allowed(
        &named,
        "POST",
        "/admin/approvals/approve"
    )));
    assert!(!futures_lite::future::block_on(admin_allowed(
        &legacy,
        "POST",
        "/admin/approvals/approve"
    )));

    let op = Identity {
        operator_id: "op-a".into(),
        scopes: vec![Scope::ConfigRead],
    };
    assert!(futures_lite::future::block_on(operator_allowed(
        &op,
        "GET",
        "/operator/config"
    )));
    assert!(!futures_lite::future::block_on(operator_allowed(
        &op,
        "POST",
        "/operator/heartbeat"
    )));
}
