use crate::health_body;
use sweeproute_core::cache_control::no_store_header_for as worker_cache_control_header;

#[test]
fn test_worker_cache_control_policy_for_auth_and_public_routes() {
    assert_eq!(worker_cache_control_header("GET", "/health"), None);
    assert_eq!(worker_cache_control_header("GET", "/"), None);
    assert_eq!(worker_cache_control_header("GET", "/admin"), None);
    assert_eq!(worker_cache_control_header("GET", "/admin/"), None);
    assert_eq!(
        worker_cache_control_header("GET", "/assets/index-DaMG4_ea.js"),
        None
    );
    assert_eq!(
        worker_cache_control_header("GET", "/assets/index-BpufTmMj.css"),
        None
    );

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
        ("d1_store.rs", include_str!("../d1_store.rs")),
        ("lib.rs", include_str!("../lib.rs")),
        ("modules.rs", include_str!("../modules.rs")),
        ("rpc.rs", include_str!("../rpc.rs")),
        ("sweep_phase.rs", include_str!("../sweep_phase.rs")),
        ("validation.rs", include_str!("../validation.rs")),
        ("watcher.rs", include_str!("../watcher.rs")),
        ("watcher_plan.rs", include_str!("../watcher_plan.rs")),
        ("webhook_outbox.rs", include_str!("../webhook_outbox.rs")),
    ];
    for (name, src) in prod_files {
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(
            !prod.contains(".var(") && !prod.contains(".secret("),
            "P13: {name} must read Worker Env vars/secrets through crate::config only"
        );
    }
}
