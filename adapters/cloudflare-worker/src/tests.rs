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
