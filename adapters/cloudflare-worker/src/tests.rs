use super::worker_cache_control_header;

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
fn health_returns_minimal_body_only() {
    let body = super::health_body();
    let obj = body.as_object().expect("health body must be a JSON object");
    assert_eq!(obj.len(), 1);
    assert_eq!(obj.get("status").and_then(|v| v.as_str()), Some("ok"));
}
