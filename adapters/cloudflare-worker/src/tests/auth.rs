#[test]
fn test_admin_auth_separation_never_api_token() {
    use crate::auth::{AdminAuth, admin_auth_decision};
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
    use crate::auth::bearer_authorized;
    assert!(!bearer_authorized("", Some("secret")));
    assert!(!bearer_authorized("", Some("")));
    assert!(!bearer_authorized("secret", None));
    assert!(!bearer_authorized("wrong", Some("secret")));
    assert!(bearer_authorized("secret", Some("secret")));
}

#[test]
fn test_p13_existing_auth_pinned_and_casbin_enforced() {
    use crate::auth::authorize_admin_request;
    use crate::policy::{AdminIdentity, Identity, Scope, admin_allowed, operator_allowed};

    // Pin existing behaviour on all 7 deployed admin routes:
    // authorised caller passes, wrong/API token is 401, unset/equal token is 503.
    for (method, path) in [
        ("GET", "/admin/operators"),
        ("POST", "/admin/operators"),
        ("GET", "/admin/policies"),
        ("PUT", "/admin/policies"),
        ("GET", "/admin/audit-log"),
        ("GET", "/admin/search"),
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

    let missing_search_token = futures_lite::future::block_on(authorize_admin_request(
        "",
        Some("admin-secret"),
        Some("api-secret"),
        "GET",
        "/admin/search",
    ))
    .unwrap_err();
    assert_eq!(missing_search_token.status(), 401);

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
