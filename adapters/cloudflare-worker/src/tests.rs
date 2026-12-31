use super::health_body;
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
    // Cloud edition UI bundle is embedded in the Worker, zero token storage.
    let (_, html_bytes) = super::admin::resolve_ui_asset("/admin").expect("/admin asset");
    let html = std::str::from_utf8(&html_bytes).expect("utf-8 html");
    assert!(html.contains("<div id=\"root\"></div>"));
    assert!(!html.contains("localStorage"));
    assert!(!html.contains("sessionStorage"));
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
    // to the API-token fee-preview route, no secret names in shell HTML.
    let (_, html_bytes) = super::admin::resolve_ui_asset("/admin").expect("/admin asset");
    let html = std::str::from_utf8(&html_bytes).expect("utf-8 html");
    assert!(!html.contains("ADMIN_API_TOKEN"));
    assert!(!html.contains("ADMIN_AUTH_TOKEN"));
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

#[test]
fn test_mcp_c1_module_gate_defaults_off_and_unmounts_mcp() {
    use super::modules::{OPERATOR_MODULES, enabled_with_default, method_str, route_module};
    use worker::Method;

    let mcp_mod = OPERATOR_MODULES
        .iter()
        .find(|m| m.name == "mcp")
        .expect("mcp module must be registered in OPERATOR_MODULES");
    assert_eq!(mcp_mod.feature, "mod-mcp");
    assert_eq!(mcp_mod.runtime_var, "MODULE_MCP_ENABLED");
    assert_eq!(
        mcp_mod.routes,
        &[("POST", "/mcp"), ("GET", "/mcp"), ("DELETE", "/mcp")]
    );
    assert_eq!(mcp_mod.tables, [] as [&str; 0]);
    assert_eq!(method_str(&Method::Delete), "DELETE");
    assert_eq!(route_module("POST", "/mcp").map(|m| m.name), Some("mcp"));

    // Gate-off by default when MODULE_MCP_ENABLED is unset.
    assert!(!enabled_with_default(true, false, None));
    assert!(!enabled_with_default(true, false, Some("false")));
    assert!(!enabled_with_default(true, false, Some("0")));
    assert!(!enabled_with_default(true, false, Some("invalid")));
    // Explicit truthy turns it on only when compiled in.
    assert!(enabled_with_default(true, false, Some("true")));
    assert!(enabled_with_default(true, false, Some("1")));
    assert!(!enabled_with_default(false, false, Some("true")));
}

#[test]
fn test_mcp_c1_auth_wall_refuses_unauth_wrong_token_and_misconfigured_503() {
    use super::mcp::{McpCaller, authorize_mcp_request};

    // Unset admin token -> 503.
    let unset = futures_lite::future::block_on(authorize_mcp_request(
        "api-secret",
        None,
        Some("api-secret"),
    ))
    .unwrap_err();
    assert_eq!(unset.status(), 503);

    // Non-distinct admin/api tokens -> 503.
    let merged =
        futures_lite::future::block_on(authorize_mcp_request("same", Some("same"), Some("same")))
            .unwrap_err();
    assert_eq!(merged.status(), 503);

    // Unauthenticated (empty bearer) -> 401.
    let empty = futures_lite::future::block_on(authorize_mcp_request(
        "",
        Some("admin-secret"),
        Some("api-secret"),
    ))
    .unwrap_err();
    assert_eq!(empty.status(), 401);

    // Wrong token -> 401.
    let wrong = futures_lite::future::block_on(authorize_mcp_request(
        "wrong-token",
        Some("admin-secret"),
        Some("api-secret"),
    ))
    .unwrap_err();
    assert_eq!(wrong.status(), 401);

    // Valid admin bearer -> Admin caller (Casbin-checked).
    let admin = futures_lite::future::block_on(authorize_mcp_request(
        "admin-secret",
        Some("admin-secret"),
        Some("api-secret"),
    ))
    .unwrap();
    assert_eq!(admin, McpCaller::Admin);

    // Valid API bearer -> Api caller.
    let api = futures_lite::future::block_on(authorize_mcp_request(
        "api-secret",
        Some("admin-secret"),
        Some("api-secret"),
    ))
    .unwrap();
    assert_eq!(api, McpCaller::Api);
}

#[test]
fn test_mcp_c1_handshake_tools_list_empty_and_unknown_tool() {
    use super::mcp::{McpCaller, McpOutcome, handle_mcp_json};

    // 1. Handshake (initialize)
    let init_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "test-client", "version": "0.1.0" }
        }
    });
    let McpOutcome::Json(resp) = handle_mcp_json(McpCaller::Admin, init_req.to_string().as_bytes())
    else {
        panic!("expected JSON response for initialize");
    };
    assert_eq!(resp["jsonrpc"], "2.0");
    assert_eq!(resp["id"], 1);
    assert_eq!(resp["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(resp["result"]["serverInfo"]["name"], "sweeproute-cloud-mcp");

    // 2. Notification (notifications/initialized) -> 202 Accepted
    let notif = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    assert!(matches!(
        handle_mcp_json(McpCaller::Admin, notif.to_string().as_bytes()),
        McpOutcome::Accepted
    ));

    // 3. tools/list -> API caller sees list_supported_chains only
    let list_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list"
    });
    let McpOutcome::Json(list_resp) =
        handle_mcp_json(McpCaller::Api, list_req.to_string().as_bytes())
    else {
        panic!("expected JSON response for tools/list");
    };
    assert_eq!(list_resp["id"], 2);
    let api_tools = list_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(api_tools.len(), 1);
    assert_eq!(api_tools[0]["name"], "list_supported_chains");

    // 4. tools/call on unknown tool -> not_found in tool error shape
    let call_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "nonexistent_tool", "arguments": {} }
    });
    let McpOutcome::Json(call_resp) =
        handle_mcp_json(McpCaller::Admin, call_req.to_string().as_bytes())
    else {
        panic!("expected JSON response for tools/call");
    };
    assert_eq!(call_resp["result"]["isError"], true);
    let err_text = call_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("tool error content must be text");
    let err_json: serde_json::Value = serde_json::from_str(err_text).unwrap();
    assert_eq!(err_json["code"], "not_found");

    // 5. Unknown method -> JSON-RPC -32601
    let unknown_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "resources/list"
    });
    let McpOutcome::Json(unknown_resp) =
        handle_mcp_json(McpCaller::Admin, unknown_req.to_string().as_bytes())
    else {
        panic!("expected JSON error for unknown method");
    };
    assert_eq!(unknown_resp["error"]["code"], -32601);

    // 6. Malformed JSON -> JSON-RPC -32700
    let McpOutcome::JsonError { status, body } = handle_mcp_json(McpCaller::Admin, b"{not json")
    else {
        panic!("expected JsonError for malformed JSON");
    };
    assert_eq!(status, 400);
    assert_eq!(body["error"]["code"], -32700);

    // 7. ping -> empty object result
    let ping_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "ping"
    });
    let McpOutcome::Json(ping_resp) =
        handle_mcp_json(McpCaller::Admin, ping_req.to_string().as_bytes())
    else {
        panic!("expected JSON response for ping");
    };
    assert_eq!(ping_resp["id"], 5);
    assert_eq!(ping_resp["result"], serde_json::json!({}));

    // 8. tools/call without params.name -> invalid_input in tool error shape
    let missing_name_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {}
    });
    let McpOutcome::Json(missing_name_resp) =
        handle_mcp_json(McpCaller::Admin, missing_name_req.to_string().as_bytes())
    else {
        panic!("expected JSON response for tools/call without name");
    };
    assert_eq!(missing_name_resp["result"]["isError"], true);
    let missing_err: serde_json::Value = serde_json::from_str(
        missing_name_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(missing_err["code"], "invalid_input");

    // 9. Wrong jsonrpc version -> HTTP 400, JSON-RPC -32600
    let bad_ver = serde_json::json!({
        "jsonrpc": "1.0",
        "id": 7,
        "method": "ping"
    });
    let McpOutcome::JsonError { status, body } =
        handle_mcp_json(McpCaller::Admin, bad_ver.to_string().as_bytes())
    else {
        panic!("expected JsonError for jsonrpc != 2.0");
    };
    assert_eq!(status, 400);
    assert_eq!(body["error"]["code"], -32600);
}

#[test]
fn test_mcp_c1_catalogue_validation_and_error_vocabulary_fail_closed() {
    use super::mcp::{McpErrorCode, TOOL_CATALOGUE, ToolScope, ToolSpec, validate_catalogue};

    assert!(validate_catalogue(TOOL_CATALOGUE).is_ok());

    let bad_name = [ToolSpec {
        name: "ListOperators",
        description: "list operators",
        scope: ToolScope::Admin {
            method: "GET",
            path: "/admin/operators",
        },
        read_only: true,
        input_schema: || serde_json::json!({ "type": "object", "properties": {} }),
    }];
    assert!(validate_catalogue(&bad_name).is_err());

    let bad_verb = [ToolSpec {
        name: "operators_list",
        description: "list operators",
        scope: ToolScope::Admin {
            method: "GET",
            path: "/admin/operators",
        },
        read_only: true,
        input_schema: || serde_json::json!({ "type": "object", "properties": {} }),
    }];
    assert!(validate_catalogue(&bad_verb).is_err());

    let duplicate = [
        ToolSpec {
            name: "list_operators",
            description: "a",
            scope: ToolScope::Admin {
                method: "GET",
                path: "/admin/operators",
            },
            read_only: true,
            input_schema: || serde_json::json!({ "type": "object", "properties": {} }),
        },
        ToolSpec {
            name: "list_operators",
            description: "b",
            scope: ToolScope::Admin {
                method: "GET",
                path: "/admin/operators",
            },
            read_only: true,
            input_schema: || serde_json::json!({ "type": "object", "properties": {} }),
        },
    ];
    assert!(validate_catalogue(&duplicate).is_err());

    let codes: Vec<&str> = McpErrorCode::ALL.iter().map(|c| c.as_str()).collect();
    assert_eq!(
        codes,
        [
            "unauthenticated",
            "forbidden",
            "not_found",
            "invalid_input",
            "feature_off",
            "region_off",
            "fee_owed",
            "cap_reached",
            "conflict",
            "upstream_failed",
            "internal",
        ]
    );
}

#[test]
fn test_mcp_c2_module_gates_and_routes_registered() {
    use super::modules::{OPERATOR_MODULES, enabled_with_default, route_module};

    let keys_mod = OPERATOR_MODULES
        .iter()
        .find(|m| m.name == "keys")
        .expect("keys module must be registered in OPERATOR_MODULES");
    assert_eq!(keys_mod.feature, "mod-keys");
    assert_eq!(keys_mod.runtime_var, "MODULE_KEYS_ENABLED");
    assert!(keys_mod.default_enabled);

    let sc_mod = OPERATOR_MODULES
        .iter()
        .find(|m| m.name == "signed-config")
        .expect("signed-config module must be registered in OPERATOR_MODULES");
    assert_eq!(sc_mod.feature, "mod-signed-config");
    assert_eq!(sc_mod.runtime_var, "MODULE_SIGNED_CONFIG_ENABLED");
    assert!(sc_mod.default_enabled);

    for (method, path, expected_mod) in [
        ("GET", "/admin/operators/keys", "keys"),
        ("POST", "/admin/operators/keys", "keys"),
        ("DELETE", "/admin/operators/keys", "keys"),
        ("GET", "/operator/config", "signed-config"),
        ("POST", "/admin/signed-config", "signed-config"),
        ("POST", "/admin/licence/revoke", "signed-config"),
        ("GET", "/admin/region-switches", "signed-config"),
        ("PUT", "/admin/region-switches", "signed-config"),
        ("DELETE", "/admin/region-switches", "signed-config"),
    ] {
        assert_eq!(
            route_module(method, path).map(|m| m.name),
            Some(expected_mod),
            "route {method} {path} must belong to {expected_mod}"
        );
    }

    assert!(enabled_with_default(true, true, None));
    assert!(!enabled_with_default(true, true, Some("false")));
    assert!(!enabled_with_default(false, true, Some("true")));
}

#[test]
fn test_mcp_c2_auth_and_casbin_for_ported_routes() {
    use super::auth::{
        OperatorKeyRecord, authorize_admin_request_with_identities, authorize_operator_request,
    };
    use super::policy::Scope;

    let identities_json = r#"{"named-token":"alice"}"#;

    // 1. Admin routes (legacy + named)
    for (method, path) in [
        ("GET", "/admin/operators/keys"),
        ("POST", "/admin/operators/keys"),
        ("DELETE", "/admin/operators/keys"),
        ("POST", "/admin/signed-config"),
        ("POST", "/admin/licence/revoke"),
    ] {
        assert!(
            futures_lite::future::block_on(authorize_admin_request_with_identities(
                "admin-secret",
                None,
                Some("admin-secret"),
                Some("api-secret"),
                method,
                path,
            ))
            .is_ok(),
            "legacy admin must pass {method} {path}"
        );
        let unauth = futures_lite::future::block_on(authorize_admin_request_with_identities(
            "wrong",
            None,
            Some("admin-secret"),
            Some("api-secret"),
            method,
            path,
        ))
        .unwrap_err();
        assert_eq!(unauth.status(), 401);
    }

    // 2. Region-switch routes: named admin allowed, legacy admin refused (403), wrong token 401, unconfigured 503.
    for (method, path) in [
        ("GET", "/admin/region-switches"),
        ("PUT", "/admin/region-switches"),
        ("DELETE", "/admin/region-switches"),
    ] {
        assert!(
            futures_lite::future::block_on(authorize_admin_request_with_identities(
                "named-token",
                Some(identities_json),
                Some("admin-secret"),
                Some("api-secret"),
                method,
                path,
            ))
            .is_ok(),
            "named admin must pass {method} {path}"
        );
        let legacy_denied =
            futures_lite::future::block_on(authorize_admin_request_with_identities(
                "admin-secret",
                None,
                Some("admin-secret"),
                Some("api-secret"),
                method,
                path,
            ))
            .unwrap_err();
        assert_eq!(legacy_denied.status(), 403);

        let wrong = futures_lite::future::block_on(authorize_admin_request_with_identities(
            "wrong",
            Some(identities_json),
            None,
            Some("api-secret"),
            method,
            path,
        ))
        .unwrap_err();
        assert_eq!(wrong.status(), 401);

        let unconfigured = futures_lite::future::block_on(authorize_admin_request_with_identities(
            "named-token",
            Some("{bad-json"),
            None,
            Some("api-secret"),
            method,
            path,
        ))
        .unwrap_err();
        assert_eq!(unconfigured.status(), 503);
    }

    // 3. Operator route GET /operator/config: ConfigRead scope required.
    let secret = [0x42u8; 32];
    let secret_hex = hex::encode(secret);
    let key_hash = super::admin_control::sha256_hex(&secret);
    let active_row = OperatorKeyRecord {
        operator_id: "op-a".to_string(),
        key_hash: key_hash.clone(),
        scopes: serde_json::to_string(&vec![Scope::ConfigRead]).unwrap(),
        revoked: 0,
        status: "active".to_string(),
    };
    let ok = futures_lite::future::block_on(authorize_operator_request(
        &active_row,
        &secret_hex,
        "GET",
        "/operator/config",
    ));
    assert!(ok.is_ok());

    let wrong_secret = futures_lite::future::block_on(authorize_operator_request(
        &active_row,
        &hex::encode([0x11u8; 32]),
        "GET",
        "/operator/config",
    ))
    .unwrap_err();
    assert_eq!(wrong_secret.status(), 401);

    let revoked_row = OperatorKeyRecord {
        revoked: 1,
        ..active_row.clone()
    };
    assert_eq!(
        futures_lite::future::block_on(authorize_operator_request(
            &revoked_row,
            &secret_hex,
            "GET",
            "/operator/config",
        ))
        .unwrap_err()
        .status(),
        401
    );

    let suspended_row = OperatorKeyRecord {
        status: "suspended".to_string(),
        ..active_row.clone()
    };
    assert_eq!(
        futures_lite::future::block_on(authorize_operator_request(
            &suspended_row,
            &secret_hex,
            "GET",
            "/operator/config",
        ))
        .unwrap_err()
        .status(),
        403
    );

    let wrong_scope_row = OperatorKeyRecord {
        scopes: serde_json::to_string(&vec![Scope::HeartbeatWrite]).unwrap(),
        ..active_row
    };
    assert_eq!(
        futures_lite::future::block_on(authorize_operator_request(
            &wrong_scope_row,
            &secret_hex,
            "GET",
            "/operator/config",
        ))
        .unwrap_err()
        .status(),
        403
    );
}

#[test]
fn test_mcp_c2_licence_revoke_and_region_switch_validation() {
    use super::admin_control::{
        RevokeLicenceReq, region_switches_match, validate_region_name, validate_revoke_licence,
    };

    assert!(validate_region_name("upi").is_ok());
    assert!(validate_region_name("atlantis").is_err());

    let immediate = RevokeLicenceReq {
        operator_id: "op-a".into(),
        revoked_at: 1_700_000_000,
        revocation_mode: "immediate".into(),
        revocation_grace_days: 0,
        confirm: Some(true),
    };
    assert_eq!(validate_revoke_licence(&immediate).unwrap(), 1_700_000_000);

    let unconfirmed = RevokeLicenceReq {
        confirm: Some(false),
        ..immediate.clone()
    };
    assert_eq!(
        validate_revoke_licence(&unconfirmed).unwrap_err().status(),
        400
    );

    let grace = RevokeLicenceReq {
        operator_id: "op-a".into(),
        revoked_at: 1_700_000_000,
        revocation_mode: "grace".into(),
        revocation_grace_days: 7,
        confirm: None,
    };
    assert_eq!(
        validate_revoke_licence(&grace).unwrap(),
        1_700_000_000 + 7 * 86_400
    );

    let config: sweeproute_core::shared::signedconfig::wire::WireConfig =
        serde_json::from_value(serde_json::json!({
            "keyId": "platform-1",
            "operatorId": "op-a",
            "epoch": 1,
            "issuedAt": 500,
            "expiresAt": 1000,
            "graceSecs": 2592000,
            "revokedAt": 0,
            "revocationMode": "immediate",
            "revocationGraceDays": 0,
            "revocationReasonCode": 0,
            "revocationEffectiveAt": 0,
            "revocationRequestedBy": "",
            "revocationSecondApprover": "",
            "feePolicy": {
                "defaultTerms": { "flatMicros": 1000000, "platformBps": 100 },
                "tiers": [],
                "operatorOverride": null,
                "merchantOverrides": [],
                "operatorMarkupBps": 0,
                "operatorBpsCap": 1500
            },
            "flags": 127,
            "regionSwitches": [
                { "region": "upi", "enabled": true }
            ],
            "signatureHex": ""
        }))
        .unwrap();

    assert_eq!(
        region_switches_match(&[("upi".into(), true)], &config).unwrap(),
        true
    );
    assert_eq!(
        region_switches_match(&[("upi".into(), false)], &config).unwrap(),
        false
    );
}

#[test]
fn test_mcp_c2_key_validation_and_signed_config_verification() {
    use super::admin_control::{
        IssueKeyReq, RevokeKeyReq, platform_public_key, validate_issue_key, validate_revoke_key,
        verify_signed_config,
    };
    use super::policy::Scope;

    // Key validation
    assert!(
        validate_issue_key(&IssueKeyReq {
            key_id: "".into(),
            operator_id: "op-a".into(),
            scopes: vec![Scope::ConfigRead],
        })
        .is_err()
    );
    assert!(
        validate_issue_key(&IssueKeyReq {
            key_id: "k1".into(),
            operator_id: "op-a".into(),
            scopes: vec![],
        })
        .is_err()
    );
    assert!(
        validate_issue_key(&IssueKeyReq {
            key_id: "k1".into(),
            operator_id: "op-a".into(),
            scopes: vec![Scope::ConfigRead],
        })
        .is_ok()
    );
    assert!(
        validate_revoke_key(&RevokeKeyReq {
            key_id: "  ".into()
        })
        .is_err()
    );
    assert!(
        validate_revoke_key(&RevokeKeyReq {
            key_id: "k1".into()
        })
        .is_ok()
    );

    // Platform public key config parsing fails closed
    assert_eq!(platform_public_key(None).unwrap_err().status(), 503);
    assert_eq!(
        platform_public_key(Some("not-hex")).unwrap_err().status(),
        503
    );
    assert_eq!(platform_public_key(Some("abcd")).unwrap_err().status(), 503);

    // Validly signed WireConfig (disposable test key, signed over canonical_bytes)
    let pub_hex = "be4c373e668472aadcccfc4b90c54ea40db8ba3003f6b28fb8dc1dd0ca448078";
    let pub_key = platform_public_key(Some(pub_hex)).unwrap();
    let mut config: sweeproute_core::shared::signedconfig::wire::WireConfig =
        serde_json::from_value(serde_json::json!({
            "keyId": "platform-1",
            "operatorId": "op-a",
            "epoch": 2,
            "issuedAt": 500,
            "expiresAt": 1000,
            "graceSecs": 2592000,
            "revokedAt": 0,
            "revocationMode": "immediate",
            "revocationGraceDays": 0,
            "revocationReasonCode": 0,
            "revocationEffectiveAt": 0,
            "revocationRequestedBy": "",
            "revocationSecondApprover": "",
            "feePolicy": {
                "defaultTerms": { "flatMicros": 1000000, "platformBps": 100 },
                "tiers": [],
                "operatorOverride": null,
                "merchantOverrides": [],
                "operatorMarkupBps": 0,
                "operatorBpsCap": 1500
            },
            "flags": 127,
            "regionSwitches": [
                { "region": "upi", "enabled": true }
            ],
            "signatureHex": "23ab5de097387e515bdb988ffe4ff99f105ba99d1d3e7d38996833787e813a0ad67c08ff97cfa5b8fe1e3c6cac5ff84163df503a20625814991582a7395dd409"
        }))
        .unwrap();

    // Valid signature accepted
    assert!(verify_signed_config(&config, "platform-1", &pub_key, 1).is_ok());

    // Tampered payload refused (403)
    let mut tampered = config.clone();
    tampered.fee_policy.default_terms.platform_bps = 50;
    assert_eq!(
        verify_signed_config(&tampered, "platform-1", &pub_key, 1)
            .unwrap_err()
            .status(),
        403
    );

    // Wrong keyId refused (403)
    assert_eq!(
        verify_signed_config(&config, "platform-2", &pub_key, 1)
            .unwrap_err()
            .status(),
        403
    );

    // Non-increasing epoch refused (409)
    assert_eq!(
        verify_signed_config(&config, "platform-1", &pub_key, 2)
            .unwrap_err()
            .status(),
        409
    );

    // Bad signature hex refused (403)
    config.signature_hex = "00".repeat(64);
    assert_eq!(
        verify_signed_config(&config, "platform-1", &pub_key, 1)
            .unwrap_err()
            .status(),
        403
    );
}

#[test]
fn u0_cloud_edition_bundle_resolves_shell_and_all_requested_assets() {
    let (html_mime, html_bytes) =
        super::admin::resolve_ui_asset("/admin").expect("GET /admin must resolve to index.html");
    assert!(
        html_mime.starts_with("text/html"),
        "expected HTML mime, got {html_mime}"
    );
    let html = std::str::from_utf8(&html_bytes).expect("index.html must be UTF-8");
    assert!(html.contains("<div id=\"root\"></div>"));
    assert!(!html.contains("ADMIN_AUTH_TOKEN"));
    assert!(!html.contains("localStorage"));

    let (_, slash_bytes) =
        super::admin::resolve_ui_asset("/admin/").expect("GET /admin/ must resolve to index.html");
    assert_eq!(slash_bytes.as_ref(), html_bytes.as_ref());

    // Every asset path referenced by index.html must be served.
    let mut referenced = Vec::new();
    for attr in ["src=\"", "href=\""] {
        let mut rest = html;
        while let Some(idx) = rest.find(attr) {
            let after = &rest[idx + attr.len()..];
            if let Some(end) = after.find('"') {
                referenced.push(&after[..end]);
                rest = &after[end + 1..];
            } else {
                break;
            }
        }
    }
    assert!(
        !referenced.is_empty(),
        "cloud edition index.html must reference built JS/CSS assets"
    );
    for path in referenced {
        let (mime, bytes) = super::admin::resolve_ui_asset(path)
            .unwrap_or_else(|| panic!("asset path {path} requested by index.html must be served"));
        assert!(!bytes.is_empty(), "asset {path} must not be empty");
        if path.ends_with(".js") {
            assert!(
                mime.contains("javascript"),
                "JS asset {path} got unexpected mime {mime}"
            );
        } else if path.ends_with(".css") {
            assert!(
                mime.starts_with("text/css"),
                "CSS asset {path} got unexpected mime {mime}"
            );
        }
    }

    // Missing assets and removed old console paths must not resolve.
    assert!(super::admin::resolve_ui_asset("/assets/does-not-exist.js").is_none());
    assert!(super::admin::resolve_ui_asset("/admin.css").is_none());
    assert!(super::admin::resolve_ui_asset("/admin.js").is_none());
}

#[test]
fn u0_cloud_edition_spa_fallback_preserves_api_auth() {
    use super::admin::is_spa_fallback_path;

    assert!(is_spa_fallback_path("/admin/login", false));
    assert!(is_spa_fallback_path("/admin/overview", false));
    assert!(is_spa_fallback_path("/admin/keys", false));

    // Admin JSON API routes must NOT fall back to SPA on programmatic requests,
    // so unauthenticated API calls still hit check_admin_auth (401).
    for api_path in [
        "/admin/operators",
        "/admin/policies",
        "/admin/audit-log",
        "/admin/deployments",
        "/admin/operators/keys",
        "/admin/region-switches",
        "/admin/signed-config",
        "/admin/licence/revoke",
    ] {
        assert!(
            !is_spa_fallback_path(api_path, false),
            "{api_path} without Accept: text/html must not SPA-fallback"
        );
        assert!(
            is_spa_fallback_path(api_path, true),
            "{api_path} browser navigation (Accept: text/html, no auth) should SPA-fallback"
        );
    }

    // Non-console routes never SPA-fallback.
    assert!(!is_spa_fallback_path("/health", true));
    assert!(!is_spa_fallback_path("/chains", true));
    assert!(!is_spa_fallback_path("/assets/missing.js", true));
}

#[test]
fn test_mcp_c3_catalogue_scopes_and_tools_list() {
    use super::mcp::{McpCaller, McpOutcome, TOOL_CATALOGUE, handle_mcp_json, validate_catalogue};

    assert!(validate_catalogue(TOOL_CATALOGUE).is_ok());

    let list_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list"
    });

    // Admin token sees the 7 admin tools and NOT list_supported_chains.
    let McpOutcome::Json(admin_resp) =
        handle_mcp_json(McpCaller::Admin, list_req.to_string().as_bytes())
    else {
        panic!("expected JSON response for admin tools/list");
    };
    let admin_names: Vec<&str> = admin_resp["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(
        admin_names,
        [
            "list_operators",
            "create_operator",
            "list_audit_log",
            "list_deployments",
            "upsert_deployment",
            "get_fee_policy",
            "upsert_fee_policy",
        ]
    );

    // API token sees ONLY list_supported_chains and NONE of the admin tools.
    let McpOutcome::Json(api_resp) =
        handle_mcp_json(McpCaller::Api, list_req.to_string().as_bytes())
    else {
        panic!("expected JSON response for api tools/list");
    };
    let api_names: Vec<&str> = api_resp["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(api_names, ["list_supported_chains"]);
}

#[test]
fn test_mcp_c3_per_tool_authorised_refused_and_cross_scope_proofs() {
    use std::cell::RefCell;
    use sweeproute_core::FeePolicyConfig;
    use sweeproute_core::edge::PageParams;
    use sweeproute_fee_terms::UpsertPolicyReq;

    use super::ApiError;
    use super::admin::{AuditLogRecord, FactoryDeploymentRecord, OperatorRecord};
    use super::mcp::{
        BoxFuture, McpBackend, McpCaller, McpOutcome, authorize_mcp_request,
        handle_mcp_json_with_backend,
    };
    use super::modules::OperatorModule;

    struct MockBackend {
        disabled_module: Option<&'static str>,
        duplicate_operator: bool,
        conflict_deployment: bool,
        last_policy_actor: RefCell<Option<String>>,
    }

    impl McpBackend for MockBackend {
        fn module_enabled(&self, module: &OperatorModule) -> bool {
            self.disabled_module != Some(module.name)
        }

        fn list_operators<'a>(
            &'a self,
            params: &'a PageParams,
        ) -> BoxFuture<'a, std::result::Result<(Vec<OperatorRecord>, Option<String>), ApiError>>
        {
            Box::pin(async move {
                Ok((
                    vec![OperatorRecord {
                        id: "0x1111111111111111111111111111111111111111".to_string(),
                        name: format!("op-limit-{}", params.limit),
                        operator_collector: "0x1111111111111111111111111111111111111111"
                            .to_string(),
                        status: "active".to_string(),
                        policy_epoch: 1,
                        created_at: "2026-12-30T00:00:00Z".to_string(),
                    }],
                    params.cursor.clone().or(Some("next-1".to_string())),
                ))
            })
        }

        fn create_operator<'a>(
            &'a self,
            name: &'a str,
            collector: &'a str,
        ) -> BoxFuture<'a, std::result::Result<OperatorRecord, ApiError>> {
            Box::pin(async move {
                if self.duplicate_operator {
                    return Err(ApiError::Conflict("operator already exists".to_string()));
                }
                Ok(OperatorRecord {
                    id: collector.to_ascii_lowercase(),
                    name: name.to_string(),
                    operator_collector: collector.to_string(),
                    status: "active".to_string(),
                    policy_epoch: 0,
                    created_at: "2026-12-30T00:00:00Z".to_string(),
                })
            })
        }

        fn list_audit_log<'a>(
            &'a self,
            limit: i64,
            after: Option<i64>,
        ) -> BoxFuture<'a, std::result::Result<(Vec<AuditLogRecord>, Option<String>), ApiError>>
        {
            Box::pin(async move {
                Ok((
                    vec![AuditLogRecord {
                        id: after.unwrap_or(10),
                        chain_id: 8453,
                        operator_collector: "0x1111111111111111111111111111111111111111"
                            .to_string(),
                        recipient: "0x0000000000000000000000000000000000000000".to_string(),
                        old_flat_usd_micros: None,
                        new_flat_usd_micros: 100_000,
                        old_platform_bps: None,
                        new_platform_bps: 10,
                        old_operator_bps: None,
                        new_operator_bps: 20,
                        actor: format!("limit-{limit}"),
                        reason: Some("init".to_string()),
                        created_at: "2026-12-30T00:00:00Z".to_string(),
                    }],
                    None,
                ))
            })
        }

        fn list_deployments<'a>(
            &'a self,
        ) -> BoxFuture<'a, std::result::Result<Vec<FactoryDeploymentRecord>, ApiError>> {
            Box::pin(async move {
                Ok(vec![FactoryDeploymentRecord {
                    chain_id: 8453,
                    factory_address: "0x1111111111111111111111111111111111111111".to_string(),
                    init_code_hash: format!("0x{}", "aa".repeat(32)),
                    fee_policy_signer: "0x2222222222222222222222222222222222222222".to_string(),
                    platform_collector: "0x3333333333333333333333333333333333333333".to_string(),
                    deployed_at: Some("2026-12-30T00:00:00Z".to_string()),
                }])
            })
        }

        fn upsert_deployment<'a>(
            &'a self,
            rec: &'a FactoryDeploymentRecord,
        ) -> BoxFuture<'a, std::result::Result<FactoryDeploymentRecord, ApiError>> {
            Box::pin(async move {
                if self.conflict_deployment {
                    return Err(ApiError::Conflict("deployment conflict".to_string()));
                }
                Ok(FactoryDeploymentRecord {
                    chain_id: rec.chain_id,
                    factory_address: rec.factory_address.clone(),
                    init_code_hash: rec.init_code_hash.clone(),
                    fee_policy_signer: rec.fee_policy_signer.clone(),
                    platform_collector: rec.platform_collector.clone(),
                    deployed_at: Some("2026-12-30T00:00:00Z".to_string()),
                })
            })
        }

        fn get_fee_policy<'a>(
            &'a self,
            chain_id: u64,
            operator_collector: &'a str,
            _recipient: Option<&'a str>,
        ) -> BoxFuture<'a, std::result::Result<FeePolicyConfig, ApiError>> {
            Box::pin(async move {
                let mut cfg = FeePolicyConfig::default_launch(chain_id);
                cfg.operator_collector = operator_collector.to_string();
                Ok(cfg)
            })
        }

        fn upsert_fee_policy<'a>(
            &'a self,
            req: UpsertPolicyReq,
            actor: &'a str,
        ) -> BoxFuture<'a, std::result::Result<FeePolicyConfig, ApiError>> {
            Box::pin(async move {
                *self.last_policy_actor.borrow_mut() = Some(actor.to_string());
                if req.policy.epoch == 0 {
                    return Err(ApiError::Conflict(
                        "policy epoch conflict or storage failure".to_string(),
                    ));
                }
                Ok(req.policy)
            })
        }
    }

    let call =
        |caller: McpCaller, name: &str, args: serde_json::Value, backend: &MockBackend| {
            let req = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": name, "arguments": args }
            });
            let McpOutcome::Json(resp) = futures_lite::future::block_on(
                handle_mcp_json_with_backend(caller, req.to_string().as_bytes(), backend),
            ) else {
                panic!("expected JSON response for {name}");
            };
            let result = &resp["result"];
            let is_err = result["isError"].as_bool().unwrap();
            let text = result["content"][0]["text"].as_str().unwrap();
            let payload: serde_json::Value = serde_json::from_str(text).unwrap();
            (is_err, payload)
        };

    let ok_backend = MockBackend {
        disabled_module: None,
        duplicate_operator: false,
        conflict_deployment: false,
        last_policy_actor: RefCell::new(None),
    };

    // Unauthenticated (no token) refused at auth wall (401).
    let no_tok = futures_lite::future::block_on(authorize_mcp_request(
        "",
        Some("admin-secret"),
        Some("api-secret"),
    ))
    .unwrap_err();
    assert_eq!(no_tok.status(), 401);

    // 1. list_operators (Admin OK, pagination clamped)
    let (err, val) = call(
        McpCaller::Admin,
        "list_operators",
        serde_json::json!({ "limit": 9999, "cursor": "2026-01-01|0x1" }),
        &ok_backend,
    );
    assert!(!err);
    assert_eq!(val["operators"][0]["name"], "op-limit-500");
    assert_eq!(val["nextCursor"], "2026-01-01|0x1");

    // 2. create_operator (Admin OK, strict body + duplicate -> conflict)
    let (err, val) = call(
        McpCaller::Admin,
        "create_operator",
        serde_json::json!({
            "name": "  Alpha Op  ",
            "operatorCollector": "0x1111111111111111111111111111111111111111"
        }),
        &ok_backend,
    );
    assert!(!err);
    assert_eq!(val["name"], "Alpha Op");
    let (err, val) = call(
        McpCaller::Admin,
        "create_operator",
        serde_json::json!({
            "name": "Alpha Op",
            "operatorCollector": "0x1111111111111111111111111111111111111111",
            "extra": true
        }),
        &ok_backend,
    );
    assert!(err);
    assert_eq!(val["code"], "invalid_input");
    let dup_backend = MockBackend {
        disabled_module: None,
        duplicate_operator: true,
        conflict_deployment: false,
        last_policy_actor: RefCell::new(None),
    };
    let (err, val) = call(
        McpCaller::Admin,
        "create_operator",
        serde_json::json!({
            "name": "Alpha Op",
            "operatorCollector": "0x1111111111111111111111111111111111111111"
        }),
        &dup_backend,
    );
    assert!(err);
    assert_eq!(val["code"], "conflict");

    // 3. list_audit_log (Admin OK, bad cursor -> invalid_input)
    let (err, val) = call(
        McpCaller::Admin,
        "list_audit_log",
        serde_json::json!({ "limit": 50, "cursor": "42" }),
        &ok_backend,
    );
    assert!(!err);
    assert_eq!(val["auditLogs"][0]["id"], 42);
    let (err, val) = call(
        McpCaller::Admin,
        "list_audit_log",
        serde_json::json!({ "cursor": "not-an-int" }),
        &ok_backend,
    );
    assert!(err);
    assert_eq!(val["code"], "invalid_input");

    // 4. list_deployments (Admin OK)
    let (err, val) = call(
        McpCaller::Admin,
        "list_deployments",
        serde_json::json!({}),
        &ok_backend,
    );
    assert!(!err);
    assert_eq!(val["deployments"][0]["chainId"], 8453);

    // 5. upsert_deployment (Admin OK, zero field -> invalid_input, conflict -> conflict)
    let (err, val) = call(
        McpCaller::Admin,
        "upsert_deployment",
        serde_json::json!({
            "chainId": 8453,
            "factoryAddress": "0x1111111111111111111111111111111111111111",
            "initCodeHash": format!("0x{}", "aa".repeat(32)),
            "feePolicySigner": "0x2222222222222222222222222222222222222222",
            "platformCollector": "0x3333333333333333333333333333333333333333"
        }),
        &ok_backend,
    );
    assert!(!err);
    assert_eq!(val["status"], "updated");
    let (err, val) = call(
        McpCaller::Admin,
        "upsert_deployment",
        serde_json::json!({
            "chainId": 8453,
            "factoryAddress": "0x0000000000000000000000000000000000000000",
            "initCodeHash": format!("0x{}", "aa".repeat(32)),
            "feePolicySigner": "0x2222222222222222222222222222222222222222",
            "platformCollector": "0x3333333333333333333333333333333333333333"
        }),
        &ok_backend,
    );
    assert!(err);
    assert_eq!(val["code"], "invalid_input");
    let conflict_dep_backend = MockBackend {
        conflict_deployment: true,
        disabled_module: None,
        duplicate_operator: false,
        last_policy_actor: RefCell::new(None),
    };
    let (err, val) = call(
        McpCaller::Admin,
        "upsert_deployment",
        serde_json::json!({
            "chainId": 8453,
            "factoryAddress": "0x1111111111111111111111111111111111111111",
            "initCodeHash": format!("0x{}", "aa".repeat(32)),
            "feePolicySigner": "0x2222222222222222222222222222222222222222",
            "platformCollector": "0x3333333333333333333333333333333333333333"
        }),
        &conflict_dep_backend,
    );
    assert!(err);
    assert_eq!(val["code"], "conflict");

    // 6. get_fee_policy (Admin OK, missing required params -> invalid_input)
    let (err, val) = call(
        McpCaller::Admin,
        "get_fee_policy",
        serde_json::json!({
            "chainId": 8453,
            "operatorCollector": "0x1111111111111111111111111111111111111111"
        }),
        &ok_backend,
    );
    assert!(!err);
    assert_eq!(val["policy"]["chainId"], 8453);
    let (err, val) = call(
        McpCaller::Admin,
        "get_fee_policy",
        serde_json::json!({ "chainId": 8453 }),
        &ok_backend,
    );
    assert!(err);
    assert_eq!(val["code"], "invalid_input");

    // 7. upsert_fee_policy (Admin OK, actor="admin-bearer", epoch conflict -> conflict)
    let (err, val) = call(
        McpCaller::Admin,
        "upsert_fee_policy",
        serde_json::json!({
            "policy": {
                "chainId": 8453,
                "operatorCollector": "0x1111111111111111111111111111111111111111",
                "recipient": "0x0000000000000000000000000000000000000000",
                "flatFeeUsdMicros": 100000,
                "platformFeeBps": 10,
                "operatorFeeBps": 20,
                "epoch": 2
            },
            "reason": "test"
        }),
        &ok_backend,
    );
    assert!(!err);
    assert_eq!(val["status"], "updated");
    assert_eq!(
        ok_backend.last_policy_actor.borrow().as_deref(),
        Some("admin-bearer")
    );
    let (err, val) = call(
        McpCaller::Admin,
        "upsert_fee_policy",
        serde_json::json!({
            "policy": {
                "chainId": 8453,
                "operatorCollector": "0x1111111111111111111111111111111111111111",
                "recipient": "0x0000000000000000000000000000000000000000",
                "flatFeeUsdMicros": 100000,
                "platformFeeBps": 10,
                "operatorFeeBps": 20,
                "epoch": 0
            }
        }),
        &ok_backend,
    );
    assert!(err);
    assert_eq!(val["code"], "conflict");

    // 8. list_supported_chains (Api OK)
    let (err, val) = call(
        McpCaller::Api,
        "list_supported_chains",
        serde_json::json!({}),
        &ok_backend,
    );
    assert!(!err);
    assert!(val.as_array().is_some_and(|a| !a.is_empty()));

    // Cross-scope proofs:
    // - Admin token CANNOT unlock list_supported_chains -> forbidden
    let (err, val) = call(
        McpCaller::Admin,
        "list_supported_chains",
        serde_json::json!({}),
        &ok_backend,
    );
    assert!(err);
    assert_eq!(val["code"], "forbidden");

    // - API token CANNOT unlock any of the 7 admin tools -> forbidden
    for admin_tool in [
        "list_operators",
        "create_operator",
        "list_audit_log",
        "list_deployments",
        "upsert_deployment",
        "get_fee_policy",
        "upsert_fee_policy",
    ] {
        let (err, val) = call(
            McpCaller::Api,
            admin_tool,
            serde_json::json!({}),
            &ok_backend,
        );
        assert!(err, "api token must be refused for {admin_tool}");
        assert_eq!(val["code"], "forbidden");
    }

    // Module gate off -> feature_off
    let gate_off_backend = MockBackend {
        disabled_module: Some("admin-operators"),
        duplicate_operator: false,
        conflict_deployment: false,
        last_policy_actor: RefCell::new(None),
    };
    let (err, val) = call(
        McpCaller::Admin,
        "list_operators",
        serde_json::json!({}),
        &gate_off_backend,
    );
    assert!(err);
    assert_eq!(val["code"], "feature_off");
}
