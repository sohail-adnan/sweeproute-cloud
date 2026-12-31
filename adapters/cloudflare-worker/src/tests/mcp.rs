#[test]
fn test_mcp_c1_module_gate_defaults_off_and_unmounts_mcp() {
    use crate::modules::{OPERATOR_MODULES, enabled_with_default, method_str, route_module};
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
    use crate::mcp::{McpCaller, authorize_mcp_request};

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
    use crate::mcp::{McpCaller, McpOutcome, handle_mcp_json};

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
    use crate::mcp::{McpErrorCode, TOOL_CATALOGUE, ToolScope, ToolSpec, validate_catalogue};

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
    use crate::modules::{OPERATOR_MODULES, enabled_with_default, route_module};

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
        (
            "POST",
            "/operator/credential-health",
            "operator-credential-health",
        ),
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
    use crate::auth::{
        OperatorKeyRecord, authorize_admin_request_with_identities, authorize_operator_request,
    };
    use crate::policy::Scope;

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
    let key_hash = crate::admin_control::sha256_hex(&secret);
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

    // 4. Operator route POST /operator/credential-health (C6
    // ingest): HeartbeatWrite scope required, exactly the shadow
    // gateway rule. A heartbeat-write key passes; a config-read
    // key is refused 403; a wrong secret is refused 401.
    let heartbeat_row = OperatorKeyRecord {
        operator_id: "op-a".to_string(),
        key_hash: key_hash.clone(),
        scopes: serde_json::to_string(&vec![Scope::HeartbeatWrite]).unwrap(),
        revoked: 0,
        status: "active".to_string(),
    };
    assert!(
        futures_lite::future::block_on(authorize_operator_request(
            &heartbeat_row,
            &secret_hex,
            "POST",
            "/operator/credential-health",
        ))
        .is_ok(),
        "heartbeat-write key must pass POST /operator/credential-health"
    );
    assert_eq!(
        futures_lite::future::block_on(authorize_operator_request(
            &heartbeat_row,
            &hex::encode([0x11u8; 32]),
            "POST",
            "/operator/credential-health",
        ))
        .unwrap_err()
        .status(),
        401,
        "wrong operator secret must be 401 on the ingest route"
    );
    let config_only_row = OperatorKeyRecord {
        scopes: serde_json::to_string(&vec![Scope::ConfigRead]).unwrap(),
        ..heartbeat_row
    };
    assert_eq!(
        futures_lite::future::block_on(authorize_operator_request(
            &config_only_row,
            &secret_hex,
            "POST",
            "/operator/credential-health",
        ))
        .unwrap_err()
        .status(),
        403,
        "config-read key must be 403 on the ingest route"
    );
}

#[test]
fn test_mcp_c2_licence_revoke_and_region_switch_validation() {
    use crate::admin_control::{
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
    use crate::admin_control::{
        IssueKeyReq, RevokeKeyReq, platform_public_key, validate_issue_key, validate_revoke_key,
        verify_signed_config,
    };
    use crate::policy::Scope;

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
fn test_mcp_c3_catalogue_scopes_and_tools_list() {
    use crate::mcp::{McpCaller, McpOutcome, TOOL_CATALOGUE, handle_mcp_json, validate_catalogue};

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

    use crate::mcp::{McpCaller, McpOutcome, authorize_mcp_request, handle_mcp_json_with_backend};

    use super::helpers::MockBackend;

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
