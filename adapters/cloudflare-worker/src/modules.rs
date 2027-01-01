//! Operator module registry (CONTRACTS.md C24).
//!
//! Cloud is the operator-facing control plane only. Merchant and
//! downstream applications talk only to the self-hosted operator
//! container, which issues merchant access and webhook secrets,
//! receives invoice calls, and sends webhooks. Merchant invoice,
//! watcher, sweep, and webhook capability therefore has no feature
//! flag in cloud: a flag that could re-enable it here would break
//! the architecture rule. Those routes are frozen removal targets
//! (see `MERCHANT_REMOVAL_TARGETS`) and are deleted in removal
//! slices, never flagged.
//!
//! Flags exist only for operator-control modules that legitimately
//! live in cloud. Each module has one Cargo feature (compile time)
//! and one runtime variable. Runtime configuration may disable a
//! compiled-in module; it can never enable a module whose feature
//! was compiled out, because absent code stays absent. An invalid
//! runtime value fails closed: the module is off.

use worker::{Env, Method};

/// One operator-control module: the single registry entry that ties
/// its Cargo feature, runtime variable, routes, and D1 tables
/// together. Adding an operator route without a registry entry, or
/// a registry entry without a route, is a defect (C24.E2).
// Feature and table fields are registry metadata asserted by tests
// and read by removal slices; routing reads name, variable, routes.
#[allow(dead_code)]
pub(crate) struct OperatorModule {
    pub(crate) name: &'static str,
    pub(crate) feature: &'static str,
    pub(crate) runtime_var: &'static str,
    pub(crate) routes: &'static [(&'static str, &'static str)],
    pub(crate) tables: &'static [&'static str],
    pub(crate) default_enabled: bool,
}

/// Every flaggable operator-control module. Health, authentication,
/// CORS, and cache control are core and are deliberately not here:
/// they cannot be switched off.
pub(crate) const OPERATOR_MODULES: &[OperatorModule] = &[
    OperatorModule {
        name: "admin-ui",
        feature: "mod-admin-ui",
        runtime_var: "MODULE_ADMIN_UI_ENABLED",
        routes: &[("GET", "/admin")],
        tables: &[],
        default_enabled: true,
    },
    OperatorModule {
        name: "admin-operators",
        feature: "mod-admin-operators",
        runtime_var: "MODULE_ADMIN_OPERATORS_ENABLED",
        routes: &[("GET", "/admin/operators"), ("POST", "/admin/operators")],
        tables: &["operators"],
        default_enabled: true,
    },
    OperatorModule {
        name: "admin-policies",
        feature: "mod-admin-policies",
        runtime_var: "MODULE_ADMIN_POLICIES_ENABLED",
        routes: &[("GET", "/admin/policies"), ("PUT", "/admin/policies")],
        tables: &["fee_policies", "fee_policy_audit_log"],
        default_enabled: true,
    },
    OperatorModule {
        name: "admin-audit",
        feature: "mod-admin-audit",
        runtime_var: "MODULE_ADMIN_AUDIT_ENABLED",
        routes: &[("GET", "/admin/audit-log")],
        tables: &["fee_policy_audit_log"],
        default_enabled: true,
    },
    OperatorModule {
        name: "admin-search",
        feature: "mod-admin-search",
        runtime_var: "MODULE_ADMIN_SEARCH_ENABLED",
        routes: &[("GET", "/admin/search")],
        tables: &["audit_search", "control_audit_log"],
        default_enabled: true,
    },
    OperatorModule {
        name: "admin-deployments",
        feature: "mod-admin-deployments",
        runtime_var: "MODULE_ADMIN_DEPLOYMENTS_ENABLED",
        routes: &[("GET", "/admin/deployments"), ("PUT", "/admin/deployments")],
        tables: &["factory_deployments"],
        default_enabled: true,
    },
    OperatorModule {
        name: "admin-credential-health",
        feature: "mod-admin-credential-health",
        runtime_var: "MODULE_ADMIN_CREDENTIAL_HEALTH_ENABLED",
        routes: &[("GET", "/admin/credential-health")],
        tables: &["credential_health"],
        default_enabled: true,
    },
    OperatorModule {
        name: "operator-credential-health",
        feature: "mod-operator-credential-health",
        runtime_var: "MODULE_OPERATOR_CREDENTIAL_HEALTH_ENABLED",
        routes: &[("POST", "/operator/credential-health")],
        tables: &["credential_health"],
        default_enabled: true,
    },
    OperatorModule {
        name: "chains",
        feature: "mod-chains",
        runtime_var: "MODULE_CHAINS_ENABLED",
        routes: &[("GET", "/chains")],
        tables: &[],
        default_enabled: true,
    },
    OperatorModule {
        name: "keys",
        feature: "mod-keys",
        runtime_var: "MODULE_KEYS_ENABLED",
        routes: &[
            ("GET", "/admin/operators/keys"),
            ("POST", "/admin/operators/keys"),
            ("DELETE", "/admin/operators/keys"),
        ],
        tables: &["operator_keys"],
        default_enabled: true,
    },
    OperatorModule {
        name: "signed-config",
        feature: "mod-signed-config",
        runtime_var: "MODULE_SIGNED_CONFIG_ENABLED",
        routes: &[
            ("GET", "/operator/config"),
            ("POST", "/admin/signed-config"),
            ("POST", "/admin/licence/revoke"),
            ("GET", "/admin/region-switches"),
            ("PUT", "/admin/region-switches"),
            ("DELETE", "/admin/region-switches"),
        ],
        tables: &[
            "licence_state",
            "signed_config_versions",
            "operator_region_switches",
        ],
        default_enabled: true,
    },
    OperatorModule {
        name: "mcp",
        feature: "mod-mcp",
        runtime_var: "MODULE_MCP_ENABLED",
        routes: &[("POST", "/mcp"), ("GET", "/mcp"), ("DELETE", "/mcp")],
        tables: &[],
        default_enabled: false,
    },
];

/// Merchant write paths deleted in Slice 1b (C24.E7). These are
/// tombstones only: the router answers `410 Gone` and no handler,
/// feature, or runtime variable exists for them in cloud.
pub(crate) const MERCHANT_WRITE_TOMBSTONES: &[(&str, &str)] = &[
    ("POST", "/predict"),
    ("POST", "/fee-preview"),
    ("POST", "/calldata/sweep"),
    ("POST", "/calldata/sweep-many"),
    ("POST", "/v1/invoices"),
];

/// Merchant drain-read tombstones deleted in Slice 2 (C24.E8) and
/// Slice 3 (C24.E9). `GET /v1/sweeps` and `GET /v1/invoices` (and
/// their handlers) are gone; the paths remain only as `410 Gone`
/// tombstones.
pub(crate) const MERCHANT_DRAIN_READ_TOMBSTONES: &[(&str, &str)] =
    &[("GET", "/v1/sweeps"), ("GET", "/v1/invoices")];

/// Merchant routes still present only to drain existing work.
/// Each deletion slice shrinks this list together with the code,
/// its tests, and the superseded clause text. Empty since Slice 3
/// (C24.E9); the scheduled handler (webhook outbox, sweep phase,
/// payment watcher) and its cron trigger remain drain-only and are
/// removed with the last of the inventory.
#[allow(dead_code)] // Drain inventory asserted by tests (C24.E4/E8/E9).
pub(crate) const MERCHANT_REMOVAL_TARGETS: &[(&str, &str)] = &[];

/// HTTP status for a frozen merchant route (C24.E6/E8).
pub(crate) const MERCHANT_WRITE_FROZEN_STATUS: u16 = 410;
/// Plain freeze message; names the new owner, leaks nothing else.
pub(crate) const MERCHANT_WRITE_FROZEN_MESSAGE: &str = "merchant capability has moved to the self-hosted operator container; cloud no longer serves removed merchant routes";

/// Whether a route is a deleted merchant tombstone: a merchant write
/// frozen by Slice 1 (C24.E6) or a drain read deleted by Slice 2/3
/// (C24.E8/E9).
pub(crate) fn merchant_write_frozen(method: &str, path: &str) -> bool {
    MERCHANT_WRITE_TOMBSTONES.contains(&(method, path))
        || MERCHANT_DRAIN_READ_TOMBSTONES.contains(&(method, path))
}

/// Whether a module's Cargo feature was compiled into this build.
pub(crate) fn compiled_in(module: &OperatorModule) -> bool {
    match module.name {
        "admin-ui" => cfg!(feature = "mod-admin-ui"),
        "admin-operators" => cfg!(feature = "mod-admin-operators"),
        "admin-policies" => cfg!(feature = "mod-admin-policies"),
        "admin-audit" => cfg!(feature = "mod-admin-audit"),
        "admin-search" => cfg!(feature = "mod-admin-search"),
        "admin-deployments" => cfg!(feature = "mod-admin-deployments"),
        "admin-credential-health" => cfg!(feature = "mod-admin-credential-health"),
        "operator-credential-health" => cfg!(feature = "mod-operator-credential-health"),
        "chains" => cfg!(feature = "mod-chains"),
        "keys" => cfg!(feature = "mod-keys"),
        "signed-config" => cfg!(feature = "mod-signed-config"),
        "mcp" => cfg!(feature = "mod-mcp"),
        _ => false,
    }
}

/// Runtime switch decision. An unset variable keeps the compiled
/// default. Only an explicit true value allows the module, only an
/// explicit false value disables it, and anything else fails
/// closed so a mistyped variable can never widen the surface.
pub(crate) fn runtime_allows(value: Option<&str>) -> bool {
    sweeproute_core::edge::env_flag_allows(value)
}

/// The one enablement rule: compiled in AND runtime-allowed,
/// respecting each module's default-on vs default-off posture.
pub(crate) fn enabled_with_default(
    compiled: bool,
    default_enabled: bool,
    runtime_value: Option<&str>,
) -> bool {
    if !compiled {
        return false;
    }
    match runtime_value {
        None if !default_enabled => false,
        other => runtime_allows(other),
    }
}

/// The one enablement rule for default-on modules: compiled in AND
/// runtime-allowed. Runtime configuration can only subtract, never add.
#[cfg(test)]
pub(crate) fn enabled(compiled: bool, runtime_value: Option<&str>) -> bool {
    enabled_with_default(compiled, true, runtime_value)
}

/// Whether this module is live in the current Worker environment.
pub(crate) fn module_enabled(env: &Env, module: &OperatorModule) -> bool {
    let runtime_value = crate::config::module_runtime_flag(env, module.runtime_var);
    enabled_with_default(
        compiled_in(module),
        module.default_enabled,
        runtime_value.as_deref(),
    )
}

/// Convert a worker::Method to its canonical uppercase string (GET/POST/PUT/DELETE)
/// or "" for any other variant. Single source of truth for the method-to-string
/// conversion used by both handle_request and route_disabled.
pub(crate) fn method_str(method: &Method) -> &'static str {
    match method {
        Method::Get => "GET",
        Method::Post => "POST",
        Method::Put => "PUT",
        Method::Delete => "DELETE",
        _ => "",
    }
}

/// Whether a route belongs to a disabled operator module, in which
/// case the router answers `404` before authentication or D1 access.
pub(crate) fn route_disabled(env: &Env, method: &Method, path: &str) -> bool {
    let method_label = method_str(method);
    route_module(method_label, path).is_some_and(|module| !module_enabled(env, module))
}

fn is_named_module_enabled(env: &Env, name: &str) -> bool {
    OPERATOR_MODULES
        .iter()
        .find(|module| module.name == name)
        .is_some_and(|module| module_enabled(env, module))
}

/// Whether the admin-ui module is compiled in and enabled at runtime.
pub(crate) fn is_admin_ui_enabled(env: &Env) -> bool {
    is_named_module_enabled(env, "admin-ui")
}

/// Whether the MCP module is compiled in and enabled at runtime.
#[cfg(feature = "mod-mcp")]
pub(crate) fn is_mcp_enabled(env: &Env) -> bool {
    is_named_module_enabled(env, "mcp")
}

/// The operator module that owns a route, if any. Merchant removal
/// targets and core routes return `None` here by design.
pub(crate) fn route_module(method: &str, path: &str) -> Option<&'static OperatorModule> {
    OPERATOR_MODULES
        .iter()
        .find(|module| module.routes.contains(&(method, path)))
}

#[cfg(test)]
mod tests {
    use super::{
        MERCHANT_DRAIN_READ_TOMBSTONES, MERCHANT_REMOVAL_TARGETS, MERCHANT_WRITE_TOMBSTONES,
        OPERATOR_MODULES,
    };
    use super::{
        MERCHANT_WRITE_FROZEN_MESSAGE, MERCHANT_WRITE_FROZEN_STATUS, compiled_in, enabled,
        merchant_write_frozen, method_str, route_module, runtime_allows,
    };
    use std::collections::BTreeSet;
    use worker::Method;

    #[test]
    fn test_c24_registry_has_only_operator_modules_no_merchant_flag() {
        let names: Vec<&str> = OPERATOR_MODULES.iter().map(|m| m.name).collect();
        assert_eq!(
            names,
            [
                "admin-ui",
                "admin-operators",
                "admin-policies",
                "admin-audit",
                "admin-search",
                "admin-deployments",
                "admin-credential-health",
                "operator-credential-health",
                "chains",
                "keys",
                "signed-config",
                "mcp",
            ]
        );
        for module in OPERATOR_MODULES {
            for forbidden in ["merchant", "invoice", "watcher", "sweep", "webhook"] {
                assert!(
                    !module.name.contains(forbidden)
                        && !module.feature.contains(forbidden)
                        && !module.runtime_var.to_ascii_lowercase().contains(forbidden),
                    "merchant capability must be removed, not flagged: {}",
                    module.name
                );
            }
            assert!(module.feature.starts_with("mod-"));
            assert!(module.runtime_var.starts_with("MODULE_"));
            assert!(module.runtime_var.ends_with("_ENABLED"));
            assert!(!module.routes.is_empty());
        }
    }

    #[test]
    fn test_c24_registry_routes_unique_and_disjoint_from_removal_targets() {
        let mut seen = BTreeSet::new();
        for module in OPERATOR_MODULES {
            for route in module.routes {
                assert!(seen.insert(*route), "duplicate registry route {route:?}");
                assert_eq!(
                    route_module(route.0, route.1).map(|m| m.name),
                    Some(module.name)
                );
            }
        }
        for target in MERCHANT_REMOVAL_TARGETS {
            assert!(
                !seen.contains(target),
                "removal target {target:?} must not be an operator module route"
            );
            assert!(
                route_module(target.0, target.1).is_none(),
                "removal target {target:?} must not be flaggable"
            );
        }
        // Core routes are not flaggable either.
        assert!(route_module("GET", "/health").is_none());
        assert!(route_module("GET", "/").is_none());
    }

    #[test]
    fn test_c24_runtime_disable_never_enables_absent_module() {
        // Compiled out: no runtime value can bring the module back.
        for value in [None, Some("true"), Some("1"), Some("on"), Some("yes")] {
            assert!(
                !enabled(false, value),
                "runtime {value:?} enabled absent code"
            );
        }
        // Compiled in: unset or explicit true keeps it on.
        assert!(enabled(true, None));
        for value in ["true", " TRUE ", "1", "on", "yes"] {
            assert!(enabled(true, Some(value)), "runtime {value:?} should allow");
        }
        // Explicit false disables a compiled-in module.
        for value in ["false", "0", "off", "no"] {
            assert!(
                !enabled(true, Some(value)),
                "runtime {value:?} should disable"
            );
        }
    }

    #[test]
    fn test_c24_runtime_invalid_value_fails_closed() {
        for value in ["", " ", "enabled", "tru", "2", "-1", "false;true"] {
            assert!(
                !runtime_allows(Some(value)),
                "invalid runtime value {value:?} must fail closed"
            );
            assert!(!enabled(true, Some(value)));
        }
    }

    #[test]
    fn test_c24_merchant_removal_targets_are_frozen_inventory() {
        // Slice 3: write handlers and both drain reads deleted; the
        // merchant route removal-target inventory is empty. Growing this
        // inventory is a C24 defect.
        assert_eq!(MERCHANT_REMOVAL_TARGETS, &[] as &[(&str, &str)]);
        // Every registered module reports a compile-time state; the
        // default build compiles all of them in.
        #[cfg(feature = "mod-admin-ui")]
        assert!(compiled_in(&OPERATOR_MODULES[0]));
    }

    #[test]
    fn test_c24_merchant_writes_frozen_410_drain_reads_remain() {
        assert_eq!(MERCHANT_WRITE_FROZEN_STATUS, 410);
        assert!(MERCHANT_WRITE_FROZEN_MESSAGE.contains("operator container"));
        for (method, path) in MERCHANT_WRITE_TOMBSTONES {
            assert!(merchant_write_frozen(method, path), "{method} {path}");
        }
        for (method, path) in MERCHANT_REMOVAL_TARGETS {
            assert!(
                !merchant_write_frozen(method, path),
                "drain read {method} {path} must not be frozen"
            );
        }
        for (method, path) in MERCHANT_DRAIN_READ_TOMBSTONES {
            assert!(merchant_write_frozen(method, path), "{method} {path}");
            assert!(!MERCHANT_REMOVAL_TARGETS.contains(&(*method, *path)));
        }
        // Operator writes and core routes are never frozen by this rule.
        for (method, path) in [
            ("POST", "/admin/operators"),
            ("PUT", "/admin/policies"),
            ("GET", "/health"),
            ("GET", "/chains"),
            ("POST", "/unknown"),
        ] {
            assert!(!merchant_write_frozen(method, path), "{method} {path}");
        }
    }
    #[test]
    fn test_c24_merchant_write_tombstones_handlers_deleted() {
        assert_eq!(
            MERCHANT_WRITE_TOMBSTONES,
            [
                ("POST", "/predict"),
                ("POST", "/fee-preview"),
                ("POST", "/calldata/sweep"),
                ("POST", "/calldata/sweep-many"),
                ("POST", "/v1/invoices"),
            ]
        );
        for tombstone in MERCHANT_WRITE_TOMBSTONES
            .iter()
            .chain(MERCHANT_DRAIN_READ_TOMBSTONES)
        {
            assert!(!MERCHANT_REMOVAL_TARGETS.contains(tombstone));
            assert!(route_module(tombstone.0, tombstone.1).is_none());
        }
        // Handler code is gone, not merely unreachable.
        let lib = include_str!("lib.rs");
        for gone in [
            "frozen_merchant",
            "CreateInvoiceReq",
            "PredictReq",
            "FeePreviewReq",
            "SweepManyReq",
            "build_from_caller",
        ] {
            assert!(!lib.contains(gone), "merchant write code remains: {gone}");
        }
    }

    #[test]
    fn test_method_str_single_source_mapping() {
        assert_eq!(method_str(&Method::Get), "GET");
        assert_eq!(method_str(&Method::Post), "POST");
        assert_eq!(method_str(&Method::Put), "PUT");
        // Every other variant (e.g. Options) maps to "".
        assert_eq!(method_str(&Method::Options), "");
    }

    #[test]
    fn test_c24_invoices_drain_read_deleted_tombstone() {
        // Slice 3 (C24.E9): GET /v1/invoices is a 410 tombstone, no
        // longer a drain read, and its handler/row helpers are gone.
        assert_eq!(MERCHANT_WRITE_FROZEN_STATUS, 410);
        assert!(MERCHANT_WRITE_FROZEN_MESSAGE.contains("operator container"));
        assert!(
            merchant_write_frozen("GET", "/v1/invoices"),
            "GET /v1/invoices must be a frozen 410 tombstone"
        );
        assert!(
            MERCHANT_REMOVAL_TARGETS.is_empty(),
            "merchant removal-target inventory must be empty after Slice 3"
        );
        assert!(route_module("GET", "/v1/invoices").is_none());
        assert_eq!(
            MERCHANT_DRAIN_READ_TOMBSTONES,
            [("GET", "/v1/sweeps"), ("GET", "/v1/invoices")]
        );
        let lib = include_str!("lib.rs");
        assert!(
            !lib.contains(r#"(Method::Get, "/v1/invoices")"#),
            "GET /v1/invoices dispatch arm remains in lib.rs"
        );
        assert!(
            !lib.contains("INVOICE_COLUMNS"),
            "INVOICE_COLUMNS reference remains in lib.rs"
        );
    }

    #[test]
    fn test_c24_sweeps_drain_read_deleted_tombstone() {
        // Slice 2 (C24.E8): GET /v1/sweeps is a 410 tombstone, no
        // longer a drain read, and its handler code is gone.
        assert_eq!(MERCHANT_WRITE_FROZEN_STATUS, 410);
        assert!(MERCHANT_WRITE_FROZEN_MESSAGE.contains("operator container"));
        assert!(
            merchant_write_frozen("GET", "/v1/sweeps"),
            "GET /v1/sweeps must be a frozen 410 tombstone"
        );
        assert!(
            !MERCHANT_REMOVAL_TARGETS.contains(&("GET", "/v1/sweeps")),
            "GET /v1/sweeps must not remain a drain target"
        );
        assert!(MERCHANT_REMOVAL_TARGETS.is_empty());
        assert!(route_module("GET", "/v1/sweeps").is_none());
        for source in [include_str!("lib.rs"), include_str!("sweep_phase.rs")] {
            assert!(
                !source.contains("list_sweeps"),
                "list_sweeps handler code remains"
            );
        }
    }
}
