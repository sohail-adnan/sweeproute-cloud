//! Read-only module registry view for admin and health surfaces
//! (CONTRACTS.md C25/C27). The single source of modules and flags is
//! `crate::MODULES` plus `crate::compiled_in`; this module only
//! projects and validates that data.

use crate::{MODULES, Module, compiled_in};
use std::collections::BTreeSet;

/// One registry module as seen by an admin or health surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleFlag {
    pub name: &'static str,
    pub feature: &'static str,
    pub enabled: bool,
    pub route_count: usize,
    pub table_count: usize,
}

fn flag(module: &Module) -> ModuleFlag {
    ModuleFlag {
        name: module.name,
        feature: module.feature,
        enabled: compiled_in(module),
        route_count: module.routes.len(),
        table_count: module.tables.len(),
    }
}

/// All registry modules in registry order.
pub fn registry() -> Vec<ModuleFlag> {
    MODULES.iter().map(flag).collect()
}

/// Names of modules compiled in under the current feature set.
pub fn enabled_modules() -> Vec<&'static str> {
    registry()
        .into_iter()
        .filter(|module| module.enabled)
        .map(|module| module.name)
        .collect()
}

/// Names of modules not compiled in under the current feature set.
pub fn disabled_modules() -> Vec<&'static str> {
    registry()
        .into_iter()
        .filter(|module| !module.enabled)
        .map(|module| module.name)
        .collect()
}

/// Exact registry name lookup; no case or separator normalization.
pub fn lookup(name: &str) -> Option<ModuleFlag> {
    MODULES.iter().find(|module| module.name == name).map(flag)
}

/// Exact feature flag lookup; no case or separator normalization.
pub fn lookup_feature(feature: &str) -> Option<ModuleFlag> {
    MODULES
        .iter()
        .find(|module| module.feature == feature)
        .map(flag)
}

/// Validate uniqueness and feature naming across a module slice.
/// Features must be exactly `mod-<name>`.
pub fn validate_registry(modules: &[Module]) -> Result<(), &'static str> {
    let mut names = BTreeSet::new();
    let mut features = BTreeSet::new();
    let mut routes = BTreeSet::new();
    let mut tables = BTreeSet::new();
    for module in modules {
        if !names.insert(module.name) {
            return Err("duplicate module name");
        }
        if !features.insert(module.feature) {
            return Err("duplicate module feature");
        }
        if module.feature.strip_prefix("mod-") != Some(module.name) {
            return Err("module feature must be exactly mod-<name>");
        }
        for route in module.routes {
            if !routes.insert(*route) {
                return Err("duplicate module route");
            }
        }
        for table in module.tables {
            if !tables.insert(*table) {
                return Err("duplicate module table");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(
        name: &'static str,
        feature: &'static str,
        routes: &'static [(&'static str, &'static str)],
        tables: &'static [&'static str],
    ) -> Module {
        Module {
            name,
            feature,
            routes,
            tables,
        }
    }

    #[test]
    fn registry_returns_modules_in_order_with_flag_and_counts() {
        let view = registry();
        assert_eq!(MODULES.len(), 8);
        assert_eq!(view.len(), MODULES.len());
        for (flag, module) in view.iter().zip(MODULES) {
            assert_eq!(flag.name, module.name);
            assert_eq!(flag.feature, module.feature);
            assert_eq!(flag.enabled, compiled_in(module));
            assert_eq!(flag.route_count, module.routes.len());
            assert_eq!(flag.table_count, module.tables.len());
        }
        let names: Vec<&str> = view.iter().map(|flag| flag.name).collect();
        let expected: Vec<&str> = MODULES.iter().map(|module| module.name).collect();
        assert_eq!(names, expected);
    }

    #[test]
    fn enabled_and_disabled_partition_registry_names() {
        let all: Vec<&str> = registry().iter().map(|flag| flag.name).collect();
        let enabled = enabled_modules();
        let disabled = disabled_modules();
        assert_eq!(enabled.len() + disabled.len(), all.len());
        let mut seen: Vec<&str> = Vec::new();
        for name in enabled.iter().chain(disabled.iter()) {
            assert!(!seen.contains(name), "duplicate partition entry {name}");
            seen.push(name);
        }
        for name in &all {
            assert!(seen.contains(name), "missing partition entry {name}");
            let flag = lookup(name).expect("registry name lookup");
            if flag.enabled {
                assert!(enabled.contains(name));
                assert!(!disabled.contains(name));
            } else {
                assert!(disabled.contains(name));
                assert!(!enabled.contains(name));
            }
        }
        for name in &enabled {
            assert!(!disabled.contains(name), "overlap on {name}");
        }
    }

    #[test]
    fn lookup_matches_exact_name_and_feature_only() {
        for module in MODULES {
            let by_name = lookup(module.name).expect("exact name hit");
            assert_eq!(by_name.name, module.name);
            assert_eq!(by_name.feature, module.feature);
            let by_feature = lookup_feature(module.feature).expect("exact feature hit");
            assert_eq!(by_feature.name, module.name);
            assert_eq!(by_feature.feature, module.feature);
        }
        assert!(lookup("unknown").is_none());
        assert!(lookup("Operators").is_none());
        assert!(lookup("mod-operators").is_none());
        assert!(lookup_feature("mod-unknown").is_none());
        assert!(lookup_feature("MOD-OPERATORS").is_none());
        assert!(lookup_feature("operators").is_none());
    }

    #[test]
    fn validate_registry_accepts_modules_and_rejects_inconsistency() {
        assert!(validate_registry(MODULES).is_ok());
        let valid = [
            module("alpha", "mod-alpha", &[("GET", "/alpha")], &["alphas"]),
            module("beta", "mod-beta", &[("POST", "/beta")], &["betas"]),
        ];
        assert!(validate_registry(&valid).is_ok());

        let duplicate_name = [
            module("alpha", "mod-alpha", &[("GET", "/alpha")], &["alphas"]),
            module("alpha", "mod-beta", &[("GET", "/beta")], &["betas"]),
        ];
        assert!(validate_registry(&duplicate_name).is_err());

        let duplicate_feature = [
            module("alpha", "mod-alpha", &[("GET", "/alpha")], &["alphas"]),
            module("beta", "mod-alpha", &[("GET", "/beta")], &["betas"]),
        ];
        assert!(validate_registry(&duplicate_feature).is_err());

        let duplicate_route = [
            module("alpha", "mod-alpha", &[("GET", "/dup")], &["alphas"]),
            module("beta", "mod-beta", &[("GET", "/dup")], &["betas"]),
        ];
        assert!(validate_registry(&duplicate_route).is_err());

        let duplicate_table = [
            module("alpha", "mod-alpha", &[("GET", "/alpha")], &["shared"]),
            module("beta", "mod-beta", &[("GET", "/beta")], &["shared"]),
        ];
        assert!(validate_registry(&duplicate_table).is_err());

        let wrong_feature = [module("alpha", "alpha", &[("GET", "/alpha")], &["alphas"])];
        assert!(validate_registry(&wrong_feature).is_err());
        let wrong_feature_suffix = [module(
            "alpha",
            "mod-alpha-extra",
            &[("GET", "/alpha")],
            &["alphas"],
        )];
        assert!(validate_registry(&wrong_feature_suffix).is_err());
        let wrong_feature_case = [module(
            "alpha",
            "MOD-alpha",
            &[("GET", "/alpha")],
            &["alphas"],
        )];
        assert!(validate_registry(&wrong_feature_case).is_err());
    }
}
