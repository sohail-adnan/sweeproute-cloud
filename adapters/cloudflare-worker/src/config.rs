//! Central Worker environment configuration wiring (audit P13).
//!
//! Every `worker::Env::var` and `worker::Env::secret` read in the
//! deployed Cloudflare Worker adapter lives in this module. Other
//! adapter modules consume these typed and named accessors instead of
//! reading `Env` bindings directly.

use worker::Env;

fn read_var(env: &Env, key: &str) -> Option<String> {
    env.var(key).ok().map(|v| v.to_string())
}

fn read_secret(env: &Env, key: &str) -> Option<String> {
    env.secret(key).ok().map(|s| s.to_string())
}

pub(crate) fn filter_non_empty(raw: Option<String>) -> Option<String> {
    raw.filter(|s| !s.is_empty())
}

pub(crate) fn filter_non_blank(raw: Option<String>) -> Option<String> {
    raw.filter(|s| !s.trim().is_empty())
}

pub(crate) fn filter_non_zero(raw: Option<String>) -> Option<String> {
    raw.filter(|s| {
        !s.trim().is_empty() && !s.trim().chars().all(|c| c == '0' || c == 'x' || c == 'X')
    })
}

pub(crate) fn parse_rate_limit_binding_enabled(raw: Option<&str>) -> bool {
    raw.is_some_and(|v| sweeproute_core::edge::env_flag_allows(Some(v)))
}

pub(crate) fn allowed_origin(env: &Env) -> Option<String> {
    read_var(env, "ALLOWED_ORIGIN")
}

pub(crate) fn rate_limit_binding_enabled(env: &Env) -> bool {
    parse_rate_limit_binding_enabled(read_var(env, "RATE_LIMIT_BINDING_ENABLED").as_deref())
}

pub(crate) fn admin_auth_token(env: &Env) -> Option<String> {
    read_secret(env, "ADMIN_AUTH_TOKEN")
}

pub(crate) fn admin_identities_json(env: &Env) -> Option<String> {
    read_secret(env, "ADMIN_IDENTITIES_JSON")
}

pub(crate) fn platform_public_key_hex(env: &Env) -> Option<String> {
    filter_non_blank(read_var(env, "PLATFORM_PUBLIC_KEY_HEX"))
}

pub(crate) fn platform_key_id(env: &Env) -> Option<String> {
    filter_non_blank(read_var(env, "PLATFORM_KEY_ID"))
}

pub(crate) fn api_auth_token(env: &Env) -> Option<String> {
    read_secret(env, "API_AUTH_TOKEN")
}

pub(crate) fn non_empty_api_auth_token(env: &Env) -> Option<String> {
    filter_non_empty(api_auth_token(env))
}

pub(crate) fn relayer_url(env: &Env) -> Option<String> {
    filter_non_blank(read_var(env, "RELAYER_URL"))
}

pub(crate) fn relayer_auth_token(env: &Env) -> Option<String> {
    filter_non_empty(read_secret(env, "RELAYER_AUTH_TOKEN"))
}

/// By-name variable read for per-chain factory address pins,
/// rejecting empty and all-zero values.
pub(crate) fn non_zero_var(env: &Env, key: &str) -> Option<String> {
    filter_non_zero(read_var(env, key))
}

/// By-name variable read for operator module runtime switches
/// (`MODULE_*_ENABLED`).
pub(crate) fn module_runtime_flag(env: &Env, runtime_var: &str) -> Option<String> {
    read_var(env, runtime_var)
}

/// By-name secret-or-var read for chain RPC URLs: secret takes
/// precedence over a plain variable, and blank values are ignored.
pub(crate) fn secret_or_var(env: &Env, key: &str) -> Option<String> {
    filter_non_blank(read_secret(env, key)).or_else(|| filter_non_blank(read_var(env, key)))
}

#[cfg(test)]
mod tests {
    use super::{
        filter_non_blank, filter_non_empty, filter_non_zero, parse_rate_limit_binding_enabled,
    };
    use crate::auth::{AdminAuth, admin_auth_decision};

    #[test]
    fn rate_limit_binding_flag_defaults_off_and_uses_edge_rule() {
        assert!(!parse_rate_limit_binding_enabled(None));
        for truthy in ["true", "1", "on", "yes", " TRUE "] {
            assert!(
                parse_rate_limit_binding_enabled(Some(truthy)),
                "expected truthy for {truthy:?}"
            );
        }
        for falsy in ["false", "0", "off", "no", "", "maybe"] {
            assert!(
                !parse_rate_limit_binding_enabled(Some(falsy)),
                "expected falsy for {falsy:?}"
            );
        }
    }

    #[test]
    fn non_zero_filter_rejects_blank_and_zero_hex() {
        assert_eq!(filter_non_zero(None), None);
        assert_eq!(filter_non_zero(Some(String::new())), None);
        assert_eq!(filter_non_zero(Some("   ".to_string())), None);
        assert_eq!(filter_non_zero(Some("0".to_string())), None);
        assert_eq!(filter_non_zero(Some("0x0000".to_string())), None);
        assert_eq!(filter_non_zero(Some("0X0".to_string())), None);
        assert_eq!(
            filter_non_zero(Some("0x1234".to_string())),
            Some("0x1234".to_string())
        );
    }

    #[test]
    fn non_empty_and_non_blank_filters_preserve_exact_semantics() {
        assert_eq!(filter_non_empty(None), None);
        assert_eq!(filter_non_empty(Some(String::new())), None);
        assert_eq!(
            filter_non_empty(Some(" ".to_string())),
            Some(" ".to_string())
        );
        assert_eq!(filter_non_blank(None), None);
        assert_eq!(filter_non_blank(Some("   ".to_string())), None);
        assert_eq!(
            filter_non_blank(Some("https://rpc.example".to_string())),
            Some("https://rpc.example".to_string())
        );
    }

    #[test]
    fn secret_or_var_precedence_is_secret_then_var() {
        // Pure precedence check mirroring secret_or_var(env, key).
        let pick = |secret: Option<&str>, var: Option<&str>| {
            filter_non_blank(secret.map(str::to_string))
                .or_else(|| filter_non_blank(var.map(str::to_string)))
        };
        assert_eq!(
            pick(Some("https://secret-rpc"), Some("https://var-rpc")),
            Some("https://secret-rpc".to_string())
        );
        assert_eq!(
            pick(Some("   "), Some("https://var-rpc")),
            Some("https://var-rpc".to_string())
        );
        assert_eq!(
            pick(None, Some("https://var-rpc")),
            Some("https://var-rpc".to_string())
        );
        assert_eq!(pick(None, Some("  ")), None);
    }

    #[test]
    fn admin_auth_token_distinctness_fails_closed() {
        assert_eq!(
            admin_auth_decision("tok", None, Some("tok")),
            AdminAuth::NotConfigured
        );
        assert_eq!(
            admin_auth_decision("tok", Some(""), Some("tok")),
            AdminAuth::NotConfigured
        );
        assert_eq!(
            admin_auth_decision("shared", Some("shared"), Some("shared")),
            AdminAuth::NotConfigured
        );
        assert_eq!(
            admin_auth_decision("api-tok", Some("admin-tok"), Some("api-tok")),
            AdminAuth::Forbidden
        );
        assert_eq!(
            admin_auth_decision("admin-tok", Some("admin-tok"), Some("api-tok")),
            AdminAuth::Authorized
        );
    }
}
