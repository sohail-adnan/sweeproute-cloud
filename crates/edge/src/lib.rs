//! Small edge helpers shared by every adapter (hand-rolled
//! list rows 13 and 49): one bearer-parsing rule and one
//! environment on/off rule, stated once. This crate is the
//! single home: the live cloud core and the shadow core are
//! deliberately separate workspaces, and both depend on this
//! leaf crate, so the two workers can never drift apart.

/// Seconds in one day. Grace periods and retry caps convert
/// days with this constant (hand-rolled list row 36) instead of
/// a hand-written `86_400` at every site.
pub const SECONDS_PER_DAY: u64 = 86_400;

/// Parse an `Authorization` header value into the bearer token
/// (row 13). The `Bearer ` prefix is required; surrounding
/// whitespace is trimmed; an absent header, a wrong scheme, or
/// an empty token yields `None`.
pub fn parse_bearer(header: Option<&str>) -> Option<&str> {
    header
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// The one environment on/off rule (row 49): an unset value
/// allows (the module default decides), and a set value allows
/// only for `true`, `1`, `on`, or `yes` (trimmed,
/// case-insensitive). Anything else fails closed.
pub fn env_flag_allows(value: Option<&str>) -> bool {
    match value {
        None => true,
        Some(raw) => matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "on" | "yes"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_rule_is_one_rule() {
        assert_eq!(parse_bearer(Some("Bearer abc")), Some("abc"));
        assert_eq!(parse_bearer(Some("Bearer  abc ")), Some("abc"));
        assert_eq!(parse_bearer(Some("abc")), None);
        assert_eq!(parse_bearer(Some("Bearer ")), None);
        assert_eq!(parse_bearer(Some("Bearer   ")), None);
        assert_eq!(parse_bearer(None), None);
    }

    #[test]
    fn env_flag_rule_fails_closed() {
        assert!(env_flag_allows(None));
        for yes in ["true", "1", "on", "yes", " TRUE ", "On"] {
            assert!(env_flag_allows(Some(yes)), "{yes}");
        }
        for no in ["false", "0", "off", "no", "", "enabled", "2"] {
            assert!(!env_flag_allows(Some(no)), "{no}");
        }
    }
}
