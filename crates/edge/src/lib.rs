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

/// Clamp a caller-supplied page limit (hand-rolled list
/// row 43): absent means the default, and any value is
/// clamped into `1..=max`. The audit-log clamp in the live
/// adapter is this rule with (100, 500).
pub fn clamp_page_limit(raw: Option<i64>, default: i64, max: i64) -> i64 {
    raw.unwrap_or(default).clamp(1, max)
}

/// Parsed list-pagination parameters (row 43): `limit` and
/// `cursor` query parameters, read once here for every list
/// endpoint in both workers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageParams {
    pub limit: i64,
    pub cursor: Option<String>,
}

pub fn page_params(query: Option<&str>, default_limit: i64, max_limit: i64) -> PageParams {
    let mut limit = None;
    let mut cursor = None;
    if let Some(query) = query {
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            match key.as_ref() {
                "limit" => limit = value.parse::<i64>().ok(),
                "cursor" => cursor = Some(value.into_owned()),
                _ => {}
            }
        }
    }
    PageParams {
        limit: clamp_page_limit(limit, default_limit, max_limit),
        cursor,
    }
}

/// One page of a keyset-paginated list (row 43): the caller
/// fetches `limit + 1` rows ordered by the keyset key; the
/// extra row only proves another page exists and is dropped.
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

pub fn make_page<T>(mut rows: Vec<T>, limit: i64, cursor_of: impl Fn(&T) -> String) -> Page<T> {
    if rows.len() as i64 > limit {
        rows.truncate(limit.max(0) as usize);
        let next_cursor = rows.last().map(&cursor_of);
        Page {
            items: rows,
            next_cursor,
        }
    } else {
        Page {
            items: rows,
            next_cursor: None,
        }
    }
}

/// An integer keyset cursor (audit `seq`, deployment
/// `chain_id`, audit `id`): the last seen value as text.
pub fn cursor_i64(cursor: &str) -> Option<i64> {
    cursor.parse::<i64>().ok()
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
    #[test]
    fn page_limit_clamps() {
        assert_eq!(clamp_page_limit(None, 100, 500), 100);
        assert_eq!(clamp_page_limit(Some(0), 100, 500), 1);
        assert_eq!(clamp_page_limit(Some(99999), 100, 500), 500);
        assert_eq!(clamp_page_limit(Some(50), 100, 500), 50);
    }

    #[test]
    fn page_params_parse_limit_and_cursor() {
        let p = page_params(Some("limit=25&cursor=abc%7Cdef"), 100, 500);
        assert_eq!(p.limit, 25);
        assert_eq!(p.cursor.as_deref(), Some("abc|def"));
        let p = page_params(Some("limit=nope"), 100, 500);
        assert_eq!(p.limit, 100);
        assert_eq!(p.cursor, None);
        let p = page_params(None, 100, 500);
        assert_eq!(p.limit, 100);
    }

    #[test]
    fn make_page_drops_the_proof_row_and_names_the_cursor() {
        let page = make_page(vec![1, 2, 3], 2, |n| n.to_string());
        assert_eq!(page.items, vec![1, 2]);
        assert_eq!(page.next_cursor.as_deref(), Some("2"));
        let page = make_page(vec![1, 2], 2, |n| n.to_string());
        assert_eq!(page.items, vec![1, 2]);
        assert_eq!(page.next_cursor, None);
    }

    #[test]
    fn integer_cursors_parse() {
        assert_eq!(cursor_i64("42"), Some(42));
        assert_eq!(cursor_i64("x"), None);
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
