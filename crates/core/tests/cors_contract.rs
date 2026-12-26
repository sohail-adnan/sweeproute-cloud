//! Production-path CORS contract tests (issue #16, CONTRACTS.md C4.R4/C4.E3).
//!
//! These exercise `sweeproute_core::cors`, the single decision function both
//! production adapters call: the axum middleware in `crates/api-http` and the
//! fetch wrapper in `adapters/cloudflare-worker`.

use sweeproute_core::cors::{CorsAllowlist, CorsDecision};

fn header<'a>(headers: &'a [(&'static str, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

#[test]
fn test_cors_allowlist_never_wildcard_or_invalid() {
    // Wildcard, `null`, non-http(s), credentialed, pathed and malformed
    // entries are dropped; only exact origins survive, normalised.
    let list = CorsAllowlist::parse(Some(
        "*, null, ftp://app.example.com, https://user@app.example.com, \
         https://app.example.com/admin, https://*.example.com, not a url, \
         HTTPS://App.Example.COM:443/, http://localhost:8080, https://app.example.com",
    ));
    assert_eq!(
        list.origins(),
        ["https://app.example.com", "http://localhost:8080"]
    );

    // Empty / unset allowlist allows nothing (fail closed), not everything.
    for config in [None, Some(""), Some("  , ,"), Some("*")] {
        let empty = CorsAllowlist::parse(config);
        assert!(empty.origins().is_empty(), "config {config:?}");
        assert_eq!(
            empty.decide(Some("https://app.example.com"), Some("POST"), None),
            CorsDecision::PreflightRefused,
            "config {config:?}"
        );
    }
}

#[test]
fn test_cors_preflight_unlisted_refused_listed_exact_with_vary() {
    let list = CorsAllowlist::parse(Some(
        "https://app.example.com, https://admin.example.com:8443",
    ));

    // Unlisted origin preflight: refused, no allow-origin, Vary still sent,
    // and credentials / wildcard are never emitted.
    let refused = list.decide(
        Some("https://evil.example.com"),
        Some("POST"),
        Some("authorization, content-type"),
    );
    assert_eq!(refused, CorsDecision::PreflightRefused);
    let headers = refused.response_headers();
    assert_eq!(header(&headers, "access-control-allow-origin"), None);
    assert_eq!(header(&headers, "access-control-allow-credentials"), None);
    assert!(
        header(&headers, "vary").is_some_and(|v| v.contains("Origin")),
        "headers: {headers:?}"
    );

    // Look-alike origins do not match: suffix, scheme and port are exact.
    for origin in [
        "https://app.example.com.evil.com",
        "http://app.example.com",
        "https://app.example.com:8443",
        "https://sub.app.example.com",
        "null",
        "*",
    ] {
        assert_eq!(
            list.decide(Some(origin), Some("GET"), None),
            CorsDecision::PreflightRefused,
            "origin {origin}"
        );
    }

    // Listed origin preflight: exact origin echoed (never `*`), only the
    // API's methods/headers, Vary present, no credentials header.
    let allowed = list.decide(
        Some("https://admin.example.com:8443"),
        Some("PUT"),
        Some("Authorization, Content-Type, Idempotency-Key"),
    );
    assert_eq!(
        allowed,
        CorsDecision::PreflightAllowed {
            origin: "https://admin.example.com:8443".to_string()
        }
    );
    let headers = allowed.response_headers();
    assert_eq!(
        header(&headers, "access-control-allow-origin"),
        Some("https://admin.example.com:8443")
    );
    assert_eq!(
        header(&headers, "access-control-allow-methods"),
        Some("GET, POST, PUT, OPTIONS")
    );
    assert_eq!(
        header(&headers, "access-control-allow-headers"),
        Some("Authorization, Content-Type, Idempotency-Key")
    );
    assert_eq!(header(&headers, "access-control-allow-credentials"), None);
    let vary = header(&headers, "vary").unwrap_or_default();
    assert!(vary.contains("Origin"), "vary: {vary}");
    assert!(
        vary.contains("Access-Control-Request-Method"),
        "vary: {vary}"
    );
    assert!(
        vary.contains("Access-Control-Request-Headers"),
        "vary: {vary}"
    );

    // Listed origin but unlisted method or header: still refused.
    for (method, req_headers) in [
        ("DELETE", None),
        ("PATCH", None),
        ("POST", Some("x-api-key")),
        ("POST", Some("authorization, cookie")),
    ] {
        assert_eq!(
            list.decide(Some("https://app.example.com"), Some(method), req_headers),
            CorsDecision::PreflightRefused,
            "method {method} headers {req_headers:?}"
        );
    }

    // Actual (non-preflight) requests: listed origin gets the exact origin,
    // unlisted origin gets none, and no Origin header is not CORS at all.
    let actual = list.decide(Some("https://app.example.com"), None, None);
    assert_eq!(
        actual,
        CorsDecision::Actual {
            allow_origin: Some("https://app.example.com".to_string())
        }
    );
    let headers = actual.response_headers();
    assert_eq!(
        header(&headers, "access-control-allow-origin"),
        Some("https://app.example.com")
    );
    assert!(header(&headers, "vary").is_some_and(|v| v.contains("Origin")));
    assert_eq!(header(&headers, "access-control-allow-credentials"), None);

    let actual_unlisted = list.decide(Some("https://evil.example.com"), None, None);
    assert_eq!(actual_unlisted, CorsDecision::Actual { allow_origin: None });
    assert_eq!(
        header(
            &actual_unlisted.response_headers(),
            "access-control-allow-origin"
        ),
        None
    );

    assert_eq!(list.decide(None, None, None), CorsDecision::NotCors);
    assert!(CorsDecision::NotCors.response_headers().is_empty());
}
