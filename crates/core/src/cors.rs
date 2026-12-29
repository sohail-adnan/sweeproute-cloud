//! Strict CORS allowlist decision shared by every production adapter
//! (Cloudflare Worker). CONTRACTS.md C4.R4 / C4.E3.
//!
//! Rules, fail-closed:
//! - Origins come only from the exact comma-separated `ALLOWED_ORIGIN`
//!   allowlist. Wildcard (`*`), `null`, non-http(s), credentialed, pathed or
//!   otherwise invalid entries are dropped and can never match.
//! - A preflight from an unlisted origin, or asking for an unlisted method
//!   or header, is refused; adapters answer `403` with no
//!   `Access-Control-Allow-Origin`.
//! - A listed origin is echoed exactly, never as `*`, and
//!   `Access-Control-Allow-Credentials` is never emitted (auth is a bearer
//!   token, not a cookie), so wildcard-with-credentials cannot occur.
//! - Every CORS response carries `Vary: Origin` (preflights also vary on the
//!   request-method/request-headers headers) so caches cannot replay one
//!   origin's grant to another.

/// Methods the authenticated API actually serves.
pub const CORS_ALLOWED_METHODS: &str = "GET, POST, PUT, OPTIONS";
/// Request headers the authenticated API actually accepts cross-origin.
pub const CORS_ALLOWED_HEADERS: &str = "Authorization, Content-Type, Idempotency-Key";
/// Preflight cache lifetime, seconds.
pub const CORS_MAX_AGE_SECS: &str = "600";

const VARY_ACTUAL: &str = "Origin";
const VARY_PREFLIGHT: &str =
    "Origin, Access-Control-Request-Method, Access-Control-Request-Headers";

/// Exact-origin allowlist parsed from operator configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CorsAllowlist {
    origins: Vec<String>,
}

impl CorsAllowlist {
    /// Parse a comma-separated `ALLOWED_ORIGIN` value. A single origin (the
    /// previous configuration shape) keeps working. Invalid entries are
    /// dropped, duplicates removed, order preserved.
    pub fn parse(config: Option<&str>) -> Self {
        let mut origins: Vec<String> = Vec::new();
        if let Some(config) = config {
            for entry in config.split(',') {
                if let Some(origin) = normalize_origin(entry.trim()) {
                    if !origins.contains(&origin) {
                        origins.push(origin);
                    }
                }
            }
        }
        Self { origins }
    }

    pub fn origins(&self) -> &[String] {
        &self.origins
    }

    /// Decide one request. `preflight_method` is `Some` only for a real CORS
    /// preflight (`OPTIONS` plus `Access-Control-Request-Method`); adapters
    /// pass the requested method and the raw
    /// `Access-Control-Request-Headers` value.
    pub fn decide(
        &self,
        origin: Option<&str>,
        preflight_method: Option<&str>,
        preflight_headers: Option<&str>,
    ) -> CorsDecision {
        let Some(origin) = origin.map(str::trim).filter(|o| !o.is_empty()) else {
            return CorsDecision::NotCors;
        };
        let listed = normalize_origin(origin)
            .filter(|normalized| self.origins.iter().any(|o| o == normalized));

        match preflight_method {
            None => CorsDecision::Actual {
                allow_origin: listed,
            },
            Some(method) => {
                let method_ok = CORS_ALLOWED_METHODS
                    .split(", ")
                    .any(|m| m.eq_ignore_ascii_case(method.trim()));
                let headers_ok = preflight_headers.is_none_or(|raw| {
                    raw.split(',').all(|h| {
                        let h = h.trim();
                        h.is_empty()
                            || CORS_ALLOWED_HEADERS
                                .split(", ")
                                .any(|allowed| allowed.eq_ignore_ascii_case(h))
                    })
                });
                match listed {
                    Some(origin) if method_ok && headers_ok => {
                        CorsDecision::PreflightAllowed { origin }
                    }
                    _ => CorsDecision::PreflightRefused,
                }
            }
        }
    }
}

/// Outcome of [`CorsAllowlist::decide`]; adapters only translate it to
/// status/headers, they never re-decide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorsDecision {
    /// No `Origin` header: not a CORS request, add nothing.
    NotCors,
    /// Actual request: echo `allow_origin` exactly when listed, else emit no
    /// `Access-Control-Allow-Origin` (the request itself still runs; the
    /// browser withholds the response from the unlisted origin).
    Actual { allow_origin: Option<String> },
    /// Listed preflight: answer `204` with [`Self::response_headers`].
    PreflightAllowed { origin: String },
    /// Unlisted preflight: answer `403` with [`Self::response_headers`],
    /// which contains no allow-origin/methods/headers grant.
    PreflightRefused,
}

impl CorsDecision {
    /// Exact response headers for this decision. Never contains a wildcard
    /// origin or `Access-Control-Allow-Credentials`.
    pub fn response_headers(&self) -> Vec<(&'static str, String)> {
        match self {
            CorsDecision::NotCors => Vec::new(),
            CorsDecision::Actual { allow_origin } => {
                let mut headers = vec![("Vary", VARY_ACTUAL.to_string())];
                if let Some(origin) = allow_origin {
                    headers.push(("Access-Control-Allow-Origin", origin.clone()));
                }
                headers
            }
            CorsDecision::PreflightAllowed { origin } => vec![
                ("Access-Control-Allow-Origin", origin.clone()),
                (
                    "Access-Control-Allow-Methods",
                    CORS_ALLOWED_METHODS.to_string(),
                ),
                (
                    "Access-Control-Allow-Headers",
                    CORS_ALLOWED_HEADERS.to_string(),
                ),
                ("Access-Control-Max-Age", CORS_MAX_AGE_SECS.to_string()),
                ("Vary", VARY_PREFLIGHT.to_string()),
            ],
            CorsDecision::PreflightRefused => vec![("Vary", VARY_PREFLIGHT.to_string())],
        }
    }
}

/// Normalise an exact `scheme://host[:port]` origin, or reject it.
/// Scheme/host are lower-cased and a default port is dropped so operator
/// config matches the serialised `Origin` a browser sends.
///
/// The parsing is the `url` crate's (hand-rolled list row 24): the
/// hand parser (scheme split, IPv6 brackets, port parsing, host
/// character rules) is deleted. The strict reject rules on top stay
/// ours: no credentials, query, fragment, path, or port 0. Known
/// differences from the hand parser, all in what `Url::parse`
/// accepts: IDNA names are punycoded (a browser sends punycode
/// already), an underscore or trailing dot in a host is accepted,
/// and an IPv6 zone id is rejected. Both the allowlist entries and
/// the presented origin go through this same function, so matching
/// stays consistent.
fn normalize_origin(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw == "*"
        || raw.eq_ignore_ascii_case("null")
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '*')
        || raw.contains('@')
        || raw.contains('?')
        || raw.contains('#')
    {
        return None;
    }
    let url = url::Url::parse(raw).ok()?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return None;
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
    {
        return None;
    }
    if !url.path().is_empty() && url.path() != "/" {
        return None;
    }
    let origin = url.origin();
    if !origin.is_tuple() {
        return None;
    }
    Some(origin.ascii_serialization())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(config: &str) -> Vec<String> {
        CorsAllowlist::parse(Some(config)).origins().to_vec()
    }

    #[test]
    fn origin_normalization_via_url_crate() {
        assert_eq!(
            parsed("HTTPS://Example.COM:443"),
            vec!["https://example.com"]
        );
        assert_eq!(
            parsed("http://example.com:8080"),
            vec!["http://example.com:8080"]
        );
        assert_eq!(
            parsed("http://[::1]:8080"),
            vec!["http://[::1]:8080".to_string()]
        );
        assert_eq!(parsed("https://example.com/"), vec!["https://example.com"]);
        for rejected in [
            "*",
            "null",
            "https://example.com/path",
            "https://user@example.com",
            "https://example.com:0",
            "https://example.com:99999",
            "ftp://example.com",
            "https://example.com?x=1",
            "https://exam ple.com",
            "::1",
        ] {
            assert!(parsed(rejected).is_empty(), "expected drop: {rejected}");
        }
    }
}
