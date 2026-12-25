//! Strict CORS allowlist decision shared by every production adapter
//! (axum server and Cloudflare Worker). CONTRACTS.md C4.R4 / C4.E3.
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
                let headers_ok = preflight_headers
                    .map(|raw| {
                        raw.split(',').all(|h| {
                            let h = h.trim();
                            h.is_empty()
                                || CORS_ALLOWED_HEADERS
                                    .split(", ")
                                    .any(|allowed| allowed.eq_ignore_ascii_case(h))
                        })
                    })
                    .unwrap_or(true);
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
fn normalize_origin(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw == "*"
        || raw.eq_ignore_ascii_case("null")
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '*')
    {
        return None;
    }
    let (scheme, rest) = raw.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    // No credentials, query or fragment; path must be empty or a lone `/`.
    if rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return None;
    }
    let authority = match rest.split_once('/') {
        Some((authority, "")) => authority,
        Some(_) => return None,
        None => rest,
    };
    if authority.is_empty() {
        return None;
    }
    let (host, port) = split_host_port(authority)?;
    let host = host.to_ascii_lowercase();
    if !valid_host(&host) {
        return None;
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    match port {
        Some(p) if p != default_port => Some(format!("{scheme}://{host}:{p}")),
        _ => Some(format!("{scheme}://{host}")),
    }
}

fn split_host_port(authority: &str) -> Option<(&str, Option<u16>)> {
    if let Some(rest) = authority.strip_prefix('[') {
        // IPv6 literal: [::1] or [::1]:8080
        let (host, tail) = rest.split_once(']')?;
        let port = match tail {
            "" => None,
            _ => Some(parse_port(tail.strip_prefix(':')?)?),
        };
        // Keep brackets in the normalised host.
        let host_len = host.len() + 2;
        return Some((&authority[..host_len], port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Some((host, Some(parse_port(port)?))),
        Some(_) => None, // bare IPv6 without brackets is not a valid origin
        None => Some((authority, None)),
    }
}

fn parse_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u16>().ok().filter(|p| *p != 0)
}

fn valid_host(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return !inner.is_empty()
            && inner
                .chars()
                .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.' | '%'));
    }
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
        && !host.contains("..")
}
