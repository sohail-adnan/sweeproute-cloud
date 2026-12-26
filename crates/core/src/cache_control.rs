//! Shared `Cache-Control` policy for authenticated vs public/static routes
//! (CONTRACTS.md C4.E4).

pub const CACHE_CONTROL_NO_STORE: &str = "no-store";

/// Return `Some("no-store")` when the response for `(method, path)` must not be
/// cached (all authenticated API routes, both success and error), or `None` for
/// public health endpoints and embedded static UI assets.
pub fn no_store_header_for(method: &str, path: &str) -> Option<&'static str> {
    if method.eq_ignore_ascii_case("GET")
        && matches!(
            path,
            "/health" | "/" | "/admin" | "/admin.css" | "/admin.js"
        )
    {
        None
    } else {
        Some(CACHE_CONTROL_NO_STORE)
    }
}
