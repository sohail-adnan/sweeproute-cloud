//! The one security header set for document responses, shared
//! by every adapter response builder (hand-rolled list row 22).
//! Adapters apply these pairs verbatim; a header is added or
//! changed here once, never per call site. The shadow core
//! carries the same constant for the shadow worker, which is
//! deliberately detached from this crate; the two must be kept
//! equal until both workers share this crate.

/// Content-Security-Policy, frame, content-type and referrer
/// headers for document responses.
pub const SECURITY_HEADERS: [(&str, &str); 4] = [
    (
        "content-security-policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'",
    ),
    ("x-frame-options", "DENY"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
];
