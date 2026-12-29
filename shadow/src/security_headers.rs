//! The one security header set for document responses
//! (hand-rolled list row 22). The live cloud core carries the
//! same constant for the live worker; the shadow is deliberately
//! detached from that crate, so the set is stated here once for
//! every shadow response builder and must be kept equal to the
//! live core's copy until both workers share one crate.

/// Content-Security-Policy, frame, content-type, referrer and
/// HSTS (OWASP LOW-5, 2026-12-29)
/// headers for document responses.
pub const SECURITY_HEADERS: [(&str, &str); 5] = [
    (
        "content-security-policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'",
    ),
    ("x-frame-options", "DENY"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    (
        "strict-transport-security",
        "max-age=31536000; includeSubDomains",
    ),
];
