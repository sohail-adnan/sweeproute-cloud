//! Per-bearer-key rate limiting via `tower_governor` (issue #32, C8.E2).
//!
//! The bucket key is a hash of the presented bearer token, never the token
//! itself, so no secret is retained in the limiter map. Requests without a
//! bearer token share one unauthenticated bucket. Hash collisions only ever
//! merge two keys into one bucket (fail-safe, never a bypass).

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::Duration;

use axum::http::Request;
use tower_governor::governor::GovernorConfigBuilder;
use tower_governor::key_extractor::KeyExtractor;
use tower_governor::{GovernorError, GovernorLayer};

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BearerKeyExtractor;

impl KeyExtractor for BearerKeyExtractor {
    type Key = u64;

    fn extract<T>(&self, req: &Request<T>) -> Result<Self::Key, GovernorError> {
        let token = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .unwrap_or("");
        let mut hasher = DefaultHasher::new();
        // Domain-separate the unauthenticated bucket from any real token.
        (!token.is_empty()).hash(&mut hasher);
        token.hash(&mut hasher);
        Ok(hasher.finish())
    }
}

/// Governor layer allowing `burst` requests per key, replenishing one
/// token every 500 ms (120/minute sustained at the production burst).
pub(crate) fn governor_layer(
    burst: u32,
) -> GovernorLayer<BearerKeyExtractor, governor::middleware::NoOpMiddleware, axum::body::Body> {
    let mut builder = GovernorConfigBuilder::default().key_extractor(BearerKeyExtractor);
    builder
        .period(Duration::from_millis(500))
        .burst_size(burst.max(1));
    // finish() is None only for zero period/burst, excluded above; the
    // retry loop keeps this panic-free without an expect/unwrap.
    let config = loop {
        if let Some(config) = builder.finish() {
            break config;
        }
        builder.period(Duration::from_millis(500)).burst_size(1);
    };
    GovernorLayer::new(Arc::new(config))
}

/// Constant key: every request shares one global bucket.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct GlobalKeyExtractor;

impl KeyExtractor for GlobalKeyExtractor {
    type Key = u64;

    fn extract<T>(&self, _req: &Request<T>) -> Result<Self::Key, GovernorError> {
        Ok(0)
    }
}

/// Global governor: burst is 10x the per-key burst, replenishing one token
/// every 50 ms (1,200/minute sustained at the production burst). This is
/// the ceiling a rotating-fake-token flood hits even though each presented
/// token would otherwise get its own per-key bucket.
pub(crate) fn global_governor_layer(
    per_key_burst: u32,
) -> GovernorLayer<GlobalKeyExtractor, governor::middleware::NoOpMiddleware, axum::body::Body> {
    let burst = per_key_burst.max(1).saturating_mul(10);
    let mut builder = GovernorConfigBuilder::default().key_extractor(GlobalKeyExtractor);
    builder.period(Duration::from_millis(50)).burst_size(burst);
    let config = loop {
        if let Some(config) = builder.finish() {
            break config;
        }
        builder.period(Duration::from_millis(50)).burst_size(1);
    };
    GovernorLayer::new(Arc::new(config))
}
