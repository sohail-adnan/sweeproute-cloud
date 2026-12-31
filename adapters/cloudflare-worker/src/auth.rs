//! Bearer auth and pinned factory/token resolution for the Worker.

use std::cell::RefCell;

use sweeproute_core::find_chain;
use sweeproute_core::payment_plane::RateLimiter;

thread_local! {
    /// Best-effort per-isolate rate limit (C8.E2 residual: Cloudflare
    /// isolates do not share buckets, so this is not a global quota).
    static RATE_LIMITER: RefCell<RateLimiter> = RefCell::new(RateLimiter::new(120, 60));
    /// Global per-isolate ceiling so rotating fake tokens cannot mint
    /// unlimited fresh per-token buckets.
    static GLOBAL_RATE_LIMITER: RefCell<RateLimiter> = RefCell::new(RateLimiter::new(600, 60));
}

fn rate_limited(key: &str) -> bool {
    let now = crate::now_unix_seconds();
    let global_ok = GLOBAL_RATE_LIMITER.with(|rl| rl.borrow_mut().allow("__global__", now));
    let key_ok = RATE_LIMITER.with(|rl| rl.borrow_mut().allow(key, now));
    !(global_ok && key_ok)
}

/// Whether the Cloudflare rate-limit binding is switched on
/// (hand-rolled list row 20). Default OFF: the binding is
/// provisioned outside this code (a `[[ratelimits]]` entry in
/// wrangler config is an account-side change), and until it
/// exists and this flag is set, the per-isolate limiters above
/// remain the authority. The flag value itself follows the one
/// edge on/off rule.
fn binding_enabled(env: &Env) -> bool {
    crate::config::rate_limit_binding_enabled(env)
}

/// Ask the Cloudflare rate-limit binding (row 20). Returns
/// `Some(limited)` when the binding answered — the platform
/// limiter is then the authority and the per-isolate buckets
/// are not consulted. Returns `None` when the binding is off,
/// absent, or errored, and the caller falls back to the
/// per-isolate limiters (which still limit, just not
/// globally). One binding call per request, keyed by the same
/// hashed bucket as the fallback.
async fn binding_rate_limited(env: &Env, key: &str) -> Option<bool> {
    if !binding_enabled(env) {
        return None;
    }
    let limiter = env.rate_limiter("RATE_LIMITER").ok()?;
    match limiter.limit(key.to_string()).await {
        Ok(outcome) => Some(!outcome.success),
        Err(_) => None,
    }
}

/// The rate-limit decision for one auth check: the platform
/// binding when it answers, the per-isolate limiters
/// otherwise (row 20).
pub(crate) async fn is_rate_limited(env: &Env, key: &str) -> bool {
    match binding_rate_limited(env, key).await {
        Some(limited) => limited,
        None => rate_limited(key),
    }
}
use sweeproute_core::evm::parse_address;
use sweeproute_core::secret_util::{SecretString, constant_time_eq_secret};
use worker::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdminAuth {
    Authorized,
    Forbidden,
    NotConfigured,
}

/// Pure admin-auth decision (C22.E2): only a distinct, non-empty
/// `ADMIN_AUTH_TOKEN` authorises admin routes. The API token never does,
/// an unset admin secret fails closed, and an admin secret accidentally
/// set equal to the API secret is refused rather than silently merging
/// the two roles (C8).
pub(crate) fn admin_auth_decision(
    presented: &str,
    admin_secret: Option<&str>,
    api_secret: Option<&str>,
) -> AdminAuth {
    let Some(admin) = admin_secret.filter(|s| !s.is_empty()) else {
        return AdminAuth::NotConfigured;
    };
    if api_secret.is_some_and(|api| !api.is_empty() && api == admin) {
        return AdminAuth::NotConfigured;
    }
    if constant_time_eq_secret(presented, &SecretString::from(admin.to_string())) {
        AdminAuth::Authorized
    } else {
        AdminAuth::Forbidden
    }
}

pub(crate) fn presented_bearer(req: &Request) -> String {
    let header = req.headers().get("authorization").ok().flatten();
    sweeproute_core::edge::parse_bearer(header.as_deref())
        .unwrap_or("")
        .to_string()
}

pub(crate) fn rate_limit_bucket(token: &str) -> String {
    use sha2::{Digest, Sha256};
    // First 8 bytes of the token's SHA-256, hex. DefaultHasher is
    // not stable across Rust versions and is not a cryptographic
    // hash; the bucket only needs a stable key that never exposes
    // the presented token itself.
    hex::encode(&Sha256::digest(token.as_bytes())[..8])
}

/// Combined authentication + Casbin authorisation for `/admin/*` routes
/// (P13): authenticates the bearer token via `admin_auth_decision`
/// (preserving the 401/503/token-distinctness rules), then enforces the
/// route-level decision through `policy::admin_allowed` (403 on policy deny).
pub(crate) async fn authorize_admin_request(
    presented: &str,
    admin_secret: Option<&str>,
    api_secret: Option<&str>,
    method: &str,
    path: &str,
) -> std::result::Result<(), crate::ApiError> {
    match admin_auth_decision(presented, admin_secret, api_secret) {
        AdminAuth::Authorized => {
            let identity = crate::policy::AdminIdentity {
                id: "legacy-admin".to_string(),
                named: false,
            };
            if crate::policy::admin_allowed(&identity, method, path).await {
                Ok(())
            } else {
                Err(crate::ApiError::Forbidden(
                    "admin role may not use this route".to_string(),
                ))
            }
        }
        AdminAuth::Forbidden => Err(crate::ApiError::Unauthorized(
            "invalid admin bearer token".to_string(),
        )),
        AdminAuth::NotConfigured => Err(crate::ApiError::Unavailable(
            "ADMIN_AUTH_TOKEN secret not configured (distinct from API_AUTH_TOKEN)".to_string(),
        )),
    }
}

/// Admin routes (`/admin/*`) authorise against `ADMIN_AUTH_TOKEN` only,
/// then enforce the route-level decision through the Casbin policy.
pub(crate) async fn check_admin_auth(
    req: &Request,
    env: &Env,
) -> std::result::Result<(), crate::ApiError> {
    let token = presented_bearer(req);
    if is_rate_limited(env, &rate_limit_bucket(&token)).await {
        return Err(crate::ApiError::TooManyRequests(
            "rate limit exceeded".to_string(),
        ));
    }
    let admin = crate::config::admin_auth_token(env);
    let api = crate::config::api_auth_token(env);
    let method = crate::modules::method_str(&req.method());
    let path = req.path();
    authorize_admin_request(&token, admin.as_deref(), api.as_deref(), method, &path).await
}

/// Pure bearer decision (C4.R1): an empty or missing configured secret
/// never authorises, and comparison is constant-time.
pub(crate) fn bearer_authorized(presented: &str, secret: Option<&str>) -> bool {
    match secret.filter(|s| !s.is_empty()) {
        Some(secret) => constant_time_eq_secret(presented, &SecretString::from(secret.to_string())),
        None => false,
    }
}

pub(crate) async fn check_auth(
    req: &Request,
    env: &Env,
) -> std::result::Result<(), crate::ApiError> {
    let expected = crate::config::non_empty_api_auth_token(env).ok_or_else(|| {
        crate::ApiError::Unavailable("API_AUTH_TOKEN secret not configured".to_string())
    })?;
    let header = req.headers().get("authorization").ok().flatten();
    let token = sweeproute_core::edge::parse_bearer(header.as_deref()).unwrap_or("");
    // Bucket by a hash of the presented token; never key on, or compare
    // against, the secret itself before the constant-time check below.
    let bucket = rate_limit_bucket(token);
    if is_rate_limited(env, &bucket).await {
        return Err(crate::ApiError::TooManyRequests(
            "rate limit exceeded".to_string(),
        ));
    }
    if !bearer_authorized(token, Some(&expected)) {
        return Err(crate::ApiError::Unauthorized(
            "invalid bearer token".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn env_non_zero(env: &Env, key: &str) -> Option<String> {
    crate::config::non_zero_var(env, key)
}

pub(crate) fn resolve_factory(
    env: &Env,
    chain_id: u64,
) -> std::result::Result<[u8; 20], crate::ApiError> {
    let chain = find_chain(chain_id)
        .ok_or_else(|| crate::ApiError::BadRequest(format!("unsupported chainId: {chain_id}")))?;
    let raw = env_non_zero(env, chain.factory_env_var).ok_or_else(|| {
        crate::ApiError::Unavailable(format!("factory not pinned for chainId {chain_id}"))
    })?;
    parse_address(&raw).map_err(|e| crate::ApiError::Internal(e.to_string()))
}

#[cfg(test)]
mod bucket_tests {
    use super::rate_limit_bucket;

    #[test]
    fn bucket_is_a_stable_16_hex_chars() {
        // SHA-256 of the empty string starts e3b0c44298fc1c14 —
        // a known answer that DefaultHasher could never promise
        // across Rust versions.
        assert_eq!(rate_limit_bucket(""), "e3b0c44298fc1c14");
        assert_eq!(rate_limit_bucket("token-a"), rate_limit_bucket("token-a"));
        assert_eq!(rate_limit_bucket("token-a").len(), 16);
        assert_ne!(rate_limit_bucket("token-a"), rate_limit_bucket("token-b"));
        assert_ne!(rate_limit_bucket(""), rate_limit_bucket("x"));
    }
}
