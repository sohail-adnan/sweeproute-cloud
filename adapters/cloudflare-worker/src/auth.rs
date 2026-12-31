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
/// (P13): authenticates the bearer token via `ADMIN_IDENTITIES_JSON`
/// (named admin) or `admin_auth_decision` (legacy admin, preserving the
/// 401/503/token-distinctness rules), then enforces the route-level
/// decision through `policy::admin_allowed` (403 on policy deny).
pub(crate) async fn authorize_admin_request_with_identities(
    presented: &str,
    identities_json: Option<&str>,
    admin_secret: Option<&str>,
    api_secret: Option<&str>,
    method: &str,
    path: &str,
) -> std::result::Result<crate::policy::AdminIdentity, crate::ApiError> {
    let identity = if let Some(raw_map) = identities_json.map(str::trim).filter(|s| !s.is_empty()) {
        let map: std::collections::BTreeMap<String, String> = serde_json::from_str(raw_map)
            .map_err(|_| {
                crate::ApiError::Unavailable("ADMIN_IDENTITIES_JSON is malformed".to_string())
            })?;
        if map.is_empty() {
            return Err(crate::ApiError::Unavailable(
                "ADMIN_IDENTITIES_JSON is empty".to_string(),
            ));
        }
        let mut matched: Option<String> = None;
        for (token, id) in &map {
            if api_secret.is_some_and(|api| !api.is_empty() && api == token) {
                return Err(crate::ApiError::Unavailable(
                    "admin identity token must be distinct from API_AUTH_TOKEN".to_string(),
                ));
            }
            if !token.is_empty()
                && constant_time_eq_secret(presented, &SecretString::from(token.clone()))
            {
                matched = Some(id.clone());
            }
        }
        match matched {
            Some(id) if !id.trim().is_empty() => crate::policy::AdminIdentity { id, named: true },
            _ => {
                return Err(crate::ApiError::Unauthorized(
                    "invalid admin bearer token".to_string(),
                ));
            }
        }
    } else {
        match admin_auth_decision(presented, admin_secret, api_secret) {
            AdminAuth::Authorized => crate::policy::AdminIdentity {
                id: "legacy-admin".to_string(),
                named: false,
            },
            AdminAuth::Forbidden => {
                return Err(crate::ApiError::Unauthorized(
                    "invalid admin bearer token".to_string(),
                ));
            }
            AdminAuth::NotConfigured => {
                return Err(crate::ApiError::Unavailable(
                    "ADMIN_AUTH_TOKEN secret not configured (distinct from API_AUTH_TOKEN)"
                        .to_string(),
                ));
            }
        }
    };

    if crate::policy::admin_allowed(&identity, method, path).await {
        Ok(identity)
    } else {
        Err(crate::ApiError::Forbidden(
            "admin role may not use this route".to_string(),
        ))
    }
}

#[cfg(test)]
pub(crate) async fn authorize_admin_request(
    presented: &str,
    admin_secret: Option<&str>,
    api_secret: Option<&str>,
    method: &str,
    path: &str,
) -> std::result::Result<(), crate::ApiError> {
    authorize_admin_request_with_identities(presented, None, admin_secret, api_secret, method, path)
        .await
        .map(|_| ())
}

/// Admin routes (`/admin/*`) authorise against `ADMIN_IDENTITIES_JSON` or
/// `ADMIN_AUTH_TOKEN`, then enforce the route-level decision through Casbin.
pub(crate) async fn check_admin_auth(
    req: &Request,
    env: &Env,
) -> std::result::Result<crate::policy::AdminIdentity, crate::ApiError> {
    let token = presented_bearer(req);
    if is_rate_limited(env, &rate_limit_bucket(&token)).await {
        return Err(crate::ApiError::TooManyRequests(
            "rate limit exceeded".to_string(),
        ));
    }
    let identities = crate::config::admin_identities_json(env);
    let admin = crate::config::admin_auth_token(env);
    let api = crate::config::api_auth_token(env);
    let method = crate::modules::method_str(&req.method());
    let path = req.path();
    authorize_admin_request_with_identities(
        &token,
        identities.as_deref(),
        admin.as_deref(),
        api.as_deref(),
        method,
        &path,
    )
    .await
}

#[derive(Debug, Clone, serde::Deserialize)]
pub(crate) struct OperatorKeyRecord {
    pub(crate) operator_id: String,
    pub(crate) key_hash: String,
    pub(crate) scopes: String,
    pub(crate) revoked: i64,
    pub(crate) status: String,
}

/// Authenticate and Casbin-authorise a scoped operator key against its
/// stored SHA-256 hash. Secret material is never stored or compared directly.
pub(crate) async fn authorize_operator_request(
    row: &OperatorKeyRecord,
    presented_secret_hex: &str,
    method: &str,
    path: &str,
) -> std::result::Result<crate::policy::Identity, crate::ApiError> {
    if row.revoked != 0 {
        return Err(crate::ApiError::Unauthorized(
            "operator key revoked".to_string(),
        ));
    }
    if row.status != "active" {
        return Err(crate::ApiError::Forbidden("operator suspended".to_string()));
    }
    let secret = hex::decode(presented_secret_hex.trim())
        .map_err(|_| crate::ApiError::Unauthorized("operator key invalid".to_string()))?;
    if secret.len() < 32 {
        return Err(crate::ApiError::Unauthorized(
            "operator key invalid".to_string(),
        ));
    }
    let presented_hash = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&secret))
    };
    if !constant_time_eq_secret(&presented_hash, &SecretString::from(row.key_hash.clone())) {
        return Err(crate::ApiError::Unauthorized(
            "operator key invalid".to_string(),
        ));
    }
    let scopes: Vec<crate::policy::Scope> = serde_json::from_str(&row.scopes)
        .map_err(|_| crate::ApiError::Internal("stored key scopes are invalid".to_string()))?;
    let identity = crate::policy::Identity {
        operator_id: row.operator_id.clone(),
        scopes,
    };
    if crate::policy::operator_allowed(&identity, method, path).await {
        Ok(identity)
    } else {
        Err(crate::ApiError::Forbidden(
            "operator key scope missing".to_string(),
        ))
    }
}

pub(crate) async fn check_operator_auth(
    req: &Request,
    env: &Env,
) -> std::result::Result<crate::policy::Identity, crate::ApiError> {
    let key_id = req
        .headers()
        .get("X-Operator-Key-Id")
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| crate::ApiError::Unauthorized("operator key invalid".to_string()))?;
    let token = presented_bearer(req);
    if token.is_empty() {
        return Err(crate::ApiError::Unauthorized(
            "operator key invalid".to_string(),
        ));
    }
    if is_rate_limited(env, &rate_limit_bucket(&token)).await {
        return Err(crate::ApiError::TooManyRequests(
            "rate limit exceeded".to_string(),
        ));
    }
    let row = crate::d1_store::load_operator_key(env, &key_id)
        .await?
        .ok_or_else(|| crate::ApiError::Unauthorized("operator key invalid".to_string()))?;
    let method = crate::modules::method_str(&req.method());
    let path = req.path();
    authorize_operator_request(&row, &token, method, &path).await
}

/// Pure bearer decision (C4.R1): an empty or missing configured secret
/// never authorises, and comparison is constant-time.
pub(crate) fn bearer_authorized(presented: &str, secret: Option<&str>) -> bool {
    match secret.filter(|s| !s.is_empty()) {
        Some(secret) => constant_time_eq_secret(presented, &SecretString::from(secret.to_string())),
        None => false,
    }
}

/// Caller kind for the MCP endpoint. The decision itself lives in this
/// module (Gate 1: token comparisons and policy calls happen only here);
/// `mcp.rs` consumes the outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum McpCallerKind {
    Admin,
    Api,
}

/// Whether the legacy admin identity may use `method` on `path`, asked
/// through the policy gateway (C-C2). The MCP layer cannot name an admin
/// identity, so its per-tool admin checks go through this function.
pub(crate) async fn mcp_admin_allowed(method: &str, path: &str) -> bool {
    let identity = crate::policy::AdminIdentity {
        id: "legacy-admin".to_string(),
        named: false,
    };
    crate::policy::admin_allowed(&identity, method, path).await
}

/// Pure + Casbin MCP authentication decision (MCP-C1/C3).
///
/// Reuses `admin_auth_decision` and `bearer_authorized` so the 503
/// unset/non-distinct token posture and 401 refusal match HTTP routes.
pub(crate) async fn mcp_request_caller(
    presented: &str,
    admin_secret: Option<&str>,
    api_secret: Option<&str>,
) -> std::result::Result<McpCallerKind, crate::ApiError> {
    match admin_auth_decision(presented, admin_secret, api_secret) {
        AdminAuth::Authorized => {
            if mcp_admin_allowed("POST", "/mcp").await {
                Ok(McpCallerKind::Admin)
            } else {
                Err(crate::ApiError::Forbidden(
                    "admin role may not use /mcp".to_string(),
                ))
            }
        }
        AdminAuth::NotConfigured => Err(crate::ApiError::Unavailable(
            "ADMIN_AUTH_TOKEN secret not configured (distinct from API_AUTH_TOKEN)".to_string(),
        )),
        AdminAuth::Forbidden => {
            if bearer_authorized(presented, api_secret) {
                Ok(McpCallerKind::Api)
            } else {
                Err(crate::ApiError::Unauthorized(
                    "invalid bearer token".to_string(),
                ))
            }
        }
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
