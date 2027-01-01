//! Admin routes moved from the removed Axum path (CONTRACTS.md C23.E2).
//! D1-backed operators, audit log, factory deployments, and the embedded
//! zero-storage admin UI. Admin JSON routes are authorised only by the
//! distinct admin token in `lib.rs` (C22.E2); static UI assets are public
//! and never store the token.

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use sweeproute_core::evm::{ZERO_ADDRESS, format_eip55, parse_address, parse_bytes32};
use sweeproute_core::find_chain;
use worker::{Env, Method, Request, Response, Result};

// Cloud edition UI bundle (U0) embedded via rust-embed only when
// mod-admin-ui is compiled in (C24); with mod-admin-ui off it leaves
// the WASM binary completely.
#[cfg(feature = "mod-admin-ui")]
#[derive(rust_embed::RustEmbed)]
#[folder = "assets/cloud-dist/"]
struct CloudAdminAssets;

const ADMIN_API_PATHS: &[&str] = &[
    "/admin/operators",
    "/admin/policies",
    "/admin/audit-log",
    "/admin/search",
    "/admin/deployments",
    "/admin/credential-health",
    "/admin/operators/keys",
    "/admin/region-switches",
    "/admin/signed-config",
    "/admin/licence/revoke",
];

fn content_type_for(mime: &str) -> String {
    if mime.starts_with("text/") || mime == "application/javascript" {
        format!("{mime}; charset=utf-8")
    } else {
        mime.to_string()
    }
}

/// Resolve a static UI asset path (`/admin`, `/admin/`, or `/assets/...`)
/// from the embedded cloud edition bundle.
#[cfg(feature = "mod-admin-ui")]
pub(crate) fn resolve_ui_asset(path: &str) -> Option<(String, Cow<'static, [u8]>)> {
    match path {
        "/admin" | "/admin/" => {
            let file = CloudAdminAssets::get("index.html")?;
            Some(("text/html; charset=utf-8".to_string(), file.data))
        }
        _ => {
            let rel = path.strip_prefix("/assets/")?;
            if rel.is_empty() || rel.contains("..") {
                return None;
            }
            let key = format!("assets/{rel}");
            let file = CloudAdminAssets::get(&key)?;
            Some((content_type_for(file.metadata.mimetype()), file.data))
        }
    }
}

#[cfg(not(feature = "mod-admin-ui"))]
pub(crate) fn resolve_ui_asset(_path: &str) -> Option<(String, Cow<'static, [u8]>)> {
    None
}

/// Whether an `/admin/*` GET request should fall back to the SPA shell.
/// Admin JSON API paths only fall back on browser HTML navigation
/// (`Accept: text/html` without `Authorization`); programmatic requests
/// fall through to `check_admin_auth`.
pub(crate) fn is_spa_fallback_path(path: &str, accepts_html: bool) -> bool {
    let Some(rest) = path.strip_prefix("/admin/") else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    if ADMIN_API_PATHS.contains(&path) {
        accepts_html
    } else {
        true
    }
}

pub(crate) fn static_asset(content_type: &str, body: &[u8]) -> Result<Response> {
    let mut resp = Response::from_bytes(body.to_vec())?;
    let headers = resp.headers_mut();
    headers.set("content-type", content_type)?;
    for (name, value) in sweeproute_core::security_headers::SECURITY_HEADERS {
        headers.set(name, value)?;
    }
    Ok(resp)
}

pub(crate) fn serve_ui_index() -> Result<Response> {
    let (mime, bytes) = resolve_ui_asset("/admin")
        .ok_or_else(|| worker::Error::RustError("admin UI bundle is not compiled in".into()))?;
    static_asset(&mime, &bytes)
}

/// Serve the cloud edition UI shell (`/admin/`, SPA deep links)
/// or its static bundle assets (`/assets/*`) when `mod-admin-ui` is enabled.
pub(crate) fn try_serve_ui(req: &Request) -> Result<Option<Response>> {
    if req.method() != Method::Get {
        return Ok(None);
    }
    let path = req.path();
    if let Some((mime, bytes)) = resolve_ui_asset(&path) {
        return Ok(Some(static_asset(&mime, &bytes)?));
    }
    let has_auth = !crate::auth::presented_bearer(req).is_empty();
    if !has_auth {
        let accepts_html = req
            .headers()
            .get("accept")
            .ok()
            .flatten()
            .is_some_and(|v| v.contains("text/html"));
        if is_spa_fallback_path(&path, accepts_html)
            && let Some((mime, bytes)) = resolve_ui_asset("/admin")
        {
            return Ok(Some(static_asset(&mime, &bytes)?));
        }
    }
    Ok(None)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CreateOperatorReq {
    pub(crate) name: String,
    pub(crate) operator_collector: String,
}

/// Pure validation (C21/C23): returns trimmed name + EIP-55 collector, or
/// `(field, message)` for a structured 400. No state is touched on error.
pub(crate) fn validate_create_operator(
    name: &str,
    operator_collector: &str,
) -> std::result::Result<(String, String), (&'static str, String)> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(("name", "name cannot be empty".to_string()));
    }
    if trimmed.chars().count() > 200 {
        return Err(("name", "name is too long".to_string()));
    }
    let addr =
        parse_address(operator_collector).map_err(|e| ("operatorCollector", e.to_string()))?;
    if addr == ZERO_ADDRESS {
        return Err((
            "operatorCollector",
            "operatorCollector cannot be zero".to_string(),
        ));
    }
    Ok((trimmed.to_string(), format_eip55(&addr)))
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OperatorRecord {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) operator_collector: String,
    pub(crate) status: String,
    pub(crate) policy_epoch: i64,
    pub(crate) created_at: String,
}

const OPERATOR_COLUMNS: &str = "id, name, operator_collector AS operatorCollector, status, \
    policy_epoch AS policyEpoch, created_at AS createdAt";

pub(crate) async fn create_operator(
    env: &Env,
    name: &str,
    operator_collector: &str,
) -> std::result::Result<OperatorRecord, crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    // Deterministic id from the unique collector: no uuid dependency in
    // the Worker, and a duplicate create conflicts instead of duplicating.
    let id = operator_collector.to_ascii_lowercase();
    // Duplicate is a 409 conflict; genuine storage failure stays 500.
    let existing = db
        .prepare("SELECT id FROM operators WHERE id = ?1 OR lower(operator_collector) = lower(?2)")
        .bind(&[id.clone().into(), operator_collector.into()])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?
        .first::<serde_json::Value>(None)
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    if existing.is_some() {
        return Err(crate::ApiError::Conflict(
            "operator already exists".to_string(),
        ));
    }
    let stmt = db
        .prepare(format!(
            "INSERT INTO operators (id, name, operator_collector) VALUES (?1, ?2, ?3) \
             RETURNING {OPERATOR_COLUMNS}"
        ))
        .bind(&[id.into(), name.into(), operator_collector.into()])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    stmt.first::<OperatorRecord>(None)
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?
        .ok_or_else(|| crate::ApiError::Internal("operator insert returned no row".to_string()))
}

pub(crate) async fn list_operators(
    env: &Env,
    params: &sweeproute_core::edge::PageParams,
) -> std::result::Result<(Vec<OperatorRecord>, Option<String>), crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let fetch = params.limit + 1;
    let stmt = match &params.cursor {
        None => db
            .prepare(format!(
                "SELECT {OPERATOR_COLUMNS} FROM operators \
                 ORDER BY created_at DESC, id DESC LIMIT ?1"
            ))
            .bind(&[(fetch as f64).into()])
            .map_err(|e| crate::ApiError::Internal(e.to_string()))?,
        Some(cursor) => {
            let Some((created_at, id)) = cursor.split_once('|') else {
                return Err(crate::ApiError::BadRequest("invalid cursor".to_string()));
            };
            db.prepare(format!(
                "SELECT {OPERATOR_COLUMNS} FROM operators \
                 WHERE created_at < ?1 OR (created_at = ?1 AND id < ?2) \
                 ORDER BY created_at DESC, id DESC LIMIT ?3"
            ))
            .bind(&[created_at.into(), id.into(), (fetch as f64).into()])
            .map_err(|e| crate::ApiError::Internal(e.to_string()))?
        }
    };
    let res = stmt
        .all()
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let rows = res
        .results::<OperatorRecord>()
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let page = sweeproute_core::edge::make_page(rows, params.limit, |r| {
        format!("{}|{}", r.created_at, r.id)
    });
    Ok((page.items, page.next_cursor))
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuditLogRecord {
    pub(crate) id: i64,
    pub(crate) chain_id: i64,
    pub(crate) operator_collector: String,
    pub(crate) recipient: String,
    pub(crate) old_flat_usd_micros: Option<i64>,
    pub(crate) new_flat_usd_micros: i64,
    pub(crate) old_platform_bps: Option<i64>,
    pub(crate) new_platform_bps: i64,
    pub(crate) old_operator_bps: Option<i64>,
    pub(crate) new_operator_bps: i64,
    pub(crate) actor: String,
    pub(crate) reason: Option<String>,
    pub(crate) created_at: String,
}

/// Audit limit is clamped, never trusted raw (same bound as the Axum path).
/// The clamp rule itself lives once in the edge crate (row 43).
pub(crate) fn clamp_audit_limit(raw: Option<i64>) -> i64 {
    sweeproute_core::edge::clamp_page_limit(raw, 100, 500)
}

pub(crate) async fn list_audit_log(
    env: &Env,
    limit: i64,
    after: Option<i64>,
) -> std::result::Result<(Vec<AuditLogRecord>, Option<String>), crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let fetch = limit + 1;
    let stmt = match after {
        None => db
            .prepare(
                "SELECT id, chain_id AS chainId, operator_collector AS operatorCollector, \
                 recipient, old_flat_usd_micros AS oldFlatUsdMicros, \
                 new_flat_usd_micros AS newFlatUsdMicros, old_platform_bps AS oldPlatformBps, \
                 new_platform_bps AS newPlatformBps, old_operator_bps AS oldOperatorBps, \
                 new_operator_bps AS newOperatorBps, actor, reason, created_at AS createdAt \
                 FROM fee_policy_audit_log ORDER BY id DESC LIMIT ?1",
            )
            .bind(&[(fetch as f64).into()])
            .map_err(|e| crate::ApiError::Internal(e.to_string()))?,
        Some(after) => db
            .prepare(
                "SELECT id, chain_id AS chainId, operator_collector AS operatorCollector, \
                 recipient, old_flat_usd_micros AS oldFlatUsdMicros, \
                 new_flat_usd_micros AS newFlatUsdMicros, old_platform_bps AS oldPlatformBps, \
                 new_platform_bps AS newPlatformBps, old_operator_bps AS oldOperatorBps, \
                 new_operator_bps AS newOperatorBps, actor, reason, created_at AS createdAt \
                 FROM fee_policy_audit_log WHERE id < ?1 ORDER BY id DESC LIMIT ?2",
            )
            .bind(&[(after as f64).into(), (fetch as f64).into()])
            .map_err(|e| crate::ApiError::Internal(e.to_string()))?,
    };
    let res = stmt
        .all()
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let rows = res
        .results::<AuditLogRecord>()
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let page = sweeproute_core::edge::make_page(rows, limit, |r| r.id.to_string());
    Ok((page.items, page.next_cursor))
}

#[derive(Deserialize)]
#[cfg(feature = "mod-admin-search")]
struct AuditSearchRow {
    seq: i64,
    actor: String,
    action: String,
    detail: String,
}

#[cfg(feature = "mod-admin-search")]
async fn search_audit(
    env: &Env,
    raw_query: &str,
) -> std::result::Result<Vec<sweeproute_core::admin_search::AuditSearchHit>, crate::ApiError> {
    let phrase = sweeproute_core::admin_search::fts_match_phrase(raw_query)
        .map_err(|_| crate::ApiError::BadRequest("invalid search query".to_string()))?;
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let rows = db
        .prepare(
            "SELECT l.seq AS seq, l.actor AS actor, l.action AS action, \
                    l.detail AS detail \
             FROM audit_search s JOIN control_audit_log l ON l.seq = s.rowid \
             WHERE audit_search MATCH ?1 ORDER BY l.seq DESC LIMIT 50",
        )
        .bind(&[phrase.into()])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?
        .all()
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?
        .results::<AuditSearchRow>()
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    rows.into_iter()
        .map(|row| {
            let seq =
                u64::try_from(row.seq).map_err(|e| crate::ApiError::Internal(e.to_string()))?;
            Ok(sweeproute_core::admin_search::AuditSearchHit {
                seq,
                actor: row.actor,
                action: row.action,
                detail: row.detail,
            })
        })
        .collect()
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FactoryDeploymentRecord {
    pub(crate) chain_id: i64,
    pub(crate) factory_address: String,
    pub(crate) init_code_hash: String,
    pub(crate) fee_policy_signer: String,
    pub(crate) platform_collector: String,
    #[serde(default)]
    pub(crate) deployed_at: Option<String>,
}

/// Pure validation (C21/C23): supported chain, non-zero factory, valid
/// hash and addresses, normalised to EIP-55. No state touched on error.
pub(crate) fn validate_deployment(
    mut rec: FactoryDeploymentRecord,
) -> std::result::Result<FactoryDeploymentRecord, (&'static str, String)> {
    let chain_u64 = u64::try_from(rec.chain_id)
        .ok()
        .filter(|c| find_chain(*c).is_some())
        .ok_or_else(|| ("chainId", format!("unsupported chainId: {}", rec.chain_id)))?;
    let _ = chain_u64;
    let factory =
        parse_address(&rec.factory_address).map_err(|e| ("factoryAddress", e.to_string()))?;
    if factory == ZERO_ADDRESS {
        return Err(("factoryAddress", "factoryAddress cannot be zero".into()));
    }
    rec.factory_address = format_eip55(&factory);
    let hash = parse_bytes32(&rec.init_code_hash).map_err(|e| ("initCodeHash", e.to_string()))?;
    if hash == [0u8; 32] {
        return Err(("initCodeHash", "initCodeHash cannot be zero".into()));
    }
    rec.init_code_hash = format!("0x{}", hex::encode(hash));
    let signer =
        parse_address(&rec.fee_policy_signer).map_err(|e| ("feePolicySigner", e.to_string()))?;
    if signer == ZERO_ADDRESS {
        return Err(("feePolicySigner", "feePolicySigner cannot be zero".into()));
    }
    rec.fee_policy_signer = format_eip55(&signer);
    let collector =
        parse_address(&rec.platform_collector).map_err(|e| ("platformCollector", e.to_string()))?;
    if collector == ZERO_ADDRESS {
        return Err((
            "platformCollector",
            "platformCollector cannot be zero".into(),
        ));
    }
    rec.platform_collector = format_eip55(&collector);
    // deployed_at is server-assigned in D1, never caller-supplied.
    rec.deployed_at = None;
    Ok(rec)
}

pub(crate) async fn list_deployments(
    env: &Env,
) -> std::result::Result<Vec<FactoryDeploymentRecord>, crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let stmt = db.prepare(
        "SELECT chain_id AS chainId, factory_address AS factoryAddress, \
         init_code_hash AS initCodeHash, fee_policy_signer AS feePolicySigner, \
         platform_collector AS platformCollector, deployed_at AS deployedAt \
         FROM factory_deployments ORDER BY chain_id ASC",
    );
    let res = stmt
        .all()
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    res.results::<FactoryDeploymentRecord>()
        .map_err(|e| crate::ApiError::Internal(e.to_string()))
}

pub(crate) async fn upsert_deployment(
    env: &Env,
    rec: &FactoryDeploymentRecord,
) -> std::result::Result<FactoryDeploymentRecord, crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let stmt = db
        .prepare(
            "INSERT INTO factory_deployments (chain_id, factory_address, init_code_hash, \
             fee_policy_signer, platform_collector, deployed_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, datetime('now')) \
             ON CONFLICT (chain_id) DO UPDATE SET \
             factory_address = excluded.factory_address, \
             init_code_hash = excluded.init_code_hash, \
             fee_policy_signer = excluded.fee_policy_signer, \
             platform_collector = excluded.platform_collector, \
             deployed_at = datetime('now')",
        )
        .bind(&[
            (rec.chain_id as f64).into(),
            rec.factory_address.clone().into(),
            rec.init_code_hash.clone().into(),
            rec.fee_policy_signer.clone().into(),
            rec.platform_collector.clone().into(),
        ])
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    stmt.run()
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    // Return the stored row so deployedAt is the server-assigned value.
    list_deployments(env)
        .await?
        .into_iter()
        .find(|d| d.chain_id == rec.chain_id)
        .ok_or_else(|| crate::ApiError::Internal("deployment upsert did not persist".to_string()))
}

/// One credential-health row as the console reads it (C6): the
/// deployed-Worker twin of the shadow control plane's
/// `SecretHealthRow` (`shadow/worker/src/services.rs`). Metadata
/// only — a name, a SHA-256 fingerprint, a status, an optional
/// expiry, and the report time. No secret value can appear here:
/// the table has no column that could hold one.
#[cfg(feature = "mod-admin-credential-health")]
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialHealthRow {
    pub(crate) operator_id: String,
    pub(crate) operator_name: String,
    pub(crate) name: String,
    pub(crate) fingerprint: String,
    pub(crate) status: String,
    pub(crate) expires_at: Option<i64>,
    pub(crate) reported_at: i64,
}

/// Admin list: latest credential-health report per operator and
/// secret name (the table's primary key is (operator_id, name), so
/// every stored row is already the latest report), joined with the
/// operator name so the console needs no second lookup per row.
/// Same query the shadow Worker serves for this route.
#[cfg(feature = "mod-admin-credential-health")]
pub(crate) async fn list_credential_health(
    env: &Env,
) -> std::result::Result<Vec<CredentialHealthRow>, crate::ApiError> {
    let db = env
        .d1("DB")
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    let stmt = db.prepare(
        "SELECT s.operator_id AS operatorId, o.name AS operatorName, \
         s.name AS name, s.fingerprint AS fingerprint, s.status AS status, \
         s.expires_at AS expiresAt, s.reported_at AS reportedAt \
         FROM credential_health s JOIN operators o ON o.id = s.operator_id \
         ORDER BY s.operator_id, s.name LIMIT 100",
    );
    let res = stmt
        .all()
        .await
        .map_err(|e| crate::ApiError::Internal(e.to_string()))?;
    res.results::<CredentialHealthRow>()
        .map_err(|e| crate::ApiError::Internal(e.to_string()))
}

/// Dispatch admin operators/audit/deployments routes. Returns `None`
/// for any other path so the main router keeps ownership. Caller has
/// already authorised the distinct admin token (C22.E2).
/// Register the admin routes on the worker crate's Router
/// (hand-rolled list row 32; this replaced the hand
/// `(method, path)` match that returned `Option<Response>`).
/// Feature-off modules register nothing, exactly as the match
/// arms were compiled out before.
pub(crate) fn register(router: worker::Router<'_, ()>) -> worker::Router<'_, ()> {
    #[cfg(feature = "mod-admin-operators")]
    let router = router.get_async("/admin/operators", |req, ctx| async move {
        let params = sweeproute_core::edge::page_params(
            req.url().ok().as_ref().and_then(|u| u.query()),
            100,
            500,
        );
        match list_operators(&ctx.env, &params).await {
            Ok((list, next_cursor)) => crate::ok_json(
                &ctx.env,
                &serde_json::json!({ "operators": list, "nextCursor": next_cursor }),
            ),
            Err(e) => e.into_response(&ctx.env),
        }
    });
    #[cfg(feature = "mod-admin-operators")]
    let router = router.post_async("/admin/operators", |mut req, ctx| async move {
        let body: CreateOperatorReq =
            match crate::validation::read_json_body(&mut req, &ctx.env).await? {
                Ok(b) => b,
                Err(resp) => return Ok(resp),
            };
        let (name, collector) = match validate_create_operator(&body.name, &body.operator_collector)
        {
            Ok(v) => v,
            Err((field, msg)) => {
                return crate::validation::err_field_json(&ctx.env, field, msg);
            }
        };
        match create_operator(&ctx.env, &name, &collector).await {
            Ok(rec) => Ok(crate::ok_json(&ctx.env, &rec)?.with_status(201)),
            Err(e) => e.into_response(&ctx.env),
        }
    });
    #[cfg(feature = "mod-admin-audit")]
    let router = router.get_async("/admin/audit-log", |req, ctx| async move {
        let raw_limit = req
            .url()
            .ok()
            .and_then(|u| crate::validation::query_param(&u, "limit"));
        let limit = match raw_limit.as_deref() {
            None => None,
            Some(v) => match v.parse::<i64>() {
                Ok(n) => Some(n),
                Err(_) => {
                    return crate::validation::err_field_json(
                        &ctx.env,
                        "limit",
                        "limit must be an integer",
                    );
                }
            },
        };
        let raw_cursor = req
            .url()
            .ok()
            .and_then(|u| crate::validation::query_param(&u, "cursor"));
        let after = match raw_cursor.as_deref() {
            None => None,
            Some(v) => match sweeproute_core::edge::cursor_i64(v) {
                Some(n) => Some(n),
                None => {
                    return crate::validation::err_field_json(
                        &ctx.env,
                        "cursor",
                        "cursor must be an integer",
                    );
                }
            },
        };
        match list_audit_log(&ctx.env, clamp_audit_limit(limit), after).await {
            Ok((logs, next_cursor)) => crate::ok_json(
                &ctx.env,
                &serde_json::json!({ "auditLogs": logs, "nextCursor": next_cursor }),
            ),
            Err(e) => e.into_response(&ctx.env),
        }
    });
    #[cfg(feature = "mod-admin-search")]
    let router = router.get_async("/admin/search", |req, ctx| async move {
        let raw_query = req
            .url()
            .ok()
            .and_then(|url| crate::validation::query_param(&url, "q"))
            .unwrap_or_default();
        match search_audit(&ctx.env, &raw_query).await {
            Ok(results) => crate::ok_json(&ctx.env, &serde_json::json!({ "results": results })),
            Err(e) => e.into_response(&ctx.env),
        }
    });
    #[cfg(feature = "mod-admin-deployments")]
    let router = router.get_async("/admin/deployments", |_req, ctx| async move {
        match list_deployments(&ctx.env).await {
            Ok(list) => crate::ok_json(&ctx.env, &serde_json::json!({ "deployments": list })),
            Err(e) => e.into_response(&ctx.env),
        }
    });
    #[cfg(feature = "mod-admin-credential-health")]
    let router = router.get_async("/admin/credential-health", |_req, ctx| async move {
        match list_credential_health(&ctx.env).await {
            Ok(list) => crate::ok_json(&ctx.env, &serde_json::json!({ "credentialHealth": list })),
            Err(e) => e.into_response(&ctx.env),
        }
    });
    #[cfg(feature = "mod-admin-deployments")]
    let router = router.put_async("/admin/deployments", |mut req, ctx| async move {
        let body: FactoryDeploymentRecord =
            match crate::validation::read_json_body(&mut req, &ctx.env).await? {
                Ok(b) => b,
                Err(resp) => return Ok(resp),
            };
        let rec = match validate_deployment(body) {
            Ok(v) => v,
            Err((field, msg)) => {
                return crate::validation::err_field_json(&ctx.env, field, msg);
            }
        };
        match upsert_deployment(&ctx.env, &rec).await {
            Ok(stored) => crate::ok_json(
                &ctx.env,
                &serde_json::json!({ "status": "updated", "deployment": stored }),
            ),
            Err(e) => e.into_response(&ctx.env),
        }
    });
    router
}
