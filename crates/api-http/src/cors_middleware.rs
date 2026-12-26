//! Axum translation of the shared strict-CORS decision
//! (CONTRACTS.md C4.R4/C4.E3). The decision itself lives in
//! `sweeproute_core::cors`; this module only maps it to HTTP.

use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::{header::HeaderName, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use sweeproute_core::cors::{CorsAllowlist, CorsDecision};

/// Translate the shared strict-CORS decision to HTTP. Preflights are answered
/// here (listed: `204` exact grant; unlisted: `403` with no grant) and never
/// reach auth or handlers; actual requests run, then gain the exact listed
/// origin or none, plus `Vary: Origin`.
pub(crate) async fn strict_cors(
    State(allowlist): State<Arc<CorsAllowlist>>,
    req: Request,
    next: Next,
) -> Response {
    let origin = req
        .headers()
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let preflight_method = if req.method() == Method::OPTIONS {
        req.headers()
            .get("access-control-request-method")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    } else {
        None
    };
    let preflight_headers = req
        .headers()
        .get("access-control-request-headers")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let decision = allowlist.decide(
        origin.as_deref(),
        preflight_method.as_deref(),
        preflight_headers.as_deref(),
    );
    match decision {
        CorsDecision::PreflightAllowed { .. } => cors_response(StatusCode::NO_CONTENT, &decision),
        CorsDecision::PreflightRefused => cors_response(StatusCode::FORBIDDEN, &decision),
        CorsDecision::Actual { .. } | CorsDecision::NotCors => {
            let mut resp = next.run(req).await;
            apply_cors_headers(resp.headers_mut(), &decision);
            resp
        }
    }
}

pub(crate) fn cors_response(status: StatusCode, decision: &CorsDecision) -> Response {
    let mut resp = if status == StatusCode::FORBIDDEN {
        (status, Json(json!({ "error": "origin not allowed" }))).into_response()
    } else {
        status.into_response()
    };
    apply_cors_headers(resp.headers_mut(), decision);
    resp
}

fn apply_cors_headers(headers: &mut HeaderMap, decision: &CorsDecision) {
    for (name, value) in decision.response_headers() {
        let Ok(name) = name.parse::<HeaderName>() else {
            continue;
        };
        if name == axum::http::header::VARY {
            // Merge with any Vary the handler set instead of replacing it.
            let merged = match headers.get(&name).and_then(|v| v.to_str().ok()) {
                Some(existing)
                    if !existing
                        .split(',')
                        .any(|part| part.trim().eq_ignore_ascii_case("origin")) =>
                {
                    format!("{existing}, {value}")
                }
                Some(existing) => existing.to_string(),
                None => value,
            };
            if let Ok(value) = merged.parse::<HeaderValue>() {
                headers.insert(name, value);
            }
        } else if let Ok(value) = value.parse::<HeaderValue>() {
            headers.insert(name, value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cors_middleware_translation_refuses_unlisted_and_grants_listed() {
        let allowlist = CorsAllowlist::parse(Some("https://app.example.com"));
        let refused = allowlist.decide(Some("https://evil.example.com"), Some("POST"), None);
        let resp = cors_response(StatusCode::FORBIDDEN, &refused);
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(resp.headers().get("access-control-allow-origin").is_none());
        assert!(resp
            .headers()
            .get("vary")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Origin"));

        let allowed = allowlist.decide(
            Some("https://app.example.com"),
            Some("POST"),
            Some("authorization"),
        );
        let resp = cors_response(StatusCode::NO_CONTENT, &allowed);
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            resp.headers()
                .get("access-control-allow-origin")
                .unwrap()
                .to_str()
                .unwrap(),
            "https://app.example.com"
        );
        assert!(resp
            .headers()
            .get("access-control-allow-credentials")
            .is_none());
    }
}
