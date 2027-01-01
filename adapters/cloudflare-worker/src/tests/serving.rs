#[test]
fn u0_cloud_edition_bundle_resolves_shell_and_all_requested_assets() {
    let (html_mime, html_bytes) =
        crate::admin::resolve_ui_asset("/admin").expect("GET /admin must resolve to index.html");
    assert!(
        html_mime.starts_with("text/html"),
        "expected HTML mime, got {html_mime}"
    );
    let html = std::str::from_utf8(&html_bytes).expect("index.html must be UTF-8");
    assert!(html.contains("<div id=\"root\"></div>"));
    assert!(!html.contains("ADMIN_AUTH_TOKEN"));
    assert!(!html.contains("localStorage"));

    let (_, slash_bytes) =
        crate::admin::resolve_ui_asset("/admin/").expect("GET /admin/ must resolve to index.html");
    assert_eq!(slash_bytes.as_ref(), html_bytes.as_ref());

    // Every asset path referenced by index.html must be served.
    let mut referenced = Vec::new();
    for attr in ["src=\"", "href=\""] {
        let mut rest = html;
        while let Some(idx) = rest.find(attr) {
            let after = &rest[idx + attr.len()..];
            if let Some(end) = after.find('"') {
                referenced.push(&after[..end]);
                rest = &after[end + 1..];
            } else {
                break;
            }
        }
    }
    assert!(
        !referenced.is_empty(),
        "cloud edition index.html must reference built JS/CSS assets"
    );
    for path in referenced {
        let (mime, bytes) = crate::admin::resolve_ui_asset(path)
            .unwrap_or_else(|| panic!("asset path {path} requested by index.html must be served"));
        assert!(!bytes.is_empty(), "asset {path} must not be empty");
        if path.ends_with(".js") {
            assert!(
                mime.contains("javascript"),
                "JS asset {path} got unexpected mime {mime}"
            );
        } else if path.ends_with(".css") {
            assert!(
                mime.starts_with("text/css"),
                "CSS asset {path} got unexpected mime {mime}"
            );
        }
    }

    // Missing assets and removed old console paths must not resolve.
    assert!(crate::admin::resolve_ui_asset("/assets/does-not-exist.js").is_none());
    assert!(crate::admin::resolve_ui_asset("/admin.css").is_none());
    assert!(crate::admin::resolve_ui_asset("/admin.js").is_none());
}

#[test]
fn u0_cloud_edition_spa_fallback_preserves_api_auth() {
    use crate::admin::is_spa_fallback_path;

    assert!(is_spa_fallback_path("/admin/login", false));
    assert!(is_spa_fallback_path("/admin/overview", false));
    assert!(is_spa_fallback_path("/admin/keys", false));

    // Admin JSON API routes must NOT fall back to SPA on programmatic requests,
    // so unauthenticated API calls still hit check_admin_auth (401).
    for api_path in [
        "/admin/operators",
        "/admin/policies",
        "/admin/audit-log",
        "/admin/search",
        "/admin/deployments",
        "/admin/operators/keys",
        "/admin/region-switches",
        "/admin/signed-config",
        "/admin/licence/revoke",
    ] {
        assert!(
            !is_spa_fallback_path(api_path, false),
            "{api_path} without Accept: text/html must not SPA-fallback"
        );
        assert!(
            is_spa_fallback_path(api_path, true),
            "{api_path} browser navigation (Accept: text/html, no auth) should SPA-fallback"
        );
    }

    // Non-console routes never SPA-fallback.
    assert!(!is_spa_fallback_path("/health", true));
    assert!(!is_spa_fallback_path("/chains", true));
    assert!(!is_spa_fallback_path("/assets/missing.js", true));
}
