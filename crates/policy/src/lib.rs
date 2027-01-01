//! Casbin authorization for the SweepRoute cloud control plane:
//! the single home of the policy, shared by the live Cloudflare
//! Worker adapter (`adapters/cloudflare-worker`) and the shadow
//! Worker (`shadow/worker`). Both workers used to carry a copy of
//! this file; the copies are deleted and both depend on this
//! crate, so the allow/deny matrix can never drift.
//!
//! Runtime proof record, 2026-12-29 (shadow packet 2), re-verified
//! 2026-12-30 (C-C2-FIX2): casbin 3.0.0 (the latest release) offers
//! exactly two runtime features. `runtime-tokio` FAILS on
//! wasm32-unknown-unknown (tokio errors with "Only features
//! sync,macros,io-util,rt,time are supported on wasm", because
//! casbin's tokio feature enables tokio/fs), and casbin with no
//! runtime feature does not compile at all (its config parser
//! references runtime io types). `runtime-async-std` PASSES
//! `cargo check --target wasm32-unknown-unknown`, so it is the
//! only runtime that builds for the Worker target. Its cost is
//! two unmaintained-transitive advisories, exempted narrowly in
//! `deny.toml` and `.cargo/audit.toml` (RUSTSEC-2025-0052
//! async-std, RUSTSEC-2026-0441 pin-utils): async-std is used by
//! casbin only as the async runtime shim behind its file/string
//! adapters, never to run tasks in the Worker, and pin-utils is
//! a macro-only transitive of it. The direct dev-dependency on
//! async-std that the copies used for test `block_on` is gone:
//! tests block on with futures-lite, which is maintained and
//! already in the tree via the Worker stack. Measured bundle
//! cost when the enforcer is wired into the request path: about
//! +1.83 MB raw .wasm (2,993,635 bytes total against a
//! 1,165,685-byte baseline, release profile, 2026-12-29).
//!
//! Model: RBAC with domains, the same shape as the node Casbin
//! model. Request = (subject, domain, object, action); operator
//! subjects are key scopes inside the operator domain, admin
//! subjects are the named and legacy admin roles in the platform
//! domain. Deny is by absence: a route with no policy row denies,
//! and any engine error fails closed.

use casbin::{CoreApi, DefaultModel, Enforcer, StringAdapter};
use serde::{Deserialize, Serialize};

/// Operator key scopes matching the control-plane vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    ConfigRead,
    HeartbeatWrite,
    CatchupWrite,
}

/// Authenticated operator identity with its granted scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub operator_id: String,
    pub scopes: Vec<Scope>,
}

/// Platform admin identity resolved from the presented bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminIdentity {
    pub id: String,
    pub named: bool,
}

const MODEL: &str = r#"
[request_definition]
r = sub, dom, obj, act

[policy_definition]
p = sub, dom, obj, act

[role_definition]
g = _, _, _

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = g(r.sub, p.sub, r.dom) && keyMatch(r.dom, p.dom) && keyMatch2(r.obj, p.obj) && (r.act == p.act || p.act == "*")
"#;

/// Static policy rows. Operator scope roles live in the operator
/// domain (the concrete operator id is the request domain, so one
/// operator's key can never act in another operator's domain).
/// Admin roles live in the platform domain: the named role holds
/// the /admin wildcard, the legacy role holds only the enumerated
/// non-approval routes, so approval routes deny the legacy
/// identity by absence.
const POLICY: &str = r#"
p, scope:config-read, *, /operator/config, GET
p, scope:heartbeat-write, *, /operator/heartbeat, POST
p, scope:heartbeat-write, *, /operator/credential-health, POST
p, scope:catchup-write, *, /operator/catchup, POST
p, admin-named, platform, /admin/*, *
p, admin-legacy, platform, /admin/operators, GET
p, admin-legacy, platform, /admin/operators, POST
p, admin-legacy, platform, /admin/operators/keys, GET
p, admin-legacy, platform, /admin/operators/keys, POST
p, admin-legacy, platform, /admin/operators/keys, DELETE
p, admin-legacy, platform, /admin/signed-config, POST
p, admin-legacy, platform, /admin/licence/revoke, POST
p, admin-legacy, platform, /admin/policies, GET
p, admin-legacy, platform, /admin/policies, PUT
p, admin-legacy, platform, /admin/audit-log, GET
p, admin-legacy, platform, /admin/search, GET
p, admin-legacy, platform, /admin/credential-health, GET
p, admin-legacy, platform, /admin/deployments, GET
p, admin-legacy, platform, /admin/deployments, PUT
p, admin-named, platform, /mcp, POST
p, admin-legacy, platform, /mcp, POST
"#;

fn scope_role(scope: Scope) -> &'static str {
    match scope {
        Scope::ConfigRead => "scope:config-read",
        Scope::HeartbeatWrite => "scope:heartbeat-write",
        Scope::CatchupWrite => "scope:catchup-write",
    }
}

async fn enforcer_for(identity: &Identity) -> Result<Enforcer, casbin::Error> {
    use std::fmt::Write as _;
    let mut policy = String::from(POLICY);
    for scope in &identity.scopes {
        let _ = writeln!(
            policy,
            "g, key:{}, {}, {}",
            identity.operator_id,
            scope_role(*scope),
            identity.operator_id
        );
    }
    let model = DefaultModel::from_str(MODEL).await?;
    Enforcer::new(model, StringAdapter::new(policy)).await
}

/// Operator scope decision through Casbin. Any engine failure
/// denies: authorization fails closed, never open.
pub async fn operator_allowed(identity: &Identity, method: &str, path: &str) -> bool {
    let subject = format!("key:{}", identity.operator_id);
    match enforcer_for(identity).await {
        Ok(enforcer) => enforcer
            .enforce((
                subject.as_str(),
                identity.operator_id.as_str(),
                path,
                method,
            ))
            .unwrap_or(false),
        Err(_) => false,
    }
}

/// Admin route decision through Casbin: the named role may use
/// every admin route including approval routes; the legacy role
/// only the enumerated non-approval routes.
pub async fn admin_allowed(identity: &AdminIdentity, method: &str, path: &str) -> bool {
    let role = if identity.named {
        "admin-named"
    } else {
        "admin-legacy"
    };
    let Ok(model) = DefaultModel::from_str(MODEL).await else {
        return false;
    };
    let Ok(enforcer) = Enforcer::new(model, StringAdapter::new(POLICY)).await else {
        return false;
    };
    enforcer
        .enforce((role, "platform", path, method))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(scopes: Vec<Scope>) -> Identity {
        Identity {
            operator_id: "op-a".into(),
            scopes,
        }
    }

    #[test]
    fn operator_scope_matrix() {
        let id = identity(vec![Scope::ConfigRead, Scope::HeartbeatWrite]);
        assert!(futures_lite::future::block_on(operator_allowed(
            &id,
            "GET",
            "/operator/config"
        )));
        assert!(futures_lite::future::block_on(operator_allowed(
            &id,
            "POST",
            "/operator/heartbeat"
        )));
        // Credential-health ingest (C6 port) rides the same
        // heartbeat-write scope as the shadow gateway rule.
        assert!(futures_lite::future::block_on(operator_allowed(
            &id,
            "POST",
            "/operator/credential-health"
        )));
        // A config-read-only key does not gain the ingest write.
        let reader = identity(vec![Scope::ConfigRead]);
        assert!(!futures_lite::future::block_on(operator_allowed(
            &reader,
            "POST",
            "/operator/credential-health"
        )));
        // Right scope, wrong method: the ingest is POST-only.
        assert!(!futures_lite::future::block_on(operator_allowed(
            &id,
            "GET",
            "/operator/credential-health"
        )));
        // No catchup scope: denied by absence.
        assert!(!futures_lite::future::block_on(operator_allowed(
            &id,
            "POST",
            "/operator/catchup"
        )));
        // Right scope, wrong method: denied.
        assert!(!futures_lite::future::block_on(operator_allowed(
            &id,
            "POST",
            "/operator/config"
        )));
    }

    #[test]
    fn admin_matrix_named_vs_legacy() {
        let named = AdminIdentity {
            id: "alice".into(),
            named: true,
        };
        let legacy = AdminIdentity {
            id: "legacy-admin".into(),
            named: false,
        };
        assert!(futures_lite::future::block_on(admin_allowed(
            &named,
            "PUT",
            "/admin/policies"
        )));
        assert!(futures_lite::future::block_on(admin_allowed(
            &legacy,
            "PUT",
            "/admin/policies"
        )));
        assert!(futures_lite::future::block_on(admin_allowed(
            &named,
            "GET",
            "/admin/search"
        )));
        assert!(futures_lite::future::block_on(admin_allowed(
            &legacy,
            "GET",
            "/admin/search"
        )));
        // Approval routes exist only in the named role's wildcard.
        assert!(futures_lite::future::block_on(admin_allowed(
            &named,
            "POST",
            "/admin/policies/drafts/approve"
        )));
        assert!(!futures_lite::future::block_on(admin_allowed(
            &legacy,
            "POST",
            "/admin/policies/drafts/approve"
        )));
        // Approval routes (fee drafts and pending actions):
        // named may use all of them, legacy none.
        for (method, path) in [
            ("POST", "/admin/policies/drafts"),
            ("GET", "/admin/policies/drafts"),
            ("POST", "/admin/policies/drafts/preview"),
            ("POST", "/admin/policies/drafts/submit"),
            ("POST", "/admin/policies/drafts/apply"),
            ("POST", "/admin/approvals"),
            ("GET", "/admin/approvals"),
            ("POST", "/admin/approvals/approve"),
        ] {
            assert!(
                futures_lite::future::block_on(admin_allowed(&named, method, path)),
                "named admin must reach {method} {path}"
            );
            assert!(
                !futures_lite::future::block_on(admin_allowed(&legacy, method, path)),
                "legacy admin must be denied {method} {path}"
            );
        }
        // Region-switch routes: the named role's wildcard covers
        // them; the legacy role is deliberately NOT enumerated
        // for them, so it denies by absence, matching the
        // approvals precedent.
        for (method, path) in [
            ("GET", "/admin/region-switches"),
            ("PUT", "/admin/region-switches"),
            ("DELETE", "/admin/region-switches"),
        ] {
            assert!(
                futures_lite::future::block_on(admin_allowed(&named, method, path)),
                "named admin must reach {method} {path}"
            );
            assert!(
                !futures_lite::future::block_on(admin_allowed(&legacy, method, path)),
                "legacy admin must be denied {method} {path}"
            );
        }
        // Credential-health (C6 port): a read-only metadata list,
        // enumerated for the legacy role like the other admin GET
        // lists (keys, audit log, deployments). Only GET is
        // enumerated, so any write method denies by absence.
        for identity in [&named, &legacy] {
            assert!(
                futures_lite::future::block_on(admin_allowed(
                    identity,
                    "GET",
                    "/admin/credential-health"
                )),
                "admin must reach GET /admin/credential-health"
            );
        }
        assert!(
            !futures_lite::future::block_on(admin_allowed(
                &legacy,
                "POST",
                "/admin/credential-health"
            )),
            "legacy admin must be denied POST /admin/credential-health"
        );
        // The ingest write is operator-scoped only: neither admin
        // role gains POST /operator/credential-health by accident
        // (the admin wildcard covers /admin/* paths only).
        for identity in [&named, &legacy] {
            assert!(
                !futures_lite::future::block_on(admin_allowed(
                    identity,
                    "POST",
                    "/operator/credential-health"
                )),
                "admin must be denied POST /operator/credential-health"
            );
        }
        // The legacy role holds only enumerated routes: anything
        // else denies by absence. (The named role's wildcard also
        // covers future admin routes; route existence itself is
        // decided by the router before auth, so an unknown path
        // still answers 404 in the request path.)
        assert!(!futures_lite::future::block_on(admin_allowed(
            &legacy,
            "GET",
            "/admin/nope"
        )));
    }
}
