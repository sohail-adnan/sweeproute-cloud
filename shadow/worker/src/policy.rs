//! Casbin authorization for the shadow control plane (packet 2).
//!
//! Proof record, 2026-12-29, Rust 1.101.0: casbin 3.0.0 with
//! default features FAILS on wasm32-unknown-unknown (its tokio
//! build errors with "Only features sync,macros,io-util,rt,time
//! are supported on wasm"), and casbin with no runtime feature
//! does not compile at all (its config parser references runtime
//! io types). casbin 3.0.0 with `default-features = false` plus
//! `runtime-async-std` PASSES `cargo check --target
//! wasm32-unknown-unknown` in this crate, and its decision matrix
//! is test-proven natively below. Measured bundle cost when the
//! enforcer is wired into the request path: about +1.83 MB raw
//! .wasm (2,993,635 bytes total against a 1,165,685-byte
//! baseline, release profile). A deployed-Worker start proof
//! (worker-build bundle plus a workerd run) is still outstanding,
//! so `mod-policy` stays OUT of the default features: the request
//! path uses Casbin only when the feature is compiled in, and the
//! compiled-out path is the typed policy in the shadow core
//! (`Identity::require`, `resolve_admin_identity`). That choice is
//! explicit in `handle`, never a silent fall back: the two paths
//! are held to the same allow/deny matrix by the tests here and
//! in the shadow core.
//!
//! Model: RBAC with domains, the same shape as the node Casbin
//! model. Request = (subject, domain, object, action); operator
//! subjects are key scopes inside the operator domain, admin
//! subjects are the named and legacy admin roles in the platform
//! domain. Deny is by absence: a route with no policy row denies.

use casbin::{CoreApi, DefaultModel, Enforcer, StringAdapter};
use sweeproute_cloud_shadow::{AdminIdentity, Identity, Scope};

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
/// non-approval routes, so approval routes (packet 3b) deny the
/// legacy identity by absence.
const POLICY: &str = r#"
p, scope:config-read, *, /operator/config, GET
p, scope:heartbeat-write, *, /operator/heartbeat, POST
p, scope:catchup-write, *, /operator/catchup, POST
p, admin-named, platform, /admin/*, *
p, admin-legacy, platform, /admin/operators, GET
p, admin-legacy, platform, /admin/operators, POST
p, admin-legacy, platform, /admin/operators/keys, POST
p, admin-legacy, platform, /admin/operators/keys, DELETE
p, admin-legacy, platform, /admin/signed-config, POST
p, admin-legacy, platform, /admin/licence/revoke, POST
p, admin-legacy, platform, /admin/policies, GET
p, admin-legacy, platform, /admin/policies, PUT
p, admin-legacy, platform, /admin/audit-log, GET
p, admin-legacy, platform, /admin/deployments, GET
p, admin-legacy, platform, /admin/deployments, PUT
"#;

fn scope_role(scope: Scope) -> &'static str {
    match scope {
        Scope::ConfigRead => "scope:config-read",
        Scope::HeartbeatWrite => "scope:heartbeat-write",
        Scope::CatchupWrite => "scope:catchup-write",
    }
}

async fn enforcer_for(identity: &Identity) -> Result<Enforcer, casbin::Error> {
    let mut policy = String::from(POLICY);
    for scope in &identity.scopes {
        policy.push_str(&format!(
            "g, key:{}, {}, {}\n",
            identity.operator_id,
            scope_role(*scope),
            identity.operator_id
        ));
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
    let model = match DefaultModel::from_str(MODEL).await {
        Ok(m) => m,
        Err(_) => return false,
    };
    let enforcer = match Enforcer::new(model, StringAdapter::new(POLICY)).await {
        Ok(e) => e,
        Err(_) => return false,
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
        assert!(async_std::task::block_on(operator_allowed(
            &id,
            "GET",
            "/operator/config"
        )));
        assert!(async_std::task::block_on(operator_allowed(
            &id,
            "POST",
            "/operator/heartbeat"
        )));
        // No catchup scope: denied by absence.
        assert!(!async_std::task::block_on(operator_allowed(
            &id,
            "POST",
            "/operator/catchup"
        )));
        // Right scope, wrong method: denied.
        assert!(!async_std::task::block_on(operator_allowed(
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
        assert!(async_std::task::block_on(admin_allowed(
            &named,
            "PUT",
            "/admin/policies"
        )));
        assert!(async_std::task::block_on(admin_allowed(
            &legacy,
            "PUT",
            "/admin/policies"
        )));
        // Approval routes exist only in the named role's wildcard.
        assert!(async_std::task::block_on(admin_allowed(
            &named,
            "POST",
            "/admin/policies/drafts/approve"
        )));
        assert!(!async_std::task::block_on(admin_allowed(
            &legacy,
            "POST",
            "/admin/policies/drafts/approve"
        )));
        // Packet 3b approval routes (fee drafts and pending
        // actions): named may use all of them, legacy none.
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
                async_std::task::block_on(admin_allowed(&named, method, path)),
                "named admin must reach {method} {path}"
            );
            assert!(
                !async_std::task::block_on(admin_allowed(&legacy, method, path)),
                "legacy admin must be denied {method} {path}"
            );
        }
        // Region-switch routes (CORE-16.E10): the named role's
        // wildcard covers them; the legacy role is deliberately
        // NOT enumerated for them, so it denies by absence,
        // matching the approvals precedent.
        for (method, path) in [
            ("GET", "/admin/region-switches"),
            ("PUT", "/admin/region-switches"),
            ("DELETE", "/admin/region-switches"),
        ] {
            assert!(
                async_std::task::block_on(admin_allowed(&named, method, path)),
                "named admin must reach {method} {path}"
            );
            assert!(
                !async_std::task::block_on(admin_allowed(&legacy, method, path)),
                "legacy admin must be denied {method} {path}"
            );
        }
        // The legacy role holds only enumerated routes: anything
        // else denies by absence. (The named role's wildcard also
        // covers future admin routes; route existence itself is
        // decided by the router before auth, so an unknown path
        // still answers 404 in the request path.)
        assert!(!async_std::task::block_on(admin_allowed(
            &legacy,
            "GET",
            "/admin/nope"
        )));
    }
}
