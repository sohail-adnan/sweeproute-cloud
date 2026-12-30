//! Casbin authorization for the Cloudflare Worker adapter (P13,
//! ported from `shadow/worker/src/policy.rs`).
//!
//! Model: RBAC with domains. Request = (subject, domain, object,
//! action); operator subjects are key scopes inside the operator
//! domain, admin subjects are the named and legacy admin roles in
//! the platform domain. Deny is by absence: a route with no policy
//! row denies, and any engine error fails closed.

use casbin::{CoreApi, DefaultModel, Enforcer, StringAdapter};

/// Operator key scopes matching the shadow control-plane vocabulary.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Scope {
    ConfigRead,
    HeartbeatWrite,
    CatchupWrite,
}

/// Authenticated operator identity with its granted scopes.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Identity {
    pub(crate) operator_id: String,
    pub(crate) scopes: Vec<Scope>,
}

/// Platform admin identity resolved from the presented bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdminIdentity {
    #[allow(dead_code)]
    pub(crate) id: String,
    pub(crate) named: bool,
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
/// non-approval routes, so approval and unenumerated routes deny the
/// legacy identity by absence.
const POLICY: &str = r"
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
";

#[cfg_attr(not(test), allow(dead_code))]
fn scope_role(scope: Scope) -> &'static str {
    match scope {
        Scope::ConfigRead => "scope:config-read",
        Scope::HeartbeatWrite => "scope:heartbeat-write",
        Scope::CatchupWrite => "scope:catchup-write",
    }
}

#[cfg_attr(not(test), allow(dead_code))]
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
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn operator_allowed(identity: &Identity, method: &str, path: &str) -> bool {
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
pub(crate) async fn admin_allowed(identity: &AdminIdentity, method: &str, path: &str) -> bool {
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
        assert!(!async_std::task::block_on(admin_allowed(
            &legacy,
            "GET",
            "/admin/nope"
        )));
    }
}
