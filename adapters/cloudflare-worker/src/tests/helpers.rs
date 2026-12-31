use std::cell::RefCell;
use sweeproute_core::FeePolicyConfig;
use sweeproute_core::edge::PageParams;
use sweeproute_fee_terms::UpsertPolicyReq;

use crate::ApiError;
use crate::admin::{AuditLogRecord, FactoryDeploymentRecord, OperatorRecord};
use crate::mcp::{BoxFuture, McpBackend};
use crate::modules::OperatorModule;

pub(super) struct MockBackend {
    pub(super) disabled_module: Option<&'static str>,
    pub(super) duplicate_operator: bool,
    pub(super) conflict_deployment: bool,
    pub(super) last_policy_actor: RefCell<Option<String>>,
}

impl McpBackend for MockBackend {
    fn module_enabled(&self, module: &OperatorModule) -> bool {
        self.disabled_module != Some(module.name)
    }

    fn list_operators<'a>(
        &'a self,
        params: &'a PageParams,
    ) -> BoxFuture<'a, std::result::Result<(Vec<OperatorRecord>, Option<String>), ApiError>> {
        Box::pin(async move {
            Ok((
                vec![OperatorRecord {
                    id: "0x1111111111111111111111111111111111111111".to_string(),
                    name: format!("op-limit-{}", params.limit),
                    operator_collector: "0x1111111111111111111111111111111111111111".to_string(),
                    status: "active".to_string(),
                    policy_epoch: 1,
                    created_at: "2026-12-30T00:00:00Z".to_string(),
                }],
                params.cursor.clone().or(Some("next-1".to_string())),
            ))
        })
    }

    fn create_operator<'a>(
        &'a self,
        name: &'a str,
        collector: &'a str,
    ) -> BoxFuture<'a, std::result::Result<OperatorRecord, ApiError>> {
        Box::pin(async move {
            if self.duplicate_operator {
                return Err(ApiError::Conflict("operator already exists".to_string()));
            }
            Ok(OperatorRecord {
                id: collector.to_ascii_lowercase(),
                name: name.to_string(),
                operator_collector: collector.to_string(),
                status: "active".to_string(),
                policy_epoch: 0,
                created_at: "2026-12-30T00:00:00Z".to_string(),
            })
        })
    }

    fn list_audit_log<'a>(
        &'a self,
        limit: i64,
        after: Option<i64>,
    ) -> BoxFuture<'a, std::result::Result<(Vec<AuditLogRecord>, Option<String>), ApiError>> {
        Box::pin(async move {
            Ok((
                vec![AuditLogRecord {
                    id: after.unwrap_or(10),
                    chain_id: 8453,
                    operator_collector: "0x1111111111111111111111111111111111111111".to_string(),
                    recipient: "0x0000000000000000000000000000000000000000".to_string(),
                    old_flat_usd_micros: None,
                    new_flat_usd_micros: 100_000,
                    old_platform_bps: None,
                    new_platform_bps: 10,
                    old_operator_bps: None,
                    new_operator_bps: 20,
                    actor: format!("limit-{limit}"),
                    reason: Some("init".to_string()),
                    created_at: "2026-12-30T00:00:00Z".to_string(),
                }],
                None,
            ))
        })
    }

    fn list_deployments<'a>(
        &'a self,
    ) -> BoxFuture<'a, std::result::Result<Vec<FactoryDeploymentRecord>, ApiError>> {
        Box::pin(async move {
            Ok(vec![FactoryDeploymentRecord {
                chain_id: 8453,
                factory_address: "0x1111111111111111111111111111111111111111".to_string(),
                init_code_hash: format!("0x{}", "aa".repeat(32)),
                fee_policy_signer: "0x2222222222222222222222222222222222222222".to_string(),
                platform_collector: "0x3333333333333333333333333333333333333333".to_string(),
                deployed_at: Some("2026-12-30T00:00:00Z".to_string()),
            }])
        })
    }

    fn upsert_deployment<'a>(
        &'a self,
        rec: &'a FactoryDeploymentRecord,
    ) -> BoxFuture<'a, std::result::Result<FactoryDeploymentRecord, ApiError>> {
        Box::pin(async move {
            if self.conflict_deployment {
                return Err(ApiError::Conflict("deployment conflict".to_string()));
            }
            Ok(FactoryDeploymentRecord {
                chain_id: rec.chain_id,
                factory_address: rec.factory_address.clone(),
                init_code_hash: rec.init_code_hash.clone(),
                fee_policy_signer: rec.fee_policy_signer.clone(),
                platform_collector: rec.platform_collector.clone(),
                deployed_at: Some("2026-12-30T00:00:00Z".to_string()),
            })
        })
    }

    fn get_fee_policy<'a>(
        &'a self,
        chain_id: u64,
        operator_collector: &'a str,
        _recipient: Option<&'a str>,
    ) -> BoxFuture<'a, std::result::Result<FeePolicyConfig, ApiError>> {
        Box::pin(async move {
            let mut cfg = FeePolicyConfig::default_launch(chain_id);
            cfg.operator_collector = operator_collector.to_string();
            Ok(cfg)
        })
    }

    fn upsert_fee_policy<'a>(
        &'a self,
        req: UpsertPolicyReq,
        actor: &'a str,
    ) -> BoxFuture<'a, std::result::Result<FeePolicyConfig, ApiError>> {
        Box::pin(async move {
            *self.last_policy_actor.borrow_mut() = Some(actor.to_string());
            if req.policy.epoch == 0 {
                return Err(ApiError::Conflict(
                    "policy epoch conflict or storage failure".to_string(),
                ));
            }
            Ok(req.policy)
        })
    }
}
