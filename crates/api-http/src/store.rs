//! Storage boundary for the Axum adapter (production: PostgreSQL).

use std::{future::Future, pin::Pin};

use sweeproute_core::{CoreError, FeePolicyConfig};
use sweeproute_db_postgres::{AuditLogRecord, FactoryDeploymentRecord, OperatorRecord, PgStore};
use sweeproute_fee_terms::{PersistedInvoiceTerms, WebhookInput};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// `(snapshot, idempotent_replay)` or a conflict message.
pub type InvoiceCreateResult = Result<(PersistedInvoiceTerms, bool), String>;

/// `(persisted invoice, stored request fingerprint)` for an idempotency key.
pub type IdempotencyLookup = Option<(PersistedInvoiceTerms, Option<String>)>;

/// Storage boundary for the Axum adapter. Production uses PostgreSQL
/// (`PgStore`); tests drive the real handlers against an in-memory store.
pub trait CloudStore: Send + Sync {
    fn health_check(&self) -> BoxFuture<'_, Result<(), String>>;
    fn get_policy(
        &self,
        chain_id: u64,
        operator_collector: &str,
        recipient: &str,
    ) -> BoxFuture<'_, Result<Option<FeePolicyConfig>, String>>;
    /// Returns `(snapshot, idempotent_replay)`.
    fn create_invoice(
        &self,
        snapshot: &PersistedInvoiceTerms,
        idempotency: Option<(&str, &str)>,
        webhook: Option<&WebhookInput>,
    ) -> BoxFuture<'_, Result<InvoiceCreateResult, String>>;
    fn get_invoice_by_idempotency_key(
        &self,
        key: &str,
    ) -> BoxFuture<'_, Result<IdempotencyLookup, String>>;
    fn get_invoice_by_chain_order(
        &self,
        chain_id: u64,
        order_id: &str,
    ) -> BoxFuture<'_, Result<Option<PersistedInvoiceTerms>, String>>;
    fn get_invoice_by_salt(
        &self,
        salt: &str,
    ) -> BoxFuture<'_, Result<Option<PersistedInvoiceTerms>, String>>;
    fn list_invoices(
        &self,
        limit: i64,
    ) -> BoxFuture<'_, Result<Vec<PersistedInvoiceTerms>, String>>;
    fn create_operator(
        &self,
        name: &str,
        operator_collector: &str,
    ) -> BoxFuture<'_, Result<OperatorRecord, String>>;
    fn list_operators(&self) -> BoxFuture<'_, Result<Vec<OperatorRecord>, String>>;
    fn upsert_policy(
        &self,
        policy: &FeePolicyConfig,
        actor: &str,
        reason: Option<&str>,
    ) -> BoxFuture<'_, Result<Result<(), CoreError>, String>>;
    fn list_audit_logs(&self, limit: i64) -> BoxFuture<'_, Result<Vec<AuditLogRecord>, String>>;
    fn list_deployments(&self) -> BoxFuture<'_, Result<Vec<FactoryDeploymentRecord>, String>>;
    fn upsert_deployment(&self, rec: &FactoryDeploymentRecord)
        -> BoxFuture<'_, Result<(), String>>;
}

impl CloudStore for PgStore {
    fn health_check(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move { PgStore::health_check(self).await.map_err(|e| e.to_string()) })
    }
    fn get_policy(
        &self,
        chain_id: u64,
        operator_collector: &str,
        recipient: &str,
    ) -> BoxFuture<'_, Result<Option<FeePolicyConfig>, String>> {
        let operator_collector = operator_collector.to_string();
        let recipient = recipient.to_string();
        Box::pin(async move {
            PgStore::get_policy(self, chain_id, &operator_collector, &recipient)
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn create_invoice(
        &self,
        snapshot: &PersistedInvoiceTerms,
        idempotency: Option<(&str, &str)>,
        webhook: Option<&WebhookInput>,
    ) -> BoxFuture<'_, Result<InvoiceCreateResult, String>> {
        let snapshot = snapshot.clone();
        let idempotency = idempotency.map(|(k, f)| (k.to_string(), f.to_string()));
        let webhook = webhook.cloned();
        Box::pin(async move {
            PgStore::create_invoice(
                self,
                &snapshot,
                idempotency.as_ref().map(|(k, f)| (k.as_str(), f.as_str())),
                webhook.as_ref(),
            )
            .await
            .map_err(|e| e.to_string())
        })
    }
    fn get_invoice_by_idempotency_key(
        &self,
        key: &str,
    ) -> BoxFuture<'_, Result<IdempotencyLookup, String>> {
        let key = key.to_string();
        Box::pin(async move {
            PgStore::get_invoice_by_idempotency_key(self, &key)
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn get_invoice_by_chain_order(
        &self,
        chain_id: u64,
        order_id: &str,
    ) -> BoxFuture<'_, Result<Option<PersistedInvoiceTerms>, String>> {
        let order_id = order_id.to_string();
        Box::pin(async move {
            PgStore::get_invoice_by_chain_order(self, chain_id, &order_id)
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn get_invoice_by_salt(
        &self,
        salt: &str,
    ) -> BoxFuture<'_, Result<Option<PersistedInvoiceTerms>, String>> {
        let salt = salt.to_string();
        Box::pin(async move {
            PgStore::get_invoice_by_salt(self, &salt)
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn list_invoices(
        &self,
        limit: i64,
    ) -> BoxFuture<'_, Result<Vec<PersistedInvoiceTerms>, String>> {
        Box::pin(async move {
            PgStore::list_invoices(self, limit)
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn create_operator(
        &self,
        name: &str,
        operator_collector: &str,
    ) -> BoxFuture<'_, Result<OperatorRecord, String>> {
        let name = name.to_string();
        let operator_collector = operator_collector.to_string();
        Box::pin(async move {
            PgStore::create_operator(self, &name, &operator_collector)
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn list_operators(&self) -> BoxFuture<'_, Result<Vec<OperatorRecord>, String>> {
        Box::pin(async move {
            PgStore::list_operators(self)
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn upsert_policy(
        &self,
        policy: &FeePolicyConfig,
        actor: &str,
        reason: Option<&str>,
    ) -> BoxFuture<'_, Result<Result<(), CoreError>, String>> {
        let policy = policy.clone();
        let actor = actor.to_string();
        let reason = reason.map(str::to_string);
        Box::pin(async move {
            PgStore::upsert_policy(self, &policy, &actor, reason.as_deref())
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn list_audit_logs(&self, limit: i64) -> BoxFuture<'_, Result<Vec<AuditLogRecord>, String>> {
        Box::pin(async move {
            PgStore::list_audit_logs(self, limit)
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn list_deployments(&self) -> BoxFuture<'_, Result<Vec<FactoryDeploymentRecord>, String>> {
        Box::pin(async move {
            PgStore::list_deployments(self)
                .await
                .map_err(|e| e.to_string())
        })
    }
    fn upsert_deployment(
        &self,
        rec: &FactoryDeploymentRecord,
    ) -> BoxFuture<'_, Result<(), String>> {
        let rec = rec.clone();
        Box::pin(async move {
            PgStore::upsert_deployment(self, &rec)
                .await
                .map_err(|e| e.to_string())
        })
    }
}
