//! PostgreSQL `sqlx` store for `sweeproute-cloud` control plane.
//! Stores zero custody keys — only operators, bounded fee policies, audit logs, and deployments.

use serde::{Deserialize, Serialize};
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use sweeproute_core::{
    invoice_idempotency::{decide_idempotency, IdempotencyDecision},
    CoreError, FeePolicyConfig, MAX_BATCH_SIZE,
};
use sweeproute_fee_terms::{
    decide_invoice_creation, fee_policy_from_storage, InvoiceCreateDecision, PersistedInvoiceTerms,
};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Clone)]
pub struct PgStore {
    pool: PgPool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OperatorRecord {
    pub id: Uuid,
    pub name: String,
    pub operator_collector: String,
    pub status: String,
    pub policy_epoch: i64,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditLogRecord {
    pub id: i64,
    pub chain_id: i64,
    pub operator_collector: String,
    pub recipient: String,
    pub old_flat_usd_micros: Option<i32>,
    pub new_flat_usd_micros: i32,
    pub old_platform_bps: Option<i16>,
    pub new_platform_bps: i16,
    pub old_operator_bps: Option<i16>,
    pub new_operator_bps: i16,
    pub actor: String,
    pub reason: Option<String>,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FactoryDeploymentRecord {
    pub chain_id: i64,
    pub factory_address: String,
    pub init_code_hash: String,
    pub fee_policy_signer: String,
    pub platform_collector: String,
    pub deployed_at: OffsetDateTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentRecordOutcome {
    Recorded,
    Replay,
    Conflict,
}

impl PgStore {
    pub async fn connect(database_url: &str, max_connections: u32) -> Result<Self, sqlx::Error> {
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .connect(database_url)
            .await?;
        Ok(Self { pool })
    }

    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn run_migrations(&self) -> Result<(), sqlx::migrate::MigrateError> {
        sqlx::migrate!("./migrations").run(&self.pool).await
    }

    pub async fn health_check(&self) -> Result<(), sqlx::Error> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    pub async fn create_operator(
        &self,
        name: &str,
        operator_collector: &str,
    ) -> Result<OperatorRecord, sqlx::Error> {
        let id = Uuid::new_v4();
        let row = sqlx::query(
            "INSERT INTO operators (id, name, operator_collector)
             VALUES ($1, $2, $3)
             RETURNING id, name, operator_collector, status, policy_epoch, created_at",
        )
        .bind(id)
        .bind(name)
        .bind(operator_collector)
        .fetch_one(&self.pool)
        .await?;

        Ok(OperatorRecord {
            id: row.get("id"),
            name: row.get("name"),
            operator_collector: row.get("operator_collector"),
            status: row.get("status"),
            policy_epoch: row.get("policy_epoch"),
            created_at: row.get("created_at"),
        })
    }

    pub async fn list_operators(&self) -> Result<Vec<OperatorRecord>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT id, name, operator_collector, status, policy_epoch, created_at
             FROM operators ORDER BY created_at DESC LIMIT 500",
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|row| OperatorRecord {
                id: row.get("id"),
                name: row.get("name"),
                operator_collector: row.get("operator_collector"),
                status: row.get("status"),
                policy_epoch: row.get("policy_epoch"),
                created_at: row.get("created_at"),
            })
            .collect())
    }

    pub async fn get_policy(
        &self,
        chain_id: u64,
        operator_collector: &str,
        recipient: &str,
    ) -> Result<Option<FeePolicyConfig>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT chain_id, operator_collector, recipient, flat_fee_usd_micros,
                    platform_fee_bps, operator_fee_bps, epoch
             FROM fee_policies
             WHERE chain_id = $1 AND lower(operator_collector) = lower($2) \
               AND lower(recipient) = lower($3)",
        )
        .bind(chain_id as i64)
        .bind(operator_collector)
        .bind(recipient)
        .fetch_optional(&self.pool)
        .await?;

        row.map(|r| {
            fee_policy_from_storage(
                r.get("chain_id"),
                r.get("operator_collector"),
                r.get("recipient"),
                i64::from(r.get::<i32, _>("flat_fee_usd_micros")),
                i64::from(r.get::<i16, _>("platform_fee_bps")),
                i64::from(r.get::<i16, _>("operator_fee_bps")),
                r.get("epoch"),
            )
            .map_err(|e| {
                sqlx::Error::Decode(Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    e,
                )))
            })
        })
        .transpose()
    }

    /// Atomically upserts a fee policy (validated against immutable protocol caps)
    /// and appends an immutable entry to `fee_policy_audit_log`.
    pub async fn upsert_policy(
        &self,
        policy: &FeePolicyConfig,
        actor: &str,
        reason: Option<&str>,
    ) -> Result<Result<(), CoreError>, sqlx::Error> {
        if let Err(e) = policy.validate() {
            return Ok(Err(e));
        }

        let mut tx = self.pool.begin().await?;

        let existing = sqlx::query(
            "SELECT flat_fee_usd_micros, platform_fee_bps, operator_fee_bps
             FROM fee_policies
             WHERE chain_id = $1 AND operator_collector = $2 AND recipient = $3
             FOR UPDATE",
        )
        .bind(policy.chain_id as i64)
        .bind(&policy.operator_collector)
        .bind(&policy.recipient)
        .fetch_optional(&mut *tx)
        .await?;

        let (old_flat, old_plat, old_op): (Option<i32>, Option<i16>, Option<i16>) = match existing {
            Some(r) => (
                Some(r.get("flat_fee_usd_micros")),
                Some(r.get("platform_fee_bps")),
                Some(r.get("operator_fee_bps")),
            ),
            None => (None, None, None),
        };

        sqlx::query(
            "INSERT INTO fee_policies (
                id, chain_id, operator_collector, recipient,
                flat_fee_usd_micros, platform_fee_bps, operator_fee_bps, epoch, updated_by, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
             ON CONFLICT (chain_id, operator_collector, recipient)
             DO UPDATE SET
                flat_fee_usd_micros = EXCLUDED.flat_fee_usd_micros,
                platform_fee_bps = EXCLUDED.platform_fee_bps,
                operator_fee_bps = EXCLUDED.operator_fee_bps,
                epoch = EXCLUDED.epoch,
                updated_by = EXCLUDED.updated_by,
                updated_at = now()",
        )
        .bind(Uuid::new_v4())
        .bind(policy.chain_id as i64)
        .bind(&policy.operator_collector)
        .bind(&policy.recipient)
        .bind(policy.flat_fee_usd_micros as i32)
        .bind(policy.platform_fee_bps as i16)
        .bind(policy.operator_fee_bps as i16)
        .bind(policy.epoch as i64)
        .bind(actor)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO fee_policy_audit_log (
                chain_id, operator_collector, recipient,
                old_flat_usd_micros, new_flat_usd_micros,
                old_platform_bps, new_platform_bps,
                old_operator_bps, new_operator_bps,
                actor, reason
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(policy.chain_id as i64)
        .bind(&policy.operator_collector)
        .bind(&policy.recipient)
        .bind(old_flat)
        .bind(policy.flat_fee_usd_micros as i32)
        .bind(old_plat)
        .bind(policy.platform_fee_bps as i16)
        .bind(old_op)
        .bind(policy.operator_fee_bps as i16)
        .bind(actor)
        .bind(reason)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(Ok(()))
    }

    pub async fn list_audit_logs(&self, limit: i64) -> Result<Vec<AuditLogRecord>, sqlx::Error> {
        let clamped = limit.clamp(1, 500);
        let rows = sqlx::query(
            "SELECT id, chain_id, operator_collector, recipient,
                    old_flat_usd_micros, new_flat_usd_micros,
                    old_platform_bps, new_platform_bps,
                    old_operator_bps, new_operator_bps,
                    actor, reason, created_at
             FROM fee_policy_audit_log
             ORDER BY id DESC LIMIT $1",
        )
        .bind(clamped)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| AuditLogRecord {
                id: r.get("id"),
                chain_id: r.get("chain_id"),
                operator_collector: r.get("operator_collector"),
                recipient: r.get("recipient"),
                old_flat_usd_micros: r.get("old_flat_usd_micros"),
                new_flat_usd_micros: r.get("new_flat_usd_micros"),
                old_platform_bps: r.get("old_platform_bps"),
                new_platform_bps: r.get("new_platform_bps"),
                old_operator_bps: r.get("old_operator_bps"),
                new_operator_bps: r.get("new_operator_bps"),
                actor: r.get("actor"),
                reason: r.get("reason"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    pub async fn upsert_deployment(
        &self,
        rec: &FactoryDeploymentRecord,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO factory_deployments (
                chain_id, factory_address, init_code_hash, fee_policy_signer, platform_collector
             ) VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (chain_id) DO UPDATE SET
                factory_address = EXCLUDED.factory_address,
                init_code_hash = EXCLUDED.init_code_hash,
                fee_policy_signer = EXCLUDED.fee_policy_signer,
                platform_collector = EXCLUDED.platform_collector",
        )
        .bind(rec.chain_id)
        .bind(&rec.factory_address)
        .bind(&rec.init_code_hash)
        .bind(&rec.fee_policy_signer)
        .bind(&rec.platform_collector)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_deployments(&self) -> Result<Vec<FactoryDeploymentRecord>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT chain_id, factory_address, init_code_hash, fee_policy_signer, platform_collector, deployed_at
             FROM factory_deployments ORDER BY chain_id ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| FactoryDeploymentRecord {
                chain_id: r.get("chain_id"),
                factory_address: r.get("factory_address"),
                init_code_hash: r.get("init_code_hash"),
                fee_policy_signer: r.get("fee_policy_signer"),
                platform_collector: r.get("platform_collector"),
                deployed_at: r.get("deployed_at"),
            })
            .collect())
    }

    /// Record one chain log. Replays can update reorg metadata, but cannot
    /// change the payment's invoice or amount.
    pub async fn record_payment_event(
        &self,
        invoice_id: Uuid,
        chain_id: u64,
        tx_hash: &str,
        log_index: i32,
        block_number: i64,
        amount: &str,
        removed: bool,
    ) -> Result<PaymentRecordOutcome, sqlx::Error> {
        let tx_hash = tx_hash.to_ascii_lowercase();
        let inserted = sqlx::query(
            "INSERT INTO deposit_events (
                id, invoice_id, chain_id, tx_hash, log_index, block_number, amount, removed
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT DO NOTHING
             RETURNING id",
        )
        .bind(Uuid::new_v4())
        .bind(invoice_id)
        .bind(chain_id as i64)
        .bind(&tx_hash)
        .bind(log_index)
        .bind(block_number)
        .bind(amount)
        .bind(removed)
        .fetch_optional(&self.pool)
        .await?;
        if inserted.is_some() {
            return Ok(PaymentRecordOutcome::Recorded);
        }

        let replay = sqlx::query(
            "UPDATE deposit_events
             SET block_number = $5, removed = $6
             WHERE chain_id = $1 AND lower(tx_hash) = $2 AND log_index = $3
               AND invoice_id = $4 AND amount = $7
             RETURNING id",
        )
        .bind(chain_id as i64)
        .bind(&tx_hash)
        .bind(log_index)
        .bind(invoice_id)
        .bind(block_number)
        .bind(removed)
        .bind(amount)
        .fetch_optional(&self.pool)
        .await?;

        Ok(if replay.is_some() {
            PaymentRecordOutcome::Replay
        } else {
            PaymentRecordOutcome::Conflict
        })
    }

    /// Atomically claim confirmed invoices for an existing claiming batch.
    /// Row locks plus the guarded UPDATE ensure concurrent batches cannot
    /// claim the same invoice; the shared core batch cap is never exceeded.
    pub async fn claim_confirmed_invoice_ids(
        &self,
        chain_id: u64,
        batch_id: Uuid,
        limit: usize,
    ) -> Result<Vec<Uuid>, sqlx::Error> {
        let rows = sqlx::query(
            "WITH candidates AS (
                SELECT i.id
                FROM invoices AS i
                JOIN sweep_batches AS b
                  ON b.id = $2 AND b.chain_id = i.chain_id AND b.status = 'claiming'
                WHERE i.chain_id = $1 AND i.status = 'confirmed'
                  AND i.sweep_batch_id IS NULL
                ORDER BY i.created_at, i.id
                LIMIT $3
                FOR UPDATE OF i SKIP LOCKED
             )
             UPDATE invoices AS i
             SET sweep_batch_id = $2
             FROM candidates AS c
             WHERE i.id = c.id AND i.status = 'confirmed' AND i.sweep_batch_id IS NULL
             RETURNING i.id",
        )
        .bind(chain_id as i64)
        .bind(batch_id)
        .bind(limit.min(MAX_BATCH_SIZE) as i64)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(|row| row.get("id")).collect())
    }

    /// Persist an invoice with its resolved fee-terms snapshot. Idempotent
    /// per `(chain_id, order_id)` and, when a merchant key is supplied, per
    /// idempotency key (C10, global unique index under the single-token
    /// deployment): a replay returns the persisted snapshot unchanged with
    /// `true`; different identity/payload is a conflict (`Ok(Err(..))`).
    pub async fn create_invoice(
        &self,
        snapshot: &PersistedInvoiceTerms,
        idempotency: Option<(&str, &str)>,
        webhook: Option<&sweeproute_fee_terms::WebhookInput>,
    ) -> Result<Result<(PersistedInvoiceTerms, bool), String>, sqlx::Error> {
        if let Some((key, fingerprint)) = idempotency {
            if let Some((existing, stored_fingerprint)) =
                self.get_invoice_by_idempotency_key(key).await?
            {
                return Ok(
                    match decide_idempotency(stored_fingerprint.as_deref(), fingerprint) {
                        IdempotencyDecision::Replay => Ok((existing, true)),
                        _ => {
                            Err("Idempotency-Key already used with a different payload".to_string())
                        }
                    },
                );
            }
        }
        let (key, fingerprint) = match idempotency {
            Some((k, f)) => (Some(k), Some(f)),
            None => (None, None),
        };
        let insert = sqlx::query(
            "INSERT INTO invoices (
                id, chain_id, order_id, deposit_address, recipient, operator_collector,
                token_address, token_decimals, expected_amount,
                flat_fee_usd_micros, platform_fee_bps, operator_fee_bps,
                policy_epoch, policy_source, salt, idempotency_key, request_fingerprint,
                webhook_url, webhook_secret
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
             ON CONFLICT (chain_id, order_id) DO NOTHING
             RETURNING chain_id, order_id, deposit_address, recipient, operator_collector,
                       token_address, token_decimals, expected_amount, received_amount, status,
                       flat_fee_usd_micros, platform_fee_bps, operator_fee_bps,
                       policy_epoch, policy_source, salt",
        )
        .bind(invoice_uuid_from_salt(&snapshot.salt))
        .bind(snapshot.chain_id as i64)
        .bind(&snapshot.order_id)
        .bind(&snapshot.deposit_address)
        .bind(&snapshot.recipient)
        .bind(&snapshot.operator_collector)
        .bind(&snapshot.token_address)
        .bind(i16::from(snapshot.token_decimals))
        .bind(&snapshot.min_gross_amount)
        .bind(snapshot.flat_fee_usd_micros as i32)
        .bind(snapshot.platform_fee_bps as i16)
        .bind(snapshot.operator_fee_bps as i16)
        .bind(snapshot.policy_epoch as i64)
        .bind(&snapshot.policy_source)
        .bind(&snapshot.salt)
        .bind(key)
        .bind(fingerprint)
        .bind(webhook.map(|w| w.url.as_str()))
        .bind(webhook.map(|w| w.secret.as_str()))
        .fetch_optional(&self.pool)
        .await;
        let row = match insert {
            Ok(row) => row,
            Err(e) => {
                // Unique idempotency-key race: resolve replay/conflict.
                if let Some((key, fingerprint)) = idempotency {
                    if let Some((existing, stored_fingerprint)) =
                        self.get_invoice_by_idempotency_key(key).await?
                    {
                        return Ok(
                            match decide_idempotency(stored_fingerprint.as_deref(), fingerprint) {
                                IdempotencyDecision::Replay => Ok((existing, true)),
                                _ => Err("Idempotency-Key already used with a different payload"
                                    .to_string()),
                            },
                        );
                    }
                }
                return Err(e);
            }
        };
        if let Some(row) = row {
            return Ok(Ok((row_to_snapshot(&row), false)));
        }
        // Lost the insert race or the invoice already existed: return the
        // persisted snapshot unchanged, or report an identity conflict.
        let existing = self
            .get_invoice_by_chain_order(snapshot.chain_id, &snapshot.order_id)
            .await?;
        match decide_invoice_creation(existing.as_ref(), snapshot) {
            InvoiceCreateDecision::ReturnExisting => {
                let Some(existing) = existing else {
                    return Ok(Err(
                        "invoice insert conflicted but no existing invoice was found".to_string(),
                    ));
                };
                // Bind a first-seen merchant key to the pre-existing row so
                // later reuse of the key resolves against this invoice.
                if let Some((key, fingerprint)) = idempotency {
                    let attached = sqlx::query(
                        "UPDATE invoices SET idempotency_key = $1, request_fingerprint = $2
                         WHERE chain_id = $3 AND order_id = $4 AND idempotency_key IS NULL",
                    )
                    .bind(key)
                    .bind(fingerprint)
                    .bind(snapshot.chain_id as i64)
                    .bind(&snapshot.order_id)
                    .execute(&self.pool)
                    .await;
                    let attach_error = match attached {
                        Ok(result) if result.rows_affected() > 0 => None,
                        Ok(_) => Some(None),
                        Err(error) => Some(Some(error)),
                    };
                    if let Some(attach_error) = attach_error {
                        if let Some((key_existing, stored_fingerprint)) =
                            self.get_invoice_by_idempotency_key(key).await?
                        {
                            let replay_matches =
                                decide_idempotency(stored_fingerprint.as_deref(), fingerprint)
                                    == IdempotencyDecision::Replay
                                    && key_existing.salt.eq_ignore_ascii_case(&existing.salt);
                            return Ok(if replay_matches {
                                Ok((key_existing, true))
                            } else {
                                Err("Idempotency-Key already used with a different payload"
                                    .to_string())
                            });
                        }
                        if let Some(error) = attach_error {
                            return Err(error);
                        }
                        return Ok(Err(
                            "Idempotency-Key cannot be bound to an existing invoice".to_string(),
                        ));
                    }
                }
                Ok(Ok((existing, idempotency.is_some())))
            }
            InvoiceCreateDecision::Conflict(msg) => Ok(Err(msg)),
            InvoiceCreateDecision::Create => Ok(Err(
                "invoice insert conflicted but no existing invoice was found".to_string(),
            )),
        }
    }

    pub async fn get_invoice_by_idempotency_key(
        &self,
        key: &str,
    ) -> Result<Option<(PersistedInvoiceTerms, Option<String>)>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT chain_id, order_id, deposit_address, recipient, operator_collector,
                    token_address, token_decimals, expected_amount, received_amount, status,
                    flat_fee_usd_micros, platform_fee_bps, operator_fee_bps,
                    policy_epoch, policy_source, salt, request_fingerprint
             FROM invoices WHERE idempotency_key = $1",
        )
        .bind(key)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| {
            let fingerprint: Option<String> = r.get("request_fingerprint");
            (row_to_snapshot(&r), fingerprint)
        }))
    }

    pub async fn get_invoice_by_chain_order(
        &self,
        chain_id: u64,
        order_id: &str,
    ) -> Result<Option<PersistedInvoiceTerms>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT chain_id, order_id, deposit_address, recipient, operator_collector,
                    token_address, token_decimals, expected_amount, received_amount, status,
                    flat_fee_usd_micros, platform_fee_bps, operator_fee_bps,
                    policy_epoch, policy_source, salt
             FROM invoices WHERE chain_id = $1 AND order_id = $2",
        )
        .bind(chain_id as i64)
        .bind(order_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_snapshot))
    }

    /// Look up a persisted invoice by its salt (the public invoice id).
    pub async fn get_invoice_by_salt(
        &self,
        salt: &str,
    ) -> Result<Option<PersistedInvoiceTerms>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT chain_id, order_id, deposit_address, recipient, operator_collector,
                    token_address, token_decimals, expected_amount, received_amount, status,
                    flat_fee_usd_micros, platform_fee_bps, operator_fee_bps,
                    policy_epoch, policy_source, salt
             FROM invoices WHERE lower(salt) = lower($1)",
        )
        .bind(salt)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_snapshot))
    }

    pub async fn list_invoices(
        &self,
        limit: i64,
    ) -> Result<Vec<PersistedInvoiceTerms>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT chain_id, order_id, deposit_address, recipient, operator_collector,
                    token_address, token_decimals, expected_amount, received_amount, status,
                    flat_fee_usd_micros, platform_fee_bps, operator_fee_bps,
                    policy_epoch, policy_source, salt
             FROM invoices ORDER BY created_at DESC LIMIT $1",
        )
        .bind(limit.clamp(1, 500))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_snapshot).collect())
    }
}

fn row_to_snapshot(row: &sqlx::postgres::PgRow) -> PersistedInvoiceTerms {
    PersistedInvoiceTerms {
        chain_id: row.get::<i64, _>("chain_id") as u64,
        order_id: row.get("order_id"),
        recipient: row.get("recipient"),
        operator_collector: row.get("operator_collector"),
        token_address: row.get("token_address"),
        token_decimals: row.get::<i16, _>("token_decimals") as u8,
        flat_fee_usd_micros: row.get::<i32, _>("flat_fee_usd_micros") as u32,
        platform_fee_bps: row.get::<i16, _>("platform_fee_bps") as u16,
        operator_fee_bps: row.get::<i16, _>("operator_fee_bps") as u16,
        policy_epoch: row.get::<i64, _>("policy_epoch") as u64,
        policy_source: row.get("policy_source"),
        min_gross_amount: row.get("expected_amount"),
        salt: row.get("salt"),
        deposit_address: row.get("deposit_address"),
        status: row.get("status"),
        received_amount: row.get("received_amount"),
    }
}

/// Deterministic UUID primary key derived from the invoice salt, so the
/// PostgreSQL row id is stable for the same order/terms. The public invoice
/// id on both adapters remains the salt itself.
fn invoice_uuid_from_salt(salt: &str) -> Uuid {
    let hex = salt.trim().strip_prefix("0x").unwrap_or(salt.trim());
    let mut bytes = [0u8; 16];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = hex
            .get(i * 2..i * 2 + 2)
            .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            .unwrap_or(0);
    }
    Uuid::from_bytes(bytes)
}
