-- C23: admin features moved from the removed Axum/Postgres path to the
-- Worker. factory_deployments mirrors the old PostgreSQL table;
-- operators gains policy_epoch so the admin API shape is unchanged.
ALTER TABLE operators ADD COLUMN policy_epoch INTEGER NOT NULL DEFAULT 0
    CHECK (policy_epoch >= 0);

CREATE TABLE IF NOT EXISTS factory_deployments (
    chain_id            INTEGER PRIMARY KEY CHECK (chain_id IN (8453, 84532, 56, 97)),
    factory_address     TEXT NOT NULL,
    init_code_hash      TEXT NOT NULL,
    fee_policy_signer   TEXT NOT NULL,
    platform_collector  TEXT NOT NULL,
    deployed_at         TEXT NOT NULL DEFAULT (datetime('now'))
);
