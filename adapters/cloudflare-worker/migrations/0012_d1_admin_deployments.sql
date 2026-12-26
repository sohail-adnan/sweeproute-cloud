-- SweepRoute Cloud D1 — admin operators/deployments ported from the
-- deleted Axum/PostgreSQL path (owner-approved Worker-only cloud,
-- 2026-12-26; CONTRACTS.md C22.E7). Operators and the append-only
-- fee_policy_audit_log already exist in D1 (0001); this adds the
-- factory_deployments table and the operator policy_epoch column the
-- PostgreSQL schema carried. Zero custody: public addresses only.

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
