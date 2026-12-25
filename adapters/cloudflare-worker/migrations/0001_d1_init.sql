-- SweepRoute Cloud D1 (SQLite / Edge) Schema for Cloudflare Workers
-- Mirrors PostgreSQL migrations/0001_init.sql for edge deployments.

CREATE TABLE IF NOT EXISTS operators (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    operator_collector  TEXT NOT NULL UNIQUE,
    status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at          TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS fee_policies (
    id                  TEXT PRIMARY KEY,
    chain_id            INTEGER NOT NULL CHECK (chain_id IN (8453, 84532, 56, 97)),
    operator_collector  TEXT NOT NULL,
    recipient           TEXT NOT NULL DEFAULT '0x0000000000000000000000000000000000000000',
    flat_fee_usd_micros INTEGER NOT NULL DEFAULT 1000000 CHECK (flat_fee_usd_micros BETWEEN 0 AND 1000000),
    platform_fee_bps    INTEGER NOT NULL DEFAULT 100 CHECK (platform_fee_bps BETWEEN 0 AND 100),
    operator_fee_bps    INTEGER NOT NULL DEFAULT 0 CHECK (operator_fee_bps BETWEEN 0 AND 1500),
    epoch               INTEGER NOT NULL DEFAULT 0,
    updated_by          TEXT NOT NULL,
    updated_at          TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (chain_id, operator_collector, recipient)
);

CREATE TABLE IF NOT EXISTS fee_policy_audit_log (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    chain_id            INTEGER NOT NULL,
    operator_collector  TEXT NOT NULL,
    recipient           TEXT NOT NULL,
    old_flat_usd_micros INTEGER,
    new_flat_usd_micros INTEGER NOT NULL,
    old_platform_bps    INTEGER,
    new_platform_bps    INTEGER NOT NULL,
    old_operator_bps    INTEGER,
    new_operator_bps    INTEGER NOT NULL,
    actor               TEXT NOT NULL,
    reason              TEXT,
    created_at          TEXT NOT NULL DEFAULT (datetime('now'))
);
