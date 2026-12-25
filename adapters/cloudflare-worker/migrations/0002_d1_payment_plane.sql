-- SweepRoute Cloud D1 (SQLite / Cloudflare Workers) — Payment Plane & Integrity Triggers

CREATE TABLE IF NOT EXISTS invoices (
    id                      TEXT PRIMARY KEY,
    chain_id                INTEGER NOT NULL CHECK (chain_id IN (8453, 84532, 56, 97)),
    order_id                TEXT NOT NULL,
    deposit_address         TEXT NOT NULL,
    recipient               TEXT NOT NULL,
    operator_collector      TEXT NOT NULL,
    token_address           TEXT NOT NULL,
    token_decimals          INTEGER NOT NULL,
    expected_amount         TEXT NOT NULL,
    received_amount         TEXT NOT NULL DEFAULT '0',
    confirmations_required  INTEGER NOT NULL DEFAULT 6,
    confirmations           INTEGER NOT NULL DEFAULT 0,
    webhook_url             TEXT,
    webhook_secret          TEXT,
    status                  TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'confirming', 'confirmed', 'swept')),
    sweep_batch_id          TEXT,
    created_at              TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (chain_id, order_id)
);

CREATE TABLE IF NOT EXISTS deposit_events (
    id              TEXT PRIMARY KEY,
    invoice_id      TEXT NOT NULL REFERENCES invoices(id) ON DELETE CASCADE,
    chain_id        INTEGER NOT NULL,
    tx_hash         TEXT NOT NULL,
    log_index       INTEGER NOT NULL,
    block_number    INTEGER NOT NULL,
    amount          TEXT NOT NULL,
    removed         INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (chain_id, tx_hash, log_index)
);

CREATE TABLE IF NOT EXISTS sweep_batches (
    id              TEXT PRIMARY KEY,
    chain_id        INTEGER NOT NULL,
    calldata        TEXT NOT NULL,
    tx_hash         TEXT,
    status          TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'submitted', 'confirmed', 'failed')),
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
BEFORE UPDATE ON fee_policy_audit_log
BEGIN
    SELECT RAISE(ABORT, 'fee_policy_audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
BEFORE DELETE ON fee_policy_audit_log
BEGIN
    SELECT RAISE(ABORT, 'fee_policy_audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_policy_epoch_monotonic
BEFORE UPDATE ON fee_policies
WHEN NEW.epoch <= OLD.epoch
BEGIN
    SELECT RAISE(ABORT, 'fee_policies.epoch must strictly increase');
END;
