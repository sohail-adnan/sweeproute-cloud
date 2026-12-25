-- SweepRoute Cloud — Payment Plane, Monotonic Epoch & Append-Only Audit Triggers (PostgreSQL)

CREATE TABLE IF NOT EXISTS invoices (
    id                      UUID PRIMARY KEY,
    chain_id                BIGINT NOT NULL CHECK (chain_id IN (8453, 84532, 56, 97)),
    order_id                TEXT NOT NULL,
    deposit_address         TEXT NOT NULL,
    recipient               TEXT NOT NULL,
    operator_collector      TEXT NOT NULL,
    token_address           TEXT NOT NULL,
    token_decimals          SMALLINT NOT NULL,
    expected_amount         TEXT NOT NULL,
    received_amount         TEXT NOT NULL DEFAULT '0',
    confirmations_required  INTEGER NOT NULL DEFAULT 6,
    confirmations           INTEGER NOT NULL DEFAULT 0,
    webhook_url             TEXT,
    webhook_secret          TEXT,
    status                  TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'confirming', 'confirmed', 'swept')),
    sweep_batch_id          UUID,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (chain_id, order_id)
);

CREATE TABLE IF NOT EXISTS deposit_events (
    id              UUID PRIMARY KEY,
    invoice_id      UUID NOT NULL REFERENCES invoices(id) ON DELETE CASCADE,
    chain_id        BIGINT NOT NULL,
    tx_hash         TEXT NOT NULL,
    log_index       INTEGER NOT NULL,
    block_number    BIGINT NOT NULL,
    amount          TEXT NOT NULL,
    removed         BOOLEAN NOT NULL DEFAULT false,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (chain_id, tx_hash, log_index)
);

CREATE TABLE IF NOT EXISTS sweep_batches (
    id              UUID PRIMARY KEY,
    chain_id        BIGINT NOT NULL,
    calldata        TEXT NOT NULL,
    tx_hash         TEXT,
    status          TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'submitted', 'confirmed', 'failed')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION reject_audit_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'fee_policy_audit_log is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_append_only ON fee_policy_audit_log;
CREATE TRIGGER trg_audit_append_only
BEFORE UPDATE OR DELETE ON fee_policy_audit_log
FOR EACH ROW EXECUTE FUNCTION reject_audit_mutation();

CREATE OR REPLACE FUNCTION enforce_policy_epoch_monotonic() RETURNS trigger AS $$
BEGIN
    IF NEW.epoch <= OLD.epoch THEN
        RAISE EXCEPTION 'fee_policies.epoch must strictly increase (old=%, new=%)', OLD.epoch, NEW.epoch;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_policy_epoch_monotonic ON fee_policies;
CREATE TRIGGER trg_policy_epoch_monotonic
BEFORE UPDATE ON fee_policies
FOR EACH ROW EXECUTE FUNCTION enforce_policy_epoch_monotonic();
