-- SweepRoute Cloud — P0-2 exactly-once sweep schema parity (PostgreSQL)
-- Mirrors adapters/cloudflare-worker/migrations/0003_d1_sweep_exactly_once.sql.
-- The Axum/Postgres adapter has no scheduled sweep path yet; this keeps the
-- schema honest and identical so the same engine can run there later.
-- Testnet only, no live money.

ALTER TABLE invoices ADD COLUMN IF NOT EXISTS flat_fee_usd_micros INTEGER NOT NULL DEFAULT 1000000
    CHECK (flat_fee_usd_micros BETWEEN 0 AND 1000000);
ALTER TABLE invoices ADD COLUMN IF NOT EXISTS platform_fee_bps INTEGER NOT NULL DEFAULT 100
    CHECK (platform_fee_bps BETWEEN 0 AND 100);
ALTER TABLE invoices ADD COLUMN IF NOT EXISTS operator_fee_bps INTEGER NOT NULL DEFAULT 0
    CHECK (operator_fee_bps BETWEEN 0 AND 1500);

ALTER TABLE sweep_batches ADD COLUMN IF NOT EXISTS idempotency_key TEXT NOT NULL DEFAULT '';
ALTER TABLE sweep_batches ADD COLUMN IF NOT EXISTS invoice_ids TEXT NOT NULL DEFAULT '[]';
ALTER TABLE sweep_batches ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sweep_batches ADD COLUMN IF NOT EXISTS last_error TEXT;
ALTER TABLE sweep_batches ADD COLUMN IF NOT EXISTS created_at_unix BIGINT NOT NULL DEFAULT 0;
ALTER TABLE sweep_batches ADD COLUMN IF NOT EXISTS updated_at_unix BIGINT NOT NULL DEFAULT 0;
ALTER TABLE sweep_batches ALTER COLUMN calldata DROP NOT NULL;
ALTER TABLE sweep_batches DROP CONSTRAINT IF EXISTS sweep_batches_status_check;
ALTER TABLE sweep_batches ADD CONSTRAINT sweep_batches_status_check
    CHECK (status IN ('claiming', 'queued', 'submitting', 'submitted',
                      'submission_unknown', 'confirmed', 'failed'));

CREATE UNIQUE INDEX IF NOT EXISTS sweep_batches_idempotency_key_unique
    ON sweep_batches (idempotency_key) WHERE idempotency_key <> '';
CREATE UNIQUE INDEX IF NOT EXISTS sweep_batches_tx_hash_unique
    ON sweep_batches (tx_hash) WHERE tx_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS sweep_batches_open_idx
    ON sweep_batches (chain_id, status, created_at_unix);
CREATE INDEX IF NOT EXISTS invoices_sweep_claim_idx
    ON invoices (chain_id, status, sweep_batch_id);
