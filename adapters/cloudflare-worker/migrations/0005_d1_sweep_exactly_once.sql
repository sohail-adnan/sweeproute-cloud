-- SweepRoute Cloud D1 (SQLite) — P0-2 exactly-once sweep (node issue #3)
--
-- Persisted invoice fee terms already exist (migration 0003, issue #2), so
-- the scheduled sweep rebuilds exact DepositTerms/calldata from the stored
-- snapshot. This migration only rebuilds sweep_batches with the exactly-once state machine:
--    claiming -> queued -> submitting -> submitted -> confirmed
--                              \-> submission_unknown (ambiguous, retry
--                                  same idempotency key, never requeue)
--                              \-> failed (reverted: invoices released;
--                                  bad terms: claim kept, visible)
--    idempotency_key and tx_hash are unique.

CREATE TABLE sweep_batches_new (
    id              TEXT PRIMARY KEY,
    chain_id        INTEGER NOT NULL,
    idempotency_key TEXT NOT NULL DEFAULT '',
    invoice_ids     TEXT NOT NULL DEFAULT '[]',
    calldata        TEXT,
    tx_hash         TEXT,
    status          TEXT NOT NULL DEFAULT 'claiming'
                    CHECK (status IN ('claiming', 'queued', 'submitting', 'submitted',
                                      'submission_unknown', 'confirmed', 'failed')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT,
    created_at_unix INTEGER NOT NULL DEFAULT 0,
    updated_at_unix INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

INSERT INTO sweep_batches_new (id, chain_id, idempotency_key, calldata, tx_hash, status, created_at)
    SELECT id, chain_id, id, calldata, tx_hash,
           CASE status WHEN 'queued' THEN 'queued'
                       WHEN 'submitted' THEN 'submitted'
                       WHEN 'confirmed' THEN 'confirmed'
                       ELSE 'failed' END,
           created_at
    FROM sweep_batches;

DROP TABLE sweep_batches;
ALTER TABLE sweep_batches_new RENAME TO sweep_batches;

CREATE UNIQUE INDEX sweep_batches_idempotency_key_unique
    ON sweep_batches (idempotency_key) WHERE idempotency_key <> '';
CREATE UNIQUE INDEX sweep_batches_tx_hash_unique
    ON sweep_batches (tx_hash) WHERE tx_hash IS NOT NULL;
CREATE INDEX sweep_batches_open_idx
    ON sweep_batches (chain_id, status, created_at_unix);
CREATE INDEX invoices_sweep_claim_idx
    ON invoices (chain_id, status, sweep_batch_id);
