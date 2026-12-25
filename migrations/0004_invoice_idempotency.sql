-- SweepRoute Cloud — Merchant-key invoice idempotency (issue #8, PostgreSQL)
-- Numbered 0004 to land after the P0 fee-terms migration 0003 (PR #6);
-- renumber if this is ever applied before that migration.
-- Mirrors adapters/cloudflare-worker/migrations/0004_d1_invoice_idempotency.sql.
--
-- The key is scoped to the authenticated merchant credential; the current
-- single-token deployment therefore enforces it with a global unique index.
-- Rows created without a key keep NULL and are exempt (partial index).

ALTER TABLE invoices ADD COLUMN IF NOT EXISTS idempotency_key TEXT
    CHECK (idempotency_key IS NULL OR length(idempotency_key) BETWEEN 1 AND 128);
ALTER TABLE invoices ADD COLUMN IF NOT EXISTS request_fingerprint TEXT
    CHECK (request_fingerprint IS NULL OR length(request_fingerprint) = 64);

CREATE UNIQUE INDEX IF NOT EXISTS invoices_idempotency_key_unique
    ON invoices (idempotency_key) WHERE idempotency_key IS NOT NULL;
