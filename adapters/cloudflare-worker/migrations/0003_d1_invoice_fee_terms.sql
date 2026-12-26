-- SweepRoute Cloud D1 (SQLite) — Persisted invoice fee terms (issue #2 P0-3)
-- Mirrors migrations/0003_invoice_fee_terms.sql. Pre-existing rows receive
-- launch-default values: their true historical terms were never recorded
-- (testnet only, no live money).

ALTER TABLE invoices ADD COLUMN flat_fee_usd_micros INTEGER NOT NULL DEFAULT 1000000
    CHECK (flat_fee_usd_micros BETWEEN 0 AND 1000000);
ALTER TABLE invoices ADD COLUMN platform_fee_bps INTEGER NOT NULL DEFAULT 100
    CHECK (platform_fee_bps BETWEEN 0 AND 100);
ALTER TABLE invoices ADD COLUMN operator_fee_bps INTEGER NOT NULL DEFAULT 0
    CHECK (operator_fee_bps BETWEEN 0 AND 1500);
ALTER TABLE invoices ADD COLUMN policy_epoch INTEGER NOT NULL DEFAULT 0
    CHECK (policy_epoch >= 0);
ALTER TABLE invoices ADD COLUMN policy_source TEXT NOT NULL DEFAULT 'default'
    CHECK (policy_source IN ('stored', 'default'));
ALTER TABLE invoices ADD COLUMN salt TEXT NOT NULL DEFAULT '';

CREATE UNIQUE INDEX IF NOT EXISTS invoices_salt_unique
    ON invoices (salt) WHERE salt <> '';
