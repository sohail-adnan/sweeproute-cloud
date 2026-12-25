-- SweepRoute Cloud — Persisted invoice fee terms (PostgreSQL, issue #2 P0-3)
-- Invoice creation resolves fee terms once from the stored policy (or launch
-- default) and persists them here; later policy changes never rewrite them.
-- Pre-existing rows receive launch-default values: their true historical
-- terms were never recorded (testnet only, no live money).

ALTER TABLE invoices
    ADD COLUMN IF NOT EXISTS flat_fee_usd_micros INTEGER NOT NULL DEFAULT 1000000
        CHECK (flat_fee_usd_micros BETWEEN 0 AND 1000000),
    ADD COLUMN IF NOT EXISTS platform_fee_bps SMALLINT NOT NULL DEFAULT 100
        CHECK (platform_fee_bps BETWEEN 0 AND 100),
    ADD COLUMN IF NOT EXISTS operator_fee_bps SMALLINT NOT NULL DEFAULT 0
        CHECK (operator_fee_bps BETWEEN 0 AND 1500),
    ADD COLUMN IF NOT EXISTS policy_epoch BIGINT NOT NULL DEFAULT 0 CHECK (policy_epoch >= 0),
    ADD COLUMN IF NOT EXISTS policy_source TEXT NOT NULL DEFAULT 'default'
        CHECK (policy_source IN ('stored', 'default')),
    ADD COLUMN IF NOT EXISTS salt TEXT NOT NULL DEFAULT '';

CREATE UNIQUE INDEX IF NOT EXISTS invoices_salt_unique
    ON invoices (salt) WHERE salt <> '';
