-- Durable, retryable webhook delivery. Payloads and signatures are persisted
-- as the exact bytes produced at confirmation time; signing secrets are not
-- copied into this table.
CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id                      TEXT PRIMARY KEY,
    invoice_id              TEXT NOT NULL,
    destination_url          TEXT NOT NULL,
    event_type               TEXT NOT NULL,
    payload_json             TEXT NOT NULL,
    signature_header         TEXT NOT NULL,
    status                   TEXT NOT NULL DEFAULT 'pending'
                             CHECK (status IN ('pending', 'sending', 'delivered')),
    attempts                 INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at_unix     INTEGER NOT NULL,
    lease_until_unix         INTEGER,
    created_at_unix          INTEGER NOT NULL,
    delivered_at_unix        INTEGER,
    CHECK (
        (status = 'sending' AND lease_until_unix IS NOT NULL)
        OR (status != 'sending' AND lease_until_unix IS NULL)
    ),
    CHECK (
        (status = 'delivered' AND delivered_at_unix IS NOT NULL)
        OR (status != 'delivered' AND delivered_at_unix IS NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_pending
    ON webhook_deliveries (status, next_attempt_at_unix, created_at_unix, id);
