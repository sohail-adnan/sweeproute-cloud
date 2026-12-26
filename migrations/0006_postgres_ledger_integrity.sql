-- Tighten PostgreSQL ledger identity and mutation guards without changing
-- fee calculation or the existing invoice/sweep state machines.

CREATE UNIQUE INDEX IF NOT EXISTS deposit_events_chain_tx_log_ci_unique
    ON deposit_events (chain_id, lower(tx_hash), log_index);

CREATE UNIQUE INDEX IF NOT EXISTS sweep_batches_tx_hash_ci_unique
    ON sweep_batches (lower(tx_hash)) WHERE tx_hash IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS invoices_id_chain_unique
    ON invoices (id, chain_id);

ALTER TABLE fee_policies
    ADD CONSTRAINT fee_policies_epoch_nonnegative CHECK (epoch >= 0);

ALTER TABLE invoices
    ADD CONSTRAINT invoices_sweep_batch_id_fkey
    FOREIGN KEY (sweep_batch_id) REFERENCES sweep_batches(id);

ALTER TABLE deposit_events
    ADD CONSTRAINT deposit_events_invoice_chain_fkey
    FOREIGN KEY (invoice_id, chain_id) REFERENCES invoices(id, chain_id);

DROP TRIGGER IF EXISTS trg_audit_no_truncate ON fee_policy_audit_log;
CREATE TRIGGER trg_audit_no_truncate
BEFORE TRUNCATE ON fee_policy_audit_log
FOR EACH STATEMENT EXECUTE FUNCTION reject_audit_mutation();
