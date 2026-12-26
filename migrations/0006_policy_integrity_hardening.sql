-- Policy epochs are non-negative and audit rows cannot be removed by TRUNCATE.
ALTER TABLE fee_policies
    ADD CONSTRAINT fee_policies_epoch_nonnegative CHECK (epoch >= 0);

CREATE TRIGGER trg_audit_no_truncate
BEFORE TRUNCATE ON fee_policy_audit_log
FOR EACH STATEMENT EXECUTE FUNCTION reject_audit_mutation();
