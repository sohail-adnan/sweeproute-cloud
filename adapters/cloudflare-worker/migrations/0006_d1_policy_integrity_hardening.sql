-- Policy epochs must remain non-negative, including on initial insert.
CREATE TRIGGER IF NOT EXISTS trg_policy_epoch_nonnegative_insert
BEFORE INSERT ON fee_policies
WHEN NEW.epoch < 0
BEGIN
    SELECT RAISE(ABORT, 'fee_policies.epoch must be non-negative');
END;

CREATE TRIGGER IF NOT EXISTS trg_policy_epoch_nonnegative_update
BEFORE UPDATE ON fee_policies
WHEN NEW.epoch < 0
BEGIN
    SELECT RAISE(ABORT, 'fee_policies.epoch must be non-negative');
END;
