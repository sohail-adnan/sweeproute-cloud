-- C22.E6: persisted per-invoice lookback progress so a mid-scan RPC
-- failure resumes the lookback window instead of restarting it.
ALTER TABLE invoices ADD COLUMN watcher_lookback_next_block INTEGER;
