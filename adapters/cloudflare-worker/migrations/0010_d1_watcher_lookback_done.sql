-- C22.E3: one-time per-invoice watcher lookback state. Existing
-- pending invoices default to not-done so their lookback runs once.
ALTER TABLE invoices ADD COLUMN watcher_lookback_done INTEGER NOT NULL DEFAULT 0;
