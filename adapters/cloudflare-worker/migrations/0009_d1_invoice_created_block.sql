-- C22.E3: invoice creation block for watcher lookback. Nullable: RPC
-- failure at creation never blocks the invoice; watcher then falls back
-- to cursor-overlap scanning.
ALTER TABLE invoices ADD COLUMN created_block INTEGER;
