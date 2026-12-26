-- Persist the next block to scan independently for each supported chain.
-- Successful cron runs advance the cursor monotonically; the watcher
-- deliberately rescans a small overlap to catch chain reorganizations.
CREATE TABLE IF NOT EXISTS watcher_cursors (
    chain_id    INTEGER PRIMARY KEY CHECK (chain_id IN (8453, 84532, 56, 97)),
    next_block  INTEGER NOT NULL CHECK (next_block >= 0),
    updated_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
