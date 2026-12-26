#!/usr/bin/env python3
"""Static PostgreSQL SQL-contract checks plus an in-memory ledger behavior probe."""
import pathlib
import re
import sqlite3
import sys


def require(condition, message):
    if not condition:
        print(f"FAIL: {message}", file=sys.stderr)
        raise SystemExit(1)


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    source = (root / "crates/db-postgres/src/lib.rs").read_text(encoding="utf-8")
    migration_0002 = (root / "migrations/0002_payment_plane.sql").read_text(
        encoding="utf-8"
    )
    migration_0004 = (root / "migrations/0004_invoice_idempotency.sql").read_text(
        encoding="utf-8"
    )
    migration_0005 = (root / "migrations/0005_sweep_exactly_once.sql").read_text(
        encoding="utf-8"
    )
    migration_0006 = (root / "migrations/0006_postgres_ledger_integrity.sql").read_text(
        encoding="utf-8"
    )
    normalized_source = re.sub(r"\s+", " ", source)

    # PostgreSQL-specific guarantees that cannot be exercised by SQLite.
    require(
        "ON CONFLICT DO NOTHING" in source
        and "to_ascii_lowercase()" in source
        and "lower(tx_hash) = $2" in normalized_source
        and "AND invoice_id = $4 AND amount = $7" in normalized_source
        and "PaymentRecordOutcome::Conflict" in source,
        "payment recording must deduplicate normalized chain logs and reject changed identity",
    )
    require(
        "FOR UPDATE OF i SKIP LOCKED" in normalized_source
        and "i.status = 'confirmed' AND i.sweep_batch_id IS NULL" in normalized_source
        and "limit.min(MAX_BATCH_SIZE)" in normalized_source,
        "claims must lock eligible rows, recheck unclaimed status, and honor the core batch cap",
    )
    require(
        "deposit_events_chain_tx_log_ci_unique" in migration_0006
        and "sweep_batches_tx_hash_ci_unique" in migration_0006
        and "sweep_batches_tx_hash_unique" in migration_0005,
        "deposit and sweep transaction hashes must be uniquely indexed case-insensitively",
    )
    require(
        "invoices_idempotency_key_unique" in migration_0004
        and "sweep_batches_idempotency_key_unique" in migration_0005,
        "invoice and sweep idempotency keys must remain uniquely indexed",
    )
    require(
        "BEFORE UPDATE OR DELETE" in migration_0002
        and "IF NEW.epoch <= OLD.epoch THEN" in migration_0002
        and "BEFORE TRUNCATE" in migration_0006
        and "fee_policies_epoch_nonnegative CHECK (epoch >= 0);" in migration_0006,
        "audit mutation and non-increasing/invalid policy epochs must be rejected",
    )
    require(
        "FOREIGN KEY (sweep_batch_id) REFERENCES sweep_batches(id);"
        in migration_0006
        and "FOREIGN KEY (invoice_id, chain_id) REFERENCES invoices(id, chain_id);"
        in migration_0006,
        "invoice claims and payment events must reference matching persisted ledger rows",
    )
    require(
        "rows_affected() == 1" in source
        and "Idempotency-Key could not be associated with the existing invoice" in source,
        "invoice key attachment must not report replay when a concurrent attach lost",
    )

    # SQLite-backed behavior mock for the database constraints and guarded claim.
    conn = sqlite3.connect(":memory:")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(
        """
        CREATE TABLE invoices (
            id TEXT PRIMARY KEY, chain_id INTEGER NOT NULL, status TEXT NOT NULL,
            sweep_batch_id TEXT, received_amount TEXT NOT NULL DEFAULT '0',
            idempotency_key TEXT
        );
        CREATE UNIQUE INDEX invoice_id_chain_unique ON invoices(id, chain_id);
        CREATE UNIQUE INDEX invoice_key_unique
            ON invoices(idempotency_key) WHERE idempotency_key IS NOT NULL;
        CREATE TABLE deposit_events (
            invoice_id TEXT NOT NULL, chain_id INTEGER NOT NULL, tx_hash TEXT NOT NULL,
            log_index INTEGER NOT NULL, block_number INTEGER NOT NULL,
            amount TEXT NOT NULL, removed INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY(invoice_id, chain_id) REFERENCES invoices(id, chain_id)
        );
        CREATE UNIQUE INDEX deposit_ci
            ON deposit_events(chain_id, lower(tx_hash), log_index);
        CREATE TABLE sweep_batches (
            id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, tx_hash TEXT
        );
        CREATE UNIQUE INDEX sweep_tx_ci
            ON sweep_batches(lower(tx_hash)) WHERE tx_hash IS NOT NULL;
        CREATE TABLE fee_policies (id TEXT PRIMARY KEY, epoch INTEGER NOT NULL);
        CREATE TRIGGER policy_epoch_monotonic BEFORE UPDATE ON fee_policies
        WHEN NEW.epoch <= OLD.epoch
        BEGIN SELECT RAISE(ABORT, 'epoch must strictly increase'); END;
        CREATE TABLE audit_log (entry TEXT NOT NULL);
        CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log
        BEGIN SELECT RAISE(ABORT, 'append-only'); END;
        CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log
        BEGIN SELECT RAISE(ABORT, 'append-only'); END;
        """
    )
    conn.executemany(
        "INSERT INTO invoices (id, chain_id, status) VALUES (?, 84532, 'confirmed')",
        [("inv-1",), ("inv-2",)],
    )
    try:
        conn.execute(
            """INSERT INTO deposit_events
               (invoice_id, chain_id, tx_hash, log_index, block_number, amount)
               VALUES ('inv-1', 8453, '0xwrong-chain', 0, 1, '1')"""
        )
        require(False, "payment event with a mismatched invoice chain was accepted")
    except sqlite3.IntegrityError:
        pass
    conn.execute("UPDATE invoices SET idempotency_key = 'merchant-key' WHERE id = 'inv-1'")
    try:
        conn.execute("UPDATE invoices SET idempotency_key = 'merchant-key' WHERE id = 'inv-2'")
        require(False, "duplicate invoice idempotency key was accepted")
    except sqlite3.IntegrityError:
        pass

    def record(invoice, tx_hash, amount, block, removed=0):
        cur = conn.execute(
            """INSERT OR IGNORE INTO deposit_events
               (invoice_id, chain_id, tx_hash, log_index, block_number, amount, removed)
               VALUES (?, 84532, ?, 0, ?, ?, ?)""",
            (invoice, tx_hash.lower(), block, amount, removed),
        )
        if cur.rowcount:
            return "recorded"
        row = conn.execute(
            """SELECT invoice_id, amount FROM deposit_events
               WHERE chain_id = 84532 AND lower(tx_hash) = ? AND log_index = 0""",
            (tx_hash.lower(),),
        ).fetchone()
        if row != (invoice, amount):
            return "conflict"
        conn.execute(
            """UPDATE deposit_events SET block_number = ?, removed = ?
               WHERE chain_id = 84532 AND lower(tx_hash) = ? AND log_index = 0""",
            (block, removed, tx_hash.lower()),
        )
        return "replay"

    tx = "0x" + "ab" * 32
    require(record("inv-1", tx, "500", 100) == "recorded", "first payment was not recorded")
    require(
        record("inv-1", tx.upper(), "500", 101) == "replay",
        "case-variant payment replay was not idempotent",
    )
    require(
        conn.execute("SELECT COUNT(*) FROM deposit_events").fetchone()[0] == 1,
        "payment replay double-counted the event",
    )
    require(
        conn.execute("SELECT SUM(CAST(amount AS INTEGER)) FROM deposit_events").fetchone()[0]
        == 500,
        "payment replay changed the recorded total",
    )
    require(
        record("inv-2", tx, "500", 101) == "conflict"
        and record("inv-1", tx, "501", 101) == "conflict",
        "changed invoice or amount was accepted as a replay",
    )
    require(
        record("inv-1", tx, "500", 99, removed=1) == "replay"
        and conn.execute("SELECT removed FROM deposit_events").fetchone()[0] == 1,
        "reorg metadata did not update on a matching replay",
    )

    conn.execute("INSERT INTO fee_policies VALUES ('policy-1', 1)")
    for epoch in (1, 0):
        try:
            conn.execute("UPDATE fee_policies SET epoch = ? WHERE id = 'policy-1'", (epoch,))
            require(False, f"non-increasing policy epoch {epoch} was accepted")
        except sqlite3.IntegrityError:
            pass
    conn.execute("UPDATE fee_policies SET epoch = 2 WHERE id = 'policy-1'")
    conn.execute("INSERT INTO audit_log VALUES ('policy changed')")
    for statement in (
        "UPDATE audit_log SET entry = 'tampered'",
        "DELETE FROM audit_log",
    ):
        try:
            conn.execute(statement)
            require(False, "audit log mutation was accepted")
        except sqlite3.IntegrityError:
            pass

    conn.executemany(
        "INSERT INTO sweep_batches (id, idempotency_key) VALUES (?, ?)",
        [("batch-1", "batch-1"), ("batch-2", "batch-2")],
    )
    try:
        conn.execute(
            "INSERT INTO sweep_batches (id, idempotency_key) VALUES (?, ?)",
            ("batch-key-dup", "batch-1"),
        )
        require(False, "duplicate sweep idempotency key was accepted")
    except sqlite3.IntegrityError:
        pass
    claim_sql = """UPDATE invoices SET sweep_batch_id = ?
                   WHERE id IN (
                       SELECT id FROM invoices WHERE chain_id = 84532
                         AND status = 'confirmed' AND sweep_batch_id IS NULL
                       ORDER BY id LIMIT ?
                   ) AND status = 'confirmed' AND sweep_batch_id IS NULL"""
    conn.execute(claim_sql, ("batch-1", 50))
    conn.execute(claim_sql, ("batch-2", 50))
    claims = conn.execute(
        "SELECT sweep_batch_id, COUNT(*) FROM invoices GROUP BY sweep_batch_id"
    ).fetchall()
    require(claims == [("batch-1", 2)], f"second batch re-claimed invoices: {claims}")

    try:
        conn.execute(
            "INSERT INTO sweep_batches (id, idempotency_key, tx_hash) VALUES (?, ?, ?)",
            ("batch-3", "batch-3", tx.upper()),
        )
        conn.execute(
            "INSERT INTO sweep_batches (id, idempotency_key, tx_hash) VALUES (?, ?, ?)",
            ("batch-4", "batch-4", tx),
        )
        require(False, "case-variant sweep tx hash was accepted twice")
    except sqlite3.IntegrityError:
        pass

    print("OK: PostgreSQL ledger SQL contracts and in-memory idempotency/claim probe")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
