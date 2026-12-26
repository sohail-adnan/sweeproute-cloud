#!/usr/bin/env python3
"""Live SQLite execution test for D1 invoice-idempotency migration 0004.

Proves at runtime that:
- a second invoice row with the same idempotency_key is rejected by the
  partial unique index (the race backstop behind the replay/conflict logic),
- rows without a key (NULL) are exempt and can repeat,
- over-long keys and malformed fingerprints are rejected by CHECKs.
"""
import pathlib
import sqlite3
import sys

INSERT = """INSERT INTO invoices
   (id, chain_id, order_id, deposit_address, recipient, operator_collector,
    token_address, token_decimals, expected_amount, idempotency_key,
    request_fingerprint)
   VALUES (?, 84532, ?, '0x8867', '0xa001', '0x0000', '0x036c', 6,
           '50000000', ?, ?)"""
INSERT_ON_ORDER_CONFLICT = INSERT + " ON CONFLICT (chain_id, order_id) DO NOTHING"


def expect_integrity_error(conn, params, label):
    try:
        conn.execute(INSERT, params)
    except sqlite3.IntegrityError:
        return True
    print(f"FAIL: {label} was accepted", file=sys.stderr)
    return False


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    mig_dir = root / "adapters" / "cloudflare-worker" / "migrations"
    conn = sqlite3.connect(":memory:")
    conn.execute("PRAGMA foreign_keys = ON;")
    for name in ("0001_d1_init.sql", "0002_d1_payment_plane.sql",
                 "0004_d1_invoice_idempotency.sql"):
        conn.executescript((mig_dir / name).read_text(encoding="utf-8"))

    fp = "a" * 64
    conn.execute(INSERT, ("inv-1", "ord-1", "merchant-key-1", fp))

    # Same key again (even a different order) MUST fail the unique index.
    if not expect_integrity_error(
            conn, ("inv-2", "ord-2", "merchant-key-1", fp),
            "duplicate idempotency_key"):
        return 1

    # NULL keys are exempt: keyless creation keeps previous behaviour.
    conn.execute(INSERT, ("inv-3", "ord-3", None, fp))
    conn.execute(INSERT, ("inv-4", "ord-4", None, fp))

    # CHECKs reject over-long keys and malformed fingerprints.
    if not expect_integrity_error(
            conn, ("inv-5", "ord-5", "k" * 129, fp), "over-long idempotency_key"):
        return 1
    if not expect_integrity_error(
            conn, ("inv-6", "ord-6", "merchant-key-2", "short"),
            "malformed request_fingerprint"):
        return 1

    # A concurrent create that loses the (chain_id, order_id) insert race
    # must bind its key to the existing keyless invoice, not report success
    # while leaving that key unclaimed.
    conn.execute(INSERT, ("inv-7", "ord-race", None, fp))
    cursor = conn.execute(
        INSERT_ON_ORDER_CONFLICT,
        ("inv-8", "ord-race", "race-key", fp),
    )
    assert cursor.rowcount == 0, cursor.rowcount
    cursor = conn.execute(
        """UPDATE invoices SET idempotency_key = ?, request_fingerprint = ?
           WHERE chain_id = 84532 AND order_id = ? AND idempotency_key IS NULL""",
        ("race-key", fp, "ord-race"),
    )
    assert cursor.rowcount == 1, cursor.rowcount
    assert conn.execute(
        "SELECT order_id FROM invoices WHERE idempotency_key = ?", ("race-key",)
    ).fetchone() == ("ord-race",)

    # A row already bound to a different key cannot silently claim a second
    # key: zero changed rows must become an explicit conflict in the adapter.
    conn.execute(INSERT, ("inv-9", "ord-bound", "bound-key", fp))
    cursor = conn.execute(
        """UPDATE invoices SET idempotency_key = ?, request_fingerprint = ?
           WHERE chain_id = 84532 AND order_id = ? AND idempotency_key IS NULL""",
        ("unbound-key", fp, "ord-bound"),
    )
    assert cursor.rowcount == 0, cursor.rowcount
    assert conn.execute(
        "SELECT id FROM invoices WHERE idempotency_key = ?", ("unbound-key",)
    ).fetchone() is None

    rows = conn.execute(
        "SELECT id, idempotency_key FROM invoices WHERE id IN "
        "('inv-1', 'inv-3', 'inv-4') ORDER BY id").fetchall()
    assert rows == [("inv-1", "merchant-key-1"), ("inv-3", None),
                    ("inv-4", None)], rows
    print("OK: D1 invoice idempotency migration verified against real SQLite "
          "(partial unique key, NULL exempt, CHECKs)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
