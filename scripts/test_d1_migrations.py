#!/usr/bin/env python3
"""Live SQLite execution test for Cloudflare D1 migrations (0001 + 0002 + 0003_d1_invoice_fee_terms.sql).

Proves at runtime that:
- `invoices` CHECK rejects unsupported chain IDs (e.g. chain_id=1).
- `deposit_events` UNIQUE(chain_id, tx_hash, log_index) rejects replay inserts.
- `fee_policy_audit_log` triggers reject UPDATE and DELETE (append-only).
- `fee_policies` trigger rejects equal or decreasing `epoch` and accepts strictly increasing `epoch`.
- Invoice fee-terms snapshot columns (0003) round-trip, survive a later
  policy change unchanged, and `salt` is unique when present.
"""
import pathlib
import sqlite3
import sys


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    mig_dir = root / "adapters" / "cloudflare-worker" / "migrations"
    sql_0001 = (mig_dir / "0001_d1_init.sql").read_text(encoding="utf-8")
    sql_0002 = (mig_dir / "0002_d1_payment_plane.sql").read_text(encoding="utf-8")
    sql_0003 = (mig_dir / "0003_d1_invoice_fee_terms.sql").read_text(encoding="utf-8")

    conn = sqlite3.connect(":memory:")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.executescript(sql_0001)
    conn.executescript(sql_0002)
    conn.executescript(sql_0003)

    # 1. Unsupported chain_id MUST fail CHECK constraint.
    try:
        conn.execute(
            """INSERT INTO invoices
               (id, chain_id, order_id, deposit_address, recipient, operator_collector,
                token_address, token_decimals, expected_amount)
               VALUES ('inv-bad', 1, 'ord-1', '0x1111', '0x2222', '0x0000', '0x3333', 6, '50000000')"""
        )
        print("FAIL: invoices accepted unsupported chain_id=1", file=sys.stderr)
        return 1
    except sqlite3.IntegrityError:
        pass

    # 2. Valid invoice + deposit_event succeeds; replay on (chain_id, tx_hash, log_index) MUST fail UNIQUE.
    conn.execute(
        """INSERT INTO invoices
           (id, chain_id, order_id, deposit_address, recipient, operator_collector,
            token_address, token_decimals, expected_amount)
           VALUES ('inv-1', 84532, 'ord-1', '0x886720a23db65b9bb1bc49e7cc6096f024cb97ab',
                   '0xa001', '0x09e2', '0x036cbd53842c5426634e7929541ec2318f3dcf7e', 6, '50000000')"""
    )
    tx_hash = "0x" + "aa" * 32
    conn.execute(
        """INSERT INTO deposit_events (id, invoice_id, chain_id, tx_hash, log_index, block_number, amount, removed)
           VALUES ('ev-1', 'inv-1', 84532, ?, 0, 100, '50000000', 0)""",
        (tx_hash,),
    )
    try:
        conn.execute(
            """INSERT INTO deposit_events (id, invoice_id, chain_id, tx_hash, log_index, block_number, amount, removed)
               VALUES ('ev-2', 'inv-1', 84532, ?, 0, 100, '50000000', 0)""",
            (tx_hash,),
        )
        print("FAIL: deposit_events allowed duplicate (chain_id, tx_hash, log_index)", file=sys.stderr)
        return 1
    except sqlite3.IntegrityError:
        pass

    # 3. Audit log is append-only (UPDATE and DELETE MUST abort).
    conn.execute(
        """INSERT INTO fee_policy_audit_log
           (chain_id, operator_collector, recipient, new_flat_usd_micros,
            new_platform_bps, new_operator_bps, actor, reason)
           VALUES (8453, '0x09e2', '0xa001', 1000000, 100, 200, 'admin', 'init')"""
    )
    for stmt in (
        "UPDATE fee_policy_audit_log SET reason = 'tampered' WHERE id = 1",
        "DELETE FROM fee_policy_audit_log WHERE id = 1",
    ):
        try:
            conn.execute(stmt)
            print(f"FAIL: audit trigger did not block: {stmt}", file=sys.stderr)
            return 1
        except sqlite3.IntegrityError as exc:
            assert "append-only" in str(exc), f"unexpected error: {exc}"

    # 4. Policy epoch MUST strictly increase.
    conn.execute(
        """INSERT INTO fee_policies (id, chain_id, operator_collector, recipient, epoch, updated_by)
           VALUES ('pol-1', 8453, '0x09e2', '0xa001', 1, 'admin')"""
    )
    for bad_epoch in (1, 0):
        try:
            conn.execute("UPDATE fee_policies SET epoch = ? WHERE id = 'pol-1'", (bad_epoch,))
            print(f"FAIL: epoch trigger accepted non-increasing epoch={bad_epoch}", file=sys.stderr)
            return 1
        except sqlite3.IntegrityError as exc:
            assert "strictly increase" in str(exc), f"unexpected error: {exc}"
    conn.execute("UPDATE fee_policies SET epoch = 2 WHERE id = 'pol-1'")
    got_epoch = conn.execute("SELECT epoch FROM fee_policies WHERE id = 'pol-1'").fetchone()[0]
    assert got_epoch == 2, f"expected epoch 2, got {got_epoch}"

    # 5. Persisted invoice fee terms round-trip and are isolated from a
    # later policy change (issue #2 P0-3).
    salt = "0x" + "cd" * 32
    conn.execute(
        """INSERT INTO invoices
           (id, chain_id, order_id, deposit_address, recipient, operator_collector,
            token_address, token_decimals, expected_amount,
            flat_fee_usd_micros, platform_fee_bps, operator_fee_bps,
            policy_epoch, policy_source, salt)
           VALUES (?, 84532, 'ord-fee-1', '0x886720a23db65b9bb1bc49e7cc6096f024cb97ab',
                   '0xa001', '0x09e2', '0x036cbd53842c5426634e7929541ec2318f3dcf7e', 6,
                   '50000000', 500000, 50, 150, 7, 'stored', ?)""",
        (salt, salt),
    )
    # Policy changes afterwards (epoch must increase: pol-1 is at epoch 2).
    conn.execute(
        "UPDATE fee_policies SET flat_fee_usd_micros = 250000, platform_fee_bps = 25, "
        "operator_fee_bps = 300, epoch = 3 WHERE id = 'pol-1'"
    )
    row = conn.execute(
        "SELECT flat_fee_usd_micros, platform_fee_bps, operator_fee_bps, policy_epoch, "
        "policy_source, salt FROM invoices WHERE order_id = 'ord-fee-1'"
    ).fetchone()
    assert row == (500000, 50, 150, 7, "stored", salt), f"invoice terms mutated: {row}"
    # Duplicate salt is rejected; empty-salt legacy rows may coexist.
    try:
        conn.execute(
            """INSERT INTO invoices
               (id, chain_id, order_id, deposit_address, recipient, operator_collector,
                token_address, token_decimals, expected_amount, salt)
               VALUES ('inv-dup-salt', 84532, 'ord-fee-2', '0x1111', '0xa001', '0x09e2',
                       '0x3333', 6, '50000000', ?)""",
            (salt,),
        )
        print("FAIL: invoices allowed duplicate salt", file=sys.stderr)
        return 1
    except sqlite3.IntegrityError:
        pass
    # Fee caps are enforced on the snapshot columns too.
    try:
        conn.execute(
            """INSERT INTO invoices
               (id, chain_id, order_id, deposit_address, recipient, operator_collector,
                token_address, token_decimals, expected_amount, flat_fee_usd_micros)
               VALUES ('inv-bad-fee', 84532, 'ord-fee-3', '0x1111', '0xa001', '0x09e2',
                       '0x3333', 6, '50000000', 1000001)"""
        )
        print("FAIL: invoices accepted flat_fee_usd_micros above cap", file=sys.stderr)
        return 1
    except sqlite3.IntegrityError:
        pass

    print("OK: D1 migrations verified against real SQLite (UNIQUE, CHECK, append-only audit, monotonic epoch, persisted invoice fee terms)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
