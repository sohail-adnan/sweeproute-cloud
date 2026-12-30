#!/usr/bin/env python3
"""SQLite runtime test for shadow migration 0007_region_switches.sql.

Applies shadow/migrations/0001..0007 into an in-memory SQLite database
and exercises the exact SQL statements from shadow/worker/src/region_switches.rs
and shadow/worker/src/handlers.rs to prove:
- per-operator isolation (setting or clearing for one operator does not affect another)
- clearing a switch returns that operator's region to undecided
- foreign key constraint rejects unknown operators
- audit rows (region-switch.set, region-switch.clear) are recorded, and a
  refused publish leaves signed_config_versions, licence_state, and
  fee_policy_audit_log untouched.
"""
import pathlib
import sqlite3
import unittest


MIGRATIONS_DIR = pathlib.Path(__file__).resolve().parent.parent / "migrations"


def open_migrated_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("PRAGMA foreign_keys = ON;")
    for path in sorted(MIGRATIONS_DIR.glob("*.sql")):
        conn.executescript(path.read_text(encoding="utf-8"))
    conn.execute(
        "INSERT INTO operators (id, name, collector, status) VALUES "
        "('op-a', 'Operator A', '0x1111111111111111111111111111111111111111', 'active'),"
        "('op-b', 'Operator B', '0x2222222222222222222222222222222222222222', 'active')"
    )
    return conn


def set_switch(
    conn: sqlite3.Connection,
    operator_id: str,
    region: str,
    enabled: bool,
    actor: str = "admin-1",
    ts: int = 1_700_000_000,
) -> None:
    with conn:
        conn.execute(
            "INSERT INTO operator_region_switches "
            "(operator_id, region, enabled, updated_by, updated_at) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT (operator_id, region) DO UPDATE SET "
            "enabled = excluded.enabled, updated_by = excluded.updated_by, "
            "updated_at = excluded.updated_at",
            (operator_id, region, 1 if enabled else 0, actor, ts),
        )
        conn.execute(
            "INSERT INTO fee_policy_audit_log (actor, action, detail) VALUES (?, ?, ?)",
            (
                actor,
                "region-switch.set",
                f"operator {operator_id} region {region} enabled {str(enabled).lower()}",
            ),
        )


def clear_switch(
    conn: sqlite3.Connection,
    operator_id: str,
    region: str,
    actor: str = "admin-1",
) -> None:
    with conn:
        conn.execute(
            "DELETE FROM operator_region_switches WHERE operator_id = ? AND region = ?",
            (operator_id, region),
        )
        conn.execute(
            "INSERT INTO fee_policy_audit_log (actor, action, detail) VALUES (?, ?, ?)",
            (actor, "region-switch.clear", f"operator {operator_id} region {region}"),
        )


def list_switches(conn: sqlite3.Connection, operator_id: str) -> list[tuple[str, int]]:
    return conn.execute(
        "SELECT region, enabled FROM operator_region_switches "
        "WHERE operator_id = ? ORDER BY region",
        (operator_id,),
    ).fetchall()


def publish_config(
    conn: sqlite3.Connection,
    operator_id: str,
    epoch: int,
    config_switches: dict[str, bool],
    actor: str = "admin-1",
    expires_at: int = 1_800_000_000,
    grace_secs: int = 86_400,
) -> None:
    """Simulate shadow/worker/src/handlers.rs publish_signed_config."""
    stored = {region: bool(enabled) for region, enabled in list_switches(conn, operator_id)}
    if stored != config_switches:
        raise ValueError(
            "region switch mismatch: config region switches do not match "
            "the stored region switches for this operator"
        )
    with conn:
        conn.execute(
            "INSERT INTO signed_config_versions "
            "(operator_id, epoch, config_json, signature_hex) "
            "VALUES (?, ?, ?, ?)",
            (operator_id, epoch, f'{{"epoch":{epoch}}}', "0xdeadbeef"),
        )
        conn.execute(
            "INSERT INTO licence_state "
            "(operator_id, epoch, expires_at, grace_secs, revoked_at, "
            "revocation_mode, revocation_grace_days, revocation_effective_at) "
            "VALUES (?, ?, ?, ?, NULL, 'immediate', 0, 0) "
            "ON CONFLICT (operator_id) DO UPDATE SET "
            "epoch = excluded.epoch, expires_at = excluded.expires_at, "
            "grace_secs = excluded.grace_secs, revoked_at = excluded.revoked_at, "
            "revocation_mode = excluded.revocation_mode, "
            "revocation_grace_days = excluded.revocation_grace_days, "
            "revocation_effective_at = excluded.revocation_effective_at",
            (operator_id, epoch, expires_at, grace_secs),
        )
        conn.execute(
            "INSERT INTO fee_policy_audit_log (actor, action, detail) VALUES (?, ?, ?)",
            (actor, "signed-config.publish", f"operator {operator_id} epoch {epoch}"),
        )


def snapshot_publish_tables(
    conn: sqlite3.Connection,
) -> dict[str, list[tuple[object, ...]]]:
    return {
        "signed_config_versions": conn.execute(
            "SELECT operator_id, epoch, config_json, signature_hex "
            "FROM signed_config_versions ORDER BY operator_id, epoch"
        ).fetchall(),
        "licence_state": conn.execute(
            "SELECT operator_id, epoch, expires_at, grace_secs, revoked_at, "
            "revocation_mode, revocation_grace_days, revocation_effective_at "
            "FROM licence_state ORDER BY operator_id"
        ).fetchall(),
        "fee_policy_audit_log": conn.execute(
            "SELECT seq, actor, action, detail "
            "FROM fee_policy_audit_log ORDER BY seq"
        ).fetchall(),
    }


class RegionSwitchesMigrationTest(unittest.TestCase):
    def test_per_operator_isolation_and_clear_to_undecided(self) -> None:
        conn = open_migrated_db()
        set_switch(conn, "op-a", "upi", True)
        set_switch(conn, "op-a", "gulf", False)
        set_switch(conn, "op-b", "upi", False)

        self.assertEqual(list_switches(conn, "op-a"), [("gulf", 0), ("upi", 1)])
        self.assertEqual(list_switches(conn, "op-b"), [("upi", 0)])

        # Updating op-a does not affect op-b.
        set_switch(conn, "op-a", "upi", False)
        self.assertEqual(list_switches(conn, "op-a"), [("gulf", 0), ("upi", 0)])
        self.assertEqual(list_switches(conn, "op-b"), [("upi", 0)])

        # Clearing op-a's "upi" returns it to undecided while keeping "gulf" and op-b.
        clear_switch(conn, "op-a", "upi")
        self.assertEqual(list_switches(conn, "op-a"), [("gulf", 0)])
        self.assertEqual(list_switches(conn, "op-b"), [("upi", 0)])

        # Audit rows recorded for every set and clear.
        actions = [
            row[0]
            for row in conn.execute(
                "SELECT action FROM fee_policy_audit_log ORDER BY seq"
            ).fetchall()
        ]
        self.assertEqual(
            actions,
            [
                "region-switch.set",
                "region-switch.set",
                "region-switch.set",
                "region-switch.set",
                "region-switch.clear",
            ],
        )

    def test_unknown_operator_rejected_by_foreign_key(self) -> None:
        conn = open_migrated_db()
        with self.assertRaises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO operator_region_switches "
                "(operator_id, region, enabled, updated_by, updated_at) "
                "VALUES ('op-missing', 'upi', 1, 'admin-1', 1700000000)"
            )

    def test_refused_publish_leaves_config_licence_and_audit_untouched(self) -> None:
        conn = open_migrated_db()
        set_switch(conn, "op-a", "upi", True)
        # Baseline valid publish so all three tables are populated before refusal.
        publish_config(conn, "op-a", epoch=1, config_switches={"upi": True})

        before = snapshot_publish_tables(conn)
        self.assertEqual(len(before["signed_config_versions"]), 1)
        self.assertEqual(len(before["licence_state"]), 1)
        self.assertEqual(len(before["fee_policy_audit_log"]), 2)

        # Value mismatch for op-a must be refused before any publish writes.
        with self.assertRaises(ValueError):
            publish_config(conn, "op-a", epoch=2, config_switches={"upi": False})

        after_value_mismatch = snapshot_publish_tables(conn)
        for table in ("signed_config_versions", "licence_state", "fee_policy_audit_log"):
            self.assertEqual(len(after_value_mismatch[table]), len(before[table]))
            self.assertEqual(after_value_mismatch[table], before[table])

        # Unstored switch in config for op-b (no switches stored) must also be refused.
        with self.assertRaises(ValueError):
            publish_config(conn, "op-b", epoch=1, config_switches={"upi": True})

        after_unstored_mismatch = snapshot_publish_tables(conn)
        for table in ("signed_config_versions", "licence_state", "fee_policy_audit_log"):
            self.assertEqual(len(after_unstored_mismatch[table]), len(before[table]))
            self.assertEqual(after_unstored_mismatch[table], before[table])


if __name__ == "__main__":
    unittest.main()
