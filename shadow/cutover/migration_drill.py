#!/usr/bin/env python3
"""Lane C cutover migration drill (C24/C25). Operator/policy/audit ONLY.

Export: reads an OLD-cloud SQLite file (a scratch restore of a D1 export,
never live D1 directly) through a strict column allowlist and writes a
hash-sealed JSON envelope. Merchant tables are never read row-wise; only
their names and row counts enter the manifest. Any secret-like column in
a KEPT table fails closed. No row values are printed, ever.

Restore: builds a SCRATCH shadow SQLite from
shadow/migrations/0001_shadow_init.sql, inserts the envelope, and proves
counts, integrity, foreign keys, exact shadow tables, and absence of
merchant/secret columns. Refuses non-scratch target paths.

Known lossy/held mapping (see CUTOVER.md gap list):
- operators.created_at / policy_epoch, fee_policies.id / updated_by /
  updated_at have no shadow column: dropped, named in the manifest.
- factory_deployments: old rows carry factory_address, init_code_hash,
  fee_policy_signer, platform_collector; shadow wants factory + token.
  Token has no old source, so deployments are HELD in the envelope and
  restore fails closed unless --allow-held-deployments (drill only).
- operator keys, licences, heartbeats, catch-up, signed configs, fee
  schedule/drafts: no old source; re-issued/re-synced at cutover.

Usage:
  migration_drill.py export <old.sqlite> <envelope.json>
  migration_drill.py restore <envelope.json> <scratch-shadow.sqlite>
                     [--allow-held-deployments]
  migration_drill.py --self-test
"""
import hashlib
import json
import os
import sqlite3
import sys
import tempfile

KEPT = {
    "operators": ["id", "name", "operator_collector", "status"],
    "fee_policies": ["chain_id", "operator_collector", "recipient",
                     "flat_fee_usd_micros", "platform_fee_bps",
                     "operator_fee_bps", "epoch"],
    "fee_policy_audit_log": ["id", "chain_id", "operator_collector",
                             "recipient", "old_flat_usd_micros",
                             "new_flat_usd_micros", "old_platform_bps",
                             "new_platform_bps", "old_operator_bps",
                             "new_operator_bps", "actor", "reason",
                             "created_at"],
}
HELD = {"factory_deployments": ["chain_id", "factory_address",
                                "init_code_hash", "fee_policy_signer",
                                "platform_collector", "deployed_at"]}
MERCHANT_TABLES = ["invoices", "deposit_events", "sweep_batches",
                   "watcher_cursors", "webhook_deliveries"]
SECRET_HINTS = ("secret", "private", "api_key", "password", "token_value")
SHADOW_TABLES = ["catchup_events", "factory_deployments", "fee_drafts",
                 "fee_policies", "fee_policy_audit_log", "fee_schedule",
                 "heartbeats", "licence_state", "operator_keys",
                 "operators", "signed_config_versions"]
SCHEMA = os.path.join(os.path.dirname(__file__), "..", "migrations",
                      "0001_shadow_init.sql")


def fail(msg):
    print(json.dumps({"event": "cutover_drill", "result": "fail",
                      "error": msg}, sort_keys=True))
    return 1


def columns(db, table):
    return [r[1] for r in db.execute(f'PRAGMA table_info("{table}")')]


def read_allowlisted(db, spec):
    out, dropped = {}, {}
    for table, cols in spec.items():
        have = columns(db, table)
        if not have:
            raise ValueError(f"missing kept table: {table}")
        bad = [c for c in have if any(h in c.lower() for h in SECRET_HINTS)]
        if bad:
            raise ValueError(f"secret-like column in kept table {table}: {bad}")
        missing = [c for c in cols if c not in have]
        if missing:
            raise ValueError(f"kept table {table} missing columns {missing}")
        dropped[table] = sorted(set(have) - set(cols))
        rows = db.execute(
            f'SELECT {", ".join(cols)} FROM "{table}"').fetchall()
        out[table] = [dict(zip(cols, r)) for r in rows]
    return out, dropped


def export(old_path, out_path):
    if os.path.exists(out_path):
        return fail("refusing to overwrite envelope")
    db = sqlite3.connect(f"file:{old_path}?mode=ro", uri=True)
    try:
        data, dropped = read_allowlisted(db, KEPT)
        held, held_dropped = read_allowlisted(db, HELD)
        excluded = {}
        for t in MERCHANT_TABLES:
            if columns(db, t):
                excluded[t] = db.execute(
                    f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
    except ValueError as e:
        return fail(str(e))
    finally:
        db.close()
    body = {
        "format": "sweeproute-cutover-envelope/v1",
        "operators": data["operators"],
        "fee_policies": data["fee_policies"],
        "fee_policy_audit_log": data["fee_policy_audit_log"],
        "deployments_hold": held["factory_deployments"],
        "manifest": {
            "counts": {k: len(v) for k, v in data.items()},
            "held_counts": {k: len(v) for k, v in held.items()},
            "excluded_merchant_tables_name_count_only": excluded,
            "dropped_columns_named": {**dropped, **held_dropped},
            "reissue_at_cutover": ["operator_keys", "licence_state",
                                   "heartbeats", "catchup_events",
                                   "signed_config_versions",
                                   "fee_schedule", "fee_drafts"],
        },
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    envelope = {"sha256": hashlib.sha256(canonical.encode()).hexdigest(),
                "body": body}
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(envelope, fh, sort_keys=True)
    print(json.dumps({"event": "cutover_export", "result": "ok",
                      "sha256": envelope["sha256"],
                      "counts": body["manifest"]["counts"],
                      "held_counts": body["manifest"]["held_counts"],
                      "excluded_merchant_tables":
                          excluded}, sort_keys=True))
    return 0


def restore(env_path, target, allow_held=False):
    base = os.path.basename(target).lower()
    if "scratch" not in base and "drill" not in base \
            and not os.path.abspath(target).startswith(tempfile.gettempdir()):
        return fail("target must be a scratch/drill path, never live")
    if os.path.exists(target):
        return fail("refusing to overwrite scratch target")
    with open(env_path) as fh:
        envelope = json.load(fh)
    body = envelope.get("body", {})
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    if envelope.get("sha256") != hashlib.sha256(canonical.encode()).hexdigest():
        return fail("envelope hash mismatch")
    held = body.get("deployments_hold", [])
    if held and not allow_held:
        return fail(f"{len(held)} deployment(s) held: shadow token has no "
                    "old source; resolve mapping before cutover")
    with open(SCHEMA) as fh:
        schema = fh.read()
    db = sqlite3.connect(target)
    try:
        db.executescript(schema)
        for op in body["operators"]:
            db.execute("INSERT INTO operators VALUES (?,?,?,?)",
                       (op["id"], op["name"], op["operator_collector"],
                        op["status"]))
        for p in body["fee_policies"]:
            db.execute("INSERT INTO fee_policies VALUES (?,?,?,?,?,?,?)",
                       (p["chain_id"], p["operator_collector"],
                        p["recipient"], p["flat_fee_usd_micros"],
                        p["platform_fee_bps"], p["operator_fee_bps"],
                        p["epoch"]))
        for a in body["fee_policy_audit_log"]:
            detail = json.dumps({k: a[k] for k in a
                                 if k not in ("id", "actor")},
                                sort_keys=True)
            db.execute("INSERT INTO fee_policy_audit_log"
                       "(seq,actor,action,detail) VALUES (?,?,?,?)",
                       (a["id"], a["actor"], "policy.upsert.legacy", detail))
        db.commit()
        tables = sorted(r[0] for r in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%'"))
        counts = {t: db.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
                  for t in ("operators", "fee_policies",
                            "fee_policy_audit_log")}
        integrity = db.execute("PRAGMA integrity_check").fetchone()[0]
        fk = db.execute("PRAGMA foreign_key_check").fetchall()
        secret_cols = [f"{t}.{c}" for t in tables for c in columns(db, t)
                       if any(h in c.lower() for h in SECRET_HINTS)]
    finally:
        db.close()
    expect = body["manifest"]["counts"]
    ok = (tables == SHADOW_TABLES and integrity == "ok" and not fk
          and not secret_cols and counts == expect)
    print(json.dumps({"event": "cutover_restore_scratch",
                      "result": "ok" if ok else "fail",
                      "counts": counts, "held_deployments": len(held),
                      "tables_exact": tables == SHADOW_TABLES,
                      "integrity_check": integrity,
                      "fk_violations": len(fk),
                      "secret_columns": secret_cols}, sort_keys=True))
    return 0 if ok else 1


def self_test():
    canary = "CANARY-WEBHOOK-SECRET-DO-NOT-EXPORT"
    with tempfile.TemporaryDirectory() as tmp:
        old = os.path.join(tmp, "old.sqlite")
        db = sqlite3.connect(old)
        db.executescript("""
          CREATE TABLE operators (id TEXT, name TEXT,
            operator_collector TEXT, status TEXT, created_at TEXT,
            policy_epoch INTEGER);
          CREATE TABLE fee_policies (id TEXT, chain_id INTEGER,
            operator_collector TEXT, recipient TEXT,
            flat_fee_usd_micros INTEGER, platform_fee_bps INTEGER,
            operator_fee_bps INTEGER, epoch INTEGER, updated_by TEXT,
            updated_at TEXT);
          CREATE TABLE fee_policy_audit_log (id INTEGER, chain_id INTEGER,
            operator_collector TEXT, recipient TEXT,
            old_flat_usd_micros INTEGER, new_flat_usd_micros INTEGER,
            old_platform_bps INTEGER, new_platform_bps INTEGER,
            old_operator_bps INTEGER, new_operator_bps INTEGER,
            actor TEXT, reason TEXT, created_at TEXT);
          CREATE TABLE factory_deployments (chain_id INTEGER,
            factory_address TEXT, init_code_hash TEXT,
            fee_policy_signer TEXT, platform_collector TEXT,
            deployed_at TEXT);
          CREATE TABLE invoices (id TEXT, webhook_secret TEXT);
          INSERT INTO operators VALUES ('op-a','A','0x111','active','t',3);
          INSERT INTO fee_policies VALUES ('p1',84532,'0x111','0x000',
            1000000,100,50,1,'admin','t');
          INSERT INTO fee_policy_audit_log VALUES (1,84532,'0x111','0x000',
            NULL,1000000,NULL,100,NULL,50,'admin','init','t');
          INSERT INTO factory_deployments VALUES (84532,'0x222','0xabc',
            '0x333','0x444','t');
        """)
        db.execute("INSERT INTO invoices VALUES ('inv1', ?)", (canary,))
        db.commit(); db.close()
        env = os.path.join(tmp, "envelope.json")
        assert export(old, env) == 0
        assert canary not in open(env).read(), "merchant secret leaked"
        assert oct(os.stat(env).st_mode)[-3:] == "600"
        # Held deployment blocks a cutover-grade restore...
        assert restore(env, os.path.join(tmp, "scratch-a.sqlite")) == 1
        # ...but the drill restore proves operator/policy/audit.
        assert restore(env, os.path.join(tmp, "scratch-b.sqlite"),
                       allow_held=True) == 0
        # Tampered envelope refused.
        data = json.load(open(env)); data["body"]["operators"][0]["id"] = "x"
        json.dump(data, open(env, "w"))
        assert restore(env, os.path.join(tmp, "scratch-c.sqlite"),
                       allow_held=True) == 1
    print(json.dumps({"event": "cutover_drill_self_test", "result": "ok"}))
    return 0


if __name__ == "__main__":
    args = sys.argv[1:]
    if args == ["--self-test"]:
        sys.exit(self_test())
    if len(args) == 3 and args[0] == "export":
        sys.exit(export(args[1], args[2]))
    if len(args) in (3, 4) and args[0] == "restore":
        sys.exit(restore(args[1], args[2],
                         allow_held="--allow-held-deployments" in args))
    print(__doc__, file=sys.stderr)
    sys.exit(2)
