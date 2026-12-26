#!/usr/bin/env python3
"""Restore-drill proof for a D1 export (C18): restore into a scratch
local SQLite database, verify integrity + row counts, print ONLY a
summary (export sha256, table names, row counts). The export contains
webhook secrets: its contents are never printed, the scratch database
lives in a 0700 temp dir and is deleted on exit. Live D1 is untouched.

Usage: scripts/d1_restore_drill.py <export.sql>
       scripts/d1_restore_drill.py --self-test   (synthetic data only)
"""
import hashlib
import json
import os
import sqlite3
import sys
import tempfile


def drill(export_path):
    with open(export_path, "rb") as fh:
        raw = fh.read()
    digest = hashlib.sha256(raw).hexdigest()
    sql = raw.decode("utf-8")
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        db = sqlite3.connect(os.path.join(tmp, "drill.db"))
        try:
            db.executescript(sql)
            integrity = db.execute("PRAGMA integrity_check").fetchone()[0]
            tables = [r[0] for r in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            counts = {t: db.execute(
                'SELECT COUNT(*) FROM "%s"' % t.replace('"', '""')
            ).fetchone()[0] for t in tables}
        finally:
            db.close()
    ok = integrity == "ok" and len(tables) > 0
    print(json.dumps({
        "event": "d1_restore_drill",
        "result": "ok" if ok else "fail",
        "export_sha256": digest,
        "export_bytes": len(raw),
        "integrity_check": integrity,
        "row_counts": counts,
    }, sort_keys=True))
    return 0 if ok else 1


def self_test():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "synthetic.sql")
        with open(path, "w") as fh:
            fh.write("CREATE TABLE invoices (id TEXT);\n"
                     "INSERT INTO invoices VALUES ('a'),('b');\n"
                     "CREATE TABLE operators (id TEXT);\n")
        return drill(path)


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        sys.exit(self_test())
    if len(sys.argv) != 2:
        print("usage: d1_restore_drill.py <export.sql>|--self-test",
              file=sys.stderr)
        sys.exit(2)
    sys.exit(drill(sys.argv[1]))
