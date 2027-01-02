#!/usr/bin/env python3
"""Export plan for D1 backups (issue 237).

wrangler refuses a whole-database export when the database contains
virtual tables ("cannot export databases with virtual tables (like
FTS5)"), which broke the scheduled backup the day migration 0015 added
the FTS5 `audit_search` index. scripts/d1_export.sh therefore names its
tables instead of exporting the whole database, and this helper derives
the plan from the live schema so a table added by a later migration is
in the next backup without anyone remembering to list it.

Input (stdin): the JSON printed by
  wrangler d1 execute <db> --remote --json --command \
    "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL"

Modes:
  --tables  print the exportable plain tables, one per line: every real
            table except SQLite/Cloudflare internals (sqlite_*, _cf_*),
            virtual tables, and their FTS5 shadow tables. The shadow
            tables hold derived index state, rebuilt from the source
            table (control_audit_log), so they are not source data.
  --append  print the schema a table-filtered export leaves out, to be
            appended to the export file so a restore recreates it:
            virtual-table definitions, indexes and triggers (all made
            IF NOT EXISTS), then one FTS5 'rebuild' statement per FTS5
            virtual table, which repopulates the index from its
            content table after the data is restored.
  --self-test  synthetic sqlite_master rows only; no Cloudflare call.

The live database is only read by this plan; nothing here writes to it.
"""
import json
import re
import sys

FTS5_SHADOW_SUFFIXES = ("_data", "_idx", "_docsize", "_config", "_content")
INTERNAL_PREFIXES = ("sqlite_", "_cf_")
CREATE_RE = re.compile(
    r"^(\s*CREATE\s+(?:VIRTUAL\s+TABLE|TRIGGER|UNIQUE\s+INDEX|INDEX)\s+)",
    re.IGNORECASE)
FTS5_RE = re.compile(r"USING\s+fts5\s*\(", re.IGNORECASE)


def load_rows(text):
    """Parse wrangler --json output, tolerating log lines around it."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        start = text.find("[")
        end = text.rfind("]")
        if start < 0 or end <= start:
            raise
        data = json.loads(text[start:end + 1])
    if isinstance(data, dict):
        return data.get("results") or []
    if isinstance(data, list) and data:
        first = data[0]
        if isinstance(first, dict):
            return first.get("results") or []
    return []


def is_internal(name):
    return name.startswith(INTERNAL_PREFIXES)


def virtual_tables(rows):
    return [r for r in rows
            if r.get("type") == "table" and r.get("sql")
            and r["sql"].lstrip().upper().startswith("CREATE VIRTUAL TABLE")]


def shadow_names(virtuals):
    names = set()
    for vtab in virtuals:
        for suffix in FTS5_SHADOW_SUFFIXES:
            names.add(vtab["name"] + suffix)
    return names


def plan_tables(rows):
    virtuals = {r["name"] for r in virtual_tables(rows)}
    shadows = shadow_names(virtual_tables(rows))
    tables = []
    for row in rows:
        if row.get("type") != "table":
            continue
        name = row.get("name") or ""
        if is_internal(name) or name in virtuals or name in shadows:
            continue
        tables.append(name)
    return sorted(tables)


def if_not_exists(sql):
    match = CREATE_RE.match(sql)
    if not match:
        return sql
    rest = sql[match.end():]
    if rest.upper().startswith("IF NOT EXISTS"):
        return sql
    return match.group(1) + "IF NOT EXISTS " + rest


def statement(sql):
    text = sql.strip()
    if not text.endswith(";"):
        text += ";"
    return if_not_exists(text)


def plan_append(rows):
    lines = []
    virtuals = sorted(virtual_tables(rows), key=lambda r: r["name"])
    for vtab in virtuals:
        lines.append(statement(vtab["sql"]))
    indexes = sorted((r for r in rows if r.get("type") == "index"
                      and r.get("sql")), key=lambda r: r["name"])
    for index in indexes:
        lines.append(statement(index["sql"]))
    triggers = sorted((r for r in rows if r.get("type") == "trigger"
                       and r.get("sql")), key=lambda r: r["name"])
    for trigger in triggers:
        lines.append(statement(trigger["sql"]))
    for vtab in virtuals:
        if FTS5_RE.search(vtab["sql"]):
            name = vtab["name"]
            lines.append('INSERT INTO "%s"("%s") VALUES(\'rebuild\');'
                         % (name, name))
    return lines


def self_test():
    rows = [
        {"type": "table", "name": "control_audit_log",
         "sql": "CREATE TABLE control_audit_log (seq INTEGER PRIMARY KEY, actor TEXT, action TEXT, detail TEXT)"},
        {"type": "table", "name": "invoices",
         "sql": "CREATE TABLE invoices (id TEXT PRIMARY KEY, salt TEXT)"},
        {"type": "table", "name": "d1_migrations",
         "sql": "CREATE TABLE d1_migrations (id INTEGER PRIMARY KEY, name TEXT)"},
        {"type": "table", "name": "audit_search",
         "sql": "CREATE VIRTUAL TABLE audit_search USING fts5(detail, content='control_audit_log', content_rowid='seq')"},
        {"type": "table", "name": "audit_search_data",
         "sql": "CREATE TABLE 'audit_search_data'(id INTEGER PRIMARY KEY, block BLOB)"},
        {"type": "table", "name": "audit_search_idx",
         "sql": "CREATE TABLE 'audit_search_idx'(segid, term, pgno, PRIMARY KEY(segid, term)) WITHOUT ROWID"},
        {"type": "table", "name": "audit_search_docsize",
         "sql": "CREATE TABLE 'audit_search_docsize'(id INTEGER PRIMARY KEY, sz BLOB)"},
        {"type": "table", "name": "audit_search_config",
         "sql": "CREATE TABLE 'audit_search_config'(k, v) WITHOUT ROWID"},
        {"type": "table", "name": "sqlite_sequence",
         "sql": "CREATE TABLE sqlite_sequence(name,seq)"},
        {"type": "table", "name": "_cf_KV",
         "sql": "CREATE TABLE _cf_KV (key TEXT PRIMARY KEY, value BLOB)"},
        {"type": "index", "name": "invoices_salt_unique",
         "sql": "CREATE UNIQUE INDEX invoices_salt_unique ON invoices(salt)"},
        {"type": "index", "name": "sqlite_autoindex_invoices_1", "sql": None},
        {"type": "trigger", "name": "audit_search_ai",
         "sql": "CREATE TRIGGER audit_search_ai AFTER INSERT ON control_audit_log BEGIN INSERT INTO audit_search(rowid, detail) VALUES (new.seq, new.detail); END"},
        {"type": "trigger", "name": "trg_audit_no_delete",
         "sql": "CREATE TRIGGER trg_audit_no_delete BEFORE DELETE ON control_audit_log BEGIN SELECT RAISE(ABORT, 'append-only'); END"},
    ]
    tables = plan_tables(rows)
    assert tables == ["control_audit_log", "d1_migrations", "invoices"], tables
    lines = plan_append(rows)
    joined = "\n".join(lines)
    assert "CREATE VIRTUAL TABLE IF NOT EXISTS audit_search" in joined
    assert "CREATE UNIQUE INDEX IF NOT EXISTS invoices_salt_unique" in joined
    assert "CREATE TRIGGER IF NOT EXISTS audit_search_ai" in joined
    assert "CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete" in joined
    assert joined.count("VALUES('rebuild')") == 1
    assert "audit_search_data" not in joined
    assert "audit_search_idx" not in joined
    order = [joined.index("CREATE VIRTUAL TABLE"),
             joined.index("CREATE TRIGGER IF NOT EXISTS audit_search_ai"),
             joined.index("VALUES('rebuild')")]
    assert order == sorted(order), order
    payload = json.dumps([{"results": rows, "success": True}])
    assert load_rows(payload) == rows
    assert load_rows("log line\n" + payload) == rows
    print("[PASS] d1_backup_schema_self_test")
    return 0


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        return self_test()
    if len(sys.argv) != 2 or sys.argv[1] not in ("--tables", "--append"):
        print("usage: d1_backup_schema.py --tables|--append|--self-test",
              file=sys.stderr)
        return 2
    rows = load_rows(sys.stdin.read())
    if sys.argv[1] == "--tables":
        for name in plan_tables(rows):
            print(name)
    else:
        for line in plan_append(rows):
            print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
