#!/usr/bin/env bash
set -euo pipefail
umask 077  # export is a secret: never world-readable, even before chmod

# C18: free D1 export for backup/restore drill (testnet default).
# Credentials come only from the environment/vault (CLOUDFLARE_API_TOKEN,
# CLOUDFLARE_ACCOUNT_ID injected by GitHub Environment secrets or the
# operator's own wrangler login) — never arguments, never this repo.
#   scripts/d1_export.sh [database-name] [output.sql]
# The export contains table data (including per-invoice webhook secrets
# stored in D1): treat it as a secret — 0600, encrypt before off-host
# transfer, never commit it, never log its contents.
# Issue 237: wrangler refuses a whole-database export when the database
# contains virtual tables (the FTS5 audit_search index added by
# migration 0015). The export therefore names its tables, derived live
# from sqlite_master by scripts/d1_backup_schema.py: every plain table
# goes to wrangler's --table list, and the schema a filtered export
# leaves out (the virtual-table definition, indexes, triggers, and the
# FTS rebuild that repopulates the index from control_audit_log) is
# appended to the export so a restore recreates the whole schema. The
# live database is only read, never modified.
DB="${1:-sweeproute-testnet}"
OUT="${2:-d1-export-$(date -u +%Y%m%dT%H%M%SZ).sql}"
case "$DB" in (*[!A-Za-z0-9_-]*|'') echo "invalid database name" >&2; exit 1;; esac
command -v wrangler >/dev/null 2>&1 || { echo "wrangler not found" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 not found" >&2; exit 1; }
PLAN_PY="$(dirname "$0")/d1_backup_schema.py"

TMP="$OUT.tmp"
PLAN_DIR="$(mktemp -d)"
trap 'rm -f "$TMP"; rm -rf "$PLAN_DIR"' EXIT
wrangler d1 execute "$DB" --remote --json \
  --command "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type, name" \
  > "$PLAN_DIR/master.json"
python3 "$PLAN_PY" --tables < "$PLAN_DIR/master.json" > "$PLAN_DIR/tables.txt"
python3 "$PLAN_PY" --append < "$PLAN_DIR/master.json" > "$PLAN_DIR/append.sql"
test -s "$PLAN_DIR/tables.txt" || { echo "no exportable tables found" >&2; exit 1; }
EXPORT_ARGS=()
while IFS= read -r table_name; do
  EXPORT_ARGS+=(--table "$table_name")
done < "$PLAN_DIR/tables.txt"
wrangler d1 export "$DB" --remote --output "$TMP" "${EXPORT_ARGS[@]}" >/dev/null
if [ -s "$PLAN_DIR/append.sql" ]; then
  cat "$PLAN_DIR/append.sql" >> "$TMP"
fi
test -s "$TMP"
chmod 600 "$TMP"
mv "$TMP" "$OUT"
rm -rf "$PLAN_DIR"
trap - EXIT
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$OUT" > "$OUT.sha256"; chmod 600 "$OUT.sha256"
fi
printf '{"event":"d1_export","result":"ok","database":"%s","file":"%s"}\n' "$DB" "$(basename "$OUT")"
