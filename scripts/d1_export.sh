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
DB="${1:-sweeproute-testnet}"
OUT="${2:-d1-export-$(date -u +%Y%m%dT%H%M%SZ).sql}"
case "$DB" in (*[!A-Za-z0-9_-]*|'') echo "invalid database name" >&2; exit 1;; esac
command -v wrangler >/dev/null 2>&1 || { echo "wrangler not found" >&2; exit 1; }

TMP="$OUT.tmp"
trap 'rm -f "$TMP"' EXIT
wrangler d1 export "$DB" --remote --output "$TMP" >/dev/null
test -s "$TMP"
chmod 600 "$TMP"
mv "$TMP" "$OUT"
trap - EXIT
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$OUT" > "$OUT.sha256"; chmod 600 "$OUT.sha256"
fi
printf '{"event":"d1_export","result":"ok","database":"%s","file":"%s"}\n' "$DB" "$(basename "$OUT")"
