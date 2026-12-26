#!/usr/bin/env bash
# Single deployment path for sweeproute-cloud (CONTRACTS.md C19).
#
# GitHub Actions and a human on a laptop run THIS script; there is no
# second, manual Cloudflare procedure to drift from it.
#
#   scripts/deploy_pipeline.sh check     # config + secret NAMES only
#   scripts/deploy_pipeline.sh dry-run   # check + D1 verify + list pending
#                                        # migrations; stops before deploy
#   scripts/deploy_pipeline.sh preview   # secret-free build preview
#                                        # (wrangler deploy --dry-run)
#   scripts/deploy_pipeline.sh deploy    # check + D1 create/verify +
#                                        # migrations list/apply/verify +
#                                        # deploy + /health smoke, with
#                                        # automatic Worker rollback on
#                                        # smoke failure
#
# Credentials come only from the environment (GitHub Environment vault in
# CI, the operator's shell locally): CLOUDFLARE_API_TOKEN and
# CLOUDFLARE_ACCOUNT_ID. Values are never printed; missing NAMES fail
# closed before any build or Cloudflare mutation.
set -euo pipefail

MODE="${1:-}"
case "$MODE" in
  check|dry-run|preview|deploy) ;;
  *)
    echo "usage: $0 check|dry-run|preview|deploy" >&2
    exit 2
    ;;
esac

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORKER_DIR="$ROOT/adapters/cloudflare-worker"
CONFIG="$WORKER_DIR/wrangler.toml"

# --- 1. Secret names first, before checkout-heavy work or any mutation. ---
if [ "$MODE" != "preview" ]; then
  missing=0
  for name in CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID; do
    if [ -z "${!name:-}" ]; then
      echo "FAIL: missing secret NAME $name (add it to the GitHub Environment vault; value never printed)" >&2
      missing=1
    fi
  done
  [ "$missing" -eq 0 ] || exit 1
  echo "OK: required secret names present (values not shown)"
fi

command -v wrangler >/dev/null 2>&1 || {
  echo "FAIL: wrangler not on PATH (CI installs the pinned version; locally: npm install --global wrangler@4.136.3)" >&2
  exit 1
}

# --- 2. Read non-secret deploy config from wrangler.toml (single source). -
read_config() {
  python3 - "$CONFIG" <<'PY'
import pathlib, sys, tomllib
cfg = tomllib.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
db = next(d for d in cfg["d1_databases"] if d.get("binding") == "DB")
print(cfg["name"])
print(db["database_name"])
print(db["database_id"])
print(cfg.get("vars", {}).get("PUBLIC_WORKER_URL", ""))
print(cfg.get("vars", {}).get("RELAYER_URL", ""))
PY
}
{
  IFS= read -r WORKER_NAME
  IFS= read -r DB_NAME
  IFS= read -r DB_ID
  IFS= read -r PUBLIC_WORKER_URL
  IFS= read -r RELAYER_URL
} <<EOF
$(read_config)
EOF

if [ "$MODE" = "preview" ]; then
  # Secret-free PR preview: prove the exact bundle builds. No Cloudflare
  # credentials are given to pull-request code, so no live preview URL is
  # created here; live traffic only ever comes from the gated deploy.
  python3 "$ROOT/scripts/verify_wrangler_config.py"
  cd "$WORKER_DIR"
  wrangler deploy --dry-run --outdir "${PREVIEW_OUTDIR:-/tmp/sweeproute-preview}"
  echo "OK: preview bundle built (dry-run, no traffic, no secrets)"
  exit 0
fi

# Relayer config is part of the deploy profile; fail early and by name
# instead of discovering an empty RELAYER_URL after migrations.
if [ -z "$RELAYER_URL" ]; then
  echo "FAIL: RELAYER_URL is empty in wrangler.toml [vars] (set the relayer HTTPS endpoint in a reviewed PR)" >&2
  exit 1
fi
if ! printf '%s' "$PUBLIC_WORKER_URL" | python3 -c '
import sys
from urllib.parse import urlsplit
url = sys.stdin.read()
try:
    p = urlsplit(url)
    valid = (
        p.scheme == "https" and p.hostname is not None
        and p.username is None and p.password is None
        and p.path == "" and p.query == "" and p.fragment == ""
        and "?" not in url and "#" not in url and "\\" not in url
        and not p.netloc.endswith(":")
        and not any(c.isspace() for c in url)
    )
    p.port
except ValueError:
    valid = False
sys.exit(0 if valid else 1)
'; then
  echo "FAIL: PUBLIC_WORKER_URL must be an https:// origin (no userinfo/path/query/fragment) in wrangler.toml [vars] (health smoke target)" >&2
  exit 1
fi

# --- 3. Deploy-profile gate incl. Worker secret-name attestation. --------
# deploy_worker.sh re-runs this at deploy time; running it here fails a
# dry-run/check dispatch early, before D1 is touched.
secret_list_json="$(cd "$WORKER_DIR" && wrangler secret list)"
SWEEPROUTE_ATTESTED_SECRETS="$(printf '%s' "$secret_list_json" | python3 -c 'import json,sys; print(",".join(sorted(e["name"] for e in json.load(sys.stdin))))')"
export SWEEPROUTE_ATTESTED_SECRETS
echo "Attested Worker secret names: $SWEEPROUTE_ATTESTED_SECRETS"
python3 "$ROOT/scripts/verify_wrangler_config.py" --deploy-profile

if [ "$MODE" = "check" ]; then
  echo "OK: check complete (config + secret names; nothing mutated)"
  exit 0
fi

# --- 4. D1 create/verify: the database must exist with the config UUID. --
d1_id_for_name() {
  (cd "$WORKER_DIR" && wrangler d1 list --json) | python3 -c '
import json, sys
name = sys.argv[1]
for entry in json.load(sys.stdin):
    if entry.get("name") == name:
        print(entry.get("uuid") or entry.get("id") or "")
        break
' "$DB_NAME"
}

if ! LIVE_DB_ID="$(d1_id_for_name)"; then
  echo "FAIL: wrangler d1 list failed (auth/API); refusing to guess that $DB_NAME is missing" >&2
  exit 1
fi
if [ -z "$LIVE_DB_ID" ]; then
  if [ "$MODE" = "dry-run" ]; then
    echo "FAIL: D1 database $DB_NAME does not exist yet (deploy mode creates it; dry-run mutates nothing)" >&2
    exit 1
  fi
  echo "D1 database $DB_NAME not found; creating it"
  (cd "$WORKER_DIR" && wrangler d1 create "$DB_NAME") >/dev/null
  LIVE_DB_ID="$(d1_id_for_name || true)"
  # A newly created database has a new UUID that cannot equal the
  # reviewed wrangler.toml database_id, and this pipeline must not
  # deploy a binding to the stale UUID or edit main itself. Stop here:
  # the created UUID (a non-secret identifier) goes into wrangler.toml
  # by reviewed PR, then the merge deploy runs fully automatically.
  echo "FAIL: created D1 $DB_NAME with UUID ${LIVE_DB_ID:-unknown}; update database_id in wrangler.toml to that UUID in a reviewed PR, then re-run. Refusing to deploy against an unreviewed database." >&2
  exit 1
fi
if [ "$LIVE_DB_ID" != "$DB_ID" ]; then
  echo "FAIL: D1 $DB_NAME live UUID does not match wrangler.toml database_id." >&2
  echo "Update database_id in a reviewed PR to the live UUID, then re-run. Refusing to deploy against an unreviewed database." >&2
  exit 1
fi
echo "OK: D1 database verified ($DB_NAME)"

# --- 5. Migrations: always list, then apply (deploy), then verify none --
# --- pending. There is no mode that deploys against an empty schema. ----
echo "Pending D1 migrations (remote):"
(cd "$WORKER_DIR" && wrangler d1 migrations list "$DB_NAME" --remote)

if [ "$MODE" = "dry-run" ]; then
  echo "OK: dry-run complete; stopping before migrations apply and deploy"
  exit 0
fi

(cd "$WORKER_DIR" && wrangler d1 migrations apply "$DB_NAME" --remote)
pending_after="$(cd "$WORKER_DIR" && wrangler d1 migrations list "$DB_NAME" --remote)"
if printf '%s' "$pending_after" | grep -qE '[0-9]{4}_[A-Za-z0-9_]+\.sql'; then
  echo "FAIL: D1 migrations still pending after apply; refusing to deploy" >&2
  exit 1
fi
echo "OK: D1 migrations applied, none pending"

# --- 5b. Optional Worker secret sync from the vault (C22.E5). ----------
# After gates and migrations, immediately before deploy, so a failed
# gate/migration never rotates secrets under the still-running Worker.
# Equal API/admin values fail the pipeline (admin would fail closed).
if [ -n "${API_AUTH_TOKEN:-}" ] && [ -n "${ADMIN_AUTH_TOKEN:-}" ] && [ "$API_AUTH_TOKEN" = "$ADMIN_AUTH_TOKEN" ]; then
  echo "FAIL: vault API_AUTH_TOKEN and ADMIN_AUTH_TOKEN must be distinct" >&2
  exit 1
fi
for name in API_AUTH_TOKEN ADMIN_AUTH_TOKEN; do
  if [ -n "${!name:-}" ]; then
    printf '%s' "${!name}" | (cd "$WORKER_DIR" && wrangler secret put "$name" >/dev/null)
    echo "OK: synced Worker secret NAME $name from vault (value not shown)"
  else
    echo "NOTE: $name not in vault; existing Worker secret left unchanged"
  fi
done

# --- 6. Record live version for automatic rollback, then deploy. ---------
PREVIOUS_VERSION_ID="$(
  (cd "$WORKER_DIR" && wrangler deployments status --json 2>/dev/null || true) | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
except Exception:
    raise SystemExit(0)
versions = data.get("versions") or []
for v in versions:
    if v.get("percentage") == 100:
        print(v.get("version_id") or v.get("id") or "")
        break
' || true
)"
if [ -n "$PREVIOUS_VERSION_ID" ]; then
  echo "OK: recorded live Worker version for rollback"
else
  echo "NOTE: no single live Worker version at 100% traffic; rollback target unknown (first deploy?)"
fi

bash "$ROOT/scripts/deploy_worker.sh"

# --- 7. Health smoke (pass/fail only); roll back on failure. -------------
health_ok() {
  body="$(curl --proto '=https' --fail --silent --max-time 30 --max-redirs 0 \
    "$PUBLIC_WORKER_URL/health" 2>/dev/null)" || return 1
  printf '%s' "$body" | python3 -c '
import json, sys
try:
    health = json.load(sys.stdin)
    # C20: unauthenticated /health is exactly the minimal body.
    valid = health == {"status": "ok"}
except Exception:
    valid = False
sys.exit(0 if valid else 1)
'
}

attempt=1
until health_ok; do
  if [ "$attempt" -ge 12 ]; then
    echo "FAIL: /health smoke check failed after deploy" >&2
    if [ -n "$PREVIOUS_VERSION_ID" ]; then
      echo "Rolling back to the previous Worker version" >&2
      (cd "$WORKER_DIR" && wrangler rollback "$PREVIOUS_VERSION_ID" --yes \
        --message "automatic rollback: health smoke failed (C19)") || \
        echo "FAIL: automatic rollback also failed; roll back manually by Worker version" >&2
    fi
    exit 1
  fi
  attempt=$((attempt + 1))
  sleep 5
done
echo "OK: /health smoke check passed"
echo "OK: deploy complete via the single pipeline path"
