#!/usr/bin/env bash
# Mandatory pre-deploy wrapper for SweepRoute Cloudflare Worker (cloud #5).
# Refuses to deploy placeholder D1 IDs, zero/invalid factories, empty/obfuscated relayer or RPC URLs,
# wrong INIT_CODE_HASH, or unattested Worker secrets (API_AUTH_TOKEN, RELAYER_AUTH_TOKEN).
set -euo pipefail
for arg in "$@"; do
  case "$arg" in
    --env|--env=*|-e|--var|--var=*|--config|--config=*|-c|--name|--name=*)
      echo "refusing $arg: deploy overrides bypass the validated wrangler.toml (cloud #5)" >&2
      exit 1
      ;;
  esac
done
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# Secret attestation (names only, never values): the deploy gate requires
# API_AUTH_TOKEN + RELAYER_AUTH_TOKEN (and any RPC supplied as a secret) to
# already exist as Worker secrets. Fill the attested-names list from
# `wrangler secret list` unless the operator already supplied it; any
# failure here fails the deploy closed.
if [ -z "${SWEEPROUTE_ATTESTED_SECRETS:-}" ]; then
  if ! secret_list_json="$(cd "$ROOT/adapters/cloudflare-worker" && wrangler secret list 2>/dev/null)"; then
    echo "refusing deploy: cannot attest Worker secrets (wrangler secret list failed;" >&2
    echo "set secrets with 'wrangler secret put <NAME>' first, or export" >&2
    echo "SWEEPROUTE_ATTESTED_SECRETS with the comma-separated secret NAMES present)" >&2
    exit 1
  fi
  SWEEPROUTE_ATTESTED_SECRETS="$(printf '%s' "$secret_list_json" | python3 -c 'import json,sys; print(",".join(sorted(e["name"] for e in json.load(sys.stdin))))')"
  export SWEEPROUTE_ATTESTED_SECRETS
fi
python3 "$ROOT/scripts/verify_wrangler_config.py" --deploy-profile
cd "$ROOT/adapters/cloudflare-worker"
exec wrangler deploy "$@"
