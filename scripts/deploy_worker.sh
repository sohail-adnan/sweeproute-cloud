#!/usr/bin/env bash
# Mandatory pre-deploy wrapper for SweepRoute Cloudflare Worker (cloud #5).
# Refuses to deploy placeholder D1 IDs, zero/invalid factories, empty/obfuscated relayer or RPC URLs,
# wrong INIT_CODE_HASH, or unattested Worker secrets (API_AUTH_TOKEN, RELAYER_AUTH_TOKEN).
set -euo pipefail
for arg in "$@"; do
  case "$arg" in
    --env|--env=*|-e|-e=*|-e?*|--var|--var=*|--config|--config=*|-c|-c=*|-c?*|--name|--name=*)
      echo "refusing deploy override: validated wrangler.toml must be used (cloud #5)" >&2
      exit 1
      ;;
  esac
done
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# Secret attestation (names only, never values): the deploy gate requires
# API_AUTH_TOKEN + RELAYER_AUTH_TOKEN (and any RPC supplied as a secret) to
# already exist as Worker secrets. Always retrieve the names from Cloudflare;
# a caller-supplied environment variable is not proof of attestation.
if ! secret_list_json="$(cd "$ROOT/adapters/cloudflare-worker" && wrangler secret list 2>/dev/null)"; then
  echo "refusing deploy: cannot attest Worker secrets (wrangler secret list failed)" >&2
  exit 1
fi
if ! SWEEPROUTE_ATTESTED_SECRETS="$(printf '%s' "$secret_list_json" | python3 -c 'import json,sys; print(",".join(sorted(e["name"] for e in json.load(sys.stdin))))')"; then
  echo "refusing deploy: unable to parse Worker secret names" >&2
  exit 1
fi
export SWEEPROUTE_ATTESTED_SECRETS
python3 "$ROOT/scripts/verify_wrangler_config.py" --deploy-profile
cd "$ROOT/adapters/cloudflare-worker"
exec wrangler deploy "$@"
