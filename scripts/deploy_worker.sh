#!/usr/bin/env bash
# Mandatory pre-deploy wrapper for SweepRoute Cloudflare Worker (cloud #5).
# Refuses to deploy placeholder D1 IDs, zero/invalid factories, wrong INIT_CODE_HASH, or non-HTTPS RPCs.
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
python3 "$ROOT/scripts/verify_wrangler_config.py" --deploy-profile
cd "$ROOT/adapters/cloudflare-worker"
exec wrangler deploy "$@"
