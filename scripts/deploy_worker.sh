#!/usr/bin/env bash
# Mandatory pre-deploy wrapper for SweepRoute Cloudflare Worker (cloud #5).
# Refuses to deploy placeholder D1 IDs, zero/invalid factories, wrong INIT_CODE_HASH, or non-HTTPS RPCs.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
python3 "$ROOT/scripts/verify_wrangler_config.py" --deploy-profile
cd "$ROOT/adapters/cloudflare-worker"
exec wrangler deploy "$@"
