# Cloud Edition UI Bundle

This directory (`cloud-dist/`) contains the vendored production build of the
cloud edition of the SweepRoute unified front end.

- **Source repository:** `https://github.com/sohail-adnan/sweeproute-node`
- **Source revision:** `6f9f82c` (main; WA-1 designed not-found page in PR #400, C-2 edition-derived brand label in PR #401, and WA-2 two-state forgot-password in PR #402, on top of the C-1 fix and the stitch-phase front end)
- **Regeneration command:**
  ```sh
  cd web && npm ci && npm run build:cloud
  ```
  Then copy `web/dist-cloud/` to `adapters/cloudflare-worker/assets/cloud-dist/`.
