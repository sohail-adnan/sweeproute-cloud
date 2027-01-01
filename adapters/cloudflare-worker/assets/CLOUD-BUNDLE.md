# Cloud Edition UI Bundle

This directory (`cloud-dist/`) contains the vendored production build of the
cloud edition of the SweepRoute unified front end.

- **Source repository:** `https://github.com/sohail-adnan/sweeproute-node`
- **Source revision:** `9fe7626` (main; stitch-and-test phase front end — S1 sections + section trail, S2 cross-links, dashboard dedup + S2-2 — landed in PRs #396 / #397 / #398)
- **Regeneration command:**
  ```sh
  cd web && npm ci && npm run build:cloud
  ```
  Then copy `web/dist-cloud/` to `adapters/cloudflare-worker/assets/cloud-dist/`.
