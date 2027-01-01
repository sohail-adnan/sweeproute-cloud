# Cloud Edition UI Bundle

This directory (`cloud-dist/`) contains the vendored production build of the
cloud edition of the SweepRoute unified front end.

- **Source repository:** `https://github.com/sohail-adnan/sweeproute-node`
- **Source revision:** `f48911c` (main; C5 audit log screen landed in PR #384 / `f48911c`)
- **Regeneration command:**
  ```sh
  cd web && npm ci && npm run build:cloud
  ```
  Then copy `web/dist-cloud/` to `adapters/cloudflare-worker/assets/cloud-dist/`.
