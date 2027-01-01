# Cloud Edition UI Bundle

This directory (`cloud-dist/`) contains the vendored production build of the
cloud edition of the SweepRoute unified front end.

- **Source repository:** `https://github.com/sohail-adnan/sweeproute-node`
- **Source revision:** `0c7410c` (main; C1 operator screens landed in PR #386 / `0c7410c`)
- **Regeneration command:**
  ```sh
  cd web && npm ci && npm run build:cloud
  ```
  Then copy `web/dist-cloud/` to `adapters/cloudflare-worker/assets/cloud-dist/`.
