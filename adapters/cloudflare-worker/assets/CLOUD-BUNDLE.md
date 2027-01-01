# Cloud Edition UI Bundle

This directory (`cloud-dist/`) contains the vendored production build of the
cloud edition of the SweepRoute unified front end.

- **Source repository:** `https://github.com/sohail-adnan/sweeproute-node`
- **Source revision:** `852e38d` (main; C4 deployments and policies screens landed in PR #387 / `852e38d`)
- **Regeneration command:**
  ```sh
  cd web && npm ci && npm run build:cloud
  ```
  Then copy `web/dist-cloud/` to `adapters/cloudflare-worker/assets/cloud-dist/`.
