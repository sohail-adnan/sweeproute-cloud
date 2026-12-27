# Admin panel proof (Lane B, 2026-12-27)

- Page: `shadow/src/admin.html`, served locally / opened as file.
  Shadow page only, not deployed, holds no credential, controls disabled.
- Tool: Playwright (playwright-core + local Chromium 1259) via
  `shadow/gateway/admin-proof.mjs`, plus Playwright CLI
  (`@playwright/cli` 0.1.26) mobile-dark session over localhost.
- Cases, all full-page screenshots:
  - `admin-mobile-light.png` — 390x844, light
  - `admin-mobile-dark.png` — 390x844, dark
  - `admin-desktop-light.png` — 1280x900, light
  - `admin-desktop-dark.png` — 1280x900, dark
  - `admin-cli-mobile-dark.png` — Playwright CLI, 390x844, dark
- Checks in `results.json`, all pass: fee, licence, revocation
  (immediate, not grace), and scoped-key panels present; grace is
  expiry-only text present; existing deposits settle text present;
  no-token text present; no horizontal overflow
  (scrollWidth == clientWidth in every case); buttons disabled;
  zero console errors.
- Rerun: `node shadow/gateway/admin-proof.mjs`
