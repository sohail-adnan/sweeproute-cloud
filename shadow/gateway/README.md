# Shadow gateway: Cloudflare API Gateway / native edge (Lane B)

- Status: config as code and dry-run validation only. Nothing here is
  applied, deployed, or pointed at DNS.
- Live cloud is untouched: `adapters/cloudflare-worker/wrangler.toml`
  (worker `sweeproute-cloud-worker`, custom domain
  `sweeproute-testnet.blackbyte.net`, D1, cron, per-IP flood guard noted
  in its comment) stays exactly as it is. No live DNS or Worker change
  without Sohail's separate approval.
- Only path: merchant -> self-hosted operator container -> Cloudflare
  API Gateway / native edge -> cloud control core. Control, config,
  heartbeat, and audit only. Merchants never call the cloud directly.

## Files

- `gateway.json` — desired state: auth model, edge layers, all 17
  routes with caller, scope, per-key rate limit, and body limit,
  merchant 410 tombstones, entitlement unknowns.
- `openapi.yaml` — OpenAPI 3.0.3 schema for API Shield schema
  validation (if entitled) and Worker/core validation (always).
- `cloudflare-rulesets.json` — Rulesets API templates with
  placeholders: `http_ratelimit` (per-IP flood guard),
  `http_request_firewall_custom` (merchant/no-auth log-first),
  `http_request_firewall_managed` (managed WAF, log-first), plus bot,
  API Shield, and audit settings. No zone/account/ruleset ids are
  guessed in the repo.
- `wrangler.shadow.toml.example` — shadow Worker only
  (`sweeproute-cloud-shadow`, `workers_dev`, no route/custom domain,
  no cron, placeholder D1). Copy outside the repo to fill in.
- `proof/` — Playwright admin-panel screenshots and results.
- `../../scripts/validate_shadow_gateway.py` — drift validator.
- `admin-proof.mjs` — reproducible Playwright proof script.

## Who checks what (honest layers)

- Operator auth: edge checks an `Authorization: Bearer` header is
  present and coarse-shaped. It cannot verify the scoped key hash
  against D1, so Worker/core resolves the hash to the operator
  identity and enforces `config-read` / `heartbeat-write` /
  `catchup-write`. Operator identity never comes from a request body.
- Admin auth: distinct admin credential, verified by Worker/core on
  every admin request. No token is stored in the admin page. Operator
  keys never work on admin routes, and the admin credential is not an
  operator key.
- Scoped keys: issued/revoked by admin, hash only in storage,
  revocable, no merchant credential type exists.
- Rate limits: exact per-key limits in `gateway.json` (from
  `shadow/src/gateway.rs`) are enforced in Worker/core. Edge adds a
  coarse per-IP flood guard. Header-counted advanced edge rate
  limiting is claimed only if the zone plan entitles it and a burst
  probe returns `429` at the edge.
- WAF/bot: managed rules log-first on the shadow hostname, block only
  after false-positive proof. Bot rules, if entitled, apply to
  `/admin*` only and never challenge `/operator/*`: operator
  containers are machines and cannot solve challenges.
- Request validation: body-size limit per route (`413`), schema
  validation from `openapi.yaml` in Worker/core always, API Shield
  schema validation as defence in depth if entitled. Unknown or
  disabled-module routes `404`, wrong caller/scope `403`, merchant
  paths `410`, schema-invalid `400`, rate-limited `429`.
- Audit: core audit row for every admin write (fee draft/apply, key
  issue/revoke, licence revoke, deployment write) plus Cloudflare
  Logpush/Workers Logs if entitled. Never log credential values.
- JWT validation and mTLS are not claimed. Operator keys are scoped
  bearer keys verified against hashes in core; either addition needs
  its own design and approval.

## Entitlement unknowns (check before provisioning, do not assume)

- API Shield schema validation and endpoint management on the zone plan.
- Bot Management availability (often Enterprise).
- Advanced rate limiting counting by header.
- Managed WAF rulesets beyond free managed rules, and their ruleset ids.
- Logpush destination and retention.

## Provisioning steps (each live step needs Sohail approval)

1. Validate locally, no network, no change:
   `python3 scripts/validate_shadow_gateway.py`
   `cargo test --locked --manifest-path shadow/Cargo.toml`
2. Check zone entitlements above in the Cloudflare dashboard/API and
   record the answers in the provisioning PR. Fill placeholders only
   in copies outside the repo; ids and secrets never enter git.
3. Create shadow D1 and shadow Worker from the example config, then
   dry-run bundle only:
   `wrangler deploy --dry-run --config <filled-copy-outside-repo>`
   Set the shadow admin credential with `wrangler secret put` on the
   shadow Worker, entered by Sohail. Live Worker secrets untouched.
4. Deploy shadow Worker to its `workers.dev` name only. No custom
   domain, no DNS change. Run acceptance probes below.
5. Upload `openapi.yaml` to API Shield for the shadow hostname if
   entitled: schema validation log-first, then block after proof.
6. Apply ruleset templates to the shadow hostname only, log-first
   where stated, one phase at a time, with before/after ruleset
   export kept as evidence. Re-check phase shapes and ids against
   current Cloudflare docs/API at that moment.
7. Only after shadow proof and separate approval: point a new shadow
   hostname at the shadow Worker. Cutover of the live control-plane
   name is a later slice (shadow README steps 4-6), never this one.
8. Rollback before cutover: delete shadow Worker/D1/rules for the
   shadow hostname. Live cloud cannot be affected because no live
   name, route, secret, or table was changed.

## Acceptance probes (shadow hostname, after step 4)

- `GET /health` returns 200; burst past limit returns `429`.
- Merchant path, for example `POST /v1/invoices`, returns `410`.
- Operator route with no key, admin credential, or wrong scope
  returns `403`; correct scoped key returns 200.
- Admin route with operator key returns `403`; with admin credential
  returns 200 and writes an audit row for writes.
- Oversize heartbeat body returns `413`; schema-invalid heartbeat
  (extra field) returns `400`.
- Revocation probe on a throwaway operator: new invoices pause
  immediately, existing paid deposits still settle, audit row exists.
- Cloud-outage probe: operator keeps settling from cached signed
  config through grace; outage alone is not revocation.

## Admin panel proof

`shadow/src/admin.html` carries fee, licence, revocation
(immediate, no grace; grace is expiry-only), and scoped-key panels,
responsive one-column mobile / two-column desktop, light and dark via
`prefers-color-scheme`, disabled controls because the shadow page is
not deployed and holds no credential. Screenshots and checks are in
`proof/`; rerun with `admin-proof.mjs` (see its header).
