# Shadow clean cloud control plane (C25)

- This is a clean rebuild in shadow, beside the live cloud.
- The live cloud stays deployed and untouched while this is built.
- Nothing here is deployed, and no live merchant data is deleted by this slice.
- The Worker adapter in `worker/` plus `wrangler.toml` (shadow environment, D1 binding `DB`, placeholder database id) is built and tested but not deployed; provisioning replaces the placeholder id and sets the admin credential as a Worker secret before any shadow deploy.
- Merchants talk only to the self-hosted operator container, never to this cloud.
- This cloud is operator control only: operator registry and identity, scoped revocable keys stored as hashes only, signed config and licence, heartbeat and catch-up audit, factory deployment registry, fee policy, and the admin panel.
- There is no merchant invoice, watcher, sweep, or webhook capability here.
- There are no merchant tables and no credential values in the schema.
- Every module is behind its own Cargo feature flag.
- Shared-core logic is consumed at the same pinned revision as the live cloud and the node, never reimplemented.
- A signed revocation pauses new invoices immediately.
- Existing paid deposits settle in every licence state.
- A cloud outage alone is not revocation, and cached config keeps working through grace.

## Clean rebuild versus cleanup, measured

- Live cloud Rust at main `71399ac` is 7,860 lines across the Worker and three crates.
- The merchant plane inside it is about 4,019 production lines, measured in lane 9.
- Thirty-six live files still mention the watcher, sweep phase, webhook outbox, relayer, RPC variables, cron, or the sweep crate.
- Scripts, workflows, docs, README, and clauses alone carry 146 such references.
- The cleanup slice already prepared in lane I deleted 3,921 lines in one branch, and it still had the wrangler validator, deploy gates, migration probes, docs, and superseded clauses left to rewrite before it could go green.
- That is the honest basis for the comparison: cleanup deletes more lines than the shadow contains, but every deletion is coupled to a live gate, a live clause, or a live deploy path.
- This shadow has nine flagged modules and 90 lock packages after the fee model, gateway, admin-panel, and module-registry slices. Gateway config as code under `shadow/gateway/` is not counted as Rust.
- That binary is a size proxy only, not a Worker bundle, and the Worker adapter slice must measure the real bundle before cutover.
- The shadow reached five passing clause tests in one bounded slice because no live gate had to be rewritten to make room for it.
- The verdict is that the clean rebuild is faster to a correct control plane, and cleanup of the old cloud becomes a deletion after cutover instead of surgery on the live path.

## Sweep fee model (C26)

- SweepRoute controls the platform sweep fee on this control plane.
- The default is USD 1.00 flat plus 1.00 percent, from shared-core constants.
- Weekly settled-volume tiers lower only the platform percentage, from 1.00 percent down to 0.10 percent.
- A per-operator override beats the tier.
- A per-merchant override beats the operator override only where the operator mapping allows it and the merchant is mapped.
- The operator markup is separate, is set by the operator, and a platform draft cannot change it.
- Every value is bounded by shared-core caps.
- Changes move draft, exact shared-core preview math, second approval by another admin, apply, and audit.
- The signed config carries the fee schedule.
- The rate locks at invoice creation in the deposit salt terms, and old deposits are never repriced.
- The operator enforces the cached signed schedule locally during a cloud outage.
- Admin cannot move funds, trap deposits, or access secrets, and no such route, table, or credential column exists.

## Native libraries, minimal database, gateway front (C27)

- Only native maintained Rust libraries are used, and no cryptography, authentication, or encoding is hand-rolled where a maintained library exists.
- The libraries are ed25519-dalek for signed config verification, sha2 for key and export hashing, subtle for constant-time comparison, hex for encoding, serde and serde_json for wire shapes and canonical bytes, thiserror for typed errors, and shared sweeproute-core for fee math, caps, and the chain registry.
- The database is minimal and exact: operators, operator key metadata with no secret values, signed config versions, fee policies and overrides, licence and revocation, heartbeat and audit, and deployments.
- There are no merchant tables, no secrets, no master wallet, no funds, and no signing keys in the cloud.
- The interface is the Cloudflare API Gateway and native edge front, owning operator authentication, scoped keys, rate limits, WAF and bot rules where Cloudflare provides them, request validation, and audit.
- The only path is merchant to operator container to API Gateway to Cloud Control Core, for control, config, heartbeat, and audit only.
- Gateway provisioning is config as code in `shadow/gateway/` (`gateway.json`, `openapi.yaml`, `cloudflare-rulesets.json`, shadow wrangler example, provisioning steps, entitlement unknowns), validated against `gateway.rs` by `scripts/validate_shadow_gateway.py`. Dry-run only: no live DNS, Worker, ruleset, or API Shield change is made or authorised by that config.
- The admin panel (`src/admin.html`) carries fee, licence, revocation (immediate, no grace; grace is expiry-only), and scoped-key panels, responsive mobile/desktop and light/dark, with Playwright proof in `shadow/gateway/proof/`.
- Merchants never call the cloud directly, and local enforcement during an outage comes from the cached signed config.

## Migration, cutover, and rollback plan

- Step one is this shadow slice: logic, schema, flags, and tests, with the old cloud live.
- Step two is the Worker adapter slice: D1 binding, admin authentication, and the real bundle measurement, deployed only to a shadow Worker name. The adapter code is in `worker/` with fail-closed admin authentication, hash-only operator keys, signed-config publish verified against the pinned platform public key, and merchant paths answering 410 before authentication; it is not deployed and the real bundle measurement still belongs to the shadow proof step.
- Step three is data migration proof: export operator, policy, audit, and deployment rows from the live database through the gated backup path, record only size and hash, restore into a scratch database, and prove kept-table counts by name and count only.
- Operator keys, licences, heartbeats, and catch-up state are re-issued or re-synced at cutover, never copied as credential material.
- Step four is shadow proof: health, admin, operator key isolation, signed config, revocation, heartbeat, and catch-up against the shadow Worker, plus the operator settling through a cloud outage.
- Step five is cutover: point the operator control-plane name at the shadow Worker, keep the old Worker version deployable, and watch health and audit catch-up.
- Rollback before cutover is deleting this directory, which cannot affect the live Worker.
- Rollback after cutover is pointing the name back to the previous Worker version, because no live table or secret was deleted yet.
- Step six, only after cutover proof, is deleting the old merchant code, tables, and secrets with name-only proof, including the plaintext webhook secret column, after the export and scratch-restore proof exists.
- Clause C24 stays open until that deletion and the cloud-outage proof pass, and clause C25 stays open until cutover proof passes.

## Shadow bundle measurement harness (C27 step 2 preparation)

- Run the harness with `python3 shadow/scripts/measure_bundle.py --root shadow`.
- Add `--output <path>` to also write the same deterministic JSON to a file.
- Run its tests with `python3 -m unittest discover -s shadow/tests -v`.
- It measures the lock package count from `shadow/Cargo.lock`, source file and line counts under `shadow/src/`, and the release binary size in bytes when `shadow/target/release/sweeproute-cloud-shadow` exists (null otherwise).
- The release binary is a size proxy only, not a Worker bundle.
- It does not measure a real Worker bundle yet: the shadow Worker adapter now exists under `shadow/worker/`, but no measured Worker bundle is recorded. Worker bundle bytes stay null with status `unknown`, and the harness never invents a bundle size.


## Signed heartbeat reconciliation (EXT-03, C28)

- Behind the `mod-reconciliation` flag, an operator heartbeat can be signed with Ed25519 and verified here before any state changes.
- The signed heartbeat reports a block window, settled count, and platform and operator collector units for one chain.
- Reported volume is checked against chain events only: SweepExecuted and Transfer events to the platform and operator collectors inside the window.
- Cloud invoice rows are never used, and none exist in this control plane.
- Transfer legs of a counted sweep transaction are skipped, so one sweep is never counted twice.
- A count difference, or an amount difference beyond tolerance, raises a recorded mismatch alert with signed deltas.
- Catch-up replay is deduplicated on heartbeat sequence and on transaction hash plus log index, so nothing applies twice after an outage.
- Chain events enter as fixtures in this slice; the RPC or indexer adapter, and D1 persistence, are later Worker adapter work.
- State is in-memory only, the schema is unchanged, and nothing here is deployed.
## Module registry view (C25/C27 flags)

- The module registry view lists each entry in `MODULES` with its name, feature flag, whether it is compiled in from `compiled_in`, and its route and table counts.
- `enabled_modules()` and `disabled_modules()` partition the registry names with no overlap, and `lookup(name)` and `lookup_feature(feature)` match exactly with no case or separator normalization.
- `validate_registry(&[Module])` rejects duplicate names, features, routes, or tables, and any feature that is not exactly `mod-<name>`.
- The view is behind the `mod-module-registry` feature flag and is not itself in `MODULES`, because it owns no routes or tables.
- Gateway and worker layers that own no routes or tables stay out of `MODULES`.
- Run its tests with `cargo test --manifest-path shadow/Cargo.toml --no-default-features --features mod-module-registry`.
- Nothing in this slice is deployed; the shadow remains beside the live cloud.

## Worker adapter and gateway provisioning proof gaps (lane A, 2026-12-27)

- Shadow Worker adapter is missing: there is no `shadow/wrangler.toml`, no shadow Worker crate under `shadow/adapters/cloudflare-worker/`, and no D1 binding or admin-auth adapter in `shadow/src/` for `shadow/migrations/0001_shadow_init.sql`. `adapters/cloudflare-worker/wrangler.toml` and its `src/*.rs` are the live Worker, not shadow. Proof: a shadow Worker adapter with the D1 binding, admin authentication separation, and routes matching `shadow/src/gateway.rs`, deployed only to a shadow Worker name. Migration step 2; runtime proof is step 4.
- Gateway provisioning artifact is missing: no file in `shadow/` declares the Cloudflare API Gateway and edge rules for `GATEWAY_RULES` and `EDGE_PROTECTIONS` (managed WAF, bot management, per-key and per-IP rate limits, request body-size limit, schema validation, admin-write audit log, TLS-only). `scripts/deploy_pipeline.sh` and `scripts/verify_wrangler_config.py` validate the live `adapters/cloudflare-worker/wrangler.toml` only. Proof: a checked-in shadow gateway provisioning config validated in CI against `GATEWAY_RULES` and `EDGE_PROTECTIONS`, then verified on the shadow Worker. Migration step 2 (artifact) and step 4 (shadow proof).
- Real Worker bundle and dependency measurement is missing: `shadow/README.md` records 292,936 bytes as a release-binary size proxy and 75 lock packages, not a Worker bundle measurement per slice (C27.R1), and no shadow Worker build exists to measure. Proof: recorded Worker bundle size and dependency count for the Worker adapter slice and every later slice. Migration step 2. UNKNOWN: actual shadow Worker bundle size and dependency count because no Worker adapter exists.
- Gateway contract completeness proof is closed in code only: `shadow/src/lib.rs` `route()` recognized `GET /` as health while `shadow/src/gateway.rs` `GATEWAY_RULES` had no `GET /` rule, so `decide("GET","/",Caller::Public,&[],0)` returned `NotFound`; `shadow/src/tests.rs` asserted only part of the rule invariants and four of eight `EDGE_PROTECTIONS`. Proof added in this slice: `test_c27_gateway_rules_complete_consistent_and_edge_protections` asserts exact core-route and rule coverage, no duplicate method and path rules, caller, scope, rate limit and body limit rules, and the recorded edge protection set. Migration step 1 (contract test); deployed edge verification remains step 4.
- Shadow proof harness and run are missing: no shadow Worker deployment or script exercises health, admin, operator key isolation, signed config, revocation, heartbeat, catch-up, and operator settlement through a cloud outage against a shadow Worker. Proof: step 4 shadow proof results against the shadow Worker name. Migration step 4. UNKNOWN: shadow Worker deployment status and proof results, not attempted here and no Cloudflare credentials used.
- Shadow data migration proof is missing: `Store::export_migration` and `Store::restore_migration` in `shadow/src/lib.rs` have unit round-trip proof only; there is no D1 export, scratch restore, or kept-table count proof for the shadow schema and Worker. Proof: export through the gated backup path, scratch restore, recorded size and hash, and name-and-count table checks. Migration step 3. UNKNOWN: live export size and scratch-restore results, not run here.
- Cloudflare-provided edge features are unverified: whether the account zone supports the recorded WAF managed rules, bot management, and API Gateway rule provisioning is not verifiable from this clone. Migration steps 2 and 4. UNKNOWN until configured against the account.
