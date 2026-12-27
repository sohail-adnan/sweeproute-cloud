# Shadow clean cloud control plane (C25)

- This is a clean rebuild in shadow, beside the live cloud.
- The live cloud stays deployed and untouched while this is built.
- Nothing here is deployed, and no live merchant data is deleted by this slice.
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
- This shadow is 887 lines in total, including 197 lines of tests and a 59-line schema.
- It has seven flagged modules, 75 lock packages, and a measured release binary of 292,920 bytes.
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

## Migration, cutover, and rollback plan

- Step one is this shadow slice: logic, schema, flags, and tests, with the old cloud live.
- Step two is the Worker adapter slice: D1 binding, admin authentication, and the real bundle measurement, deployed only to a shadow Worker name.
- Step three is data migration proof: export operator, policy, audit, and deployment rows from the live database through the gated backup path, record only size and hash, restore into a scratch database, and prove kept-table counts by name and count only.
- Operator keys, licences, heartbeats, and catch-up state are re-issued or re-synced at cutover, never copied as credential material.
- Step four is shadow proof: health, admin, operator key isolation, signed config, revocation, heartbeat, and catch-up against the shadow Worker, plus the operator settling through a cloud outage.
- Step five is cutover: point the operator control-plane name at the shadow Worker, keep the old Worker version deployable, and watch health and audit catch-up.
- Rollback before cutover is deleting this directory, which cannot affect the live Worker.
- Rollback after cutover is pointing the name back to the previous Worker version, because no live table or secret was deleted yet.
- Step six, only after cutover proof, is deleting the old merchant code, tables, and secrets with name-only proof, including the plaintext webhook secret column, after the export and scratch-restore proof exists.
- Clause C24 stays open until that deletion and the cloud-outage proof pass, and clause C25 stays open until cutover proof passes.
