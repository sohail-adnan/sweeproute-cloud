# Lane C — migration, cutover, rollback, deletion (C24/C25/C26)

Status at main `5f08b0d`: plan and drill only. Nothing here deploys,
deletes, or touches live D1, live secrets, mainnet, or real money.
C24 and C25 stay `[OPEN]`.

## What moves, what never moves

- Moves (allowlist only, `migration_drill.py export`): `operators`
  (id, name, operator_collector→collector, status), `fee_policies`
  (chain, collector, recipient, flat/platform/operator fee, epoch),
  `fee_policy_audit_log` (full old/new values preserved inside the
  shadow audit `detail` JSON, seq and actor kept).
- Held, not moved: `factory_deployments`. Old rows carry
  factory_address, init_code_hash, fee_policy_signer,
  platform_collector; shadow wants factory + token, and token has no
  old source. Restore fails closed while any deployment is held.
- Re-issued or re-synced at cutover, never copied: operator keys
  (hash-only in shadow), licence state, heartbeats, catch-up events,
  signed config versions, fee schedule and drafts.
- Never moves: merchant tables (`invoices`, `deposit_events`,
  `sweep_batches`, `watcher_cursors`, `webhook_deliveries`) and the
  plaintext `invoices.webhook_secret` column. The export records only
  merchant table names and row counts. A secret-like column appearing
  in a kept table fails the export closed.

## Export and scratch-restore proof

1. Take the gated D1 export with the existing `scripts/d1_export.sh`
   (0600, treated as a secret because it contains webhook secrets).
2. Restore it into a scratch SQLite with `scripts/d1_restore_drill.py`
   discipline (0700 temp dir, counts only in logs).
3. `shadow/cutover/migration_drill.py export <scratch-old.sqlite>
   <envelope.json>` — hash-sealed, 0600, counts only printed.
4. `shadow/cutover/migration_drill.py restore <envelope.json>
   <scratch-shadow.sqlite>` — builds the shadow schema from
   `shadow/migrations/0001_shadow_init.sql`, proves exact shadow
   tables, counts equal to the manifest, integrity, foreign keys,
   and no secret columns. Non-scratch targets are refused.
5. `--self-test` proves the drill on synthetic data, including a
   canary webhook secret that must not appear in the envelope, the
   held-deployment block, and tamper refusal.
6. Freeze or dual-write decision before the real export: writes to
   the old cloud between export and cutover are drift. Record the
   export hash, counts, and freeze window in the cutover ticket;
   audit continuity is the preserved seq plus the envelope hash.

## Cutover runbook (each step gated on the previous proof)

1. Shadow Worker adapter deployed to a shadow name only; real bundle
   measured; D1 binding is a new shadow database, never the live one.
2. Scratch-restore proof above passes with zero held deployments
   (deployment token mapping resolved first, see gaps).
3. Shadow proof on the shadow name: health, admin auth separation,
   operator key issue/revoke/isolation, signed config verify, tamper
   and epoch-rollback refusal, revocation pauses new invoices
   immediately, grace keeps cached config working, heartbeat
   allowlist, catch-up dedupe, fee default USD 1.00 + 1.00%, weekly
   tiers, operator then merchant override precedence.
4. Operator container proof: settles existing deposits and creates
   invoices from cached signed config while cloud is unreachable;
   merchants never call cloud directly (gateway denial proof).
5. Re-issue operator keys and licences into shadow; operators confirm
   heartbeat and config epoch on the shadow name.
6. Cutover: point the operator control-plane name at the shadow
   Worker. Old Worker version stays deployable and old D1 stays
   untouched and unread by shadow.
7. Watch health, heartbeat freshness, audit catch-up, and fee epoch
   for one full cron-free interval agreed in the ticket before any
   deletion step is even proposed.

## Rollback

- Before cutover: delete the shadow Worker/database; live is untouched.
- After cutover, before deletion: point the name back to the previous
  Worker version. Rollback is never gated on shadow proof; only
  deletion is. Re-issued keys/licences are revoked in shadow on
  rollback so two control planes cannot both be authoritative.
- After deletion starts: rollback is the gated D1 export restore into
  a scratch database plus redeploy of the last old Worker version;
  this is why deletion needs its own approval after cutover proof.

## Old merchant deletion checklist (gated, name-only proof)

Gate: shadow deployed proof (steps 1–7) recorded, export and
scratch-restore proof recorded, Sohail approval for deletion named.
Until then every item below stays.

- [ ] Remove cron trigger `*/5 * * * *` from
      `adapters/cloudflare-worker/wrangler.toml` and the scheduled
      handler in `adapters/cloudflare-worker/src/lib.rs`.
- [ ] Delete drain reads `GET /v1/invoices`, `GET /v1/sweeps` and
      shrink `MERCHANT_REMOVAL_TARGETS` to empty; keep the five 410
      tombstones or remove them by named clause rewrite.
- [ ] Delete watcher, sweep phase, webhook outbox code, relayer and
      RPC variables, `crates/sweep`, merchant parts of fee-terms/core
      after operator-policy extraction (C24.E5).
- [ ] Drop merchant tables by name: `invoices` (including plaintext
      `webhook_secret`), `deposit_events`, `sweep_batches`,
      `watcher_cursors`, `webhook_deliveries`. Name-and-count proof
      before and after; values never printed.
- [ ] Delete old Worker secrets by name only (relayer/RPC/admin/API
      names listed in the ticket, values never shown), then rotate
      anything that ever shared a value with a deleted secret.
- [ ] Purge or expire old D1 exports/backups containing webhook
      secrets on the recorded retention schedule; the plaintext
      exposure is not remediated until backups age out or are
      destroyed, and that date is recorded.
- [ ] Rewrite superseded C6/C7/C10/C22 merchant ensures and close
      C24 only when the inventory is empty and the cloud-outage
      operator proof has passed (C24.E5).

## C24 clause text versus evidence (gap list)

- C24.R1/E1–E3 registry, flags, runtime-disable: evidenced by
  `modules.rs` and its tests in the live cloud. Not re-proven here.
- C24.E4 frozen inventory: evidenced; inventory now drain reads plus
  scheduled handler and cron.
- C24.E5 removal complete: NOT evidenced. Cron, scheduled handler,
  drain reads, merchant tables, plaintext webhook secret, relayer/RPC
  variables, and `crates/sweep` all still exist at `5f08b0d`.
- C24.E6/E7 write freeze and handler deletion: evidenced by 410
  tombstones; merchant writes are frozen, reads drain only.
- C24.E5 cloud-outage operator proof: NOT evidenced in this repo;
  needs the operator container settling without cloud.
- C25.E1 cutover after export/scratch-restore proof: drill built and
  self-tested here on synthetic data; NOT evidenced on a real export,
  and shadow is not deployed (no Worker adapter in `shadow/`).
- Schema gaps blocking a clean restore: deployment token has no old
  source while init_code_hash, fee_policy_signer, and
  platform_collector have no shadow column; operators.policy_epoch
  and created_at, fee_policies id/updated_by/updated_at are dropped
  (named in the envelope manifest). Decide: extend shadow schema or
  record these as intentionally discarded with owner sign-off.
- Fee schedule, signed config, licence, keys, heartbeat, catch-up
  have no old source: first signed config must be issued and pinned
  before cutover, with epoch starting above any cached epoch.
- Audit split-brain: old audit seq is preserved, but new shadow audit
  must continue above the max imported seq; the drill imports seq
  as-is and the Worker adapter must enforce continuation.
