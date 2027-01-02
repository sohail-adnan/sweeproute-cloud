# Observability, D1 backup and alerts (free MVP, C18)

No paid service is required: Cloudflare's own logs/Time Travel, a free
uptime checker, and the operator's cron are enough for the MVP.

## Health dashboard (minimal)

- Unauthenticated `GET /health` stays minimal (C4/C16); point a free
  uptime checker at it and alert on non-200 for 2 consecutive checks.
  Never log the health response body or URL in CI (C16.E3).
- Human view: Cloudflare dashboard Worker metrics/logs (free tier) plus
  the admin page. No new dashboard service.

## Structured logs

One JSON object per line, e.g.
`{"event":"d1_export","result":"ok","database":"sweeproute-testnet","file":"d1-export-....sql"}`.
Event + result + identifiers only; never secret values, tokens, RPC URLs
with keys, or pre-existing per-invoice webhook secrets (C15). Worker logs:
`wrangler tail` / dashboard. The scheduled handler is drain-only for
pre-existing D1 invoices, webhooks and sweeps, so alert only on drain
failures for those pre-existing rows; new-invoice watching, webhooks and
sweeps belong to the self-hosted operator container.

## D1 backup and restore drill

- Export (operator cron or manual, testnet first):
  `scripts/d1_export.sh sweeproute-testnet` — atomic temp+rename, `0600`,
  `.sha256` sidecar, structured log line. Credentials only from the
  GitHub Environment vault / operator wrangler login; token scope is
  least-privilege D1 edit (see `docs/CLOUDFLARE-TEST-PLAN.md`).
- Since migration 0015 the database holds an FTS5 virtual table
  (`audit_search`), and wrangler refuses whole-database exports of
  databases with virtual tables (issue 237). `d1_export.sh` therefore
  derives its table list live from `sqlite_master` (see
  `scripts/d1_backup_schema.py`): plain tables are exported by name
  with wrangler's `--table`, the FTS index data is left out as derived
  state, and the schema a filtered export leaves out — the
  virtual-table definition, the indexes and the triggers — is appended
  to the export, ending with the FTS `rebuild` that repopulates the
  index from `control_audit_log` on restore. The live database is only
  read, never modified, so search keeps working throughout a backup.
- The export includes per-invoice webhook secrets for pre-existing D1
  rows (pending the later deletion slice): treat the file as a secret.
  Encrypt before off-host
  transfer (age/gpg, key in the operator's secret manager), never commit
  it, never paste it into a prompt or log.
- Restore drill: import the export into a **scratch** D1 database
  (`wrangler d1 create sweeproute-drill`, then
  `wrangler d1 execute sweeproute-drill --remote --file <export>`),
  check row counts, delete the scratch database. Never drill into the
  live database. For point-in-time recovery of the live database use
  D1 Time Travel first (C16.F1) — export/import is the portable copy.
- Alert if the newest export is older than 26 hours or the export job
  exits non-zero.

## Wired now (2026-12-26, MVP1 lane D)

- **Health alerts**: `.github/workflows/health-alert.yml` checks cloud +
  relayer health every 15 minutes (free, no secrets). Down = one deduped
  `[alert]` GitHub issue opened/updated + failed job (owner email).
  Recovery = comment + issue closed. Test-fire via workflow_dispatch
  `simulate=true`. Node health is tailnet-only: run
  `scripts/health_alert.py` with `HEALTH_ALERT_NODE_URL` set on a
  tailnet host on a timer (operator approval to schedule).
- **Backup drill automation**: `.github/workflows/backup-drill.yml`
  (dispatch only, `drill-testnet` confirm, main only) exports D1,
  restores into scratch SQLite via `scripts/d1_restore_drill.py`,
  prints sha256 + row counts only, shreds the export. The
  `cloudflare-testnet` environment approval gates secret release, so
  each run needs Sohail's approval; scheduling it unattended needs a
  separate no-reviewer environment with a least-privilege
  D1-export-only token (Sohail decision). No export artifact is kept:
  a kept off-host copy still needs an encrypted destination decision.
- **Node backup**: Coolify scheduled task `sweeproute-node-daily-backup`
  on `sweeproute-node-testnet` runs daily 03:17 server time
  (`sweeproute-backup.sh` + `sha256sum -c`, 14-day retention in the
  `/data` volume). Proven live 2026-12-26 (two runs, checksum OK,
  0600). Rollback: disable/delete that one Coolify scheduled task.
  The copy is on the same host/volume: off-host still needs the
  encrypted-destination decision below.
- **Scheduled cloud backup**: `.github/workflows/backup-scheduled.yml`
  daily 03:17 UTC in the `cloudflare-backup` environment (no required
  reviewers, main only): export, scratch restore drill, shred; failure
  opens one `[alert]` issue and fails the job. It stays red until
  Sohail adds `CLOUDFLARE_API_TOKEN` (least-privilege D1) and
  `CLOUDFLARE_ACCOUNT_ID` to that environment himself. Off-host copy:
  set repo variable `BACKUP_AGE_RECIPIENT` to an age public key whose
  private key Sohail holds; only the encrypted file is kept as a
  30-day artifact (this repo is public, plaintext would be readable
  by anyone). D1 Time Travel remains the platform point-in-time copy.
- **Alert bug found live 2026-12-26**: health step piped through `tee`
  without `pipefail`, so a down target passed green with no alert
  (run 52000374363). Fixed in the same change; test-fire
  `simulate=true` then `simulate=false` to prove issue open/close.

## Alert list (MVP)

The cloud scheduled handler is drain-only for pre-existing D1 invoices,
webhooks and sweeps; new-invoice watching, webhooks and sweeps belong to
the self-hosted operator container.

| Signal | Source | Action |
|---|---|---|
| `/health` non-200 x2 | uptime checker | check Worker + D1 binding |
| watcher cron failing (drain-only, pre-existing D1 invoices) | Worker logs | check RPC/factory config, secrets present (names only); new-invoice watching is in the operator container |
| D1 export age > 26h / job fail | cron + file mtime | rerun export, check token scope |
| dead-lettered webhooks > 0 (drain-only, pre-existing webhooks) | admin/API | fix endpoint, manual retry; new webhooks are sent by the operator container |
| sweep `submission_unknown` (drain-only, pre-existing sweeps) | admin/logs | reconcile on-chain before any requeue; new sweeps belong to the operator container |
