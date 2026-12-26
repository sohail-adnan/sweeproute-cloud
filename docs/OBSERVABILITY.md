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
with keys, or webhook secrets (C15). Worker logs: `wrangler tail` /
dashboard; alert on repeated cron (watcher) failures.

## D1 backup and restore drill

- Export (operator cron or manual, testnet first):
  `scripts/d1_export.sh sweeproute-testnet` — atomic temp+rename, `0600`,
  `.sha256` sidecar, structured log line. Credentials only from the
  GitHub Environment vault / operator wrangler login; token scope is
  least-privilege D1 edit (see `docs/CLOUDFLARE-TEST-PLAN.md`).
- The export contains table data, including per-invoice webhook secrets
  stored in D1: treat the file as a secret. Encrypt before off-host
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
- **Node backup**: CI drill green; live drill still needs Tailscale SSH
  browser approval (Sohail) or an approved Coolify scheduled task.

## Alert list (MVP)

| Signal | Source | Action |
|---|---|---|
| `/health` non-200 x2 | uptime checker | check Worker + D1 binding |
| watcher cron failing | Worker logs | check RPC/factory config, secrets present (names only) |
| D1 export age > 26h / job fail | cron + file mtime | rerun export, check token scope |
| dead-lettered webhooks > 0 | admin/API | fix endpoint, manual retry |
| sweep `submission_unknown` | admin/logs | reconcile on-chain before any requeue |
