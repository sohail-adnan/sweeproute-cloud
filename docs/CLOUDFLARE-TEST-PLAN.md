# Cloudflare test plan — SweepRoute cloud Worker

Status: **plan only. Nothing has been deployed.** Testnet only, no mainnet,
no live money. Issue #1 and the `[OPEN]` markers stay open until the proof
in section 4 exists. PR #59 (`fix/cloud-5-wrangler-config-probe`, refs
#5) merged to `main` on 2026-12-26 (`294528c`): the RPC variables, the
`scripts/verify_wrangler_config.py` deploy-profile gate and
`scripts/deploy_worker.sh` are now on `main`. The gate still rejects the
committed config while factories and the relayer are disabled and required
Worker secrets are unattested, so no deploy can pass until section 4 is
done. Note: `main` CI is red only at `ci_verify_contract_clauses`
because sections C6–C9 still carry `[OPEN]` markers (issue #1); that is
pre-existing, separate from this plan, and this plan does not close them.
The deploy-lane rules below are contract clause C16, checked in CI by
`ci_cloudflare_deploy_gate_probe`.

Plain rule for every name below: **values never go in this repo, in a
prompt, in chat, or in a log.** Only names are written down. Sohail enters
every value himself, in the vault named for it. Antigravity (and any other
builder) gets Cloudflare access only by dispatching the GitHub workflow or
by a token injected from the same vaults into its run environment — never
a value pasted into a prompt. If a value ever touches code, a prompt or a
log, it is rotated, not debated.

## 1. Exact names: secret or plain, and where each lives

### 1a. GitHub vault — CI deploy only (2 names)

Entered by Sohail in the GitHub UI under
**Settings → Environments → `cloudflare-testnet` → Environment secrets**
(not repository secrets, so the environment approval gate protects them).
Verified 2026-12-26 (names only, via the GitHub API): the
`cloudflare-testnet` environment now exists but has **no protection
rules and no deployment branch policy yet**, and of the two names only
`CLOUDFLARE_ACCOUNT_ID` is present; `CLOUDFLARE_API_TOKEN` is still
missing. Until Sohail adds the required reviewer, the `main`-only branch
policy and the missing secret (section 4), every dispatch fails closed
at the environment gate — by design.

| Name | Kind | Where | Who enters | Notes |
|---|---|---|---|---|
| `CLOUDFLARE_API_TOKEN` | **Secret** | GitHub environment secret | Sohail, GitHub UI | Scoped Cloudflare API token created by Sohail in the Cloudflare dashboard. Least privilege for this job: Workers Scripts edit, D1 edit, account read; add Workers Routes edit only if a custom domain is attached. Never the Global API Key. |
| `CLOUDFLARE_ACCOUNT_ID` | Identifier, stored as secret | GitHub environment secret | Sohail, GitHub UI | Not a credential by itself, but stored as a secret so it is masked in logs and matches wrangler's convention. Could later move to an environment variable (`vars.`) with a workflow change. |

`GITHUB_TOKEN` is provided automatically by GitHub Actions; no personal
access token is created for this workflow. The secret scan uses the same
pinned, checksum-verified gitleaks binary as CI (C15), so no
`GITLEAKS_LICENSE` name is needed at all.

### 1b. Cloudflare secret store — Worker runtime (set with `wrangler secret put`)

Entered by Sohail from his own terminal; wrangler prompts for the value
with hidden input. These values are **not** duplicated into GitHub: the
deploy workflow only attests that the names exist (`wrangler secret
list`, names only), which is what the #59 gate checks.

| Name | Kind | Required for testnet? | Read by (verified in code) |
|---|---|---|---|
| `API_AUTH_TOKEN` | **Secret** | Yes | Worker `adapters/cloudflare-worker/src/auth.rs` — bearer token on every route except `/health` and `/`. Missing = 503 fail-closed. |
| `RELAYER_AUTH_TOKEN` | **Secret** | Yes | Worker `src/sweep_phase.rs` — bearer token to the external gas-only relayer. The #59 deploy-profile gate refuses deploy without it attested, and without a non-empty `RELAYER_URL`. |
| `BASE_SEPOLIA_RPC_URL` | **Secret if the URL contains an API key**, else plain var | Yes, one of the two forms | Worker `src/watcher.rs`, secret-first since #59 merged. Public keyless HTTPS URL may stay a plain `[vars]` entry; a key-bearing URL must be a secret, never in `wrangler.toml`. |
| `BSC_TESTNET_RPC_URL` | **Secret if key-bearing**, else plain var | Only if the BSC testnet factory is activated | Same as above. |
| `BASE_RPC_URL` | **Secret if key-bearing**, else plain var | No — mainnet, later | Same pattern. Leave unset/empty for the testnet phase. |
| `BSC_RPC_URL` | **Secret if key-bearing**, else plain var | No — mainnet, later | Same pattern. Leave unset/empty for the testnet phase. |

Not Worker secrets, despite appearing elsewhere — do **not** put these on
the Worker:

- `ADMIN_API_TOKEN`, `DATABASE_URL`, `PORT` — belonged to the deleted
  Axum server adapter (owner-approved removal, 2026-12-26); no cloud
  code reads them. The Worker uses the D1 binding `DB`; there is no
  database password.
- Webhook secrets — per-invoice values stored in D1 (`webhook_secret`
  column), generated per merchant/invoice, never an environment variable.
- Private keys — none, ever. The Worker holds zero signing keys
  (CONTRACTS.md C1); the relayer is gas-only and external.

### 1c. Plain variables — committed in `wrangler.toml` `[vars]` (not secret)

These are public identifiers/addresses. A builder may commit them by PR;
Sohail supplies the values because only he can create the resources.

| Name | Current committed value | Needed value |
|---|---|---|
| `ALLOWED_ORIGIN` | A preview HTTPS origin is currently configured | Set exact comma-separated HTTPS origins, or leave empty for no cross-origin access. Never `*`. |
| `BASE_SEPOLIA_FACTORY` | zero address (disabled) | Deployed testnet `SweepFactory` address. At least one factory must be non-zero or the #59 gate rejects deploy. |
| `BSC_TESTNET_FACTORY` | zero address (disabled) | Only if BSC testnet is in scope; then `BSC_TESTNET_USDT` must also be set. |
| `BASE_FACTORY`, `BSC_FACTORY` | zero address (disabled) | Stay zero for the whole testnet phase. |
| `BSC_TESTNET_USDT` | `""` | Pinned testnet USDT token address, only with the BSC testnet factory. |
| `RELAYER_URL` | `""` | Public HTTPS relayer endpoint (no credentials in the URL). Empty = sweep phase skipped and deploy gate fails. |
| `BASE_RPC_URL`, `BSC_RPC_URL` | Empty in `[vars]` | Leave empty for mainnet, or configure public keyless HTTPS URLs; key-bearing URLs belong in Worker secrets. |
| `BASE_SEPOLIA_RPC_URL`, `BSC_TESTNET_RPC_URL` | Public keyless HTTPS URLs are currently set in `[vars]` | Keep public keyless HTTPS URLs here, or set the same names as Worker secrets if key-bearing. |
| D1 binding `DB` | Name `sweeproute-testnet`; a non-zero UUID is configured | Verify the configured ID refers to the intended D1 resource before deployment. The ID is a non-secret identifier; update it if the resource changes. |
| Cron trigger | `*/5 * * * *` | Already set; the scheduled watcher/sweep handler. |
| `INIT_CODE_HASH` | Absent on purpose | Never add it: single-sourced from shared `sweeproute-core` (C12.R1); the #59 gate rejects a mirrored literal. |

## 2. GitHub Actions workflow (`.github/workflows/cloudflare-deploy.yml`)

This workflow is the **only** Cloudflare deploy lane (C16). There is no
preview deploy job and no second deploy workflow, and one concurrency
group serialises dispatches, so a dry-run and a deploy — or two deploys —
can never run at the same time or duplicate each other. Preview means a
local `wrangler versions upload` preview URL (section 3 step 4).

- **Dispatch only**, from `main`, with the typed confirmation
  `deploy-testnet`. Pull requests are scanned by CI
  (`ci_secret_scan_gitleaks`, C15), so this workflow has no
  `pull_request` trigger and does not duplicate that scan; the same
  pinned, checksum-verified gitleaks binary gates every dispatch.
- **Environment gate first.** A secret-free `environment-gate` job (no
  environment binding, no secrets) runs
  `scripts/verify_environment_protection.py`, which queries the GitHub
  API and fails unless `cloudflare-testnet` requires the repository
  owner's review, `prevent_self_review` is off (the sole operator
  dispatches and approves), and a custom deployment branch policy allows
  exactly the `main` branch. Only then can the deploy job start, wait for
  that approval, and receive the environment secrets; it re-runs the
  same check after checkout, before any step receives a secret (the
  vault secrets are step-level env only, never job-level), so protection
  removed between the gate and approval still fails closed. This matters
  because naming an environment is not a gate: a nonexistent environment
  is auto-created without protection, and rules can be removed. **There
  is no fallback approval**: typed confirmations never substitute for
  environment approval, and a failed gate is fixed in
  Settings → Environments and re-dispatched — never routed around with
  repository secrets or another workflow.
- The deploy job references `secrets.CLOUDFLARE_API_TOKEN` and
  `secrets.CLOUDFLARE_ACCOUNT_ID` only (names in the file, values in the
  environment vault). No step echoes a secret; preflights print missing
  **names** only. The environment check's `GH_TOKEN` is the job's
  `github.token`, with permissions limited to `contents: read` and
  `actions: read`. `persist-credentials: false` on checkout.
- All actions in this workflow and in CI are pinned by full commit SHA,
  including `dtolnay/rust-toolchain` at the commit of its `1.101.0`
  branch (whose `action.yml` hardcodes toolchain 1.101.0); its `targets`
  input remains `wasm32-unknown-unknown`.
- **D1 migrations need two dispatches.** `migrations_mode: dry-run`
  lists pending remote migrations and stops before deploy (no
  `worker_url` needed). Applying them is a separate dispatch with
  `migrations_mode: apply` **and** the separate typed confirmation
  `migrations_confirm: apply-migrations`; the job lists first, then
  applies. `none` skips migrations. Wrangler skips its own prompt in CI,
  so these typed confirmations plus the environment approval are the
  human gate.
- Order inside the deploy job: checkout → environment-protection
  re-verification → confirmation preflight → secret-name preflight →
  #59 gate files must exist → pinned Rust/Node/wrangler installs →
  `verify_wrangler_config.py --deploy-profile` with secret names attested
  from `wrangler secret list` → migration list/apply per mode →
  `scripts/deploy_worker.sh` (re-runs the gate, refuses
  `--env`/`--var`/`--config`/`--name` overrides) → `GET /health` smoke
  check. The smoke check accepts only an HTTPS origin (no userinfo,
  path, query, fragment, or trailing slash), disallows redirects,
  validates `status == "ok"` and `signingKeysHeld == 0`, and logs
  **pass/fail only** — never the response body or the URL.
- Known limit, by design of #59: `[env.*]` overrides and `--name` are
  refused, so there is no separate "preview environment" of this Worker.

Environment protection Sohail must configure before the first dispatch
in the GitHub UI (the workflow file cannot set these): environment
`cloudflare-testnet` (it exists, currently unprotected), required
reviewer = Sohail with prevent-self-review **off**, deployment branches
= selected branches with only `main`, and the two environment secrets
from section 1a. The gate fails until all of that is true.

## 3. Test plan (in order; each step names its pass evidence)

0. **Gate on main.** PR #59 has merged (`294528c`); this workflow/plan
   PR merges after its own review. Pass: `scripts/verify_wrangler_config.py
   --self-test` green in CI on `main`; the placeholder template is
   rejected by `--deploy-profile` and accepted structurally.
1. **Local dev, no Cloudflare account needed.** In
   `adapters/cloudflare-worker`: create a git-ignored `.dev.vars` with
   throwaway local values for `API_AUTH_TOKEN` and `RELAYER_AUTH_TOKEN`
   (names as in 1b; local-only values, never reused in Cloudflare), then
   `wrangler dev` with local D1. Apply migrations locally
   (`wrangler d1 migrations apply sweeproute-testnet --local`; files
   `0001`–`0005` in `adapters/cloudflare-worker/migrations/`).
   Pass: `GET /health` returns `status: ok`, `signingKeysHeld: 0`;
   `GET /v1/invoices` and `GET /v1/sweeps` answer 410 Gone tombstones
   before auth (the operator container owns merchant reads); only the
   scheduled handler remains drain-only. Evidence: terminal transcript
   with tokens redacted (names only).
2. **Negative config tests.** Point the deploy-profile gate at the
   committed config. Pass: it fails naming all-zero factories, empty
   `RELAYER_URL` and unattested secret names — missing config fails
   visibly, never silently (issue #5).
3. **Provision testnet resources (Sohail).** Verify that the configured
   `DB` binding identifies the intended D1 database; if the resource
   changes, update its name and `database_id` together by PR. Commit the
   testnet factory address(es), `RELAYER_URL` and any public RPC URLs by
   PR (plain values only, section 1c). Set Worker secrets by `wrangler secret put` for
   `API_AUTH_TOKEN`, `RELAYER_AUTH_TOKEN` and any key-bearing RPC URL.
   Pass: `wrangler secret list` shows the expected names; the PR diff
   contains no secret value and the gitleaks job is green.
4. **Preview.** `wrangler versions upload` from the gated config (after
   running the deploy-profile gate locally) and open the preview URL.
   Pass: `/health` ok on the preview URL; production route unchanged.
   If preview URLs are not enabled on the account, record that and rely
   on step 1 + step 5 instead — do not invent a second config to work
   around #59's override ban.
5. **D1 migration dry-run.** After the environment and all gates are
   configured, dispatch from `main` with confirmation
   `deploy-testnet` and migrations mode `dry-run`; approve the
   environment. Pass: environment gate, scan and deploy-profile
   gate are green; remote migration list is recorded; workflow explicitly
   stops before deploy and smoke check.
6. **Apply and deploy.** Dispatch again, separately, with migrations
   mode `apply` and the separate typed confirmation
   `migrations_confirm: apply-migrations`; approve the environment.
   Pass: remote migration list runs first,
   migrations apply, deployment succeeds, and `/health` passes logging
   pass/fail only, never its response body. Evidence: workflow run URL + deployed
   version id from the log. A separate
   `wrangler d1 migrations list sweeproute-testnet --remote` shows
   `0001`–`0005` applied; a read-only `wrangler d1 execute` count query
   on `invoices` succeeds. Record the output; re-running migrations is a
   no-op.
7. **Merchant writes are 410 tombstones.** All five merchant write paths
   are tombstones, never live cloud flows:
   `POST /predict` is a 410 Gone tombstone;
   `POST /fee-preview` is a 410 Gone tombstone;
   `POST /calldata/sweep` is a 410 Gone tombstone;
   `POST /calldata/sweep-many` is a 410 Gone tombstone;
   `POST /v1/invoices` is a 410 Gone tombstone naming the self-hosted
   operator container as owner. New invoice creation, payment, HMAC
   webhook and sweep proof belongs to the operator container, not cloud.
   Pass: each of the five paths returns `410 Gone` with the
   operator-container tombstone before authentication;
   `GET /v1/invoices` answers 410 Gone (tombstone; the operator container
   owns merchant reads). Evidence: terminal transcript with tokens redacted (names
   only).
8. **Cron drain observation.** The `*/5 * * * *` trigger drives the
   scheduled handler, which stays drain-only for pre-existing D1
   invoices, webhooks and sweeps until a later deletion slice with
   drain-empty/export proof. Pass: within two cron periods, the
   scheduled handler is observed draining pre-existing rows only — no
   new cloud invoice is created in this step (timestamps in D1 /
   `wrangler tail` logs, no secrets in logs). Also verify the failure
   path once: with the RPC secret temporarily wrong in a preview/local
   run, the watcher logs the failure and a pre-existing pending invoice
   stays unconfirmed rather than falsely confirmed.
9. **Drain sweep + relayer.** The five merchant write paths stay 410
   tombstones: `POST /calldata/sweep` is a 410 Gone tombstone, never a
   live calldata flow. New sweep calldata and relayer sweep proof
   belongs to the operator container, not cloud. The scheduled sweep
   phase drains pre-existing confirmed invoices only through
   `RELAYER_URL` with `RELAYER_AUTH_TOKEN` and an idempotency key. Pass:
   for pre-existing rows, a drained testnet sweep transaction succeeds
   and funds split exactly per the invoice fee terms;
   `GET /v1/sweeps` answers 410 Gone (tombstone; the operator container
   owns merchant reads) and the batch is completed (not `stuck`) in D1; a forced
   retry reuses the same idempotency key and returns the same tx hash;
   an ambiguous relayer outcome lands in `submission_unknown`, never
   double-submitted. Without the relayer configured, pre-existing
   confirmed invoices stay visible and unswept — never falsely marked
   swept.
10. **Rollback drill.** Record the previous version id
    (`wrangler deployments list`), deploy, then
    `wrangler rollback <previous-version-id>` and re-check `/health`
    plus `GET /v1/invoices` returning 410 Gone (tombstone; the operator
    container owns merchant reads, the scheduled handler still drains).
    D1: take a Time Travel restore point before
    migrations (`wrangler d1 time-travel info sweeproute-testnet`) and
    record the bookmark; migrations are forward-only, so schema rollback
    means Time Travel restore to that bookmark, tested on a throwaway
    D1 database first, never first on the real one. Secret rollback =
    rotate the value with `wrangler secret put` (old value stops working
    immediately); cron stop = remove the trigger and redeploy, or pause
    in the dashboard, and confirm no scheduled runs follow.
11. **Close-out evidence.** Cloud drain-slice evidence: workflow run
    URL, version ids before/after, migration list, rollback result, and
    drain observation of pre-existing D1 rows (no new cloud merchant
    work). New invoice id, payment tx hash, webhook delivery log and
    sweep tx hash proof belongs to the operator container, not cloud.
    The historical C6/C7 deployed proof recorded in CONTRACTS.md stays
    intact and unchanged; no new live/deploy proof is claimed here, and
    any `[OPEN]` marker removal stays a separate reviewed PR.

## 4. Exact inputs checklist for Sohail

Nothing below is asked for in chat or in a prompt. Each item says where
Sohail puts it himself.

- [ ] Cloudflare account ready for Workers + D1 (plan choice is his;
      free tier is enough to start the testnet proof).
- [ ] Create the scoped API token in the Cloudflare dashboard; paste it
      into GitHub → Settings → Environments → `cloudflare-testnet` →
      secret `CLOUDFLARE_API_TOKEN`.
- [ ] Paste the account id into the same environment as secret
      `CLOUDFLARE_ACCOUNT_ID`.
- [ ] Before the first dispatch, protect the existing
      `cloudflare-testnet` environment (verified 2026-12-26: it exists
      with no protection rules and no branch policy, and only the
      `CLOUDFLARE_ACCOUNT_ID` name present): required reviewer = Sohail,
      prevent-self-review off, deployment branches = selected branches
      with only `main`. The environment gate fails until then; there is
      no fallback approval and no deploy around it.
- [ ] Verify that the configured `DB` binding points to the intended D1
      database (`sweeproute-testnet`). If a different resource is needed,
      update the database name and `database_id` together in a reviewed
      `wrangler.toml` PR.
- [ ] Provide the deployed Base Sepolia `SweepFactory` address (and BSC
      testnet factory + `BSC_TESTNET_USDT` only if that chain is in
      scope). Note: testnet factory deployment itself is faucet-blocked
      under node #16 — that unblock is separate from Cloudflare.
- [ ] Decide the RPC provider for Base Sepolia (and BSC testnet if used):
      public keyless URL → plain var by PR; key-bearing URL → Sohail sets
      it with `wrangler secret put BASE_SEPOLIA_RPC_URL` (value never
      shared).
- [ ] Provide the relayer HTTPS endpoint (`RELAYER_URL`, plain) and set
      its bearer token with `wrangler secret put RELAYER_AUTH_TOKEN`.
- [ ] Generate a strong `API_AUTH_TOKEN` and set it with
      `wrangler secret put API_AUTH_TOKEN`; keep the value in his own
      password manager for the step-7 test client. It must differ from
- [ ] Decide `ALLOWED_ORIGIN` (exact origins or stay empty).
- [ ] Approve, in order: this PR merge, then the migration dry-run
      dispatch and the apply/deploy dispatch, each with environment
      approval. No merge and no deploy happens without that approval.
- [ ] For Antigravity runs: authorise dispatching this workflow / using
      the vault-injected token in its run environment. Values are never
      pasted into its prompts; if it ever prints one, rotate it.

## 5. What is still unproven

Everything in section 3 steps 3–10 needs the inputs in section 4; until
then C7 stays `[OPEN]`, issue #5 stays open, and no claim of a working
Cloudflare deployment is made. The secret-scan gate is the C15 standard
already on `main` (pinned gitleaks in CI, identical `.gitleaks.toml`
allowlist of documented false positives only); a finding is fixed by
rotation/removal or a reviewed narrow allowlist entry — never by
disabling the gate.


## CI/CD automation (C19, 2026-12-26)

GitHub Actions is the only deployment path; manual dashboard or ad-hoc
wrangler deploys are forbidden. Every route runs the one shared
`scripts/deploy_pipeline.sh`, identical locally:

```bash
scripts/deploy_pipeline.sh check    # config + secret names only
scripts/deploy_pipeline.sh dry-run  # + D1 verify + pending migrations
scripts/deploy_pipeline.sh preview  # secret-free bundle build
scripts/deploy_pipeline.sh deploy   # D1 create/verify, migrations
                                    # list/apply/verify, deploy, health
                                    # smoke, automatic rollback on failure
```

- Pull request: secret-free preview build, no Cloudflare credentials to
  PR code, no traffic.
- Merge to `main`: deploy run starts automatically; Sohail approves the
  `cloudflare-testnet` environment gate, then migrations and deploy run
  with no further manual steps.
- Manual dispatch from `main`: `dry-run` or `deploy`, typed confirmation.
- There is no migrations skip mode. An empty D1 database gets its schema
  from the pipeline or the run fails before deploy.
- Missing D1 database: the pipeline creates it, then stops and names the
  created UUID; that UUID enters `wrangler.toml` by reviewed PR (the
  pipeline never edits `main`), and the merge deploy then runs fully
  automatically. An existing database is verified against the reviewed
  UUID on every run.
