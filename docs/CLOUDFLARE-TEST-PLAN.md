# Cloudflare test plan — SweepRoute cloud Worker

Status: **plan only. Nothing has been deployed.** Testnet only, no mainnet,
no live money. Issue #1 and the `[OPEN]` markers stay open until the proof
in section 4 exists. PR #59 (`fix/cloud-5-wrangler-config-probe`, refs
#5) merged to `main` on 2026-12-26 (`294528c`): the RPC variables, the
`scripts/verify_wrangler_config.py` deploy-profile gate and
`scripts/deploy_worker.sh` are now on `main`. The gate still rejects the
committed placeholder config, so no deploy can pass until section 4 is
done. Note: `main` CI was already red at `ci_verify_contract_clauses`
before this plan (run 51910157535 on `8261f5b`); that is pre-existing and
separate from this plan.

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
Verified 2026-12-26: this repo currently has no GitHub secrets, no
variables and no environments, so all of these are still to create.

| Name | Kind | Where | Who enters | Notes |
|---|---|---|---|---|
| `CLOUDFLARE_API_TOKEN` | **Secret** | GitHub environment secret | Sohail, GitHub UI | Scoped Cloudflare API token created by Sohail in the Cloudflare dashboard. Least privilege for this job: Workers Scripts edit, D1 edit, account read; add Workers Routes edit only if a custom domain is attached. Never the Global API Key. |
| `CLOUDFLARE_ACCOUNT_ID` | Identifier, stored as secret | GitHub environment secret | Sohail, GitHub UI | Not a credential by itself, but stored as a secret so it is masked in logs and matches wrangler's convention. Could later move to an environment variable (`vars.`) with a workflow change. |

`GITHUB_TOKEN` is provided automatically by GitHub Actions; no personal
access token is created for this workflow. `GITLEAKS_LICENSE` is **not**
needed while the repo is on a personal account; it becomes a required
GitHub secret name only if the repo moves to an organisation.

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

- `ADMIN_API_TOKEN` — read only by the portable server adapter
  (`adapters/server`), not by the Worker. PR #59's description lists it,
  but no Worker code reads it; setting it on the Worker would be a spare
  credential with no purpose. It must still differ from `API_AUTH_TOKEN`
  wherever the server adapter runs.
- `DATABASE_URL`, `POLICY_SIGNER_BACKEND`, `PORT` — server adapter only.
  The Worker uses the D1 binding `DB`; there is no database password.
- Webhook secrets — per-invoice values stored in D1 (`webhook_secret`
  column), generated per merchant/invoice, never an environment variable.
- Private keys — none, ever. The Worker holds zero signing keys
  (CONTRACTS.md C1); the relayer is gas-only and external.

### 1c. Plain variables — committed in `wrangler.toml` `[vars]` (not secret)

These are public identifiers/addresses. A builder may commit them by PR;
Sohail supplies the values because only he can create the resources.

| Name | Current committed value | Needed value |
|---|---|---|
| `ALLOWED_ORIGIN` | `""` (no cross-origin) | Exact comma-separated HTTPS origins, or stay empty. Never `*`. |
| `BASE_SEPOLIA_FACTORY` | zero address (disabled) | Deployed testnet `SweepFactory` address. At least one factory must be non-zero or the #59 gate rejects deploy. |
| `BSC_TESTNET_FACTORY` | zero address (disabled) | Only if BSC testnet is in scope; then `BSC_TESTNET_USDT` must also be set. |
| `BASE_FACTORY`, `BSC_FACTORY` | zero address (disabled) | Stay zero for the whole testnet phase. |
| `BSC_TESTNET_USDT` | `""` | Pinned testnet USDT token address, only with the BSC testnet factory. |
| `RELAYER_URL` | `""` | Public HTTPS relayer endpoint (no credentials in the URL). Empty = sweep phase skipped and deploy gate fails. |
| `BASE_RPC_URL`, `BASE_SEPOLIA_RPC_URL`, `BSC_RPC_URL`, `BSC_TESTNET_RPC_URL` | Declared empty in `[vars]` (since #59) | Public keyless HTTPS URL here, **or** leave empty and set the same name as a Worker secret (section 1b). Never a key-bearing URL here. |
| D1 `database_id` (binding `DB`, name `sweeproute-cloud`) | `00000000-0000-0000-0000-000000000000` placeholder | Real UUID from `wrangler d1 create sweeproute-cloud`. An identifier, not a secret; committed. |
| Cron trigger | `*/5 * * * *` | Already set; the scheduled watcher/sweep handler. |
| `INIT_CODE_HASH` | Absent on purpose | Never add it: single-sourced from shared `sweeproute-core` (C12.R1); the #59 gate rejects a mirrored literal. |

## 2. GitHub Actions workflow (`.github/workflows/cloudflare-deploy.yml`)

- **Secret scan job** runs on every pull request and before any deploy:
  `gitleaks/gitleaks-action` pinned by full commit SHA (v3.0.0), scanner
  version pinned (`GITLEAKS_VERSION: 8.30.1`), full-history checkout.
  Any finding fails the job; there is no `continue-on-error`.
- **Deploy job** runs only on manual `workflow_dispatch` from `main`,
  only when the operator types `deploy-testnet`, and only after the scan
  job passes. It is bound to the GitHub Environment
  `cloudflare-testnet`. Its first step queries the GitHub API and fails
  unless the environment has at least one required reviewer and a custom
  deployment branch policy whose only entry is the `main` branch. This is necessary because referencing a
  nonexistent environment auto-creates it without protection; the name
  alone is not an approval gate. Create and protect the environment
  before the first dispatch, with Sohail as required reviewer and `main`
  as the only deployment branch, or the preflight fails.
- The job references `secrets.CLOUDFLARE_API_TOKEN` and
  `secrets.CLOUDFLARE_ACCOUNT_ID` only. No step echoes a secret; the
  preflight prints missing **names** only. The environment check's
  `GH_TOKEN` is the job's `github.token`, with job permissions limited to
  `contents: read` and `actions: read`. `persist-credentials: false` on
  checkout. Do not require prevent-self-review: the sole operator
  dispatches and approves, so that setting would block the intended flow.
- All workflow actions are pinned by full commit SHA, including the Rust
  toolchain action; its `targets` input remains `wasm32-unknown-unknown`.
- Order inside the job: environment-protection API preflight → checkout →
  secret-name preflight → #59 gate files must exist (fail closed until
  #59 merges) → Rust/Node/wrangler pinned installs →
  `verify_wrangler_config.py --deploy-profile` with secret names attested
  from `wrangler secret list` → migrations mode: `none` skips migrations,
  `dry-run` lists remote pending migrations and stops before deploy, and
  `apply` lists then applies remote migrations → `scripts/deploy_worker.sh`
  (which re-runs the gate and refuses `--env`/`--var`/`--config`/`--name`
  overrides) → `GET /health` smoke check. The smoke check accepts only an
  HTTPS origin (no userinfo, path, query, fragment, or trailing slash),
  disallows redirects, validates `status == "ok"` and
  `signingKeysHeld == 0`, and never logs the response body or URL.
- Known limit, by design of #59: `[env.*]` overrides and `--name` are
  refused, so there is no separate "preview environment" of this Worker.
  Preview means a `wrangler versions upload` preview URL or the local
  `wrangler dev` run in section 3 — not a second deployed config.

Environment protection Sohail must configure before the first dispatch
in the GitHub UI (the workflow file cannot set these): create environment
`cloudflare-testnet`, required reviewer = Sohail, deployment branches =
`main` only, and the two environment secrets from section 1a. The API
preflight fails if the environment is missing a reviewer or custom
branch policy, and that the only deployment branch policy is exactly
`main`.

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
   (`wrangler d1 migrations apply sweeproute-cloud --local`; files
   `0001`–`0005` in `adapters/cloudflare-worker/migrations/`).
   Pass: `GET /health` returns `status: ok`, `signingKeysHeld: 0`;
   an unauthenticated `GET /v1/invoices` returns 401; with the local
   bearer token it returns an empty list. Evidence: terminal transcript
   with tokens redacted (names only).
2. **Negative config tests.** Point the deploy-profile gate at the
   committed placeholder template. Pass: it fails naming the placeholder
   D1 id, all-zero factories, empty `RELAYER_URL` and unattested secret
   names — missing config fails visibly, never silently (issue #5).
3. **Provision testnet resources (Sohail).** `wrangler d1 create
   sweeproute-cloud`; commit the real `database_id`, the testnet factory
   address(es), `RELAYER_URL` and any public RPC URLs by PR (plain values
   only, section 1c). Set Worker secrets by `wrangler secret put` for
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
   environment. Pass: scan, environment preflight and deploy-profile
   gate are green; remote migration list is recorded; workflow explicitly
   stops before deploy and smoke check.
6. **Apply and deploy.** Dispatch again with migrations mode `apply`;
   approve the environment. Pass: remote migration list runs first,
   migrations apply, deployment succeeds, and `/health` passes without
   logging its response body. Evidence: workflow run URL + deployed
   version id from the log. A separate
   `wrangler d1 migrations list sweeproute-cloud --remote` shows
   `0001`–`0005` applied; a read-only `wrangler d1 execute` count query
   on `invoices` succeeds. Record the output; re-running migrations is a
   no-op.
7. **Invoice → testnet payment → webhook.** With the API bearer token
   (supplied to the test client by Sohail, never committed): create an
   invoice on Base Sepolia (84532) via `POST /v1/invoices` with an
   idempotency key and a test webhook receiver; pay the exact amount to
   the returned CREATE2 deposit address from a testnet wallet; wait for
   confirmations. Pass: invoice moves to confirmed in
   `GET /v1/invoices`; the receiver gets one HMAC-signed webhook whose
   signature verifies against the per-invoice secret; a duplicate
   invoice POST with the same idempotency key returns the same invoice.
8. **Cron watcher.** The `*/5 * * * *` trigger drives the scheduled
   handler. Pass: within two cron periods after payment, the watcher —
   not a manual call — is what confirms the invoice (timestamps in D1 /
   `wrangler tail` logs, no secrets in logs). Also verify the failure
   path once: with the RPC secret temporarily wrong in a preview/local
   run, the watcher logs the failure and the invoice stays unconfirmed
   rather than falsely confirmed.
9. **Sweep calldata + relayer.** `POST /calldata/sweep` for the confirmed
   invoice returns calldata matching the shared-core golden vectors for
   the same terms; the cron sweep phase submits through `RELAYER_URL`
   with `RELAYER_AUTH_TOKEN` and an idempotency key. Pass: testnet sweep
   transaction succeeds, funds split exactly per the invoice fee terms,
   `GET /v1/sweeps` shows the batch completed (not `stuck`); a forced
   retry reuses the same idempotency key and returns the same tx hash;
   an ambiguous relayer outcome lands in `submission_unknown`, never
   double-submitted. Without the relayer configured, confirmed invoices
   stay visible and unswept — never falsely marked swept.
10. **Rollback drill.** Record the previous version id
    (`wrangler deployments list`), deploy, then
    `wrangler rollback <previous-version-id>` and re-check `/health`
    and `GET /v1/invoices`. D1: take a Time Travel restore point before
    migrations (`wrangler d1 time-travel info sweeproute-cloud`) and
    record the bookmark; migrations are forward-only, so schema rollback
    means Time Travel restore to that bookmark, tested on a throwaway
    D1 database first, never first on the real one. Secret rollback =
    rotate the value with `wrangler secret put` (old value stops working
    immediately); cron stop = remove the trigger and redeploy, or pause
    in the dashboard, and confirm no scheduled runs follow.
11. **Close-out evidence.** Workflow run URL, version ids before/after,
    migration list, invoice id, payment tx hash, webhook delivery log,
    sweep tx hash, rollback result. Only with all of these may C7/`[OPEN]`
    markers be proposed for removal, in a separate reviewed PR.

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
- [ ] Before the first dispatch, create `cloudflare-testnet` with
      required reviewer = Sohail and deployment branch = `main` only.
      The workflow preflight fails if the environment is missing its
      reviewer or custom branch policy; a nonexistent named environment
      would otherwise be auto-created without protection. Do not enable
      prevent-self-review: the sole operator must dispatch and approve.
- [ ] Run `wrangler d1 create sweeproute-cloud`; give the builder the
      resulting `database_id` (plain identifier, safe to share) for the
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
      any `ADMIN_API_TOKEN` used by the server adapter.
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
Cloudflare deployment is made. The gitleaks job in this PR is the first
real run of the scanner against this repo's history; if it flags a
historical false positive, the fix is a reviewed `.gitleaks.toml`
allowlist entry naming the fingerprint — never disabling the gate.
