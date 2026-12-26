# SweepRoute Secrets Standard (STD secrets, Sohail 2026-12-26)

Binding on all four public repositories: `sweeproute-contracts`,
`sweeproute-core`, `sweeproute-node`, `sweeproute-cloud`. This file is
adopted verbatim in every repo. A repo without it, or without the
identical secret-scan gate below, is non-conforming and says so plainly.

## Vault only, never in the repo

- Every SweepRoute repository is public. A secret value must never appear
  in code, config, docs, tests, fixtures, commit messages, pull-request
  or issue text, agent prompts, CI logs, or application logs.
- The only homes for a secret value are the platform vaults:
  GitHub Actions secrets and GitHub Environments (deploy jobs use an
  environment, with its protection rules, never a plain repository
  secret for a production deploy), and Cloudflare secrets
  (`wrangler secret put`) for the cloud Worker. A self-hosted node
  operator keeps values in their own secret manager / owner-only files
  outside the repo; the database stores references and fingerprints
  only, never values.
- `.env.example` and `wrangler.toml` carry names and placeholders only
  (`<set-in-vault>`), never a real or realistic-looking value. A real
  `.env` is git-ignored and never committed, force-added, or pasted
  into a prompt or log.
- Code reads secrets from the environment/vault at runtime, fails
  closed when one is missing or empty, and never logs, echoes, or
  returns a secret value; errors name the variable/reference only.
  Debug/`Display` output for secret types is redacted.

## Scan gate (identical in every repo)

- GitHub secret scanning and push protection are enabled on every
  repo; disabling either is a clause change needing owner approval.
- CI step `ci_secret_scan_gitleaks` runs pinned gitleaks v8.30.1
  (release tarball verified against its published SHA-256) over the
  full git history (`gitleaks git --log-opts="--all"`) and the
  working tree (`gitleaks dir`), always with `--redact=100` so a
  finding never prints the value into a log. Any finding fails CI.
- `.gitleaks.toml` is identical in every repo. Its allowlist contains
  only documented false positives, each with a written reason:
  public EVM token contract addresses (40 hex chars, not keys)
  assigned to `token_address`/`tokenAddress`/`token`; the public
  Anvil default dev-account key in the local relayer end-to-end test
  (never real funds); and one prose comment about blocking userinfo
  credentials in webhook URLs. Allowlist entries match a narrow line
  shape, never a whole path, so another secret in the same file still
  fails. Adding an allowlist entry needs the same review as a clause
  change and a reason recorded here.
- The scan is a net, not proof of absence: a novel secret shape can
  evade it, so review still rejects any credential-looking value.

## If a secret ever touches the repo or a log

- Treat it as compromised the moment it appears, even briefly, even
  in a private prompt or log: rotate/revoke it first, then remove it.
  Deleting the commit or line is not a fix and never substitutes for
  rotation.
- Report only the location, type, and rotation status, redacted;
  never repeat the value in the report, issue, or chat.
- History rewriting, if needed at all, is an owner-approved operation
  after rotation, never a silent force-push.
