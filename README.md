# sweeproute-cloud (Public / Proprietary)

Non-custodial **operator-control only** plane for **SweepRoute** on Cloudflare Workers. The cloud side is Worker-only (owner-approved Axum removal, 2026-12-26) and handles operator control only; merchants and downstream applications talk only to the self-hosted operator container with the Rust Axum gateway in `sweeproute-node`, which owns invoice creation, payment watching for new invoices, sweep calldata and webhooks. The testnet gateway endpoint is `https://sweeproute-testnet.blackbyte.net` (custom domain on the Worker, zone rate-limit flood guard), with the `workers.dev` URL kept as the deploy health-smoke target.

## Architecture (Zero Private Keys)
- **No signing keys:** Zero private-key dependencies and zero dynamic policy-signing endpoints. Fee terms are committed immutably inside the `CREATE2` salt enforced by `SweepFactory.sol`.
- **v1 Token Scope:** Base Mainnet (`8453`) / Base Sepolia (`84532`) USDC (`6` dec), BSC Mainnet (`56`) Binance-Peg USDT (`18` dec), BSC Testnet (`97`) env-pinned USDT.
- **Operator Fee Policy Only:** cloud stores only operator/admin fee policy: the stored policy for `(chainId, operatorCollector, recipient)` (D1 on the Worker) or the launch default (`$1.00` flat + `1.00%` platform + `0%` operator, epoch `0`) when no policy is stored, managed through the admin policy routes. New-invoice fee resolution, the `CREATE2` salt, deposit address, invoice terms, webhook dispatch and sweep calldata happen only in the self-hosted operator container, never in the Worker.
- **Dust & Cap Enforcement:** Hard caps `$1.00` flat + `1.00%` platform + `15.00%` operator are operator/admin fee-policy limits in cloud; dust rejection (`sweepable == false`), `minGrossAmount == 0`, `minNetAmount == 0` and `MAX_BATCH_SIZE = 50` are enforced by the operator container's sweep calldata builder, not by the Worker.
- **Auth Separation & Rate Limiting:** The Worker requires `API_AUTH_TOKEN` on non-admin authenticated routes such as `GET /chains` and a distinct `ADMIN_AUTH_TOKEN` secret on `/admin/*` routes (unset or equal to the API token fails closed `503`); all JSON routes require a token except `GET /` and `GET /health`, which are public, and the static admin UI assets (`GET /admin`, `/assets/*`) are public with zero token storage. The Worker uses shared-core per-token and global best-effort per-isolate limits, and the Cloudflare zone rate-limit rule on the gateway hostname adds a per-IP flood guard. Limited requests return `429`.

## Crates & Adapters
- `crates/core` — Domain types, pinned v1 registry, non-seizing split math, and portable `payment_plane` (`PaymentLedger`, `RateLimiter`, `sign_webhook_hmac`, `validate_calldata_guard`, `resolve_api_token`, monotonic epoch & append-only audit guards).
- Shared `sweeproute-core` (aliased `sweeproute-shared-core`, exact rev pin) — SSRF policy, byte-for-byte `CREATE2`/`DepositTerms` salt/EIP-55/`sweep`+`sweepMany` ABI encoders, fee math, caps and chain registry, consumed through the `crates/core` facade (CONTRACTS.md C12). Local `crates/evm` is deleted.
- `crates/fee-terms` — admin fee-policy support for the Worker: stored-policy/default resolution and volume-tier policy building for the admin policy routes; new-invoice fee resolution, `CREATE2` salt and calldata happen in the operator container.
- `crates/sweep` — drain-only engine kept only for the scheduled handler to drain pre-existing invoices/sweeps until a later deletion slice with drain-empty/export proof; no new merchant sweep flow uses it. Ambiguous relayer outcomes go to `submission_unknown` (retry reuses the same key, never requeued); reverted sweeps release invoices for re-claim.
- `adapters/cloudflare-worker` — `worker = "0.10"` adapter with active D1 binding (`DB`) and `[triggers] crons = ["*/5 * * * *"]`; the scheduled handler and cron trigger stay drain-only for pre-existing invoices, webhooks and sweeps until a later deletion slice with drain-empty/export proof. Drain sweep needs `RELAYER_URL` (var) + `RELAYER_AUTH_TOKEN` (secret) pointing at an external gas-only relayer that dedupes on `Idempotency-Key` and returns the same `txHash` on retry; without it the drain sweep phase is skipped.
- `CONTRACTS.md` & `scripts/verify_contracts.py` — Rattle contract specification and strict verifier.

## HTTP Routes
- **Cloudflare Worker:** public `GET /` and `GET /health`; static admin UI `GET /admin` (plus `/assets/*` and SPA deep-link fallback); API-token `GET /chains`; operator-key `GET /operator/config`, `POST /operator/credential-health`; admin-token `GET /admin/operators`, `POST /admin/operators`, `GET /admin/policies`, `PUT /admin/policies`, `GET /admin/audit-log`, `GET /admin/search`, `GET /admin/deployments`, `PUT /admin/deployments`, `GET /admin/credential-health` (C23 admin moved to Worker, MCP-C2 operator control ported, C6 credential-health ported, U3 search ported). The gas-only testnet relayer service lives in `relayer/relayer.py`.
- Merchant write handlers are deleted (C24.E7): `POST /predict`, `POST /fee-preview`, `POST /calldata/sweep`, `POST /calldata/sweep-many` and `POST /v1/invoices` remain only as `410 Gone` tombstones naming the self-hosted operator container as owner, never dispatch arms.
- Both drain reads are deleted (C24.E8, C24.E9): `GET /v1/sweeps` and `GET /v1/invoices` remain only as `410 Gone` tombstones naming the self-hosted operator container as owner, never dispatch arms.
- Cloud is operator-control only; only the scheduled handler and cron trigger remain, drain-only for pre-existing invoices, webhooks and sweeps until a later deletion slice with drain-empty/export proof. No handler, cron trigger, secret or D1 table is deleted by these slices.

## Verify Locally
```bash
cargo test -p sweeproute-cloud-core -p sweeproute-fee-terms -p sweeproute-sweep
cargo check --target wasm32-unknown-unknown -p sweeproute-cf-worker
cargo deny check licenses
python3 scripts/verify_contracts.py
```
