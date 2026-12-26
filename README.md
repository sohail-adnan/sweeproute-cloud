# sweeproute-cloud (Public / Proprietary)

Non-custodial payment control plane for **SweepRoute** on Cloudflare Workers. The cloud side is Worker-only (owner-approved Axum removal, 2026-12-26); the operator container with the Rust Axum gateway lives in `sweeproute-node`. The testnet gateway endpoint is `https://sweeproute-testnet.blackbyte.net` (custom domain on the Worker, zone rate-limit flood guard), with the `workers.dev` URL kept as the deploy health-smoke target.

## Architecture (Zero Private Keys)
- **No signing keys:** Zero private-key dependencies and zero dynamic policy-signing endpoints. Fee terms are committed immutably inside the `CREATE2` salt enforced by `SweepFactory.sol`.
- **v1 Token Scope:** Base Mainnet (`8453`) / Base Sepolia (`84532`) USDC (`6` dec), BSC Mainnet (`56`) Binance-Peg USDT (`18` dec), BSC Testnet (`97`) env-pinned USDT.
- **One Fee-Terms Source:** predict, fee-preview, invoice creation and sweep calldata resolve fee terms once from the stored policy for `(chainId, operatorCollector, recipient)` (D1 on the Worker), or the launch default (`$1.00` flat + `1.00%` platform + `0%` operator, epoch `0`) when no policy is stored. Caller-supplied fee fields are ignored. Invoice creation persists the resolved terms and policy epoch; calldata by `invoiceId` rebuilds from that snapshot, so a later policy change never alters an existing invoice. The Worker resolves through the `sweeproute-fee-terms` builder, so predict, invoice creation and calldata yield byte-for-byte identical salt, deposit address, invoice terms and calldata for the same order and policy.
- **Dust & Cap Enforcement:** Hard caps `$1.00` flat + `1.00%` platform + `15.00%` operator; `calldata/sweep` and `calldata/sweep-many` reject dust (`sweepable == false`), `minGrossAmount == 0`, and `minNetAmount == 0`; `MAX_BATCH_SIZE = 50`.
- **Auth Separation & Rate Limiting:** The Worker requires `API_AUTH_TOKEN` on payment routes and a distinct `ADMIN_AUTH_TOKEN` secret on `/admin/*` routes (unset or equal to the API token fails closed `503`); all JSON routes require a token except `GET /` and `GET /health`, which are public, and the static admin UI assets (`GET /admin`, `/admin.css`, `/admin.js`) are public with zero token storage. The Worker uses shared-core per-token and global best-effort per-isolate limits, and the Cloudflare zone rate-limit rule on the gateway hostname adds a per-IP flood guard. Limited requests return `429`.

## Crates & Adapters
- `crates/core` — Domain types, pinned v1 registry, non-seizing split math, and portable `payment_plane` (`PaymentLedger`, `RateLimiter`, `sign_webhook_hmac`, `validate_calldata_guard`, `resolve_api_token`, monotonic epoch & append-only audit guards).
- Shared `sweeproute-core` (aliased `sweeproute-shared-core`, exact rev pin) — SSRF policy, byte-for-byte `CREATE2`/`DepositTerms` salt/EIP-55/`sweep`+`sweepMany` ABI encoders, fee math, caps and chain registry, consumed through the `crates/core` facade (CONTRACTS.md C12). Local `crates/evm` is deleted.
- `crates/fee-terms` — One-fee-terms-source builder for the Worker: stored-policy/default resolution, predict/invoice/calldata responses, persisted invoice snapshots and policy-change isolation.
- `crates/sweep` — Exactly-once sweep engine (P0-2): atomic claim of confirmed invoices, one batch idempotency key, relayer submission, receipt verification. Ambiguous relayer outcomes go to `submission_unknown` (retry reuses the same key, never requeued); reverted sweeps release invoices for re-claim.
- `adapters/cloudflare-worker` — `worker = "0.10"` adapter with active D1 binding (`DB`) and `[triggers] crons = ["*/5 * * * *"]` scheduled watcher + exactly-once sweep handler. Sweep needs `RELAYER_URL` (var) + `RELAYER_AUTH_TOKEN` (secret) pointing at an external gas-only relayer that dedupes on `Idempotency-Key` and returns the same `txHash` on retry; without it the sweep phase is skipped and confirmed invoices stay visible unswept.
- `CONTRACTS.md` & `scripts/verify_contracts.py` — Rattle contract specification and strict verifier.

## HTTP Routes
- **Cloudflare Worker:** public `GET /` and `GET /health`; static admin UI `GET /admin`, `GET /admin.css`, `GET /admin.js`; API-token `GET /chains`; merchant writes frozen `410 Gone` (C24.E6, owner is the self-hosted operator container) `POST /predict`, `POST /fee-preview`, `POST /calldata/sweep`, `POST /calldata/sweep-many`, `POST /v1/invoices`; drain-only merchant reads `GET /v1/sweeps`, `GET /v1/invoices`; admin-token `GET /admin/operators`, `POST /admin/operators`, `GET /admin/policies`, `PUT /admin/policies`, `GET /admin/audit-log`, `GET /admin/deployments`, `PUT /admin/deployments` (C23 admin moved to Worker). The gas-only testnet relayer service lives in `relayer/relayer.py`. Merchant reads and the scheduled handler remain only to drain existing work until their deletion slices; no secret or table is deleted by the freeze slice.

## Verify Locally
```bash
cargo test -p sweeproute-cloud-core -p sweeproute-fee-terms -p sweeproute-sweep
cargo check --target wasm32-unknown-unknown -p sweeproute-cf-worker
cargo deny check licenses
python3 scripts/verify_contracts.py
```
