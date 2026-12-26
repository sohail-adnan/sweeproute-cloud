# sweeproute-cloud (Public / Proprietary)

Cloudflare Worker + D1 non-custodial payment control plane for **SweepRoute**. The duplicate Axum/PostgreSQL server adapter (`crates/api-http`, `crates/db-postgres`, `adapters/server`, `adapters/aws-lambda`, root `migrations/`, `Dockerfile`, `.env.example`) was removed under owner decision C23; the Axum-only admin surfaces (`/admin/operators`, `/admin/audit-log`, `/admin/deployments`, and the static `/admin` UI) are dropped.

## Architecture (Zero Private Keys)
- **No signing keys:** Zero private-key dependencies and zero dynamic policy-signing endpoints. Fee terms are committed immutably inside the `CREATE2` salt enforced by `SweepFactory.sol`.
- **v1 Token Scope:** Base Mainnet (`8453`) / Base Sepolia (`84532`) USDC (`6` dec), BSC Mainnet (`56`) Binance-Peg USDT (`18` dec), BSC Testnet (`97`) env-pinned USDT.
- **One Fee-Terms Source:** predict, fee-preview, invoice creation and sweep calldata resolve fee terms once from the stored D1 `fee_policies` row for `(chainId, operatorCollector, recipient)`, or the launch default (`$1.00` flat + `1.00%` platform + `0%` operator, epoch `0`) when no policy is stored. Caller-supplied fee fields are ignored. Invoice creation persists the resolved terms and policy epoch; calldata by `invoiceId` rebuilds from that snapshot, so a later policy change never alters an existing invoice.
- **Dust & Cap Enforcement:** Hard caps `$1.00` flat + `1.00%` platform + `15.00%` operator; `calldata/sweep` and `calldata/sweep-many` reject dust (`sweepable == false`), `minGrossAmount == 0`, and `minNetAmount == 0`; `MAX_BATCH_SIZE = 50`.
- **Auth Separation & Rate Limiting:** The Worker requires `API_AUTH_TOKEN` on payment routes and a distinct `ADMIN_AUTH_TOKEN` secret on `/admin/*` routes (unset or equal to the API token fails closed `503`); all routes require a token except `GET /` and `GET /health`, which are public. The Worker uses shared-core per-token and global best-effort per-isolate limits (`RateLimiter`). Limited requests return `429`.

## Crates & Adapters
- `crates/core` — Domain types, pinned v1 registry, non-seizing split math, and portable `payment_plane` (`PaymentLedger`, `RateLimiter`, `sign_webhook_hmac`, `validate_calldata_guard`, `resolve_api_token`, monotonic epoch & append-only audit guards).
- Shared `sweeproute-core` (aliased `sweeproute-shared-core`, exact rev pin) — SSRF policy, byte-for-byte `CREATE2`/`DepositTerms` salt/EIP-55/`sweep`+`sweepMany` ABI encoders, fee math, caps and chain registry, consumed through the `crates/core` facade (CONTRACTS.md C12). Local `crates/evm` is deleted.
- `crates/fee-terms` — Shared one-fee-terms-source builder used by the Worker: stored-policy/default resolution, predict/invoice/calldata responses, persisted invoice snapshots and policy-change isolation.
- `crates/sweep` — Exactly-once sweep engine (P0-2): atomic claim of confirmed invoices, one batch idempotency key, relayer submission, receipt verification. Ambiguous relayer outcomes go to `submission_unknown` (retry reuses the same key, never requeued); reverted sweeps release invoices for re-claim.
- `adapters/cloudflare-worker` — `worker = "0.10"` adapter with active D1 binding (`DB`) and `[triggers] crons = ["*/5 * * * *"]` scheduled watcher + exactly-once sweep handler. Sweep needs `RELAYER_URL` (var) + `RELAYER_AUTH_TOKEN` (secret) pointing at an external gas-only relayer that dedupes on `Idempotency-Key` and returns the same `txHash` on retry; without it the sweep phase is skipped and confirmed invoices stay visible unswept.
- `CONTRACTS.md` & `scripts/verify_contracts.py` — Rattle contract specification and strict verifier.

## HTTP Routes
- **Cloudflare Worker:** public `GET /` and `GET /health`; API-token `GET /chains`, `POST /predict`, `POST /fee-preview`, `POST /calldata/sweep`, `POST /calldata/sweep-many`, `GET /v1/sweeps`, `GET /v1/invoices`, `POST /v1/invoices` (optional `webhookUrl` + `webhookSecret` together, validated and persisted for HMAC delivery, secret never returned); admin-token `GET /admin/policies`, `PUT /admin/policies`. The gas-only testnet relayer service lives in `relayer/relayer.py`.
- **Dropped by C23 (Axum-only, never on Worker):** `/admin/operators`, `/admin/audit-log`, `/admin/deployments`, static `/admin` UI.

## Verify Locally
```bash
cargo test -p sweeproute-cloud-core -p sweeproute-fee-terms -p sweeproute-sweep
cargo check --target wasm32-unknown-unknown -p sweeproute-cf-worker
cargo check --target wasm32-unknown-unknown -p sweeproute-cloud-core
cargo deny check licenses
python3 scripts/test_cloud_only_worker.py
python3 scripts/verify_contracts.py
```
