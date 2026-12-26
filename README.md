# sweeproute-cloud (Public / Proprietary)

Multi-cloud non-custodial payment control plane for **SweepRoute** (Cloudflare Workers and a portable `axum` server). A Dockerfile is provided for container hosting; provider-specific function and signing adapters are not included.

## Architecture (Zero Private Keys)
- **No signing keys:** Zero private-key dependencies and zero dynamic policy-signing endpoints. Fee terms are committed immutably inside the `CREATE2` salt enforced by `SweepFactory.sol`.
- **v1 Token Scope:** Base Mainnet (`8453`) / Base Sepolia (`84532`) USDC (`6` dec), BSC Mainnet (`56`) Binance-Peg USDT (`18` dec), BSC Testnet (`97`) env-pinned USDT.
- **One Fee-Terms Source:** predict, fee-preview, invoice creation and sweep calldata resolve fee terms once from the stored policy for `(chainId, operatorCollector, recipient)` (PostgreSQL on Axum, D1 on the Worker), or the launch default (`$1.00` flat + `1.00%` platform + `0%` operator, epoch `0`) when no policy is stored. Caller-supplied fee fields are ignored. Invoice creation persists the resolved terms and policy epoch; calldata by `invoiceId` rebuilds from that snapshot, so a later policy change never alters an existing invoice. Both adapters share the `sweeproute-fee-terms` builder, so the same order and policy yield byte-for-byte identical salt, deposit address, invoice terms and calldata on either adapter.
- **Dust & Cap Enforcement:** Hard caps `$1.00` flat + `1.00%` platform + `15.00%` operator; `calldata/sweep` and `calldata/sweep-many` reject dust (`sweepable == false`), `minGrossAmount == 0`, and `minNetAmount == 0`; `MAX_BATCH_SIZE = 50`.
- **Auth Separation & Rate Limiting:** The Axum server requires distinct `API_AUTH_TOKEN` and `ADMIN_API_TOKEN` values. Its payment API accepts either bearer token, while admin JSON routes require the admin token; `/health` and the static admin UI assets are public. The Worker requires `API_AUTH_TOKEN` on payment routes and a distinct `ADMIN_AUTH_TOKEN` secret on `/admin/*` routes (unset or equal to the API token fails closed `503`); all routes require a token except `GET /` and `GET /health`, which are public. Axum uses per-token and global `tower-governor` limits; the Worker uses shared-core per-token and global best-effort per-isolate limits. Limited requests return `429`.

## Crates & Adapters
- `crates/core` — Domain types, pinned v1 registry, non-seizing split math, and portable `payment_plane` (`PaymentLedger`, `RateLimiter`, `sign_webhook_hmac`, `validate_calldata_guard`, `resolve_api_token`, monotonic epoch & append-only audit guards).
- Shared `sweeproute-core` (aliased `sweeproute-shared-core`, exact rev pin) — SSRF policy, byte-for-byte `CREATE2`/`DepositTerms` salt/EIP-55/`sweep`+`sweepMany` ABI encoders, fee math, caps and chain registry, consumed through the `crates/core` facade (CONTRACTS.md C12). Local `crates/evm` is deleted.
- `crates/fee-terms` — Shared one-fee-terms-source builder used by both adapters: stored-policy/default resolution, predict/invoice/calldata responses, persisted invoice snapshots and policy-change isolation.
- `crates/db-postgres` & `migrations/` — PostgreSQL store with payment-plane tables (`invoices`, `deposit_events`, `sweep_batches`), append-only audit triggers, and monotonic epoch triggers.
- `crates/api-http` & `adapters/server` — Portable `axum` server with a PostgreSQL-backed API and admin UI.
- `crates/sweep` — Exactly-once sweep engine (P0-2): atomic claim of confirmed invoices, one batch idempotency key, relayer submission, receipt verification. Ambiguous relayer outcomes go to `submission_unknown` (retry reuses the same key, never requeued); reverted sweeps release invoices for re-claim.
- `adapters/cloudflare-worker` — `worker = "0.10"` adapter with active D1 binding (`DB`) and `[triggers] crons = ["*/5 * * * *"]` scheduled watcher + exactly-once sweep handler. Sweep needs `RELAYER_URL` (var) + `RELAYER_AUTH_TOKEN` (secret) pointing at an external gas-only relayer that dedupes on `Idempotency-Key` and returns the same `txHash` on retry; without it the sweep phase is skipped and confirmed invoices stay visible unswept.
- `CONTRACTS.md` & `scripts/verify_contracts.py` — Rattle contract specification and strict verifier.

## HTTP Routes
- **Axum server:** `GET /health`, `GET /chains`, `POST /predict`, `POST /fee-preview`, `POST /calldata/sweep`, `POST /calldata/sweep-many`, `GET /v1/invoices`, `POST /v1/invoices`, `GET /admin/operators`, `POST /admin/operators`, `GET /admin/policies`, `PUT /admin/policies`, `GET /admin/audit-log`, `GET /admin/deployments`, `PUT /admin/deployments`, `GET /admin`, `GET /admin.css`, `GET /admin.js`.
- **Cloudflare Worker:** public `GET /` and `GET /health`; API-token `GET /chains`, `POST /predict`, `POST /fee-preview`, `POST /calldata/sweep`, `POST /calldata/sweep-many`, `GET /v1/sweeps`, `GET /v1/invoices`, `POST /v1/invoices` (optional `webhookUrl` + `webhookSecret` together, validated and persisted for HMAC delivery, secret never returned); admin-token `GET /admin/policies`, `PUT /admin/policies`. The gas-only testnet relayer service lives in `relayer/relayer.py`.

## Verify Locally
```bash
cargo test -p sweeproute-cloud-core -p sweeproute-fee-terms -p sweeproute-sweep -p sweeproute-api-http -p sweeproute-cloud-server
cargo check -p sweeproute-cloud-server
cargo check --target wasm32-unknown-unknown -p sweeproute-cf-worker
cargo deny check licenses
python3 scripts/verify_contracts.py
```
