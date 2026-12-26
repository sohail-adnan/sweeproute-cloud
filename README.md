# sweeproute-cloud (Public / Proprietary)

Multi-cloud non-custodial payment control plane for **SweepRoute** (Cloudflare Workers -> portable `axum` server for AWS/Azure/Docker).

## Architecture (Zero Private Keys)
- **No signing keys:** Zero private-key dependencies and zero dynamic policy-signing endpoints. Fee terms are committed immutably inside the `CREATE2` salt enforced by `SweepFactory.sol`.
- **v1 Token Scope:** Base Mainnet (`8453`) / Base Sepolia (`84532`) USDC (`6` dec), BSC Mainnet (`56`) Binance-Peg USDT (`18` dec), BSC Testnet (`97`) env-pinned USDT.
- **One Fee-Terms Source:** predict, fee-preview, invoice creation and sweep calldata resolve fee terms once from the stored policy for `(chainId, operatorCollector, recipient)` (PostgreSQL on Axum, D1 on the Worker), or the launch default (`$1.00` flat + `1.00%` platform + `0%` operator, epoch `0`) when no policy is stored. Caller-supplied fee fields are ignored. Invoice creation persists the resolved terms and policy epoch; calldata by `invoiceId` rebuilds from that snapshot, so a later policy change never alters an existing invoice. Both adapters share the `sweeproute-fee-terms` builder, so the same order and policy yield byte-for-byte identical salt, deposit address, invoice terms and calldata on either adapter.
- **Dust & Cap Enforcement:** Hard caps `$1.00` flat + `1.00%` platform + `15.00%` operator; `calldata/sweep` and `calldata/sweep-many` reject dust (`sweepable == false`), `minGrossAmount == 0`, and `minNetAmount == 0`; `MAX_BATCH_SIZE = 50`.
- **Auth Separation & Rate Limiting:** `API_AUTH_TOKEN` is required and must differ from `ADMIN_API_TOKEN` (fail-closed); bearer auth enforced on every route except `/health`; per-token fixed-window rate limiter returns `429`.

## Crates & Adapters
- `crates/core` — Domain types, pinned v1 registry, non-seizing split math, and portable `payment_plane` (`PaymentLedger`, `RateLimiter`, `sign_webhook_hmac`, `validate_calldata_guard`, `resolve_api_token`, monotonic epoch & append-only audit guards).
- Shared `sweeproute-core` (aliased `sweeproute-shared-core`, exact rev pin) — SSRF policy, byte-for-byte `CREATE2`/`DepositTerms` salt/EIP-55/`sweep`+`sweepMany` ABI encoders, fee math, caps and chain registry, consumed through the `crates/core` facade (CONTRACTS.md C12). Local `crates/evm` is deleted.
- `crates/fee-terms` — Shared one-fee-terms-source builder used by both adapters: stored-policy/default resolution, predict/invoice/calldata responses, persisted invoice snapshots and policy-change isolation.
- `crates/db-postgres` & `migrations/` — PostgreSQL store with payment-plane tables (`invoices`, `deposit_events`, `sweep_batches`), append-only audit triggers, and monotonic epoch triggers.
- `crates/api-http` & `adapters/server` — Portable `axum` server adapter exposing `/health`, `/chains`, `/predict`, `/fee-preview`, `/calldata/sweep`, `/calldata/sweep-many`, `/v1/invoices`, and `/admin/*`.
- `crates/sweep` — Exactly-once sweep engine (P0-2): atomic claim of confirmed invoices, one batch idempotency key, relayer submission, receipt verification. Ambiguous relayer outcomes go to `submission_unknown` (retry reuses the same key, never requeued); reverted sweeps release invoices for re-claim.
- `crates/db-postgres` & `migrations/` — PostgreSQL store with payment-plane tables (`invoices`, `deposit_events`, `sweep_batches`), append-only audit triggers, and monotonic epoch triggers.
- `adapters/cloudflare-worker` — `worker = "0.10"` adapter with active D1 binding (`DB`) and `[triggers] crons = ["*/5 * * * *"]` scheduled watcher + exactly-once sweep handler. Sweep needs `RELAYER_URL` (var) + `RELAYER_AUTH_TOKEN` (secret) pointing at an external gas-only relayer that dedupes on `Idempotency-Key` and returns the same `txHash` on retry; without it the sweep phase is skipped and confirmed invoices stay visible unswept. `GET /v1/sweeps` lists batches with a `stuck` flag.
- `CONTRACTS.md` & `scripts/verify_contracts.py` — Rattle contract specification and strict verifier.

## Verify Locally
```bash
cargo test -p sweeproute-cloud-core -p sweeproute-fee-terms -p sweeproute-sweep -p sweeproute-api-http -p sweeproute-cloud-server
cargo check -p sweeproute-cloud-server
cargo check --target wasm32-unknown-unknown -p sweeproute-cf-worker
cargo deny check licenses
python3 scripts/verify_contracts.py
```
