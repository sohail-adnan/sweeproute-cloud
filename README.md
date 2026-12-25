# sweeproute-cloud (Public / Proprietary)

Multi-cloud non-custodial payment control plane for **SweepRoute** (Cloudflare Workers -> portable `axum` server for AWS/Azure/Docker).

## Architecture (Zero Private Keys)
- **No signing keys:** Zero private-key dependencies and zero dynamic policy-signing endpoints. Fee terms are committed immutably inside the `CREATE2` salt enforced by `SweepFactory.sol`.
- **v1 Token Scope:** Base Mainnet (`8453`) / Base Sepolia (`84532`) USDC (`6` dec), BSC Mainnet (`56`) Binance-Peg USDT (`18` dec), BSC Testnet (`97`) env-pinned USDT.
- **Dust & Cap Enforcement:** Hard caps `$1.00` flat + `1.00%` platform + `15.00%` operator; `calldata/sweep` and `calldata/sweep-many` reject dust (`sweepable == false`), `minGrossAmount == 0`, and `minNetAmount == 0`; `MAX_BATCH_SIZE = 50`.
- **Auth Separation & Rate Limiting:** `API_AUTH_TOKEN` is required and must differ from `ADMIN_API_TOKEN` (fail-closed); bearer auth enforced on every route except `/health`; per-token fixed-window rate limiter returns `429`.

## Crates & Adapters
- `crates/core` — Domain types, pinned v1 registry, non-seizing split math, and portable `payment_plane` (`PaymentLedger`, `RateLimiter`, `sign_webhook_hmac`, `validate_calldata_guard`, `resolve_api_token`, monotonic epoch & append-only audit guards).
- `crates/evm` — Byte-for-byte `CREATE2`, `DepositTerms` salt, EIP-55, and `sweep` / `sweepMany` ABI encoders matching `SweepFactory.sol`.
- `crates/db-postgres` & `migrations/` — PostgreSQL store with payment-plane tables (`invoices`, `deposit_events`, `sweep_batches`), append-only audit triggers, and monotonic epoch triggers.
- `crates/api-http` & `adapters/server` — Portable `axum` server adapter exposing `/health`, `/chains`, `/predict`, `/fee-preview`, `/calldata/sweep`, `/calldata/sweep-many`, `/v1/invoices`, `/v1/sweeps`, and `/admin/*`.
- `adapters/cloudflare-worker` — `worker = "0.10"` adapter with active D1 binding (`DB`) and `[triggers] crons = ["*/5 * * * *"]` scheduled watcher handler.
- `CONTRACTS.md` & `scripts/verify_contracts.py` — Rattle contract specification and strict verifier.

## Verify Locally
```bash
cargo test -p sweeproute-core -p sweeproute-evm -p sweeproute-api-http
cargo check -p sweeproute-cloud-server
cargo check --target wasm32-unknown-unknown -p sweeproute-cf-worker
cargo deny check licenses
python3 scripts/verify_contracts.py
```
