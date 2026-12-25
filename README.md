# sweeproute-cloud (Private / Proprietary)

Multi-cloud non-custodial control plane for **SweepRoute** (Cloudflare Workers -> AWS Lambda -> Azure Functions).

- `crates/core` — Platform-agnostic domain types, bounded `$0–$1 USDT/USDC + 0%–1.0% + 0%–15% Operator` fee math, and `PolicyStore` / `PolicySigner` ports.
- `crates/evm` — Byte-for-byte `CREATE2`, EIP-55, EIP-712 `FeePolicy` digest, and ABI encoders for `SweepFactory.sol`.
- `adapters/cloudflare-worker` — Thin `worker = "0.10"` adapter (`GET /health`, `GET /chains`, `POST /predict`, `POST /fee-preview`, `POST /admin/policies/digest`, `POST /calldata/sweep`, `POST /calldata/sweep-many`).
- `migrations/0001_init.sql` — PostgreSQL schema with CHECK constraints mirroring on-chain caps.
- `deny.toml` — Enforces permissive-only dependencies (`cargo deny check licenses`).

## Verify Locally
```bash
cargo test -p sweeproute-core -p sweeproute-evm
cargo check --target wasm32-unknown-unknown -p sweeproute-cf-worker
cargo deny check licenses
```
