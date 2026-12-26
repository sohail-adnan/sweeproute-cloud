# SweepRoute cloud standard record (CONTRACTS.md C13)

Cross-repo standard text: `docs/STANDARD.md` (verbatim, STD-1..STD-10).
This file is the cloud-only record: pinned rev, clause alignment,
vocabulary mapping, native-library waivers, duplication gate.

Owner standard (2026-12-26, core clause CORE-10, canonical wording there): money/security logic exists exactly once in
`sweeproute-core`, consumed by node and cloud at the same pinned
revision, golden-vector tests in both CIs, duplication gate fails any
reimplementation outside core. Platform adapters may differ; adapters
never contain money rules. One vocabulary, native-library matrix
matched or WASM-waived, standardized across all SweepRoute repos
including contracts constants/vectors. A new duplicate is a red build,
same as clause weakening.

## Pinned revision (C13.R1)

- Shared core pin: `cc2d87caf95ee239d817da146a20d73dc539a291`
  (`sweeproute-shared-core` alias in workspace `Cargo.toml`, exact rev).
- Node must pin the identical revision. Core `main` moving ahead does
  not move the pin: bumps happen in one coordinated node+cloud train
  after core review passes, with golden vectors green in both CIs.
- Contracts constants/vectors are the source core pins from
  (init-code hash, caps, golden salt/calldata/deposit).

## Clause alignment (C12 ↔ core CORE-*)

| Cloud | Core | Subject |
|---|---|---|
| C12.E4 | CORE-1 | fee quote, ceiling rounding, zero-fee unsweepable |
| C12.E2/E3 | CORE-2 | salt/CREATE2/EIP-55/ABI, strict checksum |
| C12.E1 | CORE-3 | SSRF blocked-IP/host policy |
| C12.E5 | CORE-4 | webhook HMAC sign/verify |
| C9/C6 state names | CORE-5 | invoice/batch/sweep-item state vocabulary |
| facade `CoreError` map | CORE-6 | one error vocabulary |
| C12.E2/E4 | CORE-7 | single hash pin, caps, chain/token registry |
| C12.E5 | CORE-8 | rate-limit policy math |
| C13.E4 | CORE-9 | pure/WASM-safe, aligned quality gates |
| C13 (all) | CORE-10 | shared-core standard: same-rev, vocabulary, ratchet-zero gate, matrix/waivers, aligned gates |
| C12.F1 | — (gap) | fee-terms resolution + volume tiers: no core API yet |

## One vocabulary (C13.E3)

- **merchant** — receives net. Cloud wire/storage name: `recipient`
  (unchanged on the wire; new prose and core-facing code say merchant).
- **invoice** — one payment obligation / deposit address. Never
  tenant/project/payment as the entity name in new code or docs.
- **operator** — optional fee collector (`operatorCollector` on wire).
- Stored wire strings, DB columns and JSON fields do not change for
  vocabulary alone.

## Native-library matrix (C13.E2)

Shared core (both sides, via the pin): `thiserror`, `subtle`,
`sha2`/`hmac`, `tiny-keccak`, `hex`, `serde` (optional), `url`
(`std` feature). Cloud facade additionally: `serde`/`serde_json`,
`thiserror` — same families as core, no divergence.

| Library | Node | Cloud | Status |
|---|---|---|---|
| alloy | EVM types/RPC | none | **WASM waiver:** cloud EVM primitives come from core (`tiny-keccak` + hand-packed ABI, golden-vector proven); alloy is not pulled into the Worker WASM bundle. Parity is by golden vectors, not library identity. |
| tokio | async runtime | Axum server only | **Platform waiver:** Worker uses the Workers runtime; no tokio in WASM. Server adapter only, no money rules. |
| sqlx (PostgreSQL) | — | Axum server only | **Platform waiver:** Worker persistence is D1 (`worker` crate); sqlx never enters WASM. Same fee-terms builder above both stores. |
| tower-governor / tower-http | — | Axum server only | **Platform waiver:** tower middleware cannot run on Worker; Axum uses `tower-governor`, while the Worker consumes shared core's `RateLimiter` as a best-effort per-isolate limit (isolates do not share buckets). The adapters' enforcement mechanisms differ; deployed auth/rate-limit proof remains open under C8. |
| axum | — | server adapter | Platform adapter; handlers contain no money rules (fee-terms crate + core decide). |
| worker (workers-rs) | — | Worker adapter | Platform adapter; D1/cron/fetch only, no money rules. |
| tracing | — | server only | Platform waiver: Worker uses platform logging. |

Any new native dependency that diverges from node needs a row here
with parity or an explicit waiver in the same PR, or it is a defect.

## Duplication gate (C13.E1)

`scripts/check_core_duplication.py` runs in CI
(`ci_shared_core_consumption_probe`) and is ratchet-zero: there is no
baseline file to raise. It fails on core-symbol definitions outside
the facade re-export files (`crates/core/src/{lib,evm,webhook_url}.rs`),
stale/intermediate hash literals, re-declared cap/hash constants, fee
arithmetic outside the facade, a missing/mismatched rev pin between
`Cargo.toml`, this file and `CONTRACTS.md`, and missing waiver rows.
HMAC, `ct_eq`, and the Worker rate limiter are consumed from shared core;
Axum uses its `tower-governor` middleware adapter. The gate forbids local
copies of shared-core primitives and records the remaining platform
difference here rather than describing a pending migration.

## Quality gates (C13.E4)

Aligned with the other repos: rustfmt check, clippy pedantic with
warnings denied, cargo-deny (licences/advisories/bans/sources),
cargo-audit, contract verifier, quality ratchet, duplication gate,
native tests, server build, and `wasm32-unknown-unknown` checks for
both the Worker and the cloud facade crate.

## OPEN clauses vs shared-core evidence (re-audit, no removal without proof)

Shared core helps close OPEN clauses only where its golden vectors
actually prove the clause. Re-audited 2026-12-26 after the deployed
testnet proof (deploy run 51976327383 at head fbc107a: cron confirmed
a paid invoice, exact merchant/operator/platform sweep split, signed
webhook exactly once, no duplicate on an extra cron run):

| Clause | Evidence now | State |
|---|---|---|
| C6 payment control plane | named tests green in CI at the exact head plus the deployed proof above: watcher confirmation, relayer sweep with exact split, exactly-once webhook, no duplicate on extra cron | closed 2026-12-26 |
| C7 Cloudflare persistence | real D1 `DB` binding and five-minute cron in `wrangler.toml`, deploy run 51976327383 success, deployed Worker cron read/wrote D1 through the paid-invoice-to-sweep-to-webhook path above | closed 2026-12-26 |
| C8 auth + rate limiting | Axum `tower-governor` 429 isolation proven in-process; Worker consumes core's `RateLimiter` with per-isolate buckets | stays `[OPEN]`: missing deployed Worker proof that an API token is refused on admin routes and that a burst past the limit returns `429` on the deployed Worker; Worker limits are not a global quota |
| C9 dust/epoch/policy honesty | dust/zero-fee refusal (CORE-1), SSRF set (CORE-3), D1 epoch/audit triggers proven against real SQLite in CI, byte-identical builder inputs in CI | stays `[OPEN]`: missing real-PostgreSQL execution of the epoch/audit triggers (today string-checked only) and both-adapter byte identity proven from the deployed Worker, not CI alone |

Closing C8 or C9 needs that named deployed/test proof at the exact
head, not core vectors or in-process tests alone.
