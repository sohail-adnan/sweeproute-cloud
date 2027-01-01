# SweepRoute Cloud — Rattle Contract Specification

> **Governance rule:** Builders may **not** weaken or delete any clause below to make tests pass. Changes require explicit owner/architect approval and must be called out in the PR/commit message. Every clause maps 1:1 to a machine-checkable test or CI probe verified by `scripts/verify_contracts.py` on every push.

> **Owner amendment 2026-12-26 (Sohail): cloud is Worker-only.** The
> extra cloud Axum gateway (`crates/api-http`, `adapters/server`,
> `crates/db-postgres`, PostgreSQL migrations, Dockerfile) is deleted;
> the Rust Axum gateway lives only in the `sweeproute-node` operator
> container. Clause text below that named both adapters now names the
> Cloudflare Worker only, Axum-only proof refs are dropped, and the
> surviving proofs were ported to Worker/core/fee-terms tests. No live
> Worker rule is weakened. The gateway endpoint
> `sweeproute-testnet.blackbyte.net` is a Worker custom domain behind a
> zone rate-limit flood guard; node `CLOUD_CONTROL_PLANE_URLS` points
> there and node connection is a `/health` probe only.
> <!-- owner-approved-removal: C4.E4, C6.E4, C6.I2, C8.E2, C9.E2, C22.E1 -->

---

## C1. Zero Custody / Zero Signing Keys
- **Path:** Workspace dependencies, `adapters/cloudflare-worker`, shared `sweeproute-core` (aliased, see C12)
- **Requires:**
  - `C1.R1`: Zero private signing key libraries (`k256`), key env vars (`POLICY_SIGNER_KEY`), or signing endpoints (`/admin/policies/sign`) exist anywhere in the workspace → `ci_static_zero_signing_keys`
- **Ensures:**
  - `C1.E1`: Cloud API reports `"custody": "none"` and `"signingKeysHeld": 0` on `/health` → `ci_static_zero_signing_keys`
- **Invariants:**
  - `C1.I1`: Fees are committed immutably inside the CREATE2 salt rather than signed dynamically by a hot key → `golden_vector_matches_solidity_byte_for_byte`, `salt_binds_chain_factory_recipient_operator_fee_and_min_gross`
- **Forbidden Outcomes:**
  - No Worker or server process can hold a raw ECDSA private key or sign arbitrary EIP-712 policies → `ci_static_zero_signing_keys`
- **Failure / Rollback:** the Worker fails closed (`503`) on a missing or empty `API_AUTH_TOKEN` / `ADMIN_AUTH_TOKEN` secret. → `bearer_auth_fails_closed_on_empty_or_wrong_token`, `test_admin_auth_separation_never_api_token`

---

## C2. Pinned v1 Token Scope, Fee Caps & Non-Seizing Split Math
- **Path:** `crates/core/src/lib.rs` (`quote_split`, `FeePolicyConfig::validate`, `SUPPORTED_CHAINS`)
- **Requires:**
  - `C2.R1`: Only v1 chains (`8453`, `84532`, `56`, `97`) with Base USDC (`6` dec) and BSC Binance-Peg USDT (`18` dec) are accepted → `pinned_v1_chains_only_base_and_bsc`
  - `C2.R2`: `flat_fee_usd_micros <= 1_000_000`, `platform_fee_bps <= 100`, `operator_fee_bps <= 1_500`, matching `SweepFactory.sol` → `fee_caps_reject_excess_flat_platform_and_operator_fees`, `batch_size_cap_and_fee_caps_match_solidity`
  - `C2.R3`: `operator_fee_bps > 0` without a non-zero operator collector is rejected → `rejects_operator_bps_without_operator`, `policy_validate_rejects_zero_operator_with_bps_and_caps`
- **Ensures:**
  - `C2.E1`: Base `$50` USDC and BSC `$100` USDT splits match `SweepFactory.sol` integer arithmetic exactly → `base_usdc_50_dollars_and_bsc_usdt_100_dollars`
  - `C2.E2`: When `total_fees >= amount`, `sweepable == false` and `net_amount == "0"` → `small_deposit_is_marked_unsweepable_never_seized`
- **Forbidden Outcomes:**
  - Small deposits (`$0.50`) are never marked sweepable with merchant net seized → `small_deposit_is_marked_unsweepable_never_seized`
  - Caller-supplied `price_usd` overrides do not exist → `ci_static_zero_price_override`
- **Failure / Rollback:** Invalid chain, cap breach, or missing operator collector returns `Err(CoreError::...)` (`400 Bad Request`). → `test_c2_invalid_inputs_return_core_error`

---

## C3. Byte-for-Byte CREATE2 Salt & ABI Parity
- **Path:** shared `sweeproute-core` `evm` module via the `crates/core` facade (`derive_salt`, `compute_create2_address`, `encode_sweep_many_calldata`); local `crates/evm` is deleted (C12)
- **Requires:**
  - `C3.R1`: Addresses (40 hex), bytes32 (64 hex), and non-empty `orderId` are validated strictly → `rejects_invalid_addresses_and_bytes32`
- **Ensures:**
  - `C3.E1`: `salt`, `depositAddress`, and `sweepMany()` calldata match `sweeproute-contracts` golden vector byte-for-byte (the init-code hash is the final contracts pin carried only by shared core, single source per C12.R1/E2, superseding every earlier cloud pin including cloud PR #60's intermediate value; no hash literal appears in cloud code, config, CI or docs except the one golden assertion in `crates/core/src/evm.rs` tests; salt and calldata bytes are unchanged, the golden deposit address moves with the pin) → `golden_vector_matches_solidity_byte_for_byte`
  - `C3.E2`: Changing `chain_id`, `recipient`, `operator_fee_bps`, or `min_gross_amount` changes the derived salt → `salt_binds_chain_factory_recipient_operator_fee_and_min_gross`
- **Failure / Rollback:** Malformed hex or empty `orderId` returns `Err(String)`. → `test_c3_malformed_hex_and_empty_order_id_err`

---

## C4. Authentication, Pinned Factory, Batch Cap & Strict CORS
- **Path:** `adapters/cloudflare-worker/src/lib.rs`, `adapters/cloudflare-worker/src/auth.rs`
- **Requires:**
  - `C4.R1`: All routes except `/health` require constant-time verified bearer auth; empty configured secrets fail closed → `bearer_auth_fails_closed_on_empty_or_wrong_token`, `ci_static_no_wildcard_cors`
  - `C4.R2`: Caller `factory`/`initCodeHash` overrides are absent from request structs and never trusted → `request_structs_reject_caller_factory_or_hash_fields_gracefully`
  - `C4.R3`: Batch size is capped at `MAX_BATCH_SIZE = 50` → `batch_size_cap_and_fee_caps_match_solidity`
  - `C4.R4`: CORS origins come only from the exact comma-separated allowlist in `ALLOWED_ORIGIN` (enforced by the Worker); wildcard, `null`, non-http(s), or otherwise invalid entries are dropped and never match, and an empty allowlist allows no cross-origin access → `test_cors_allowlist_never_wildcard_or_invalid`
- **Ensures:**
  - `C4.E1`: No wildcard CORS (`allow_origin(Any)` / `"*"`) exists in the Worker → `ci_static_no_wildcard_cors`
  - `C4.E3`: A CORS preflight from an unlisted origin (or for an unlisted method/header) is refused with `403` and no `Access-Control-Allow-Origin`; a preflight from a listed origin returns that exact origin with only `GET, POST, PUT, OPTIONS` methods and `Authorization, Content-Type, Idempotency-Key` headers; actual responses carry the exact listed origin or none; every CORS response carries `Vary: Origin`, and `Access-Control-Allow-Credentials` and a wildcard origin are never emitted → `test_cors_preflight_unlisted_refused_listed_exact_with_vary`
  - `C4.E4`: Authenticated API responses (both success and error, including `401` auth failures) in the Worker carry `Cache-Control: no-store`; public `/health` and Worker `/` are not forced `no-store` → `test_authenticated_responses_send_cache_control_no_store`, `test_worker_cache_control_policy_for_auth_and_public_routes`
  - `C4.E2`: Worker target compiles cleanly to `wasm32-unknown-unknown` and all Rust crates pass permissive license gate → `ci_wasm_and_server_build`, `ci_cargo_deny_licenses`

---

## C5. Reproducible Build & Traceability
- **Ensures:**
  - `C5.E1`: Fresh-clone `cargo test` passes across core, fee-terms, and sweep, and the Worker checks for `wasm32-unknown-unknown` → `ci_cargo_test`
  - `C5.E2`: Every clause in `CONTRACTS.md` maps 1:1 to a real test or CI probe → `ci_verify_contract_clauses`

---

## External / Out-of-Scope Pre-Production Gates (Not Claimed Done)
- Cloudflare D1/Cron live provisioning & full invoice/watcher control-plane deployment (awaiting `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID`).
- Rate limiting and live testnet E2E verification.


---

## Owner Amendment 2026-12-25 (Sohail, via Muse re-audit) — binding

This amendment is owner-approved contract text. It supersedes any earlier clause or
"External Gate" that conflicts with it. Rules:

1. **No weakening by omission.** A known blocker without a clause is a contract
   defect. Every blocker below is now a clause. Moving a clause to External
   Gates, deleting it, or rewording it to match current defective behaviour
   requires explicit owner approval in the commit message.
2. **OPEN clauses block Done.** Each clause below is marked `[OPEN]` until its
   named test/probe exists, asserts the clause (not merely exists by name),
   and passes in CI at the exact commit. Issue #1 cannot close while any
   `[OPEN]` clause remains in this file.
3. **Verifier honesty.** `scripts/verify_contracts.py` must count only real
   tests (`#[test]` in Rust, `function test` in Solidity, named CI steps that
   execute a probe), must fail on an `[OPEN]` clause whose test is missing,
   and must number/map Failure/Rollback lines like every other clause.
   Name-existence alone is not proof.
4. **Contract before code.** For each clause: write/keep the clause first,
   then the failing test, then the fix. Do not edit the clause to fit the fix.

### C6. Payment control plane exists
- **Ensures:** `C6.E1`: invoice creation, chain watcher (`eth_getLogs`),
  block confirmations, HMAC webhook and unsigned `sweepMany` builder exist
  end-to-end; invoice creation resolves the fee terms exactly once from the
  stored policy (or the launch default when no policy is stored), persists
  those terms and the policy epoch on the invoice row, and predict, invoice
  creation and sweep calldata for the same order all commit to that one
  resolved fee-terms source in the CREATE2 salt and the ABI calldata
  → `test_invoice_watcher_webhook_end_to_end`,
  `test_predict_invoice_calldata_use_stored_policy_not_caller_fees`,
  `test_no_policy_default_predict_invoice_calldata_identical`
- **Ensures:** `C6.E3`: caller-supplied fee fields (`flatFeeUsdMicros`,
  `platformFeeBps`, `operatorFeeBps`) never influence predict, fee-preview,
  invoice or calldata output; the resolved terms and
  policy epoch are returned in every such response so the caller can verify
  the one source that was used
  → `test_predict_invoice_calldata_use_stored_policy_not_caller_fees`,
  `test_fee_preview_uses_stored_policy_not_caller_fees`
- **Invariants:** `C6.I2`: a later policy change never alters an existing
  invoice: re-creating the same `(chainId, orderId)` returns the persisted
  snapshot unchanged, calldata built by `invoiceId` uses the persisted
  terms (not the current policy), and only a new order resolves the new
  policy → `test_policy_change_never_alters_existing_invoice_terms`
- **Failure/Rollback:** `C6.F2`: a stored policy that does not match the
  requested chain/operator/recipient, or a persisted invoice snapshot whose
  recomputed salt/deposit address does not match the stored salt/deposit
  address, fails closed with an error instead of silently substituting
  other fee terms → `test_mismatched_stored_policy_fails_closed`,
  `test_snapshot_salt_mismatch_fails_closed`
- **Ensures:** `C6.E4`: automatic volume pricing is part of the same
  fee-terms source: the platform flat fee is fixed at
  `flatFeeUsdMicros = 1_000_000` ($1.00) at every tier and only the
  platform percentage falls, by previous-UTC-day settled volume, across
  T0-T9 (`100, 90, 80, 70, 60, 50, 40, 30, 20, 10` bps at daily settled
  volume floors `$0, $10k, $50k, $100k, $250k, $500k, $1M, $5M, $10M,
  $50M`); a volume-derived policy written through the admin policy route
  ignores caller-supplied flat/platform fees, preserves the operator
  percentage unchanged, and predict/invoice/calldata then commit to those
  tier terms. Ledger measurement of settled volume, seven-day downgrade
  hysteresis and signed epoch policies are not claimed by this clause
  → `test_volume_tier_policy_fixed_flat_falling_bps_predict_invoice_calldata`
- **Invariants:** `C6.I1`: payment recording is idempotent on
  `(chain_id, tx_hash, log_index)`; replay never double-counts
  → `test_payment_replay_is_idempotent`
- **Ensures:** `C6.E2`: a confirmed payment is swept exactly once and the
  sweep reaches the chain (submitted + receipt-verified by the submitting
  component); the production scheduled path (not only an in-memory ledger)
  claims confirmed invoices, submits `sweepMany` calldata to the configured
  relayer, polls the receipt, and only then marks invoices `swept`
  → `test_confirmed_payment_swept_exactly_once`, `test_cloud_confirmed_payment_swept_exactly_once_production_cycle`
- **Ensures:** `C6.E5`: exactly-once claim and submission — concurrent
  scheduled runs claim a confirmed invoice for at most one batch (one atomic
  claim wins), a batch is submitted under one stable idempotency key with
  relayer bearer auth, a retry of the same batch returns the same tx hash,
  and a restart after confirmation (or after claim) still sweeps once and
  never creates a second batch for the same invoice
  → `test_concurrent_sweep_claim_one_winner`, `test_sweep_retry_same_idempotency_key_returns_same_tx`, `test_restart_after_confirmation_still_sweeps_once`
- **Invariants:** `C6.I3`: batch idempotency key and tx hash are unique in
  persistence; an invoice already claimed by an open batch is never
  re-claimed, and a known tx hash is never resubmitted (receipt polling only)
  → `test_sweep_retry_same_idempotency_key_returns_same_tx`, `ci_d1_migration_integrity_probe`
- **Failure/Rollback:** `C6.F3`: an ambiguous relayer outcome (timeout,
  network error, 5xx, malformed success) moves the batch to
  `submission_unknown`, never back to the payable/confirmed queue, and any
  retry reuses the same idempotency key and calldata; a reverted receipt
  releases the invoices to `confirmed` so they are re-claimable in a new
  batch; a receipt for a different `to`/factory never confirms a batch;
  stuck open batches are visible with status, attempts and last error
  → `test_ambiguous_relayer_timeout_goes_submission_unknown_never_requeued`, `test_reverted_sweep_is_reclaimable`, `test_receipt_for_wrong_factory_never_confirms`, `test_stuck_sweep_batch_is_visible`
- **Forbidden:** "control plane" claimed while routes are only
  health/predict/fee/calldata → `test_invoice_watcher_webhook_end_to_end`
- **Failure/Rollback:** `C6.F1`: watcher/RPC failure leaves invoices pending,
  never falsely paid → `test_watcher_failure_never_marks_paid`
- **Deployed proof (2026-12-26):** the production scheduled path above
  ran on the deployed testnet Worker at head fbc107a (deploy run
  51976327383, success): cron confirmed a paid invoice, the sweep split
  merchant/operator/platform exactly, the HMAC webhook arrived exactly
  once with a valid signature, and an extra cron run produced no
  duplicate; C6 is closed on that deployed evidence plus the named
  tests passing in CI at the exact head, and C8/C9 below stay open
  until their own deployed proof exists
  → `test_invoice_watcher_webhook_end_to_end`,
  `test_cloud_confirmed_payment_swept_exactly_once_production_cycle`

### C7. Cloudflare persistence is real
- **Ensures:** `C7.E1`: D1 (or Hyperdrive) binding is active in
  `wrangler.toml` (not commented), Worker code reads/writes it, cron trigger
  runs the watcher → `ci_wrangler_binding_probe`
- **Forbidden:** commented template presented as persistence
  → `ci_wrangler_binding_probe`
- **Ensures:** `C7.E2`: `wrangler.toml` is validated section-aware
  (`tomllib`, never substring grep): required name/main/compatibility_date/
  build command, exactly one active D1 `DB` binding with a UUID
  `database_id`, non-empty syntactically valid cron triggers, no
  `INIT_CODE_HASH` var (pin single-sourced from shared core, C12.R1),
  and every factory
  either explicitly disabled (zero address) or a valid non-zero address
  with a valid HTTPS RPC URL; `scripts/deploy_worker.sh` runs the
  `--deploy-profile` gate before `wrangler deploy` and refuses
  `--env`/`--var`/`--config` overrides that would bypass it, and the gate
  rejects placeholder D1 ids, all-zero factories, empty or
  obfuscated/internal-host RPC and `RELAYER_URL` endpoints, and secrets
  committed in `[vars]`; deploy also requires secret attestation (names
  only, via `wrangler secret list`): `API_AUTH_TOKEN` and
  `RELAYER_AUTH_TOKEN` present as Worker secrets, and each active
  factory's RPC either a public HTTPS `[vars]` URL or an attested secret
  of the same name (read secret-first at runtime). Live deploy proof
  still needs Sohail's Cloudflare credentials, real D1 id and deployed
  testnet factories, so C7 stays open was the earlier state; that proof
  now exists and is recorded here so the clause is closed on evidence,
  not on hope: Cloudflare deploy run 51976327383 succeeded at head
  fbc107a on 2026-12-26 with the real D1 binding and five-minute cron
  active, the deployed Worker cron confirmed a paid testnet invoice,
  swept the exact merchant/operator/platform split, delivered the
  signed webhook exactly once with a valid signature, and an extra
  cron run created no duplicate sweep or webhook
  → `ci_wrangler_binding_probe`

### C8. Auth separation and rate limiting
- **Requires:** `C8.R1`: `API_AUTH_TOKEN` never defaults to the admin token;
  unset means fail-closed → `test_api_token_never_defaults_to_admin`
- **Ensures:** `C8.E1`: rate limiting on auth and calldata routes
  → `test_rate_limit_enforced`
- **Ensures:** `C8.E2`: the Cloudflare Worker enforces shared core's
  `ratelimit::RateLimiter` (CORE-8, re-exported through `payment_plane`)
  in `check_auth`/`check_admin_auth` as per-presented-token and global
  best-effort per-isolate limits (one key exhausting its burst gets `429`
  without affecting another key; unauthenticated requests share one
  bucket; the global limiter bounds rotating-fake-token floods;
  documented residual: isolates do not share buckets, so the Worker
  limit is not a global quota), strict CORS stays outermost so
  preflights are not rate-limited, and the Cloudflare zone rate-limit
  rule on the gateway hostname adds a per-IP flood guard in front of
  the Worker → `test_rate_limit_enforced`
- **Forbidden:** API-token holder silently holding admin
  → `test_api_token_never_defaults_to_admin`
- **Ensures:** `C8.E3`: deployed separation is proven, not only unit
  tested: an environment-gated (`cloudflare-testnet`, Sohail approval),
  main-only, manually dispatched job uses the vault `API_AUTH_TOKEN`
  against the deployed testnet Worker and asserts status codes only
  (API token on `/admin/policies` is `401`, API token on `/chains` is
  `200`, admin token on `/chains` is `401`, no token is `401`, the two
  vault tokens differ); token values are masked and never printed, and
  the job never runs on pull requests → `ci_c8c9_proof_probe`
- **Deployed proof (2026-12-26):** gated deploy run 52011195032
  succeeded at main e08e14128c406811892d8c76ebc0c8d2510da027, and
  environment-gated proof run 52011658815 then succeeded at the same
  main commit with all seven status cases exact (health 200, no-token
  admin and chains 401 and 401, API token admin 401 and chains 200,
  admin token chains 401 and admin 200, vault tokens present and
  distinct, status codes only, no secret values shown), so C8 is
  closed on that deployed evidence plus the named tests
  → `ci_c8c9_proof_probe`

### C9. Dust, epoch, policy honesty
- **Forbidden:** `C9.E1`: calldata builders refuse dust / `minNetAmount = 0`
  sweeps the quote marks unsweepable → `test_calldata_refuses_dust`
- **Invariants:** `C9.I1`: policy epoch is monotonic; audit log is
  append-only in fact, not only in a doc comment
  → `test_epoch_monotonic_and_audit_append_only`
- **Ensures:** `C9.E2`: stored policies are actually consumed by
  predict/fee-preview/invoice/calldata on the Cloudflare Worker
  (D1 `fee_policies`), or the policy store is removed; the Worker
  resolves terms through the shared builder so the same order, factory
  and stored policy yield byte-for-byte identical salt, deposit
  address, invoice terms and sweep calldata, and with no stored policy
  it falls back to the launch default (`flatFeeUsdMicros = 1_000_000`,
  `platformFeeBps = 100`, `operatorFeeBps = 0`, `policyEpoch = 0`)
  → `test_stored_policy_is_consumed`,
  `test_no_policy_default_predict_invoice_calldata_identical`,
  `test_fee_preview_uses_stored_policy_not_caller_fees`
- **Invariants:** `C9.I2`: D1 migration versions are unique (no
  duplicate numeric prefix such as two `0006` files, the defect class
  removed with the PostgreSQL path), every migration applies in order
  to a fresh SQLite/D1 database, and the epoch-monotonic,
  epoch-nonnegative and audit append-only triggers reject violations
  at runtime → `ci_c8c9_proof_probe`
- **Ensures:** `C9.E3`: docs/config describe only what exists (no deleted
  signer/EIP-712 surface advertised) → `ci_docs_match_code_probe`
- **Forbidden:** `C9.E4`: outbound webhook senders reject non-HTTPS URLs,
  userinfo credentials, trailing-dot internal hosts (including trailing-dot
  IPv4 quads), single-label and reserved-TLD internal names,
  shorthand/hex/octal IPv4 obfuscations, and
  private/loopback/link-local/CGNAT/NAT64/6to4/Teredo/IETF-special
  (2001::/23) addresses, with IPv4-mapped/IPv4-compatible embedding forms
  rejected outright even for a public embedded IPv4, using the `url` crate
  with manual redirect handling. Residual:
  Cloudflare Workers' managed `Fetch` controls DNS resolution and does not
  expose socket-level IP pinning (DNS-rebinding IP pin enforced in
  `sweeproute-node` PR #119) → `test_cloud_webhook_ssrf_blocks_special_ranges_and_http`
- **Deployed proof (2026-12-26):** the same environment-gated proof
  run 52011658815 at main e08e14128c406811892d8c76ebc0c8d2510da027
  passed its migration uniqueness and trigger proof step, after gated
  deploy run 52011195032 succeeded at that main commit, so C9 is
  closed on that deployed evidence plus the named tests, with no
  clause text weakened or removed → `ci_c8c9_proof_probe`

## Factory Amendment 2026-12-25 (Sohail) — binding on Muse and Antigravity

- This file and every user story in this repository are contractually
  binding on both builders, Muse and Antigravity. Neither may weaken a
  clause, a checker, or a gate to make work pass, including by omission.
- Factory lanes: synchronous line (`lane:sync`) carries ready work in merge
  order; asynchronous line (`lane:async`) carries blockers and never stops
  the synchronous line; a synchronous blocker that cannot be fixed moves to
  dead letter (`lane:dead-letter`); a remediation agent
  (`lane:remediation`, including Antigravity via
  `antigravity-remediation`) repairs it; if remediation cannot fix it, the
  code is discarded, feedback is recorded on the issue, and the user story
  is rebuilt fresh.
- Every story: contract clause first, failing production-path test second,
  fix third, one pull request per issue, independent re-audit before merge,
  testnet only, no open-marker removal without proof at the exact head.
- Gates are machine-enforced in CI (formatting, Clippy, cargo deny/audit,
  quality ratchet, contract checker). A red gate blocks Done; claimed fixed
  is not fixed.

### C10. Invoice creation is idempotent by merchant key
- **Path:** `crates/core/src/invoice_idempotency.rs`, Worker `POST /v1/invoices`, D1 invoice migration `0004`
- **Requires:** `C10.R1`: a merchant may send an `Idempotency-Key` header
  (1-128 printable ASCII characters, no whitespace) on invoice creation; the
  key is scoped to the authenticated merchant credential (the current
  single-token deployment therefore stores it under a global unique index),
  and an invalid key is rejected `400` before any invoice row is written
  → `test_invoice_idempotency_key_validation`
- **Ensures:** `C10.E1`: retrying invoice creation with the same key and the
  same payload returns the original invoice `id` and `depositAddress` and
  creates no second invoice row
  → `test_invoice_create_idempotent_by_merchant_key`
- **Ensures:** `C10.E2`: reusing the same key with a different payload
  (chain, order, recipient, operator, token or amount) conflicts
  with `409` and leaves the original invoice unchanged; server-resolved
  fee terms are not part of the fingerprint, so an identical merchant
  retry after a policy change replays the original snapshot
  → `test_invoice_create_same_key_different_payload_conflicts_409`
- **Failure/Rollback:** `C10.F1`: a concurrent duplicate that loses the
  unique-index race resolves through the same replay/conflict decision
  instead of a `500` or a second row; requests without a key keep the
  previous behaviour
  → `test_invoice_create_race_resolves_to_replay_or_conflict`

### C11. Rust baseline is machine-enforced, not advisory
- **Ensures:** `C11.E1`: rustfmt, clippy pedantic-selected with warnings denied, cargo-deny (licences/advisories/bans/sources), cargo-audit, locked dependencies and pinned toolchain/MSRV run in CI on every PR → `ci_rust_quality_gate`
- **Forbidden:** `C11.E2`: new production `unsafe`, `unwrap`, `expect`, `panic!`, `todo!`, oversized modules or duplicated blocks beyond the frozen ratchet baseline → `ci_rust_quality_gate`
- **Invariants:** `C11.I1`: quality baseline counts and file-line caps only ratchet down; raising them requires explicit owner approval in the commit message → `ci_rust_quality_gate`
- **Failure/Rollback:** `C11.F1`: a quality-gate failure blocks merge; fix code or split modules, never weaken the gate to fit the change → `ci_rust_quality_gate`

### C12. Shared pure core is consumed, not duplicated
- **Path:** `crates/core` facade over the aliased shared-core dependency;
  `crates/fee-terms` (cloud-only remainder, C12.F1)
- **Requires:** `C12.R1`: the name collision is resolved both ways, each
  where it bites: cloud's internal package is renamed
  `sweeproute-core` → `sweeproute-cloud-core` (an alias alone leaves
  `cargo -p sweeproute-core` ambiguous between the two packages), while
  its library name stays `sweeproute_core` and downstream crates alias
  the renamed package back to `sweeproute-core` to preserve downstream
  imports; the shared crate is
  depended on only through the alias `sweeproute-shared-core`
  (`package = "sweeproute-core"`, git, exact `rev` pin, never a floating
  branch) because the facade's own library name would otherwise shadow
  it. The facade re-exports shared constants/types so downstream
  crates keep one import path, and no cloud source re-declares the
  init-code hash, fee caps, chain registry values, SSRF policy, EVM
  derivation/encoding, or fee-split arithmetic
  → `ci_shared_core_consumption_probe`, `test_shared_core_pin_is_the_only_hash_source`
- **Ensures:** `C12.E1`: webhook SSRF validation is the shared core
  validator (cloud's stricter set, adopted whole by core): the full
  blocked/allowed vector set, including mapped/compatible embedding
  forms wrapping a public IPv4, behaves byte-for-byte as before and the
  local `webhook_url.rs` implementation is deleted
  → `test_cloud_webhook_ssrf_blocks_special_ranges_and_http`
- **Ensures:** `C12.E2`: EVM primitives (address/bytes32 parsing, salt,
  CREATE2, EIP-55, sweep/sweepMany ABI encoding) come from shared core
  and local `crates/evm` is deleted; salt and calldata golden bytes are
  identical to before, while the deposit address follows the final
  contracts init-code hash pin from core (documented change:
  `0x886720A2…97AB` under the stale pin → `0xd236E1DC…909E` under the
  final pin; this supersedes cloud PR #60)
  → `golden_vector_matches_solidity_byte_for_byte`,
  `test_shared_core_pin_is_the_only_hash_source`
- **Ensures:** `C12.E3`: mixed-case addresses must carry a valid EIP-55
  checksum (documented tightening from core: cloud previously accepted
  any case); all-lower and all-upper forms remain accepted, and a bad
  mixed-case checksum is rejected before any salt/calldata is built
  → `test_eip55_mixed_case_checksum_enforced`
- **Ensures:** `C12.E4`: `quote_split`, chain registry and fee caps are
  shared core's; the cloud facade only adapts wire shapes (chain id,
  decimal-string amounts, serialisable chain view, `FeePolicyConfig`
  epoch/identity fields). Documented core fixes apply: bps and flat
  fees round up (Solidity ceiling, so a remainder quote is 1 unit per
  bps fee higher than the old floor quote) and zero-fee terms (flat 0
  and platform 0 bps, or an operator collector present with 0 operator
  bps) are unsweepable, never a successful zero-fee split; golden
  vectors that divide exactly are unchanged. At this pin core also
  computes the flat fee exactly up to 36 token decimals without
  intermediate overflow, saturates `ceil_bps_fee` instead of
  wrapping/panicking on adversarial bps, returns the zero quote for a
  zero-amount `customer_pays` request, and its `RateLimiter` refuses
  new keys fail-closed at 10,000 tracked keys (existing keys still
  count, stale eviction at most once per window) — core issue #2
  fixes. Consequence, claimed
  explicitly: the launch default (0 operator bps) no longer creates
  sweepable invoices naming an operator collector — those need a
  stored policy with operator bps above zero — and invoice creation
  checks sweepability before the identity-conflict decision, so a
  conflicting payload that is also unsweepable is refused `400`, not
  `409`
  → `test_core_fee_ceil_and_zero_fee_terms_unsweepable`,
  `base_usdc_50_dollars_and_bsc_usdt_100_dollars`,
  `pinned_v1_chains_only_base_and_bsc`
- **Failure/Rollback:** `C12.F1`: shared core at the pinned revision has
  no fee-terms resolution API (no `FeePolicyConfig`, stored-policy/default
  selection, persisted-snapshot rebuild, or volume-tier table), so
  `crates/fee-terms` and its volume tiers remain cloud-owned on top of
  the consumed primitives and are not duplicated into core from here;
  moving them needs a core API first, and until then this clause claims
  only that the tier table and resolution behaviour are unchanged
  → `test_volume_tier_policy_fixed_flat_falling_bps_predict_invoice_calldata`
- **Forbidden:** `C12.E5`: webhook HMAC signing and `ct_eq` are consumed
  from shared core through `secret_util` (C14: strict header parsing and
  `SecretString`/`Zeroizing` wrapping stay cloud-side, the
  HMAC/constant-time primitives do not); the Worker consumes shared
  core's rate limiter. No local copy of a shared-core primitive is introduced here
  → `ci_shared_core_consumption_probe`

### C13. SweepRoute standardization: one core, one vocabulary, zero duplication (core CORE-10)
- **Path:** `docs/STANDARD.md` (verbatim STD-1..STD-10),
  `docs/CLOUD-STANDARD-RECORD.md`, `scripts/check_core_duplication.py`,
  `.github/workflows/ci.yml`
- **Requires:** `C13.R1`: cloud consumes `sweeproute-core` at the same
  exact pinned revision as `sweeproute-node`
  (`1991dbf9eb48b1c474900ecf4d2a43fe6dd1c48e`, paired bump from
  `4fa6b00e4e512eff3c9523d60631f2221558b7e2`, before that
  `e49938c77f79772d7c4c46baa8b74aaa285bc8f5`, before that
  `a76a76957439df2d693f5c216ccf2b53a6d6baf5`, before that
  `bf3ae91dcc56a7e398f45e8f833721ed43a81538`, before that
  `d16c732435c3d237abff9c838d54ad27505642f1`, before that `dd1706a9197ff4fc12a17537076bd577720315e2` with the matching node PR
  at the identical rev; core `main`
  may move ahead, the pin moves only in a coordinated node+cloud bump
  in paired PRs (core review PASS at this pin), never one side alone,
  never a floating branch, and a rev skew is a red build → `ci_shared_core_consumption_probe`
- **Ensures:** `C13.E1`: money/security logic exists exactly once in
  shared core (fee math CORE-1, salt/CREATE2/hash pin CORE-2/CORE-7,
  SSRF CORE-3, webhook signing CORE-4, state vocabulary CORE-5, errors
  CORE-6, rate-limit policy CORE-8, purity/WASM CORE-9); the cloud adapter
  (Worker/D1) contains no money rules, and the
  duplication gate is ratchet-zero: any reimplementation of a core
  symbol outside the facade re-export files fails CI, with no baseline
  to raise → `ci_shared_core_consumption_probe`
- **Ensures:** `C13.E2`: the native-library matrix is recorded in
  `docs/CLOUD-STANDARD-RECORD.md` and matches node or carries an explicit
  WASM/platform waiver per divergence (alloy, tokio); an undocumented
  divergence is a defect
  → `ci_shared_core_consumption_probe`
- **Ensures:** `C13.E3`: one vocabulary everywhere — merchant (receives
  net; cloud wire name `recipient`), invoice (one payment obligation;
  never tenant/project), operator (optional fee collector) — with the
  mapping and the C12↔CORE-* clause alignment recorded in
  `docs/CLOUD-STANDARD-RECORD.md`; stored wire strings do not change
  → `ci_shared_core_consumption_probe`
- **Ensures:** `C13.E4`: quality gates stay aligned across repos
  (rustfmt, clippy pedantic denied, cargo-deny, cargo-audit, contract
  verifier, duplication gate) including `wasm32-unknown-unknown`
  checks for the Worker and the cloud facade crate
  → `ci_wasm_and_server_build`, `ci_rust_quality_gate`
- **Ensures:** `C13.E5`: duplicate 10-line windows ratchet to zero
  (`quality-baseline.json` cap 0, never raised); the former nine windows
  (duplicated fee-cap test assertions and duplicated Worker
  idempotency-replay response blocks) are extracted to one helper each,
  behaviour unchanged
  → `ci_rust_quality_gate`, `ci_cargo_test`
- **Ensures:** `C13.E6`: core pin drift is a red build, never silent:
  `scripts/check_core_pin_drift.py` (`ci_core_pin_drift`) runs on
  every PR/push and daily on `main` (`core-pin-drift.yml`), reads
  core `main` head, and fails when the pinned rev is behind it or
  Cargo.lock disagrees with the Cargo.toml pin; network failure
  fails closed and there is no CI override flag. Golden vectors run
  as the named `ci_golden_vectors` step in both consumer CIs
  → `ci_core_pin_drift`, `ci_golden_vectors`

### STD. Cross-repo standard adoption (STD-1..STD-10, contracts#30, cloud#65)
- **Path:** `docs/STANDARD.md` (verbatim), `docs/CLOUD-STANDARD-RECORD.md`
  (cloud pin/waiver record), `scripts/check_core_duplication.py`,
  `scripts/verify_contracts.py`
- **Ensures:** `STD-1`: cloud consumes `sweeproute-core` pinned to the
  exact revision `1991dbf9eb48b1c474900ecf4d2a43fe6dd1c48e`, the same rev
  node pins (paired bump from `4fa6b00e4e512eff3c9523d60631f2221558b7e2`, before that `e49938c77f79772d7c4c46baa8b74aaa285bc8f5`, before that `a76a76957439df2d693f5c216ccf2b53a6d6baf5`, before that `bf3ae91dcc56a7e398f45e8f833721ed43a81538`, before that `d16c732435c3d237abff9c838d54ad27505642f1`, before that `dd1706a9197ff4fc12a17537076bd577720315e2`); core main moving ahead is a paired node+cloud bump
  lane, not a one-sided move here; adapters contain no money rules (C13.E1)
  → `ci_shared_core_consumption_probe`
- **Ensures:** `STD-2`: constants and the init-code hash pin come only
  from shared core mirroring contracts; cloud re-declares none and the
  pin literal appears only in the golden assertion and verbatim
  `docs/STANDARD.md`
  → `ci_shared_core_consumption_probe`
- **Ensures:** `STD-3`: golden salt, deposit and `sweepMany` calldata
  match contracts/core exactly from the cloud production path
  → `ci_cargo_test`, `ci_shared_core_consumption_probe`
- **Ensures:** `STD-4`: Solidity ceiling fees, never-seize zero-fee
  terms, operator-collector guard and the core state vocabulary are
  consumed from shared core (C12)
  → `ci_cargo_test`
- **Ensures:** `STD-5`: native libraries only per the matrix in
  `docs/STANDARD.md`; cloud divergences carry explicit WASM/platform
  waiver rows in `docs/CLOUD-STANDARD-RECORD.md`
  → `ci_shared_core_consumption_probe`, `ci_wasm_and_server_build`
- **Ensures:** `STD-6`: merchant/invoice/operator vocabulary in new
  code, clauses and docs, mapping recorded in
  `docs/CLOUD-STANDARD-RECORD.md`; stored wire strings unchanged
  → `ci_shared_core_consumption_probe`
- **Ensures:** `STD-7`: duplication gate ratchet-zero for core
  money/security logic (C13.E1) and duplicate-window cap ratcheted
  9 to 0 in this adoption (C13.E5); baselines never raised silently
  → `ci_shared_core_consumption_probe`, `ci_rust_quality_gate`
- **Ensures:** `STD-8`: `docs/STANDARD.md` is the verbatim cross-repo
  text (213 lines, byte-identical to node; contracts/core alignment in
  their own PRs of this set), the clause verifier parses STD ids and
  fails on a deleted STD clause, and parity claims name the checked
  core rev
  → `ci_verify_contract_clauses`, `ci_shared_core_consumption_probe`
- **Ensures:** `STD-9`: quality gates at the aligned minimum (fmt,
  clippy pedantic denied, cargo-deny, cargo-audit, tests, WASM,
  duplication and clause gates). Remaining non-conformance, stated
  plainly: the CI clippy command still blanket-allows
  unwrap/expect/panic lints while the frozen production counts
  (expect 4, panic 1) are ratcheted by the quality gate instead
  → `ci_rust_quality_gate`, `ci_clippy_pedantic`, `ci_cargo_audit`
- **Ensures:** `STD-10`: revision bumps follow contracts to core to
  node/cloud paired consumption PRs at the same rev with independent
  review at the exact head; this PR records the paired bump core
  `4bd2e5e` to `ed8ff9c` (core PRs #15 to #17: u128 boundary test,
  native-library evaluation, shared-verifier plan, vocabulary and
  CORE-16 signedconfig; no golden salt/calldata/deposit value moved) with the matching node PR at the identical rev, and adds
  the drift gate (C13.E6) so the next core move turns CI red until
  the paired bump lands
  → `ci_shared_core_consumption_probe`, `ci_core_pin_drift`

### C14. Native `subtle`, `secrecy`, and `zeroize` secret handling
- **Ensures:** `C14.E1`: bearer-token comparison in the Cloudflare Worker and webhook HMAC sign/verify use shared core's
  `webhook::ct_eq`/`sign_webhook` (`subtle::ConstantTimeEq`, CORE-4)
  through the one `secret_util` module (hand-rolled `ct_eq`, the duplicate
  Worker/payment-plane comparisons and the local HMAC implementation
  deleted; configured secrets are wrapped in `secrecy::SecretString` at comparison, empty configured
  secrets fail closed, HMAC key buffers are `zeroize::Zeroizing`,
  `Debug` never leaks plaintext,
  and duplicate/unknown/re-spelled signature header fields are rejected)
  → `test_cloud_subtle_secrecy_and_hmac_verify`

### C15. Secrets standard: vault only, scan gate (STD secrets, core CORE-11)
- **Path:** `docs/SECRETS.md` (verbatim in all four repos), `.gitleaks.toml`, `.github/workflows/ci.yml`
- **Ensures:** `C15.E1`: every secret value lives only in a platform vault (GitHub Actions secrets / GitHub Environments for deploy, Cloudflare secrets for the Worker, operator secret manager for a self-hosted node); no secret value appears in code, config, docs, tests, prompts, or logs, `wrangler.toml` carries placeholders only, missing secrets fail closed, and errors/logs name the reference only, never the value (full text `docs/SECRETS.md`) → `ci_secret_scan_gitleaks`
- **Ensures:** `C15.E2`: CI step `ci_secret_scan_gitleaks` runs pinned, checksum-verified gitleaks v8.30.1 over full history and the working tree with `--redact=100` and fails on any finding; the identical `.gitleaks.toml` allowlist holds only the documented false positives in `docs/SECRETS.md`, matched by narrow line shape, never a whole path → `ci_secret_scan_gitleaks`
- **Forbidden:** `C15.E3`: disabling GitHub secret scanning or push protection, weakening the scan gate, or adding an undocumented allowlist entry; a secret that ever touches the repo or a log is rotated/revoked first and only then removed, reported redacted by location and type only → `ci_secret_scan_gitleaks`
- **Failure/Rollback:** `C15.F1`: a scan finding blocks merge; rotate the exposed value, remove it, and never weaken the gate or allowlist to make the finding pass → `ci_secret_scan_gitleaks`

### C16. Cloudflare deploy lane is single, gated, and fail-closed
- **Path:** `.github/workflows/cloudflare-deploy.yml`, `scripts/verify_environment_protection.py`, `scripts/test_cloudflare_deploy_workflow.py`, `docs/CLOUDFLARE-TEST-PLAN.md`
- **Ensures:** `C16.E1`: the manual workflow is the only Cloudflare deploy lane (no preview deploy job, no second deploy workflow, dispatches serialised by one concurrency group); it runs only on `workflow_dispatch` from `main` with the typed `deploy-testnet` confirmation, every action in the deploy and CI workflows is pinned by full commit SHA (including `dtolnay/rust-toolchain` at the 1.101.0 branch commit; toolchain pin updated from 1.95.0 to 1.101.0 with owner approval, Sohail, 2026-12-29), and the pinned gitleaks scan gates each dispatch without duplicating the CI pull-request scan → `ci_cloudflare_deploy_gate_probe`
- **Ensures:** `C16.E2`: before any environment secret is released, a secret-free `environment-gate` job verifies via the GitHub API that the `cloudflare-testnet` environment carries NO `required_reviewers` protection rule and allows only the `main` branch by custom branch policy, and the deploy job re-verifies after checkout before any step receives a secret (step-level env only, never job-level); testnet deploys run automatically on green CI with no human approval, because the owner removed the required-reviewers rule and directed exactly that on 2026-12-29 (owner decision, Sohail: "Remove my tap: testnet deploys run automatically on green CI"), superseding the former owner-review shape of this clause; a reviewer rule silently restored, a branch policy widened beyond `main`, or a named environment missing its branch policy fails closed, and restoring a human gate is a deliberate contract amendment by pull request, never a silent settings edit; the typed `deploy-testnet` dispatch confirmation is retained for manual runs → `ci_cloudflare_deploy_gate_probe`
- **Ensures:** `C16.E3`: D1 migrations run as a `dry-run` dispatch that lists pending remote migrations and stops before deploy, and applying them needs a separate typed `apply-migrations` confirmation in its own dispatch, listing before applying; the `/health` smoke check logs pass/fail only and never the response body or URL → `ci_cloudflare_deploy_gate_probe`
- **Forbidden:** `C16.E4`: deploying around a failed environment gate (repository secrets, a second workflow, `--env`/`--var`/`--name` overrides), weakening a gate with `continue-on-error`, or logging a secret value, secret-bearing URL, or health response body → `ci_cloudflare_deploy_gate_probe`
- **Failure/Rollback:** `C16.F1`: any gate failure stops the dispatch before deploy with the failing rule named; fix the environment protection or config and dispatch again, and roll a bad deploy back by Worker version / D1 Time Travel per `docs/CLOUDFLARE-TEST-PLAN.md` section 3 step 10 → `ci_cloudflare_deploy_gate_probe`

### C17. Verifier gate split: PR gate green-able, Done gate red while OPEN (Sohail, 2026-12-26)
- **Ensures:** `C17.E1`: the required PR check runs the verifier in PR-gate mode, which reports OPEN clauses without failing on them, so a pull request can go green while clauses remain open; clause weakening (deletion or rename, dropped proof refs, normative text shrink), orphan clauses (unmapped or missing/trivial proof) and regressions (a closed clause or section reopening) still fail the PR gate against the PR base; same-size semantic rewording is not machine-proven and remains independent-review territory, never claimed as verifier proof
  → `ci_verify_contract_clauses`
- **Ensures:** `C17.E2`: a separate Done-gate workflow runs the verifier in done-gate mode on pushes to main, on a daily schedule and on manual dispatch, never on pull requests and never as a required merge check; it is red while any OPEN clause remains and green only when no OPEN clause remains, so Done and issue closure stay blocked without blocking merges
  → `ci_verify_contract_clauses`
- **Ensures:** `C17.E3`: the verifier self-test fixtures prove the split at the exact head: PR gate passes with an OPEN clause present, Done gate fails with an OPEN clause present, and weakening, regression and orphan fixtures fail; the verifier also fails if the PR workflow stops running PR-gate mode or the Done-gate workflow is deleted, weakened or given a pull-request trigger
  → `ci_verify_contract_clauses`
- **Failure/Rollback:** `C17.F1`: weakening either gate, deleting the Done-gate workflow, or removing an OPEN marker without proof at the exact head to make a check pass is a contract failure; restore the gate and the marker, and only an explicit owner-approved removal or weakening marker naming the clause exempts it
  → `ci_verify_contract_clauses`

### C20. Minimal unauthenticated health response (issue #18)
- **Path:** `adapters/cloudflare-worker/src/lib.rs`
- **Ensures:** `C20.E1`: unauthenticated Cloudflare Worker `GET /health` / `GET /` returns only a minimal `{"status":"ok"}` (or `503` degraded) body with no service/worker names, version, custody, signing-key counts, caps, chain IDs, URLs, factory/RPC details, counts, or error strings; detailed status/chain info remains behind existing bearer auth (`/chains`, `/admin/*`) → `health_returns_minimal_body_only`

### C18. D1 backup/export drill and observability (lane D, owner-approved 2026-12-26)
- **Ensures:** `C18.E1`: `scripts/d1_export.sh` exports D1 via wrangler (remote, testnet default) atomically (temp + rename), `0600`, with `.sha256` sidecar and one structured JSON log line; credentials come only from the vault/environment, never arguments or the repo (C15) → `ci_d1_backup_observability_probe`
- **Ensures:** `C18.E2`: the export is treated as a secret (it contains table data incl. per-invoice webhook secrets): encrypt before off-host transfer, never commit/log/paste it; restore drill imports only into a scratch D1 database, live recovery prefers D1 Time Travel (C16.F1) → `ci_d1_backup_observability_probe`
- **Ensures:** `C18.E3`: free-MVP health/alert/export-age rules and structured-log rules are documented in `docs/OBSERVABILITY.md`, no paid service required, health body/URL never logged (C16.E3) → `ci_d1_backup_observability_probe`
- **Failure/Rollback:** `C18.F1`: a failed export leaves no partial final file and exits non-zero (alertable); live D1 is never a drill target → `ci_d1_backup_observability_probe`

### C19. CI/CD is the only deployment path (Sohail, 2026-12-26; supersedes C16.E1/E3 manual-only parts)
- **Path:** `.github/workflows/cloudflare-deploy.yml`, `scripts/deploy_pipeline.sh`, `scripts/deploy_worker.sh`, `scripts/test_cloudflare_deploy_workflow.py`
- **Ensures:** `C19.E1`: GitHub Actions is the only Cloudflare deployment path and every route runs the one shared `scripts/deploy_pipeline.sh` (the same one command locally: `check|dry-run|preview|deploy`); pull requests get a secret-free preview build (`wrangler deploy --dry-run`, no Cloudflare credentials to PR code, no traffic), merging to `main` triggers deploy automatically on green CI with no human approval step (the `cloudflare-testnet` environment carries no required reviewers since the owner's 2026-12-29 decision recorded in C16.E2, which this clause now follows as amended), and manual dispatch from `main` offers only `dry-run|deploy` with the typed confirmation → `ci_cloudflare_deploy_gate_probe`
- **Ensures:** `C19.E2`: deploy checks required secret NAMES first (values never printed), attests Worker secret names, fails early on empty `RELAYER_URL`, creates the D1 database when missing and then stops for a reviewed `wrangler.toml` `database_id` PR naming the created UUID (a new UUID can never equal the reviewed one, and the pipeline never edits `main` or deploys a stale binding); when the database exists it verifies its live UUID matches the reviewed `wrangler.toml` (mismatch fails closed for a reviewed config PR), then always lists pending migrations, applies them, and verifies none remain pending before deploying; no mode deploys against an empty or unmigrated database → `ci_cloudflare_deploy_gate_probe`
- **Ensures:** `C19.E3`: the health smoke target is the reviewed `PUBLIC_WORKER_URL` config value, never a hand-typed dispatch input; the live Worker version at 100% traffic is recorded before deploy and a failed `/health` smoke (pass/fail only, C16.E3 logging rule unchanged) automatically rolls the Worker back to that version and fails the run → `ci_cloudflare_deploy_gate_probe`
- **Forbidden:** `C19.E4`: manual dashboard/ad-hoc wrangler deploys, a migrations skip/`none` mode, hand-typed deploy URLs, giving Cloudflare credentials to pull-request code, or a second deploy script/workflow that can drift from `scripts/deploy_pipeline.sh` → `ci_cloudflare_deploy_gate_probe`
- **Failure/Rollback:** `C19.F1`: any gate, D1, migration or smoke failure stops the run with the failing rule named and no partial deploy claim; Worker rollback is automatic on smoke failure, D1 recovery remains Time Travel (C16.F1/C18), and the fix lands by PR to `main`, never by manual Cloudflare tinkering → `ci_cloudflare_deploy_gate_probe`

### C21. Input validation returns 400 with field errors, never 500 (issue #17)
- **Path:** `crates/fee-terms/src/requests.rs`, `adapters/cloudflare-worker/src/lib.rs`, `adapters/cloudflare-worker/src/validation.rs`
- **Requires:** `C21.R1`: malformed JSON, wrong field types, missing required fields, rejected unknown fields, and out-of-range amounts, addresses, or chain IDs on Worker write routes are rejected with `400 Bad Request` and structured `fieldErrors` (never `500` and never `422` for JSON schema/type errors) → `test_c21_write_routes_malformed_and_invalid_inputs_return_400_field_errors`, `test_c21_shared_json_validation_and_field_errors`
- **Ensures:** `C21.E1`: validation error responses contain only sanitized field-level error messages with zero stack traces, Rust type names, SQL errors, or internal file/line details, and rejected requests leave all persistent/in-memory stores completely unchanged → `test_c21_write_routes_malformed_and_invalid_inputs_return_400_field_errors`, `test_c21_admin_write_routes_reject_invalid_inputs_no_state_change`
- **Failure/Rollback:** `C21.F1`: any deserialization or domain validation failure aborts before handler side effects or DB writes, using shared validation in `sweeproute-fee-terms` without duplicating fee or salt logic in adapters → `test_c21_write_routes_malformed_and_invalid_inputs_return_400_field_errors`, `test_c21_admin_write_routes_reject_invalid_inputs_no_state_change`
### C22. Cloud MVP gaps: webhook input, admin policy, watcher lookback, relayer identity
- **Path:** `crates/fee-terms/src/requests.rs`, `adapters/cloudflare-worker/src/lib.rs`, `adapters/cloudflare-worker/src/auth.rs`, `adapters/cloudflare-worker/src/watcher.rs`, `adapters/cloudflare-worker/src/sweep_phase.rs`, `scripts/deploy_pipeline.sh`
- **Ensures:** `C22.E1`: invoice creation accepts optional `webhookUrl` + `webhookSecret` together (never one alone), validates the URL with the shared SSRF policy and the secret at 16..=256 characters before any row is written, persists both for HMAC delivery, and never returns the secret in any response; a replay never overwrites the first persisted webhook destination → `test_webhook_input_validation_and_delivery_fields`
- **Ensures:** `C22.E2`: the Cloudflare Worker serves `GET /admin/policies` and `PUT /admin/policies` (stored policy or launch default on read; validated upsert with monotonic epoch, volume-tier derivation ignoring caller flat/platform fees, and an append-only audit row), authorised only by a distinct `ADMIN_AUTH_TOKEN` Worker secret: the API token never authorises admin, and an unset admin secret fails closed `503` → `test_admin_auth_separation_never_api_token`
- **Ensures:** `C22.E3`: invoice creation records the chain creation block when RPC is reachable (creation never blocks on RPC), and the watcher lookback is per pending invoice: any pending invoice whose creation block the persisted cursor has not yet passed (allowing cursor == created + 1) contributes a scan start 5,000 blocks before its creation, the scan starts at the minimum contribution, and an old pending invoice never disables lookback for a new one; a stale cursor jumps to that minimum instead of rescanning the stale gap, in bounded 200-block ranges with a bounded per-run scan, so a payment sent to a predicted deposit shortly before creation is not missed forever → `test_watcher_lookback_from_invoice_creation_block`
- **Ensures:** `C22.E4`: every Worker outbound relayer submission carries the permanent explicit `User-Agent: sweeproute-cloud-worker/1.0` header in code, and the gas-only relayer service itself lives in this repository at `relayer/relayer.py` (never only in a Coolify env blob) sending the permanent explicit `User-Agent: sweeproute-relayer/1.0` on every RPC call (never a runtime default that an edge bot filter can reject), alongside bearer auth and the stable idempotency key → `test_relayer_user_agent_is_permanent_browser_safe`
- **Ensures:** `C22.E5`: the deploy pipeline health smoke accepts exactly the C20 minimal `{"status":"ok"}` body, and when the GitHub Environment vault holds `API_AUTH_TOKEN` / `ADMIN_AUTH_TOKEN` the pipeline syncs them into the Worker secret store by name only (values never printed), so authenticated and admin proof never depends on a token known to nobody → `ci_cloudflare_deploy_gate_probe`
- **Ensures:** `C22.E6`: the watcher reconciles already-recorded deposit events before scanning and again after a partial scan failure, scans the recent cursor segment before any old creation-lookback segment in bounded ranges with the token contract address filter and one bounded retry per range, and persists per-invoice lookback progress so a mid-scan RPC failure can never trap confirmation, webhook enqueue, or lookback completion in a restart loop → `test_watcher_recent_segment_before_lookback_and_progress_resumes`
- **Failure/Rollback:** `C22.F1`: invalid webhook input, admin auth failure, or a missing admin secret fails closed with no row written and no policy changed; a failed smoke still rolls the Worker back (C19.F1) → `test_webhook_input_validation_and_delivery_fields`, `test_admin_auth_separation_never_api_token`

### C23. Admin moved to Worker; cloud stays Worker only (Sohail, 2026-12-26, MVP1)
- **Path:** `adapters/cloudflare-worker/src/admin.rs`, `adapters/cloudflare-worker/assets/`, `adapters/cloudflare-worker/migrations/0012_d1_factory_deployments.sql`, `adapters/cloudflare-worker/src/lib.rs`
- **Ensures:** `C23.E1`: the cloud workspace contains no Axum/Postgres duplicate path (deleted by PR #102) and no `axum`, `tower`, `tower-http`, `governor`, `tower_governor` or `sqlx` workspace dependency; the only HTTP adapter is `adapters/cloudflare-worker` on Cloudflare native Worker plus D1, and the node container connection is unchanged because the Worker URL and `GET /health` minimal body stay identical → `test_c23_cloud_workspace_has_no_axum_postgres_duplicate`
- **Ensures:** `C23.E2`: admin features that existed only in the removed Axum path are served by the Worker: `GET /admin/operators`, `POST /admin/operators`, `GET /admin/audit-log`, `GET /admin/deployments`, `PUT /admin/deployments` and the embedded admin UI at `GET /admin`, `GET /admin.css`, `GET /admin.js`, all backed by D1 (`operators`, `fee_policy_audit_log`, `factory_deployments` migration 0012), with admin JSON routes authorised only by the distinct admin token (C22.E2), static UI assets public with strict content-security headers and zero token storage, and invalid admin writes rejected `400` with structured `fieldErrors` and no state change (C21) → `test_c23_worker_admin_routes_moved_from_axum`, `test_c23_admin_write_validation_rejects_bad_inputs`
- **Failure/Rollback:** `C23.F1`: if the admin move breaks the Worker build, D1 migrations, node health probe, invoice creation, sweep or webhook proof, the change does not merge; rollback is reverting this pull request, and the deployed Worker keeps serving the previous version until a green deploy with health smoke passes (C19) → `test_c23_cloud_workspace_has_no_axum_postgres_duplicate`

### C24. Cloud is operator-control only; merchant modules are removed, not flagged (Sohail, 2026-12-27) `[OPEN]`
- **Path:** `adapters/cloudflare-worker/src/modules.rs`, `adapters/cloudflare-worker/Cargo.toml`, `adapters/cloudflare-worker/src/lib.rs`, `adapters/cloudflare-worker/src/admin.rs`
- **Requires:** `C24.R1`: cloud is the operator-facing control plane only; merchant and downstream applications talk only to the self-hosted operator container, which issues merchant access and webhook secrets, receives invoice calls, and sends webhooks, and which keeps local merchant API, invoice creation, watcher, sweep, and webhook queue working when cloud is unavailable; merchant invoice, watcher, sweep, and webhook capability in cloud is a defect to remove, never a feature to flag, so no Cargo feature and no runtime variable may exist for it → `test_c24_registry_has_only_operator_modules_no_merchant_flag`
- **Ensures:** `C24.E1`: one registry in `modules.rs` is the single source of truth for every flaggable operator-control module (admin UI, admin operators, admin policies, admin audit, admin deployments, chains), tying each module to its Cargo feature, runtime variable, routes, and D1 tables; health, authentication, CORS, and cache control are core and not flaggable; registry routes are unique and disjoint from the merchant removal targets → `test_c24_registry_has_only_operator_modules_no_merchant_flag`, `test_c24_registry_routes_unique_and_disjoint_from_removal_targets`
- **Ensures:** `C24.E2`: a disabled operator module is not mounted: its routes answer `404` exactly like an unknown route, before authentication and before any D1 access, remaining routes keep their existing authentication (admin routes stay admin-token only, C22.E2), admin UI assets leave the bundle when `mod-admin-ui` is compiled out, and the feature matrix (default, all-off, each module alone) builds in CI → `test_c24_registry_routes_unique_and_disjoint_from_removal_targets`, `ci_operator_module_registry_probe`
- **Ensures:** `C24.E3`: runtime configuration may only disable a compiled-in module (`MODULE_<NAME>_ENABLED=false`); it can never enable a module whose feature was compiled out, an unset variable keeps the compiled default, and an invalid value fails closed with the module off and no panic → `test_c24_runtime_disable_never_enables_absent_module`, `test_c24_runtime_invalid_value_fails_closed`
- **Ensures:** `C24.E4`: Slice 0 freezes the merchant plane at the exact removal-target inventory (`POST /predict`, `POST /fee-preview`, `POST /calldata/sweep`, `POST /calldata/sweep-many`, `GET /v1/sweeps`, `GET /v1/invoices`, `POST /v1/invoices`, plus the scheduled webhook/sweep/watcher handler and its cron trigger); no new merchant route, feature, or runtime variable may be added, and this slice weakens no existing clause, so the C6, C7, C10, and C22 merchant-plane ensures stay in force until a removal slice supersedes them by name with the operator container as owner → `test_c24_merchant_removal_targets_are_frozen_inventory`
- **Ensures:** `C24.E5`: removal slices delete merchant code outright in safe slices (routes, scheduled handler and cron trigger, relayer and RPC variables, `crates/sweep`, and the merchant parts of fee-terms and core after any operator-policy subset is extracted), each slice shrinking the frozen inventory and rewriting the superseded clause text in the same pull request, with no destructive D1 migration in the removal slice so tables stay intact and unread for rollback; this clause stays `[OPEN]` until the inventory is empty and a cloud-outage proof shows the operator container settling payments without cloud → `test_c24_merchant_removal_targets_are_frozen_inventory`, `ci_operator_module_registry_probe`
- **Ensures:** `C24.E6`: Slice 1 first freezes merchant writes before any deletion: every merchant `POST` removal target (`POST /predict`, `POST /fee-preview`, `POST /calldata/sweep`, `POST /calldata/sweep-many`, `POST /v1/invoices`) answers `410 Gone` before authentication, body parsing, RPC, or D1 access, with a plain message that merchant capability lives in the self-hosted operator container, and creates no invoice, webhook, sweep, or other new work; this supersedes the C6, C7, C10, and C22 merchant-plane ensures only to the extent they require cloud to accept new merchant writes, with the operator container as owner, while merchant reads (`GET /v1/invoices`, `GET /v1/sweeps`) and the scheduled webhook/sweep/watcher handler remain only to drain existing work until their deletion slices; no secret or D1 table is deleted in this slice, so rollback is a plain revert → `test_c24_merchant_writes_frozen_410_drain_reads_remain`
- **Ensures:** `C24.E7`: Slice 1b deletes the merchant write handlers outright (predict, fee-preview, both calldata builders, and invoice creation, with their helpers and the frozen-merchant module) while the five merchant `POST` paths remain only as `410 Gone` tombstones naming the operator container; the removal-target inventory shrinks to the drain-only merchant reads (`GET /v1/sweeps`, `GET /v1/invoices`) plus the scheduled handler and cron trigger, no secret or D1 table is deleted, and rollback is reverting the merge commit → `test_c24_merchant_write_tombstones_handlers_deleted`, `test_c24_merchant_writes_frozen_410_drain_reads_remain`
- **Ensures:** `C24.E8`: Slice 2 deletes the `GET /v1/sweeps` handler and `list_sweeps` outright; the path remains only as a `410 Gone` tombstone naming the self-hosted operator container, answered before authentication or any D1 access; the removal-target inventory shrinks to `GET /v1/invoices` plus the scheduled handler and cron trigger, which stay drain-only for existing invoices and webhooks; no secret or D1 table is deleted, and rollback is reverting the merge commit → `test_c24_sweeps_drain_read_deleted_tombstone`, `test_c24_merchant_removal_targets_are_frozen_inventory`
- **Ensures:** `C24.E9`: Slice 3 deletes the `GET /v1/invoices` handler (and its now-unused row/column helpers) outright; the path remains only as a `410 Gone` tombstone naming the self-hosted operator container, answered before authentication or any D1 access; the merchant route removal-target inventory is now empty, with only the scheduled handler and cron trigger (plus relayer/RPC variables and `crates/sweep` in later slices) remaining drain-only; docs and the docs-match gate name both drain reads (`GET /v1/sweeps`, `GET /v1/invoices`) as `410 Gone` tombstones, never dispatch routes; no secret or D1 table is deleted, the clause stays `[OPEN]` until the scheduled handler/cron and the remaining inventory are gone plus a cloud-outage proof, and rollback is reverting the merge commit → `test_c24_invoices_drain_read_deleted_tombstone`
- **Ensures:** `C24.E10`: the Cloudflare test plan (`docs/CLOUDFLARE-TEST-PLAN.md`) no longer instructs any deleted merchant write or read flow as live cloud behaviour; all five merchant `POST` paths (`POST /predict`, `POST /fee-preview`, `POST /calldata/sweep`, `POST /calldata/sweep-many`, `POST /v1/invoices`) and both drain reads (`GET /v1/sweeps`, `GET /v1/invoices`) are named only as `410 Gone` tombstones with the self-hosted operator container as owner; new-invoice, payment, webhook and sweep proof belongs to the operator container, not cloud; the scheduled handler and cron trigger stay drain-only for pre-existing D1 invoices, webhooks and sweeps until a later deletion slice proves drain-empty/export before deletion; no scheduled handler, cron trigger, secret or D1 table is deleted in this slice; this clause stays `[OPEN]`, and rollback is reverting the merge commit; proof is Python test test_c24_test_plan_names_merchant_writes_as_tombstones in `scripts/test_docs_match_code.py`, run by CI step `ci_docs_match_code_probe` → `ci_docs_match_code_probe`
- **Ensures:** `C24.E11`: the README (`README.md`) no longer describes any deleted merchant write or read flow as live cloud behaviour; cloud is operator-control only and merchants and downstream applications talk only to the self-hosted operator container, which owns invoice creation, payment watching for new invoices, sweep calldata and webhooks; all five merchant `POST` paths (`POST /predict`, `POST /fee-preview`, `POST /calldata/sweep`, `POST /calldata/sweep-many`, `POST /v1/invoices`) and both drain reads (`GET /v1/sweeps`, `GET /v1/invoices`) are named only as `410 Gone` tombstones with the self-hosted operator container as owner, every README line naming one of those paths also naming it as a `410` tombstone; cloud fee policy is operator/admin policy only (stored policy or launch default, and caps), and new-invoice fee resolution, salt and calldata happen in the operator container, not the Worker; `crates/fee-terms` is described as admin fee-policy support, while `crates/sweep` and the scheduled handler/cron trigger stay drain-only for pre-existing invoices, webhooks and sweeps until a later deletion slice with drain-empty/export proof; no handler, cron trigger, secret or D1 table is deleted in this slice; this clause stays `[OPEN]`, and rollback is reverting the merge commit; proof is Python test test_c24_readme_names_merchant_flows_as_tombstones in `scripts/test_docs_match_code.py`, run by CI step `ci_docs_match_code_probe` → `ci_docs_match_code_probe`
- **Ensures:** `C24.E12`: `docs/OBSERVABILITY.md` and `docs/RELAYER-TESTNET.md` no longer describe any deleted or removed merchant watcher, webhook or sweep capability as live or planned cloud behaviour; every watcher/webhook-outbox/sweep alert or log line in `docs/OBSERVABILITY.md` is qualified drain-only for pre-existing D1 invoices, webhooks and sweeps, new-invoice watching, webhooks and sweeps belong to the self-hosted operator container, and the per-invoice webhook-secret export warning is qualified as pre-existing rows pending the later deletion slice (the treat-as-secret warning itself stays); `docs/RELAYER-TESTNET.md` states the cloud Worker sweep phase is drain-only for pre-existing confirmed invoices until the later deletion slice, the operator container (node) is the relayer client for all new sweeps, the section 2 route/diagram is labelled drain-only legacy for cloud, the section 5/6 Worker relayer secret and proof steps only finish draining pre-existing rows and never set up the Worker as a going-forward sweep client (names-only secret hygiene kept), and the stale no-relayer-server sentence is corrected to match the in-repo `relayer/` source (design/testnet only, not deployed by this slice); no handler, cron trigger, secret or D1 table is deleted in this slice; this clause stays `[OPEN]`, and rollback is reverting the merge commit; proof is Python test test_c24_remaining_docs_name_merchant_ops_drain_only in `scripts/test_docs_match_code.py`, run by CI step `ci_docs_match_code_probe` → `ci_docs_match_code_probe`
- **Failure/Rollback:** `C24.F1`: any flag combination that widens authentication, any runtime value that enables absent code, or any new merchant surface in cloud blocks merge; rollback for every slice is reverting its merge commit and redeploying through the gated testnet lane (C19), with the previous Worker version serving until a green deploy passes health smoke → `test_c24_runtime_disable_never_enables_absent_module`, `ci_operator_module_registry_probe`

### C25. Shadow clean cloud control plane, built beside the live cloud (Sohail, 2026-12-27) `[OPEN]`
- **Path:** `shadow/` (standalone workspace, not deployed, not a member of the live workspace)
- **Requires:** `C25.R1`: the shadow cloud is a clean operator-control rebuild only (operator registry and identity, scoped revocable keys, signed config and licence with immediate or grace revocation pause for new invoices while existing deposits always settle, heartbeat and catch-up audit, factory deployment registry, fee policy, admin panel); it contains no merchant invoice, watcher, sweep, or webhook capability, no merchant table, and no credential value in its database schema (operator keys are stored as hashes only), every module is behind its own Cargo feature flag, and shared-core money and security logic is consumed from the same pinned revision as the live cloud and node, never reimplemented → `test_c25_shadow_has_no_merchant_surface_or_credential_columns`, `test_c25_operator_key_hash_only_scoped_and_revocable`
- **Ensures:** `C25.E1`: the live cloud stays deployed and untouched while the shadow is built; cutover happens only after shadow proof, export and scratch-restore proof of operator, policy, and audit data, and a recorded rollback plan, and old merchant code, tables, and secrets are deleted only after cutover with name-only proof; no live merchant data is deleted by the shadow slice → `test_c25_export_restore_round_trip_operator_policy_audit`
- **Ensures:** `C25.E2`: a signed config verifies only with the pinned platform public key, tampered or epoch-rollback configs are rejected, cloud outage alone is not revocation and cached config keeps working through its grace, a signed immediate revocation pauses new invoices on receipt, a signed grace revocation pauses at its signed effective time, the wire format is the node format signed over shared-core canonical bytes, and existing paid deposits settle in every licence state → `test_c25_signed_config_tamper_epoch_revocation_and_grace`, `test_c25_wire_config_core_canonical_grace_revocation_golden`
- **Ensures:** `C25.E3`: heartbeat accepts only the allowlisted operator fields and catch-up audit deduplicates on operator plus sequence so replay after an outage applies nothing twice and one operator can never write another operator's audit → `test_c25_heartbeat_allowlist_and_catchup_dedupe_isolation`
- **Failure/Rollback:** `C25.F1`: any merchant surface, credential column, unflagged module, or shared-core revision drift in the shadow blocks merge; rollback is deleting the shadow directory, which cannot affect the live Worker because nothing in the live workspace depends on it → `ci_shadow_cloud_probe`

### C26. Sweep fee model on the shadow control plane (Sohail, 2026-12-27) `[OPEN]`
- **Path:** `shadow/src/fee.rs`, `shadow/src/lib.rs`, `shadow/migrations/0001_shadow_init.sql`
- **Requires:** `C26.R1`: SweepRoute controls the platform sweep fee on the cloud control plane with default USD 1.00 flat plus 1.00 percent from shared-core constants, every configurable platform value and the separate operator markup bounded by shared-core caps, weekly settled-volume tiers lowering only the platform percentage, a per-operator override beating the tier, and a per-merchant override beating the operator override only where the operator mapping allows it and the merchant is mapped → `test_c26_fee_default_tiers_overrides_and_bounds`
- **Ensures:** `C26.E1`: fee changes move draft, exact shared-core preview math, second approval by another admin, apply, and audit; the proposer cannot self-approve, an unapproved draft cannot apply, and a platform draft cannot change the operator markup → `test_c26_fee_draft_preview_second_approval_audit`
- **Ensures:** `C26.E2`: the signed config carries the fee schedule, the rate resolved at invoice creation locks into the deposit salt terms and old deposits are never repriced, and the operator enforces the cached signed schedule locally during a cloud outage while existing deposits settle in every licence state → `test_c26_fee_locked_at_invoice_and_enforced_from_cache_offline`
- **Forbidden:** `C26.F1`: admin moving funds, trapping deposits, or accessing secrets; the admin surface has no such route, table, or credential column, and any such addition blocks merge → `test_c26_admin_cannot_move_funds_trap_or_read_secrets`

### C27. Native libraries, minimal database, Cloudflare API Gateway front (Sohail, 2026-12-27) `[OPEN]`
- **Path:** `shadow/src/gateway.rs`, `shadow/Cargo.toml`, `shadow/migrations/0001_shadow_init.sql`
- **Requires:** `C27.R1`: the shadow control core uses native maintained Rust libraries only, with no hand-rolled cryptography, authentication, or encoding where a maintained library exists, every module behind its own feature flag, shared core at the same pinned revision as live cloud and node, and measured bundle and dependency counts recorded per slice → `test_c27_native_libraries_only_and_measured`
- **Ensures:** `C27.E1`: the database schema is minimal and exact, namely operators, operator key metadata with no secret values, signed config versions, fee policies and overrides, licence and revocation, heartbeat and audit, and deployments, with no merchant table, no secret, no master wallet, no funds, and no signing key → `test_c27_minimal_schema_exact_tables`
- **Ensures:** `C27.E2`: the interface is the Cloudflare API Gateway and native edge front, owning operator authentication, scoped keys, rate limits, WAF and bot rules where Cloudflare provides them, request validation, and audit; the only path is merchant to operator container to API Gateway to Cloud Control Core for control, config, heartbeat, and audit only, merchants never call the cloud directly, and local enforcement during an outage comes from the cached signed config → `test_c27_gateway_path_merchant_never_calls_cloud`
- **Failure/Rollback:** `C27.F1`: a hand-rolled primitive, an extra table, a merchant-direct route, or a gateway rule without caller, scope, rate limit, and body limit blocks merge; rollback is deleting the shadow directory, and cutover still needs shadow proof, export and scratch-restore proof, and the recorded rollback plan → `ci_shadow_cloud_probe`

### C28. Signed heartbeat and chain volume reconciliation (EXT-03) `[OPEN]`
- **Path:** `shadow/src/reconciliation.rs`, `shadow/src/lib.rs`, `shadow/src/gateway.rs`, `shadow/Cargo.toml`
- **Requires:** `C28.R1`: behind the `mod-reconciliation` feature flag, the shadow cloud accepts a signed heartbeat (Ed25519, verified with ed25519-dalek over domain-prefixed canonical bytes, unknown fields rejected) carrying operator, version, epoch, licence state, health, sequence, chain, block window, and reported settled count plus platform and operator collector units; a bad signature, cross-operator identity, stale sequence, or same-sequence different content changes no state → `test_ext03_tampered_amount_rejected_state_unchanged`, `test_ext03_cross_operator_identity_refused`, `test_ext03_same_seq_different_content_conflict`
- **Ensures:** `C28.E1`: reported volume is reconciled against chain events only, namely SweepExecuted and Transfer fixtures to the platform and operator collectors inside the signed block window on the signed chain, never against cloud invoice rows (none exist); Transfer legs of a counted sweep transaction are not double counted, transfers to other collectors and out-of-window or other-chain events are ignored, and arithmetic overflow is a typed error → `test_ext03_exact_match_sweep_and_transfer`, `test_ext03_transfer_leg_of_sweep_not_double_counted`, `test_ext03_transfer_to_unrelated_collector_ignored`
- **Ensures:** `C28.E2`: a count difference, or a platform or operator amount difference beyond the caller tolerance, produces a mismatch report and a recorded alert with signed deltas; an exact duplicate heartbeat applies nothing twice and catch-up replay of already-seen chain events (deduplicated on transaction hash plus log index) contributes zero to the new window → `test_ext03_mismatch_produces_alert`, `test_ext03_catchup_dedupe_no_double_count`
- **Failure/Rollback:** `C28.F1`: chain data enters as fixtures only in this slice, with no RPC or indexer call and no schema change; state is in-memory until the Worker adapter slice, nothing is deployed, and rollback is disabling the `mod-reconciliation` flag or deleting the module → `ci_shadow_cloud_probe`
