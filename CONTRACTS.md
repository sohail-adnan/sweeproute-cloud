# SweepRoute Cloud — Rattle Contract Specification

> **Governance rule:** Builders may **not** weaken or delete any clause below to make tests pass. Changes require explicit owner/architect approval and must be called out in the PR/commit message. Every clause maps 1:1 to a machine-checkable test or CI probe verified by `scripts/verify_contracts.py` on every push.

---

## C1. Zero Custody / Zero Signing Keys
- **Path:** Workspace dependencies, `adapters/cloudflare-worker`, `adapters/server`, `crates/evm`
- **Requires:**
  - `C1.R1`: Zero private signing key libraries (`k256`), key env vars (`POLICY_SIGNER_KEY`), or signing endpoints (`/admin/policies/sign`) exist anywhere in the workspace → `ci_static_zero_signing_keys`
- **Ensures:**
  - `C1.E1`: Cloud API reports `"custody": "none"` and `"signingKeysHeld": 0` on `/health` → `ci_static_zero_signing_keys`
- **Invariants:**
  - `C1.I1`: Fees are committed immutably inside the CREATE2 salt rather than signed dynamically by a hot key → `golden_vector_matches_solidity_byte_for_byte`, `salt_binds_chain_factory_recipient_operator_fee_and_min_gross`
- **Forbidden Outcomes:**
  - No Worker or server process can hold a raw ECDSA private key or sign arbitrary EIP-712 policies → `ci_static_zero_signing_keys`
- **Failure / Rollback:** `adapters/server` fails closed on missing `DATABASE_URL` or `ADMIN_API_TOKEN`.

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
- **Failure / Rollback:** Invalid chain, cap breach, or missing operator collector returns `Err(CoreError::...)` (`400 Bad Request`).

---

## C3. Byte-for-Byte CREATE2 Salt & ABI Parity
- **Path:** `crates/evm/src/lib.rs` (`derive_salt`, `compute_create2_address`, `encode_sweep_many`)
- **Requires:**
  - `C3.R1`: Addresses (40 hex), bytes32 (64 hex), and non-empty `orderId` are validated strictly → `rejects_invalid_addresses_and_bytes32`
- **Ensures:**
  - `C3.E1`: `salt`, `depositAddress`, and `sweepMany()` calldata match `sweeproute-contracts` golden vector byte-for-byte (`INIT_CODE_HASH = 0xde355437c7d5e960673f06dfd1f11cddb3d1e384aae87d1fcdcdf08cad7c3d12`) → `golden_vector_matches_solidity_byte_for_byte`
  - `C3.E2`: Changing `chain_id`, `recipient`, `operator_fee_bps`, or `min_gross_amount` changes the derived salt → `salt_binds_chain_factory_recipient_operator_fee_and_min_gross`
- **Failure / Rollback:** Malformed hex or empty `orderId` returns `Err(String)`.

---

## C4. Authentication, Pinned Factory, Batch Cap & Strict CORS
- **Path:** `crates/api-http/src/lib.rs`, `adapters/cloudflare-worker/src/lib.rs`
- **Requires:**
  - `C4.R1`: All routes except `/health` require constant-time verified bearer auth; empty configured secrets fail closed → `bearer_auth_fails_closed_on_empty_or_wrong_token`, `ci_static_no_wildcard_cors`
  - `C4.R2`: Caller `factory`/`initCodeHash` overrides are absent from request structs and never trusted → `request_structs_reject_caller_factory_or_hash_fields_gracefully`
  - `C4.R3`: Batch size is capped at `MAX_BATCH_SIZE = 50` → `batch_size_cap_and_fee_caps_match_solidity`
- **Ensures:**
  - `C4.E1`: No wildcard CORS (`allow_origin(Any)` / `"*"`) exists in `api-http` or `cloudflare-worker` → `ci_static_no_wildcard_cors`
  - `C4.E2`: Worker target compiles cleanly to `wasm32-unknown-unknown` and all Rust crates pass permissive license gate → `ci_wasm_and_server_build`, `ci_cargo_deny_licenses`

---

## C5. Reproducible Build & Traceability
- **Ensures:**
  - `C5.E1`: Fresh-clone `cargo test` passes across core, evm, and api-http → `ci_cargo_test`
  - `C5.E2`: Every clause in `CONTRACTS.md` maps 1:1 to a real test or CI probe → `ci_verify_contract_clauses`

---

## External / Out-of-Scope Pre-Production Gates (Not Claimed Done)
- Cloudflare D1/Cron live provisioning & full invoice/watcher control-plane deployment (awaiting `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID`).
- Rate limiting and live testnet E2E verification.
