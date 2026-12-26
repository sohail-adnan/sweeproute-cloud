# SweepRoute Cross-Repo Standard (STD)

Binding on all four repositories: `sweeproute-contracts`,
`sweeproute-core`, `sweeproute-node`, `sweeproute-cloud`.
Owner direction: Sohail, 2026-12-26. This text is adopted **verbatim**
in every repo (as `docs/STANDARD.md`, plus the STD clause block in each
`CONTRACTS.md`). A repo that has not yet adopted it is non-conforming;
non-conformance is stated plainly, never silently claimed done.
Testnet only; nothing here authorises live money or mainnet deployment.

## STD-1 — Same core revision everywhere

- `sweeproute-node` and `sweeproute-cloud` consume `sweeproute-core`
  as a git dependency pinned to one exact revision (`rev = "<full sha>"`),
  never a branch, tag-only, path copy, or vendored fork.
- Both consumers pin the **same** core revision at all times. A rev bump
  is complete only when both consumers have merged it (STD-10); until
  then the lagging repo is named non-conforming in its PR/issue, and no
  parity claim is made for it.
- Platform adapters may differ (Axum/Postgres in node, Worker/D1 in
  cloud). Adapters contain no money, salt, SSRF, webhook-signing,
  rate-limit, or state-vocabulary rules; those live once in core.

## STD-2 — Single constants and golden source: contracts → core → consumers

- Source of truth order: Solidity in `sweeproute-contracts`
  (`src/SweepFactory.sol`, `test/SweepFactoryGolden.t.sol`,
  `golden-vectors.json`) → mirrored once in `sweeproute-core`
  (`constants.rs`, `tests/golden.rs`) → consumed by node and cloud.
  No other direction, no side copies.
- No consumer re-declares `INIT_CODE_HASH`, fee caps
  (flat ≤ 1_000_000 micros, platform ≤ 100 bps, operator ≤ 1_500 bps),
  `MAX_BATCH_SIZE = 50`, BPS/USD scales, chain/token registry
  (8453/84532 USDC 6, 56 USDT 18, 97 USDT 18 token unpinned), or
  sweep-item status codes 0–5. Re-declaration is a defect even if the
  value currently matches.
- The only valid init-code hash pin is
  `0x546f5b5cfb1555857b797e65f501e94e08a7437872a57de88f7156b3673493f2`.
  The stale pin `0x676b5e0c…b072` must not appear in code, config,
  `.env.example`, wrangler config, docs, or CI probes except in a
  clearly-labelled historical/mismatch note. A CI probe that greps for
  the stale pin as the expected value is itself a defect.
- CI in every repo fails if a forbidden re-declaration or the stale pin
  reappears outside the labelled historical note (duplication gate,
  STD-7).

## STD-3 — Golden vectors match exactly, machine-checked

- The golden vector is identical in contracts, core, node, and cloud:
  chain 8453, factory `0x1d1499e622D69689cdf9004d05Ec547d650Ff211`,
  salt `0x545cb0d85983f3ccbbac5736bf40fd8b61c46400a8399acedcb56044105cdfa5`,
  deposit `0xd236E1DC5e7Af453357ba92711b7f58C319b909E` under the STD-2
  pin, and the 388-byte `sweepMany` calldata in `golden-vectors.json`
  (selector `0xde7b4662`, `minNetAmount = 0` encoding vector).
- Pure ABI encoding never refuses; the dispatch guard is separate and
  must refuse empty batches, batches over 50, and any
  `min_net_amount = 0` item before submission.
- Every repo's CI asserts the vector from its own production path
  (forge test in contracts, `tests/golden.rs` in core, core-consuming
  tests in node/cloud). Recomputing the same formula in the same
  language is not parity proof; the expected values are hardcoded.
- Any mismatch is reported with the exact differing value and fixed on
  the side that disagrees with the Solidity source. Golden values are
  never edited to make a consumer pass.

## STD-4 — Fee and state semantics: Solidity wins

- Bps fees and the flat fee use ceiling rounding (Solidity
  `_ceilBpsFee` / `computeFlatFee`), minimum 1 unit when amount and bps
  are non-zero. Floor division in any Rust quote is a defect.
- Never seize: zero amount, zero-fee terms (flat = 0 and platform
  bps = 0, or an operator collector present with 0 operator bps), or
  total fees ≥ gross ⇒ `sweepable = false`, `net = 0`.
- Operator bps > 0 without a non-zero operator collector is an error.
  `customer_pays` gross-up must still net at least the requested amount
  under ceiling fees. Fee math is exact for any `u128` amount (no wrap,
  no panic); `uint256` values above `u128::MAX` are rejected by callers
  before encoding.
- One state vocabulary (STD-6): invoice
  pending → confirming → confirmed → swept (forward only, swept
  terminal); batch claiming/queued/submitting/submitted/
  submission_unknown/confirmed/failed; sweep-item codes 0–5 mirror
  Solidity `STATUS_*`. Persisted wire strings do not change when names
  are aligned in code/docs.

## STD-5 — Native-library parity, WASM waivers explicit

- Use native, maintained libraries; never hand-roll crypto, ABI,
  CREATE2, TOTP, QR, constant-time compare, secret handling, or rate
  limiting where a native library exists. One library choice per
  concern across node, cloud, and core, recorded in the matrix below;
  a different choice needs a written waiver in the PR that introduces it.
- Matrix: EVM/keccak/ABI via core (tiny-keccak); the earlier Alloy
  implementation was replaced by the shared-core path, and its golden
  test names remain for compatibility — node and cloud must not each
  hand-roll ABI;
  HMAC/SHA-256 `hmac`+`sha2`; constant-time `subtle`; secrets
  `secrecy`+`zeroize`; errors `thiserror`; URL parsing `url`;
  time `time` (not `chrono`); TOTP `totp-rs`; QR `qrcode`;
  HTTP framework `axum`+`tower-http` where a server exists.
- WASM: core compiles to `wasm32-unknown-unknown` with default features
  and with `--no-default-features` (`no_std` + `alloc`), checked in CI.
  Cloud's Worker adapter compiles to `wasm32-unknown-unknown` in CI.
  Node is a native container and is WASM-exempt; that exemption is the
  standing waiver, and it does not exempt node from consuming the
  WASM-safe core. Any other WASM exemption is a per-crate waiver naming
  the crate, the blocking dependency, and the removal condition.
- Cloud's internal crate currently also named `sweeproute-core` must be
  renamed (or the shared dependency aliased) on consumption so the name
  means exactly one crate in every lockfile.

## STD-6 — One vocabulary: merchant / invoice / operator

- **Merchant** receives the net amount. **Invoice** is one payment
  obligation and its deposit address. **Operator** is the optional fee
  collector. These three words, with these meanings, in code, clauses,
  docs, API fields for new work, and dashboards.
- Legacy words map onto them and are not used for new work: node
  tenant/project → merchant (tenant/project only where a stored schema
  or wire name already exists, with the mapping stated); payment →
  invoice (a payment event against an invoice may keep its event name);
  recipient → merchant in prose (Solidity `recipient` field name is
  frozen by the ABI). Stored wire strings and database columns do not
  change under this clause; renaming them is a separate migration story.
- New clause text, issues, and PR titles use merchant/invoice/operator.

## STD-7 — Duplication gate, ratchet to zero

- Money/security logic (fee math, salt/CREATE2/hash pin, SSRF policy,
  webhook signing, rate-limit policy, state vocabulary, chain registry)
  exists exactly once, in core (mirroring contracts per STD-2). A second
  implementation outside core fails CI, however small.
- Every repo runs a duplication gate (duplicate 10-line windows or
  equivalent) plus file-line caps and production
  `unsafe`/`unwrap`/`expect`/`panic`/`todo` counts, diffed against the
  base branch. Baselines only ratchet down toward zero; raising or
  removing a cap/count fails CI with no commit-message exception. An
  owner-approved rebaseline changes the clause and the gate in the same
  reviewed PR, never the baseline file alone.
- New duplicate windows are red even when the baseline is still above
  zero: the count after the PR must be ≤ the count before it.

## STD-8 — Clause alignment across repos

- This STD text is byte-identical in all four repos. Changing it is a
  four-repo change: one PR per repo carrying the identical new text,
  merged as a set; a repo still on the old text is named non-conforming.
- Local clause IDs are repo-scoped and are always cited with their repo
  (`contracts C2.I1`, `node C8.E2`, `cloud C6.E5`, `core CORE-7`)
  because bare `C2` means different things in different repos. Local
  clauses are never renumbered, deleted, or weakened to make tests
  pass; supersession is stated in place with the replacement cited.
- Every clause maps to a real asserting test or CI probe, enforced by
  each repo's clause verifier in CI, including the STD clauses. A
  verifier that cannot parse STD IDs must be extended in the adoption
  PR, not bypassed. Open clauses stay visibly open; removing an open
  marker needs proof at the exact head.
- Cross-repo claims cite the other repo and revision they were checked
  against. "Parity" without a named rev and a passing golden test at
  that rev is not claimed.

## STD-9 — Quality gates aligned (minimum, every repo, every PR)

- Pinned toolchain in-repo (`rust-toolchain.toml`, Foundry version for
  contracts); CI never floats on `stable`. Edition 2021, MSRV stated
  once per workspace and honoured by core consumers.
- Rust repos: `cargo fmt --check`; clippy `--all-targets --locked`
  with `-D warnings -D clippy::pedantic -D clippy::unwrap_used
  -D clippy::expect_used -D clippy::panic -D clippy::todo
  -D clippy::unimplemented` (any allow-list is explicit, minimal, and
  identical in intent across repos — blanket `-A` for unwrap/expect/
  panic is non-conforming); `cargo test --locked`; pinned
  `cargo-deny` (licenses, advisories, bans, sources — not licenses
  only); pinned `cargo-audit --deny warnings`; duplication/file-size
  ratchet (STD-7); clause verifier (STD-8); golden vector (STD-3).
- Contracts: `forge build --sizes` and `forge test` on a fresh clone,
  static no-admin/no-oracle probe, deploy-ceremony probe, golden
  cross-check against `golden-vectors.json`, and the same Rust gate
  failing closed if any `Cargo.toml` appears.
- WASM checks per STD-5 (core both feature sets, cloud Worker).
- A red gate blocks merge. Fix the code or split the module; never
  weaken the gate to fit the change. Conditional approval means: merge
  only on green CI at the exact reviewed head plus independent review;
  never merge blind.

## STD-10 — Revision-bump procedure (one PR per side, same rev)

1. Contracts change first if Solidity/constants/golden values move:
   PR with updated `golden-vectors.json`, forge tests green, hash pin
   re-derived and stated. No consumer PR starts from an unmerged pin.
2. Core mirrors it in one PR: constants, golden tests, mismatch log
   entry naming what moved and why; CI green including WASM.
3. Node and cloud each open one consumption PR pinning the **same** new
   core rev, deleting their duplicated logic/constants in that PR (not
   "later"), with golden tests green at that rev.
4. Independent review of each PR at its exact head before merge;
   merges in order contracts → core → node/cloud. If one side fails,
   the others do not claim parity and the lagging side stays named
   non-conforming until its PR merges.
5. The bump is recorded in each repo (PR body or changelog) with old
   rev → new rev and any golden value that moved.

## Adoption checklist (per repo, in its adoption PR)

- [ ] `docs/STANDARD.md` added byte-identical to this text; STD clause
      block added to `CONTRACTS.md` mapped to real tests/CI probes.
- [ ] Clause verifier parses STD IDs and fails on a deleted STD clause.
- [ ] Stale hash pin and re-declared constants removed (STD-2), or the
      exact remaining locations listed as non-conforming.
- [ ] Core consumed at the same pinned rev as the other consumer
      (STD-1), duplicated money/security logic deleted (STD-7).
- [ ] Quality gates at STD-9 minimum; baselines ratchet-only.
- [ ] Vocabulary mapping stated where legacy words remain (STD-6).
