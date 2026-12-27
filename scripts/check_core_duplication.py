#!/usr/bin/env python3
"""Ratchet-zero duplication gate for shared-core consumption (C13.E1).

Fails if money/security logic that lives in sweeproute-core is
reimplemented in cloud outside the facade re-export files, if the
pinned core revision disagrees between Cargo.toml, CONTRACTS.md and
docs/CLOUD-STANDARD-RECORD.md, if docs/STANDARD.md (verbatim STD-1..STD-10,
byte-identical across all four repos) loses a clause heading, or if a
documented WASM/platform waiver row
disappears. There is deliberately no baseline to raise: zero means
zero. HMAC/ct_eq migrated in #62 (C14) and RateLimiter in #63;
no deferred copies remain.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FACADE = {
    "crates/core/src/lib.rs",
    "crates/core/src/evm.rs",
    "crates/core/src/webhook_url.rs",
}
# Core symbols that must never be defined in cloud outside the facade.
CORE_SYMBOLS = [
    "is_safe_ip", "is_safe_ipv4", "validate_webhook_url",
    "validate_resolved_ips", "normalize_webhook_host",
    "derive_salt", "compute_create2_address", "derive_deposit_address",
    "encode_sweep_calldata", "encode_sweep_many_calldata",
    "keccak256", "parse_address", "parse_bytes32", "format_eip55",
    "format_bytes32", "normalize_order_id", "derive_invoice_order_id",
    "ceil_bps_fee", "compute_flat_fee", "mul_div_bps",
    "sign_webhook", "verify_webhook", "ct_eq", "next_retry_delay_secs",
    "classify_delivery_outcome", "validate_sweep_batch",
    # Signed-config money/security logic (lives in sweeproute-core).
    "verify_config", "licence_state", "may_create_invoice",
    "may_settle_existing", "validate_policy",
    "validate_flags_compiled", "canonical_bytes",
]
errors = []

def read(rel):
    p = ROOT / rel
    return p.read_text() if p.is_file() else ""

# 1. Same pinned rev in Cargo.toml, CONTRACTS.md, CLOUD-STANDARD-RECORD.md.
cargo = read("Cargo.toml")
m = re.search(r'sweeproute-shared-core = \{ package = "sweeproute-core".*?rev = "([0-9a-f]{40})"', cargo)
if not m:
    errors.append("workspace Cargo.toml: sweeproute-shared-core alias with exact rev pin missing")
    rev = None
else:
    rev = m.group(1)
    for rel in ["CONTRACTS.md", "docs/CLOUD-STANDARD-RECORD.md"]:
        if rev not in read(rel):
            errors.append(f"{rel}: pinned core rev {rev} not recorded (C13.R1 same-rev record)")

# 2. Deleted local evm crate stays deleted and unreferenced.
if (ROOT / "crates/evm").exists():
    errors.append("crates/evm exists again: EVM primitives live in shared core (C12.E2)")
for rel in ["Cargo.toml", "README.md"]:
    if "sweeproute-evm" in read(rel):
        errors.append(f"{rel}: references deleted sweeproute-evm crate")
for toml in list(ROOT.glob("crates/*/Cargo.toml")) + list(ROOT.glob("adapters/*/Cargo.toml")):
    if "sweeproute-evm" in toml.read_text():
        errors.append(f"{toml.relative_to(ROOT)}: references deleted sweeproute-evm crate")

# 3. Hash pin single source (C12.R1): the init-code hash literal lives
# only in shared core. In cloud the sole permitted occurrence is the
# golden assertion in crates/core/src/evm.rs tests, which this gate
# reads to learn the value (so the gate itself carries no copy) and
# then bans everywhere else: code, wrangler/config, CI, docs. Any
# 64-hex literal in config/CI/docs is banned outright, which also
# keeps every stale/intermediate pin out of those files.
GOLDEN_FILE = "crates/core/src/evm.rs"
gm = re.search(
    r"VERIFIED_INIT_CODE_HASH,\s*\"(0x[0-9a-fA-F]{64})\"",
    read(GOLDEN_FILE),
)
golden_hash = gm.group(1).lower() if gm else None
if golden_hash is None:
    errors.append(f"{GOLDEN_FILE}: golden hash assertion missing (C12.E2)")
for base in ["crates", "adapters", "docs", ".github", "scripts"]:
    for f in (ROOT / base).rglob("*"):
        if not f.is_file() or f.suffix not in {".rs", ".toml", ".yml", ".yaml", ".md", ".py", ".json"}:
            continue
        rel = str(f.relative_to(ROOT))
        if rel == "scripts/check_core_duplication.py":
            continue
        text = f.read_text(errors="ignore")
        if golden_hash and rel not in (GOLDEN_FILE, "docs/STANDARD.md") and golden_hash in text.lower():
            errors.append(f"{rel}: init-code hash literal outside the golden assertion (single source is shared core, C12.R1)")
        if re.search(r"INIT_CODE_HASH\s*=\s*\"0x[0-9a-fA-F]{64}\"", text):
            errors.append(f"{rel}: INIT_CODE_HASH assigned a literal (single source is shared core, C12.R1)")
        if f.suffix != ".rs" and rel != "docs/STANDARD.md" and re.search(r"0x[0-9a-fA-F]{64}", text):
            errors.append(f"{rel}: 64-hex literal in config/CI/docs (hash pin is single-sourced in shared core, C12.R1)")
for rel in ["CONTRACTS.md", "README.md", "Cargo.toml"]:
    if re.search(r"0x[0-9a-fA-F]{64}", read(rel)):
        errors.append(f"{rel}: 64-hex literal in docs/config (hash pin is single-sourced in shared core, C12.R1)")

# 3b. No re-declared constants.
for base in ["crates", "adapters"]:
    for f in (ROOT / base).rglob("*.rs"):
        rel = str(f.relative_to(ROOT))
        text = f.read_text()
        if re.search(r"const (VERIFIED_INIT_CODE_HASH|VERIFIED_INIT_CODE_HASH_BYTES|MAX_PLATFORM_FLAT_USD_MICROS|MAX_PLATFORM_FEE_BPS|MAX_OPERATOR_FEE_BPS|MAX_BATCH_SIZE|BPS_DENOMINATOR|USD_MICROS_SCALE|BASE_MAINNET_USDC|BASE_SEPOLIA_USDC|BSC_MAINNET_USDT|BSC_TESTNET_USDT)\s*:", text):
            errors.append(f"{rel}: re-declares a shared-core constant (C12.R1)")
        # 4. Core symbol definitions outside facade re-export files.
        if rel not in FACADE:
            for sym in CORE_SYMBOLS:
                if re.search(rf"\bfn {sym}\s*\(", text):
                    errors.append(f"{rel}: defines core symbol {sym} outside facade (ratchet-zero, C13.E1)")
            # Type definitions for shared-core types banned outside facade.
            if re.search(r"\b(struct|impl)\s+RateLimiter\b", text):
                errors.append(f"{rel}: defines RateLimiter type outside facade — migrated to shared core ratelimit (#63, C13.RateLimiter)")
            # Fee arithmetic outside facade/tests is a money rule in an adapter.
            if "tests" not in f.parts and re.search(r"/\s*(10_000|BPS_DENOMINATOR)\b", text):
                errors.append(f"{rel}: bps fee arithmetic outside facade/core (C13.E1)")

# 4b. Pinned token addresses are core constants (CORE-7): the literal
# may appear only in test assertions, never in production code.
TOKEN_LITERALS = [
    "833589fcd6edb6e08f4c7c32d4f71b54bda02913",
    "036cbd53842c5426634e7929541ec2318f3dcf7e",
    "55d398326f99059ff775485246999027b3197955",
    "337610d27c682e347c9cd60bd4b3b107c9d34ddd",
]
for base in ["crates", "adapters"]:
    for f in (ROOT / base).rglob("*.rs"):
        if "tests" in f.parts or f.name.endswith("_tests.rs") or f.name == "tests.rs":
            continue
        prod = f.read_text().split("#[cfg(test)]")[0].lower()
        for lit in TOKEN_LITERALS:
            if lit in prod:
                errors.append(f"{f.relative_to(ROOT)}: pinned token address literal in production code (single source is shared core, CORE-7)")

# 5. Facade actually re-exports core (not a local copy in disguise).
for rel, needle in [
    ("crates/core/src/webhook_url.rs", "sweeproute_shared_core::ssrf"),
    ("crates/core/src/evm.rs", "sweeproute_shared_core::evm"),
    ("crates/core/src/lib.rs", "sweeproute_shared_core::fees::quote_split"),
    ("crates/core/src/lib.rs", "pub use sweeproute_shared_core::constants::VERIFIED_INIT_CODE_HASH"),
]:
    if needle not in read(rel):
        errors.append(f"{rel}: facade re-export missing: {needle}")

# 6. Waiver rows + vocabulary record present.
std_doc = read("docs/CLOUD-STANDARD-RECORD.md")
for needle in ["alloy", "tokio", "worker", "WASM waiver",
               "merchant", "invoice", "operator", "CORE-1", "CORE-9"]:
    if needle not in std_doc:
        errors.append(f"docs/CLOUD-STANDARD-RECORD.md: missing standardization record: {needle}")

# 6a. Cloud is Worker-only (owner-approved Axum removal, 2026-12-26):
# the Axum gateway lives in sweeproute-node, never back in cloud.
for rel in ["crates/api-http", "crates/db-postgres", "adapters/server"]:
    if (ROOT / rel).exists():
        errors.append(f"{rel} exists again: cloud is Worker-only, Axum gateway is node-side")
if "axum" in read("Cargo.toml"):
    errors.append("Cargo.toml: axum dependency returned to cloud (Worker-only)")

# 6b. Standard parity (STD-8): verbatim STANDARD.md present with every
# STD heading; the old cloud-only name must not return.
std_text = read("docs/STANDARD.md")
for n in range(1, 11):
    if f"## STD-{n} " not in std_text and f"## STD-{n} —" not in std_text:
        errors.append(f"docs/STANDARD.md: missing STD-{n} heading (STD-8 verbatim parity)")
if (ROOT / "docs/STANDARDIZATION.md").exists():
    errors.append("docs/STANDARDIZATION.md exists again: standard is docs/STANDARD.md (STD-8)")

# 7. No deferred copies remain: #62 migrated HMAC/ct_eq to shared core
# via secret_util (C14) and #63 migrated the rate limiter to shared
# core ratelimit (CORE-8). The list stays empty; adding a deferred copy
# back requires a clause, not a silent half-migration.
for rel, needle in []:
    if needle not in read(rel):
        errors.append(f"{rel}: deferred copy {needle!r} vanished without its lane (#62/#63)")

if errors:
    print("CORE DUPLICATION GATE FAILED (ratchet-zero):")
    for e in errors:
        print(" -", e)
    sys.exit(1)
print(f"CORE DUPLICATION GATE OK (pinned core rev {rev}, zero duplicates outside facade)")
