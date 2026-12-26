#!/usr/bin/env python3
"""Section-aware `tomllib` validator for adapters/cloudflare-worker/wrangler.toml (cloud #5 / C7.E1).

Modes:
- default: structural template check (required top-level fields, active D1 binding DB, non-empty
  cron trigger, verified INIT_CODE_HASH matching crates/core/src/lib.rs, all 4 RPC vars declared).
- --deploy-profile: strict pre-deploy gate invoked by scripts/deploy_worker.sh before wrangler deploy.
  Rejects placeholder/invalid D1 UUID, malformed or all-zero factories, missing/invalid HTTPS RPC URLs.
- --self-test: proves --deploy-profile catches bad UUID, bad address, http RPC, wrong hash, empty crons,
  and placeholder template, while accepting a valid populated deploy config.
"""
import pathlib
import re
import sys
import tomllib
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parent.parent
WRANGLER_PATH = ROOT / "adapters/cloudflare-worker/wrangler.toml"
CORE_LIB_PATH = ROOT / "crates/core/src/lib.rs"

ZERO_UUID = "00000000-0000-0000-0000-000000000000"
ZERO_ADDR = "0x0000000000000000000000000000000000000000"
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
HEX32_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
FACTORY_RPC_PAIRS = (
    ("BASE_FACTORY", "BASE_RPC_URL"),
    ("BASE_SEPOLIA_FACTORY", "BASE_SEPOLIA_RPC_URL"),
    ("BSC_FACTORY", "BSC_RPC_URL"),
    ("BSC_TESTNET_FACTORY", "BSC_TESTNET_RPC_URL"),
)


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def load_verified_init_hash() -> str:
    src = CORE_LIB_PATH.read_text()
    m = re.search(r'VERIFIED_INIT_CODE_HASH:\s*&str\s*=\s*"(0x[0-9a-fA-F]{64})"', src)
    if not m:
        raise RuntimeError("could not extract VERIFIED_INIT_CODE_HASH from crates/core/src/lib.rs")
    return m.group(1).lower()


def is_valid_https_url(val: str) -> bool:
    try:
        u = urllib.parse.urlparse(val.strip())
    except ValueError:
        return False
    return u.scheme == "https" and bool(u.netloc) and not u.username and not u.password


def check_config(text: str, deploy_profile: bool, verified_hash: str) -> list[str]:
    errors: list[str] = []
    try:
        cfg = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        return [f"invalid TOML: {exc}"]

    # Required top-level Wrangler fields
    for field in ("name", "main", "compatibility_date"):
        val = cfg.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"missing required top-level field: {field}")

    # Active D1 binding DB
    dbs = cfg.get("d1_databases")
    db_entry = None
    if not isinstance(dbs, list) or not dbs:
        errors.append("missing active [[d1_databases]] binding")
    else:
        for d in dbs:
            if isinstance(d, dict) and d.get("binding") == "DB":
                db_entry = d
                break
        if db_entry is None:
            errors.append('missing [[d1_databases]] entry with binding = "DB"')
        else:
            if not isinstance(db_entry.get("database_name"), str) or not db_entry["database_name"].strip():
                errors.append("d1_databases[DB] missing database_name")
            db_id = str(db_entry.get("database_id", "")).strip()
            if not UUID_RE.match(db_id):
                errors.append(f"d1_databases[DB] invalid UUID format: {db_id!r}")
            elif deploy_profile and db_id == ZERO_UUID:
                errors.append("deploy-profile: placeholder D1 database_id (00000000-...)")

    # Active non-empty cron schedule
    triggers = cfg.get("triggers")
    crons = triggers.get("crons") if isinstance(triggers, dict) else None
    if not isinstance(crons, list) or not crons or not all(isinstance(c, str) and c.strip() for c in crons):
        errors.append("missing or empty [triggers].crons schedule")

    # Section-aware [vars] checks
    v = cfg.get("vars")
    if not isinstance(v, dict):
        errors.append("missing [vars] section")
        return errors

    init_hash = str(v.get("INIT_CODE_HASH", "")).strip()
    if not HEX32_RE.match(init_hash):
        errors.append(f"invalid INIT_CODE_HASH format: {init_hash!r}")
    elif init_hash.lower() != verified_hash.lower():
        errors.append(f"INIT_CODE_HASH mismatch: got {init_hash}, verified core hash is {verified_hash}")

    active_factories = 0
    for fac_key, rpc_key in FACTORY_RPC_PAIRS:
        if fac_key not in v:
            errors.append(f"undeclared factory variable in [vars]: {fac_key}")
            continue
        if rpc_key not in v:
            errors.append(f"undeclared RPC variable in [vars]: {rpc_key}")
            continue
        fac_val = str(v[fac_key]).strip()
        rpc_val = str(v[rpc_key]).strip()
        # Every factory must be EITHER explicitly disabled (ZERO_ADDR) OR a valid 20-byte hex address
        if not ADDR_RE.match(fac_val):
            errors.append(f"invalid factory address format for {fac_key}: {fac_val!r}")
            continue
        if fac_val.lower() != ZERO_ADDR:
            active_factories += 1
            if deploy_profile:
                if not rpc_val:
                    errors.append(f"deploy-profile: {fac_key} active but {rpc_key} is empty")
                elif not is_valid_https_url(rpc_val):
                    errors.append(f"deploy-profile: {rpc_key} must be a valid https:// URL without credentials")
        elif rpc_val and not is_valid_https_url(rpc_val):
            errors.append(f"invalid RPC URL format for {rpc_key}: {rpc_val!r}")

    if deploy_profile and active_factories == 0:
        errors.append("deploy-profile: all factory addresses are disabled/zero")

    return errors


def self_test(verified_hash: str) -> None:
    tmpl = WRANGLER_PATH.read_text()
    tmpl_errs = check_config(tmpl, deploy_profile=False, verified_hash=verified_hash)
    require(not tmpl_errs, f"structural check failed on repo wrangler.toml: {tmpl_errs}")

    dp_errs = "\n".join(check_config(tmpl, deploy_profile=True, verified_hash=verified_hash))
    require("placeholder D1 database_id" in dp_errs, f"missed placeholder D1 id: {dp_errs}")
    require("all factory addresses are disabled/zero" in dp_errs, f"missed zero factories: {dp_errs}")

    bad_uuid = tmpl.replace(ZERO_UUID, "not-a-uuid")
    require(
        "invalid UUID format" in "\n".join(check_config(bad_uuid, False, verified_hash)),
        "missed invalid UUID",
    )
    bad_addr = tmpl.replace(f'BASE_FACTORY = "{ZERO_ADDR}"', 'BASE_FACTORY = "0x1234"')
    require(
        "invalid factory address format" in "\n".join(check_config(bad_addr, False, verified_hash)),
        "missed invalid factory address",
    )
    bad_hash = tmpl.replace(verified_hash, "0x" + "11" * 32)
    require(
        "INIT_CODE_HASH mismatch" in "\n".join(check_config(bad_hash, False, verified_hash)),
        "missed INIT_CODE_HASH mismatch",
    )
    bad_cron = tmpl.replace('crons = ["*/5 * * * *"]', "crons = []")
    require(
        "empty [triggers].crons" in "\n".join(check_config(bad_cron, False, verified_hash)),
        "missed empty crons",
    )
    bad_rpc = (
        tmpl.replace(ZERO_UUID, "11111111-2222-3333-4444-555555555555")
        .replace(f'BASE_SEPOLIA_FACTORY = "{ZERO_ADDR}"', 'BASE_SEPOLIA_FACTORY = "0x1111111111111111111111111111111111111111"')
        .replace('BASE_SEPOLIA_RPC_URL = ""', 'BASE_SEPOLIA_RPC_URL = "http://insecure.rpc"')
    )
    require(
        "must be a valid https:// URL" in "\n".join(check_config(bad_rpc, True, verified_hash)),
        "missed non-https RPC URL",
    )
    good = bad_rpc.replace("http://insecure.rpc", "https://sepolia.base.org")
    good_errs = check_config(good, deploy_profile=True, verified_hash=verified_hash)
    require(not good_errs, f"valid populated config rejected unexpectedly: {good_errs}")
    print("[PASS] verify_wrangler_config.py --self-test (tomllib section-aware; UUID/addr/hash/cron/https RPC/deploy-profile all verified)")


def main() -> None:
    verified_hash = load_verified_init_hash()
    if "--self-test" in sys.argv:
        self_test(verified_hash)
        return
    deploy_profile = "--deploy-profile" in sys.argv
    errs = check_config(WRANGLER_PATH.read_text(), deploy_profile=deploy_profile, verified_hash=verified_hash)
    if errs:
        print("WRANGLER CONFIG CHECK FAILED:")
        for e in errs:
            print(" -", e)
        sys.exit(1)
    mode = "deploy-profile" if deploy_profile else "template-structure"
    print(f"[PASS] verify_wrangler_config.py ({mode})")


if __name__ == "__main__":
    main()
