#!/usr/bin/env python3
"""Validates adapters/cloudflare-worker/wrangler.toml (cloud #5 / C7.E1).

Modes:
- default: structural template check (D1 binding DB, cron trigger, INIT_CODE_HASH, RPC vars declared).
- --deploy-profile: strict pre-deploy gate rejecting zero/placeholder D1 database_id, zero factories,
  and missing/empty RPC URLs (run before `wrangler deploy`).
- --self-test: proves --deploy-profile rejects the placeholder template and accepts a populated config.
"""
import pathlib
import re
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
WRANGLER_PATH = ROOT / "adapters/cloudflare-worker/wrangler.toml"
ZERO_UUID = "00000000-0000-0000-0000-000000000000"
ZERO_ADDR = "0x0000000000000000000000000000000000000000"
REQUIRED_RPCS = ("BASE_RPC_URL", "BASE_SEPOLIA_RPC_URL", "BSC_RPC_URL", "BSC_TESTNET_RPC_URL")
FACTORY_VARS = ("BASE_FACTORY", "BASE_SEPOLIA_FACTORY", "BSC_FACTORY", "BSC_TESTNET_FACTORY")


def parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        m = re.match(r'^([A-Za-z0-9_]+)\s*=\s*"([^"]*)"$', line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def check_config(text: str, deploy_profile: bool) -> list[str]:
    errors: list[str] = []
    if not re.search(r"^\[\[d1_databases\]\]$", text, re.M):
        errors.append("missing active [[d1_databases]] binding")
    if not re.search(r'^binding\s*=\s*"DB"$', text, re.M):
        errors.append('missing binding = "DB"')
    if not re.search(r"^\[triggers\]$", text, re.M) or not re.search(r"^crons\s*=\s*\[", text, re.M):
        errors.append("missing active [triggers] crons schedule")

    kv = parse_kv(text)
    if not kv.get("INIT_CODE_HASH") or kv["INIT_CODE_HASH"] == "0x" + "0" * 64:
        errors.append("missing or zero INIT_CODE_HASH")
    for rpc in REQUIRED_RPCS:
        if rpc not in kv:
            errors.append(f"undeclared RPC variable: {rpc}")

    if deploy_profile:
        db_id = kv.get("database_id", "")
        if not db_id or db_id == ZERO_UUID:
            errors.append("deploy-profile: placeholder D1 database_id (00000000-...)")
        real_factories = [v for v in FACTORY_VARS if kv.get(v, "").lower() not in ("", ZERO_ADDR)]
        if not real_factories:
            errors.append("deploy-profile: all factory addresses are zero/placeholder")
        # Require at least one configured testnet/mainnet RPC corresponding to a real factory
        for fac, rpc in zip(FACTORY_VARS, REQUIRED_RPCS):
            if kv.get(fac, "").lower() not in ("", ZERO_ADDR) and not kv.get(rpc, "").strip():
                errors.append(f"deploy-profile: {fac} configured but {rpc} is empty")
    return errors


def self_test() -> None:
    tmpl = WRANGLER_PATH.read_text()
    tmpl_errs = check_config(tmpl, deploy_profile=False)
    assert not tmpl_errs, f"structural check failed on repo wrangler.toml: {tmpl_errs}"

    # Prove deploy-profile REJECTS placeholder D1 id and zero factories
    dp_errs = check_config(tmpl, deploy_profile=True)
    joined = "\n".join(dp_errs)
    assert "placeholder D1 database_id" in joined, f"missed placeholder D1 id: {joined}"
    assert "all factory addresses are zero" in joined, f"missed zero factories: {joined}"

    # Prove deploy-profile ACCEPTS a real populated config (synthetic test values only)
    good = (
        tmpl.replace(ZERO_UUID, "11111111-2222-3333-4444-555555555555")
        .replace(
            f'BASE_SEPOLIA_FACTORY = "{ZERO_ADDR}"',
            'BASE_SEPOLIA_FACTORY = "0x1111111111111111111111111111111111111111"',
        )
        .replace('BASE_SEPOLIA_RPC_URL = ""', 'BASE_SEPOLIA_RPC_URL = "https://sepolia.base.org"')
    )
    with tempfile.NamedTemporaryFile("w", suffix=".toml") as tf:
        tf.write(good)
        tf.flush()
        good_errs = check_config(pathlib.Path(tf.name).read_text(), deploy_profile=True)
        assert not good_errs, f"populated config rejected unexpectedly: {good_errs}"
    print("[PASS] verify_wrangler_config.py --self-test (rejects placeholder D1/factories, accepts populated deploy config)")


def main() -> None:
    if "--self-test" in sys.argv:
        self_test()
        return
    deploy_profile = "--deploy-profile" in sys.argv
    errs = check_config(WRANGLER_PATH.read_text(), deploy_profile=deploy_profile)
    if errs:
        print("WRANGLER CONFIG CHECK FAILED:")
        for e in errs:
            print(" -", e)
        sys.exit(1)
    mode = "deploy-profile" if deploy_profile else "template-structure"
    print(f"[PASS] verify_wrangler_config.py ({mode})")


if __name__ == "__main__":
    main()
