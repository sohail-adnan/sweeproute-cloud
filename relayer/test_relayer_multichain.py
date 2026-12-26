#!/usr/bin/env python3
"""Allowlist tests for the testnet relayer (docs/RELAYER-TESTNET.md s4).

No network, no broadcast, throwaway signer (private key value 1).
Chain 97 must be OFF unless BSC_TESTNET_FACTORY is set non-zero;
mainnet chain 56 must always be rejected.
"""
import importlib.util
import os
import pathlib
import tempfile

BASE_FACTORY = "0x1b09B1021B09C129F07267a1B3dc30c00702d7C0"
BSC_FACTORY = "0x3f7a647a62333b4402073419cc7c3549948a60d0"
DATA = ("0xde7b4662" + (32).to_bytes(32, "big").hex()
        + (1).to_bytes(32, "big").hex() + "0" * 64 * 9
        + (1).to_bytes(32, "big").hex())


def load_relayer(bsc_factory):
    os.environ.update(
        RELAYER_RPC_URL="http://127.0.0.1:1",
        BASE_SEPOLIA_FACTORY=BASE_FACTORY,
        BSC_TESTNET_RPC_URL="http://127.0.0.1:2",
        BSC_TESTNET_FACTORY=bsc_factory,
        RELAYER_AUTH_TOKEN="t" * 40,
        RELAYER_PRIVATE_KEY="0" * 63 + "1",
        RELAYER_DB=tempfile.mktemp(suffix=".db"),
    )
    spec = importlib.util.spec_from_file_location(
        "relayer", pathlib.Path(__file__).with_name("relayer.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, mod.Relayer()


def check(rel, chain, to, ok):
    try:
        rel.validate({"chainId": chain, "to": to, "value": "0", "data": DATA})
        assert ok, (chain, to)
    except ValueError:
        assert not ok, (chain, to)


# Default: BSC factory unset/zero -> chain 97 not allowlisted.
for off in ("", "0x" + "0" * 40):
    _, rel = load_relayer(off)
    assert sorted(rel.chains) == [84532], rel.chains
    check(rel, 97, BSC_FACTORY, False)
    check(rel, 84532, BASE_FACTORY, True)

# Enabled: non-zero BSC factory -> 97 allowlisted for that factory only.
mod, rel = load_relayer(BSC_FACTORY)
assert sorted(rel.chains) == [97, 84532], rel.chains
check(rel, 97, BSC_FACTORY, True)
check(rel, 84532, BASE_FACTORY, True)
check(rel, 97, BASE_FACTORY, False)   # cross-chain factory
check(rel, 84532, BSC_FACTORY, False)  # cross-chain factory
check(rel, 56, BSC_FACTORY, False)    # BSC mainnet always rejected
check(rel, 8453, BASE_FACTORY, False)  # Base mainnet always rejected

raw, tx_hash = mod.build_signed_legacy_tx(
    rel.priv, 0, 100_000_000, 500_000, BSC_FACTORY,
    bytes.fromhex(DATA[2:]), 97)
assert tx_hash.startswith("0x") and len(tx_hash) == 66 and raw
cols = [r[1] for r in rel.db.execute("PRAGMA table_info(submissions)")]
assert "chain_id" in cols
print("OK: relayer allowlist 84532 always, 97 only with non-zero "
      "BSC_TESTNET_FACTORY, mainnet rejected, legacy BSC signing")
