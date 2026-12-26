#!/usr/bin/env python3
"""BSC testnet (97) dry-run readiness check. READ-ONLY: no keys, no
transactions, no spend. Verifies the pinned candidate USDT token
on-chain and reports the payer gas balance plus the exact faucet ask.

Usage: scripts/bsc_testnet_dryrun.py [payer-address]
Payer default is the public ephemeral testnet payer from lane evidence.
"""
import json
import sys
import urllib.request

RPC = "https://bsc-testnet-dataseed.bnbchain.org"
USDT = "0x337610d27c682E347C9cD60BD4b3b107C9d34dDd"
PAYER = sys.argv[1] if len(sys.argv) > 1 else \
    "0x73D221EFc47c50ba178F7399AcA1db27DAb448bD"
# contracts testnet-e2e.sh deploys mock token + factory, pays, sweeps:
# a few million gas total. Budget generously at 5,000,000 gas.
E2E_GAS_BUDGET = 5_000_000


def rpc(method, params):
    req = urllib.request.Request(
        RPC, method="POST",
        data=json.dumps({"jsonrpc": "2.0", "id": 1,
                         "method": method, "params": params}).encode(),
        headers={"Content-Type": "application/json",
                 "User-Agent": "sweeproute-bsc-dryrun/1.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        out = json.load(resp)
    if "error" in out:
        raise RuntimeError(out["error"].get("message", "rpc error"))
    return out["result"]


def call_str(to, selector):
    raw = bytes.fromhex(rpc("eth_call", [{"to": to, "data": selector},
                                         "latest"])[2:])
    length = int.from_bytes(raw[32:64], "big")
    return raw[64:64 + length].decode()


def main():
    chain = int(rpc("eth_chainId", []), 16)
    assert chain == 97, f"expected chain 97, got {chain}"
    code = rpc("eth_getCode", [USDT, "latest"])
    symbol = call_str(USDT, "0x95d89b41")
    decimals = int(rpc("eth_call", [{"to": USDT, "data": "0x313ce567"},
                                    "latest"]), 16)
    balance = int(rpc("eth_getBalance", [PAYER, "latest"]), 16)
    nonce = int(rpc("eth_getTransactionCount", [PAYER, "latest"]), 16)
    gas_price = int(rpc("eth_gasPrice", []), 16)
    est_wei = E2E_GAS_BUDGET * gas_price
    print(json.dumps({
        "event": "bsc_testnet_dryrun",
        "chain_id": chain,
        "usdt_candidate": USDT,
        "usdt_symbol": symbol,
        "usdt_decimals": decimals,
        "usdt_code_bytes": (len(code) - 2) // 2,
        "payer": PAYER,
        "payer_tbnb_wei": balance,
        "payer_nonce": nonce,
        "gas_price_wei": gas_price,
        "e2e_gas_budget": E2E_GAS_BUDGET,
        "e2e_est_cost_tbnb": est_wei / 10**18,
        "ready": balance >= est_wei and symbol == "USDT" and decimals == 18,
        "faucet_ask": "0.1 tBNB (standard drip, ample vs estimate) to payer "
                      "via official BNB Chain testnet faucet; human "
                      "captcha/account step, no burner accounts",
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
