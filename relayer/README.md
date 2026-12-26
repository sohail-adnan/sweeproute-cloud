# SweepRoute testnet relayer (gas-only)

Permanent source for the Base Sepolia gas-only relayer (C22.E4). Deploy
from this file, never from an env-blob copy: Coolify application with
`RELAYER_AUTH_TOKEN`, `RELAYER_PRIVATE_KEY` (testnet gas wallet only),
`RELAYER_RPC_URL`, `BASE_SEPOLIA_FACTORY` and a persistent volume for the SQLite
idempotency store in the vault/env. Allowlist: chain 84532, factory
only, `sweepMany` only, value 0, bearer auth, idempotency row before
broadcast. Every RPC call sends `User-Agent: sweeproute-relayer/1.0`.

BSC testnet (chain 97) is off by default and joins the allowlist only
when `BSC_TESTNET_FACTORY` is set to the deployed, proven non-zero
factory and `BSC_TESTNET_RPC_URL` is set; mainnet is always rejected.
Do not set those env vars until the chain-97 factory proof exists.
Allowlist tests: `python3 relayer/test_relayer_multichain.py` (no
network, no broadcast).
