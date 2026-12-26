# SweepRoute testnet relayer (gas-only)

Permanent source for the testnet gas-only relayer (C22.E4). Deploy
from this file, never from an env-blob copy: Coolify application with
`RELAYER_AUTH_TOKEN`, `RELAYER_PRIVATE_KEY` (testnet gas wallet only),
`RELAYER_RPC_URL`, `BASE_SEPOLIA_FACTORY` and a persistent volume for the SQLite
idempotency store in the vault/env.

Default allowlist: chain `84532` (Base Sepolia, EIP-1559 type 2), factory
only, `sweepMany` only, value 0, bearer auth, idempotency row before
broadcast. Every RPC call sends `User-Agent: sweeproute-relayer/1.0`.

Optional BSC Testnet (`97`, legacy EIP-155 type 0): enabled only when all three
are set and valid — `RELAYER_ENABLE_BSC_TESTNET=1`, `BSC_TESTNET_RPC_URL`,
and `BSC_TESTNET_FACTORY` (non-zero `0x` address). Partial config is fatal
at startup. `/healthz` returns `{"status":"ok","chainIds":[...]}` with no
addresses or balances.
