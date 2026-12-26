# SweepRoute testnet relayer (gas-only)

Permanent source for the Base Sepolia gas-only relayer (C22.E4). Deploy
from this file, never from an env-blob copy: Coolify application with
`RELAYER_AUTH_TOKEN`, `RELAYER_PRIVATE_KEY` (testnet gas wallet only),
`RELAYER_RPC_URL`, `BASE_SEPOLIA_FACTORY` and a persistent volume for the SQLite
idempotency store in the vault/env. Allowlist: chain 84532, factory
only, `sweepMany` only, value 0, bearer auth, idempotency row before
broadcast. Every RPC call sends `User-Agent: sweeproute-relayer/1.0`.
