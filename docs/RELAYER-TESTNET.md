# Testnet relayer endpoint — design (lane B, 2026-12-26)

Status: **design/testnet only. A relayer source exists in-repo at
`relayer/` (`relayer/relayer.py` + `relayer/README.md`) as design/testnet
source, not deployed by this slice; no live/deploy proof is claimed here,
and `RELAYER_URL` stays empty until the proof in section 6 exists.**
Testnet only (Base Sepolia, chain 84532), free tiers only, no live money.
The cloud Worker cron sweep phase is drain-only for pre-existing confirmed
invoices until the later deletion slice; the self-hosted operator container
(node) is the relayer client for all new sweeps.

## 1. Why a separate relayer

- The Cloud Worker holds zero signing keys (CONTRACTS.md C1; `/health`
  reports `signingKeysHeld: 0`) and the node container is likewise
  zero-key. The self-hosted operator container (node) is the relayer
  *client* for all new sweeps (`src/sweeper.rs`,
  `submit_batch_via_relayer_idempotent`). The cloud Worker's relayer
  client (`adapters/cloudflare-worker/src/sweep_phase.rs`, `HttpRelayer`)
  is drain-only for pre-existing confirmed invoices until the later
  deletion slice and never handles new sweeps. A relayer server source
  exists in-repo at `relayer/relayer.py` (with `relayer/README.md`) as
  design/testnet only, not deployed by this slice.
- A Worker-side relayer (gas key as a Worker secret) is **rejected** for
  the cloud Worker: it would break C1 and put a signing key in the same
  blast radius as the public API. A *separate* relayer Worker is possible
  later, but Workers WebCrypto has no secp256k1 signing, so it needs a
  WASM signer plus D1 nonce locking — more trust surface for no MVP gain.
- The node on the mini-PC is Tailscale-only, not public. The Cloud
  Worker (public internet) therefore cannot call it directly.

## 2. Chosen MVP route (drain-only legacy for cloud; new sweeps come from the operator container): mini-PC relayer behind a named Cloudflare Tunnel

```text
Cloud Worker cron sweep phase (drain-only legacy: pre-existing confirmed invoices only)
  POST https://<relayer-hostname>/submit
  Authorization: Bearer <RELAYER_AUTH_TOKEN>   (Worker secret store)
  Idempotency-Key: <batch id>
        |
Cloudflare Tunnel (named, existing Home-Lab-server tunnel or a new
dedicated tunnel; free) -> http://127.0.0.1:<relayer-port> on alphaminds
        |
tiny relayer service (Coolify-managed on alphaminds, never a bare
container) -> Base Sepolia RPC -> SweepFactory.sweepMany(...)
```

- Tunnel hostname needs a Cloudflare zone Sohail owns
  (e.g. `relayer-testnet.<zone>`). If no suitable zone is available, the
  fallback is Tailscale Funnel (`https://<machine>.<tailnet>.ts.net`,
  free, must be enabled by Sohail in the tailnet policy) exposing only
  the relayer port. A quick tunnel (`*.trycloudflare.com`) is rejected:
  the URL changes on restart, so `RELAYER_URL` would silently rot.
- Optional second wall: Cloudflare Access with a service token on the
  tunnel hostname. That needs the Worker (drain-only client for
  pre-existing rows) to also send `CF-Access-Client-Id` /
  `CF-Access-Client-Secret` headers (two more Worker secrets, small
  `HttpRelayer` change). Bearer auth below is the required wall either
  way; Access is defence in depth, not a substitute.
- Availability is honestly mini-PC-grade: if alphaminds or the tunnel is
  down, confirmed invoices stay confirmed and unswept, visible in D1
  (`/v1/invoices` and `/v1/sweeps` are 410 Gone tombstones; the operator
  container owns merchant reads; the scheduled handler still drains)
  (fail-visible, never falsely swept).
  That is acceptable for testnet MVP, not for production.

## 3. Endpoint contract (matches the existing clients byte-for-byte)

`POST /submit`, JSON body exactly as `HttpRelayer` sends it:

```json
{ "batchId": "...", "idempotencyKey": "...", "chainId": 84532,
  "to": "0x<factory>", "value": "0", "data": "0x<sweepMany calldata>" }
```

Responses, matching `classify_relayer_http` in `crates/sweep`:

| Case | HTTP | Body | Client meaning |
|---|---|---|---|
| Broadcast (first time or replay of same key+payload) | 200 | `{"txHash":"0x<64 hex>"}` | Submitted |
| Auth/validation/allowlist refusal, before broadcast | 400/401/403/409/422 | `{"error":"..."}` | Rejected, safe to retry same key |
| Anything after possible broadcast is ambiguous | 5xx / timeout | — | Unknown, never requeue, same key only |

Never return 2xx without a real tx hash, and never return 4xx after a
broadcast may have happened. `GET /healthz` returns
`{"status":"ok","chainId":84532}` only — no address, balance or version
detail beyond that.

## 4. Relayer-side rules (all fail-closed)

1. Bearer token compared in constant time; missing/wrong = 401.
2. Allowlist, testnet only: `chainId == 84532`,
   `to == BASE_SEPOLIA_FACTORY` (the deployed factory recorded by PR;
   currently `0x1b09B1021B09C129F07267a1B3dc30c00702d7C0`, pinned to
   Circle testnet USDC), `value == "0"`, calldata selector is
   `sweepMany` only (the only calldata either client builds), calldata size capped. Anything else = 422.
   The relayer can therefore only pay gas for factory sweeps; it cannot
   redirect funds (the factory splits to the pinned recipients).
3. Idempotency store is persistent (SQLite file on a Coolify volume is
   enough for MVP): `UNIQUE(idempotency_key)`, row inserted **before**
   broadcast with payload hash + reserved nonce; same key + same payload
   returns the stored tx hash, rebroadcasting only the identical signed
   raw tx while no receipt exists; same key + different payload = 409.
   Replay whose nonce was consumed by a replacement is terminal 410
   (tx superseded; use a new Idempotency-Key), never a 502 retry loop. A crash between insert and broadcast resumes
   by checking the reserved nonce on-chain, never by blind resubmission
   under a new key.
4. One signer, one nonce stream: submissions serialised (single worker /
   mutex). The nonce store is scoped by `(chain_id, signer_address)`;
   rows from a rotated or legacy (unknown) signer never seed the current
   signer's nonce. When the stored nonce is ahead of
   `eth_getTransactionCount(pending)` and that stored tx is unknown on
   chain, it may be dropped or still live in another mempool, so a new
   key is refused 503 (nonce gap unresolved) rather than racing a
   different payload at the same nonce; only replay of the original key
   rebroadcasts the identical raw tx to fill the gap. A stored tx still
   visible on chain keeps the store ahead. The RPC `eth_chainId` must match before
   broadcast, and a broadcast returning a different tx hash is ambiguous
   (502, replay the identical raw tx), never a success. Gas capped
   (max fee + gas limit per tx, testnet values in plain config).
5. Rate limit per source and a small request-body cap; no CORS (the
   callers are the operator container for new sweeps and, drain-only
   for pre-existing rows, the Cloud Worker, server-to-server).

## 5. Secrets — vaults only, names only here

| Name | Where it lives | Who enters it |
|---|---|---|
| `RELAYER_AUTH_TOKEN` | Cloudflare Worker secret store (`wrangler secret put`) **only** to finish draining pre-existing confirmed invoices until the later deletion slice (never for new cloud sweeps), **and** the relayer's Coolify/OpenBao/SOPS secret on alphaminds — same value, two vaults, never GitHub, never this repo | Sohail |
| Relayer gas private key (testnet-only wallet, faucet-funded, holds no merchant funds) | Relayer vault on alphaminds only (Coolify secret / OpenBao / SOPS+age). Never in the Worker, node, GitHub, prompts or logs | Sohail generates + funds it |
| `API_AUTH_TOKEN` | Worker secret store only | Sohail |
| `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID` | GitHub `cloudflare-testnet` environment secrets (already present, names verified 2026-12-26) | Sohail (done) |
| Tunnel credentials | `cloudflared` on alphaminds / Cloudflare dashboard | Sohail |

Plain (non-secret) config committed by PR: `RELAYER_URL` (the tunnel
HTTPS URL; for the Worker only to finish draining pre-existing rows,
while the operator container is the relayer client for new sweeps),
`BASE_SEPOLIA_FACTORY`, public RPC URL, D1 name
`sweeproute-testnet` + `database_id` identifier.

## 6. Proof required before `RELAYER_URL` is set (in order)

1. Relayer `/healthz` reachable over the tunnel URL from outside the LAN.
2. Unauthenticated `POST /submit` = 401; wrong-chain / wrong-`to`
   payload with auth = 422; nothing broadcast.
3. One real Base Sepolia sweep through the endpoint: tx hash returned,
   receipt `status 0x1`, `to` = factory, split exact.
4. Replay of the same `Idempotency-Key` returns the same tx hash and
   broadcasts nothing new (nonce unchanged).
5. Only then, to finish draining pre-existing confirmed invoices until
   the later deletion slice (never as a going-forward sweep client; the
   operator container is the relayer client for new sweeps): set
   `RELAYER_URL` by PR and `RELAYER_AUTH_TOKEN` in the Worker secret
   store (names only; `API_AUTH_TOKEN` remains the Worker operator
   secret), dispatch the deploy workflow dry-run, then apply — each
   behind Sohail's environment approval (see
   `docs/CLOUDFLARE-TEST-PLAN.md`).
