#!/usr/bin/env python3
"""SweepRoute testnet gas-only relayer.

Fail-closed rules (docs/RELAYER-TESTNET.md, cloud PR #73):
- Bearer RELAYER_AUTH_TOKEN mandatory, constant-time compare.
- Allowlist only: enabled chains (84532 always; 97 only with full BSC config),
  to == chain's allowlisted factory, value "0", calldata selector sweepMany
  0xde7b4662, 1..50 items, minNetAmount > 0.
- Persistent SQLite idempotency: row (key, payload hash, nonce, signed raw
  tx, tx hash, chain_id) inserted BEFORE broadcast. Replay of same key+payload
  returns the same tx hash and at most rebroadcasts the identical signed raw tx
  on that chain's RPC (same nonce/hash, cannot double-spend). Same key,
  different payload = 409.
- One signer, submissions serialised by a lock; nonce store is scoped by
  (chain_id, signer_address): rows from a rotated/legacy signer never seed
  the current signer's nonce (2026-12-27 stale-nonce gap). When the stored
  nonce is ahead of eth_getTransactionCount(pending) and that stored tx is
  unknown on chain, it may be dropped or still live in another mempool, so
  a new key is refused 503 (nonce gap unresolved) rather than racing a
  different payload at the same nonce; only replay of the original key
  rebroadcasts the identical raw tx to fill the gap. Replay whose nonce
  was consumed by a replacement is terminal 410 (superseded), never a
  502 retry loop.
- Gas capped; testnet only. Secrets come from env (Coolify vault) only and
  are never logged. Health returns no address/balance detail.
"""
import hashlib
import hmac
import http.server
import json
import os
import sqlite3
import sys
import threading
import time
import urllib.request

from eth_account import Account
from eth_keys import keys
from eth_utils import keccak, to_checksum_address
import rlp as _rlp

CHAIN_ID = 84532
BASE_SEPOLIA_CHAIN_ID = 84532
BSC_TESTNET_CHAIN_ID = 97
SELECTOR = "0xde7b4662"
WORDS_PER_ITEM = 10
MAX_BODY = 64 * 1024
MAX_GAS_LIMIT = 1_500_000
MAX_FEE_WEI = int(os.environ.get("MAX_FEE_GWEI", "2")) * 10**9
# Permanent explicit outbound identity (C22.E4): public RPC edge filters
# reject the Python default user agent with HTTP 403.
USER_AGENT = "sweeproute-relayer/1.0"


class TxSuperseded(Exception):
    """Nonce consumed by another tx; this raw tx can never mine."""

def keccak256(data: bytes) -> bytes:
    return keccak(data)


def sign_hash(priv: int, digest: bytes):
    sig = keys.PrivateKey(priv.to_bytes(32, "big")).sign_msg_hash(digest)
    return sig.v, sig.r, sig.s


def rlp(x) -> bytes:
    return _rlp.encode(x)


def build_signed_tx(priv, nonce, max_prio, max_fee, gas, to, data: bytes, chain_id: int = CHAIN_ID):
    signed = Account.sign_transaction(
        {
            "type": 2,
            "chainId": chain_id,
            "nonce": nonce,
            "maxPriorityFeePerGas": max_prio,
            "maxFeePerGas": max_fee,
            "gas": gas,
            "to": to_checksum_address(to),
            "value": 0,
            "data": data,
        },
        priv.to_bytes(32, "big"),
    )
    return bytes(signed.raw_transaction), "0x" + signed.hash.hex()


def build_signed_legacy_tx(priv, nonce, gas_price, gas, to, data: bytes, chain_id: int):
    signed = Account.sign_transaction(
        {
            "chainId": chain_id,
            "nonce": nonce,
            "gasPrice": gas_price,
            "gas": gas,
            "to": to_checksum_address(to),
            "value": 0,
            "data": data,
        },
        priv.to_bytes(32, "big"),
    )
    return bytes(signed.raw_transaction), "0x" + signed.hash.hex()

# --- config / store ---
def env(name):
    v = os.environ.get(name, "").strip()
    if not v: raise SystemExit(f"FATAL: {name} required (vault env only)")
    return v

def _is_nonzero_address(addr: str) -> bool:
    addr_l = addr.lower()
    if len(addr_l) != 42 or not addr_l.startswith("0x"):
        return False
    try:
        return int(addr_l[2:], 16) != 0
    except ValueError:
        return False

class Relayer:
    def __init__(self):
        self.chains = {
            BASE_SEPOLIA_CHAIN_ID: {
                "rpc": env("RELAYER_RPC_URL"),
                "factory": env("BASE_SEPOLIA_FACTORY").lower(),
            }
        }
        bsc_enable = os.environ.get("RELAYER_ENABLE_BSC_TESTNET", "").strip()
        bsc_rpc = os.environ.get("BSC_TESTNET_RPC_URL", "").strip()
        bsc_factory = os.environ.get("BSC_TESTNET_FACTORY", "").strip()
        if bsc_enable or bsc_rpc or bsc_factory:
            if bsc_enable == "0" and not bsc_rpc and not bsc_factory:
                pass
            elif bsc_enable == "1" and bsc_rpc and _is_nonzero_address(bsc_factory):
                self.chains[BSC_TESTNET_CHAIN_ID] = {
                    "rpc": bsc_rpc,
                    "factory": bsc_factory.lower(),
                }
            else:
                raise SystemExit("FATAL: partial or invalid BSC testnet config")
        self.token = env("RELAYER_AUTH_TOKEN")
        if len(self.token) < 32: raise SystemExit("FATAL: RELAYER_AUTH_TOKEN too short")
        key = env("RELAYER_PRIVATE_KEY").lower().removeprefix("0x")
        try:
            self.priv = int(key, 16)
            acct = Account.from_key(self.priv.to_bytes(32, "big"))
        except Exception:
            raise SystemExit("FATAL: bad relayer key")
        self.address = acct.address.lower()
        db_path = os.environ.get("RELAYER_DB", "/data/relayer.db")
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS submissions ("
            "idem_key TEXT PRIMARY KEY, payload_hash TEXT NOT NULL, "
            "nonce INTEGER NOT NULL, raw_tx TEXT NOT NULL, tx_hash TEXT NOT NULL, "
            "created INTEGER NOT NULL, chain_id INTEGER NOT NULL DEFAULT 84532, "
            "signer_address TEXT NOT NULL DEFAULT '')")
        cols = {row[1] for row in self.db.execute("PRAGMA table_info(submissions)").fetchall()}
        if "chain_id" not in cols:
            self.db.execute("ALTER TABLE submissions ADD COLUMN chain_id INTEGER NOT NULL DEFAULT 84532")
        if "signer_address" not in cols:
            # Legacy rows keep signer '' (unknown): they can still replay
            # their identical raw tx, but never seed any signer's nonce.
            self.db.execute("ALTER TABLE submissions ADD COLUMN signer_address TEXT NOT NULL DEFAULT ''")
        self.db.commit()
        self.lock = threading.Lock()
        self.hits = {}  # ip -> [timestamps], small in-memory rate limit

    def rpc_call(self, chain_id, method, params):
        req = urllib.request.Request(self.chains[chain_id]["rpc"], method="POST",
            data=json.dumps({"jsonrpc":"2.0","id":1,"method":method,"params":params}).encode(),
            headers={"Content-Type":"application/json","User-Agent":USER_AGENT})
        with urllib.request.urlopen(req, timeout=20) as resp:
            out = json.loads(resp.read())
        if "error" in out: raise RuntimeError(f"rpc {method}: {out['error'].get('message','error')}")
        return out["result"]

    def validate(self, payload):
        chain_id = payload.get("chainId")
        if not isinstance(chain_id, int) or isinstance(chain_id, bool) or chain_id not in self.chains:
            raise ValueError("chainId not allowlisted")
        factory = self.chains[chain_id]["factory"]
        if str(payload.get("to","")).lower() != factory: raise ValueError("to not allowlisted")
        if str(payload.get("value")) != "0": raise ValueError("value must be 0")
        data = str(payload.get("data","")).lower()
        if not data.startswith(SELECTOR): raise ValueError("only sweepMany selector")
        body = data[10:]
        if len(body) < 128 or len(body) % 64: raise ValueError("malformed calldata")
        if int(body[0:64],16) != 32: raise ValueError("bad ABI offset")
        count = int(body[64:128],16)
        if not (1 <= count <= 50): raise ValueError("bad batch count")
        if len(body) != (2 + count*WORDS_PER_ITEM)*64: raise ValueError("ABI length mismatch")
        for i in range(count):
            word = body[(2 + i*WORDS_PER_ITEM + 9)*64:(2 + i*WORDS_PER_ITEM + 10)*64]
            if int(word,16) == 0: raise ValueError("minNetAmount == 0")
        return data

    def submit(self, payload, idem_key):
        data = self.validate(payload)  # 422 before any store/RPC touch
        chain_id = payload["chainId"]
        factory = self.chains[chain_id]["factory"]
        payload_hash = hashlib.sha256(json.dumps(
            {"chainId":chain_id,"to":factory,"value":"0","data":data},
            sort_keys=True).encode()).hexdigest()
        with self.lock:
            row = self.db.execute("SELECT payload_hash, raw_tx, tx_hash, chain_id FROM submissions WHERE idem_key=?",
                                  (idem_key,)).fetchone()
            if row:
                if row[0] != payload_hash: return 409, {"error":"idempotency key reused with different payload"}
                replay_chain = row[3]
                if replay_chain not in self.chains: return 502, {"error":"stored chain not enabled; retry after config restore"}
                receipt = self.rpc_call(replay_chain, "eth_getTransactionReceipt", [row[2]])
                if receipt is None:
                    try:
                        self._broadcast(replay_chain, row[1], row[2])  # identical raw tx; same nonce/hash
                    except TxSuperseded:
                        return 410, {"error": "tx superseded; nonce consumed, use a new Idempotency-Key"}
                return 200, {"txHash": row[2]}
            # Pre-broadcast checks; failures here insert nothing (4xx/5xx per class).
            try:
                est = int(self.rpc_call(chain_id, "eth_estimateGas",
                    [{"from":self.address,"to":factory,"value":"0x0","data":data}]), 16)
            except RuntimeError as exc:
                if "revert" in str(exc).lower():
                    return 422, {"error":"sweep would revert; nothing broadcast"}
                raise
            gas = min(int(est*1.25) + 5000, MAX_GAS_LIMIT)
            if est > MAX_GAS_LIMIT: return 422, {"error":"gas estimate over cap"}
            if chain_id == BSC_TESTNET_CHAIN_ID:
                gas_price = int(self.rpc_call(chain_id, "eth_gasPrice", []), 16)
                if gas_price > MAX_FEE_WEI: return 502, {"error":"gas price over cap; retry same key"}
                max_cost_per_gas = gas_price
            else:
                block = self.rpc_call(chain_id, "eth_getBlockByNumber", ["latest", False])
                base = int(block.get("baseFeePerGas","0x0"), 16)
                try: prio = int(self.rpc_call(chain_id, "eth_maxPriorityFeePerGas", []), 16)
                except Exception: prio = 1_000_000
                prio = min(prio, 10**9)
                max_fee = min(2*base + prio, MAX_FEE_WEI)
                if base + prio > MAX_FEE_WEI: return 502, {"error":"gas price over cap; retry same key"}
                max_cost_per_gas = max_fee
            balance = int(self.rpc_call(chain_id, "eth_getBalance", [self.address, "latest"]), 16)
            if balance < gas * max_cost_per_gas: return 422, {"error":"relayer gas balance too low"}
            rpc_chain = int(self.rpc_call(chain_id, "eth_chainId", []), 16)
            if rpc_chain != chain_id:
                return 502, {"error": "rpc chainId mismatch; nothing broadcast, retry same key"}
            pending = int(self.rpc_call(chain_id, "eth_getTransactionCount", [self.address, "pending"]), 16)
            nonce = self._next_nonce(chain_id, pending)
            if nonce is None:
                return 503, {"error": "nonce gap unresolved; replay the original Idempotency-Key first"}
            if chain_id == BSC_TESTNET_CHAIN_ID:
                raw, tx_hash = build_signed_legacy_tx(self.priv, nonce, gas_price, gas,
                                                      factory, bytes.fromhex(data[2:]), chain_id)
            else:
                raw, tx_hash = build_signed_tx(self.priv, nonce, prio, max_fee, gas,
                                               factory, bytes.fromhex(data[2:]), chain_id)
            # Persist BEFORE broadcast: crash/replay can only ever resend this tx.
            self.db.execute(
                "INSERT INTO submissions (idem_key, payload_hash, nonce, raw_tx, tx_hash, created, chain_id, signer_address) VALUES (?,?,?,?,?,?,?,?)",
                (idem_key, payload_hash, nonce, "0x"+raw.hex(), tx_hash, int(time.time()), chain_id, self.address))
            self.db.commit()
            try:
                self._broadcast(chain_id, "0x"+raw.hex(), tx_hash)
            except TxSuperseded:
                return 410, {"error": "tx superseded; nonce consumed, use a new Idempotency-Key"}
            return 200, {"txHash": tx_hash}

    def _next_nonce(self, chain_id, pending):
        row = self.db.execute(
            "SELECT nonce, tx_hash FROM submissions "
            "WHERE chain_id=? AND signer_address=? ORDER BY nonce DESC LIMIT 1",
            (chain_id, self.address)).fetchone()
        if row is None or row[0] < pending:
            return pending
        if row[0] + 1 == pending:
            return pending
        # Store ahead of chain: visible tx keeps store ahead. Unknown tx
        # may be dropped or live in another mempool; handing its nonce to
        # a different payload races it and strands the loser. Refuse new
        # keys (None -> 503); original-key replay fills the gap safely.
        seen = self.rpc_call(chain_id, "eth_getTransactionByHash", [row[1]])
        return row[0] + 1 if seen is not None else None

    def _broadcast(self, chain_id, raw_tx, expected_hash=None):
        try:
            returned = self.rpc_call(chain_id, "eth_sendRawTransaction", [raw_tx])
            if expected_hash and str(returned).lower() != expected_hash.lower():
                # RPC accepted something else (or lied): outcome unknown,
                # caller gets 502 and replays the identical raw tx.
                raise RuntimeError("rpc returned unexpected tx hash")
        except Exception as exc:
            msg = str(exc).lower()
            if "already known" in msg or "already imported" in msg: return
            if ("nonce too low" in msg or "nonce already used" in msg
                    or "replacement fee too low" in msg
                    or "replacement transaction underpriced" in msg):
                raise TxSuperseded(msg) from exc
            # Ambiguous after possible broadcast -> caller sees 502 (unknown),
            # replay with same key rebroadcasts the identical raw tx.
            raise

def make_handler(rel):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def _json(self, code, obj):
            raw = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(raw)))
            self.end_headers(); self.wfile.write(raw)
        def do_GET(self):
            if self.path in ("/healthz","/health"):
                return self._json(200, {"status":"ok","chainId":CHAIN_ID,"chainIds":sorted(rel.chains.keys())})
            return self._json(404, {"error":"not found"})
        def do_POST(self):
            if self.path != "/submit": return self._json(404, {"error":"not found"})
            now = time.time()
            hits = [t for t in rel.hits.get(self.client_address[0],[]) if now-t < 60]
            if len(hits) >= 30: return self._json(429, {"error":"rate limited"})
            hits.append(now); rel.hits[self.client_address[0]] = hits
            if not hmac.compare_digest(self.headers.get("Authorization",""),
                                       f"Bearer {rel.token}"):
                return self._json(401, {"error":"unauthorized"})
            length = int(self.headers.get("Content-Length","0") or 0)
            if length <= 0 or length > MAX_BODY:
                return self._json(422, {"error":"bad body size"})
            try: payload = json.loads(self.rfile.read(length))
            except Exception: return self._json(422, {"error":"bad json"})
            idem = self.headers.get("Idempotency-Key","").strip()
            if not idem or len(idem) > 200:
                return self._json(422, {"error":"Idempotency-Key required"})
            if payload.get("idempotencyKey") not in (None, idem):
                return self._json(422, {"error":"idempotency key mismatch"})
            try:
                code, obj = rel.submit(payload, idem)
                return self._json(code, obj)
            except ValueError as exc:
                return self._json(422, {"error":str(exc)})
            except Exception:
                return self._json(502, {"error":"broadcast outcome unknown; retry same Idempotency-Key"})
    return H

if __name__ == "__main__":
    rel = Relayer()
    port = int(os.environ.get("PORT","8090"))
    print(f"sweeproute-relayer-testnet listening :{port} chains {sorted(rel.chains.keys())}", flush=True)
    http.server.ThreadingHTTPServer(("0.0.0.0",port), make_handler(rel)).serve_forever()
