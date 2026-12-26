#!/usr/bin/env python3
"""Unit tests for multi-chain testnet relayer (stdlib only, no network)."""
import io
import json
import os
import pathlib
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "relayer"))
import relayer  # noqa: E402

BASE_FACTORY = "0x1111111111111111111111111111111111111111"
BSC_FACTORY = "0x2222222222222222222222222222222222222222"
ZERO_ADDR = "0x" + "00" * 20
THROWAWAY_PRIV_INT = 0x5A7  # throwaway in-process test key; never printed


def _sample_calldata(min_net_amount: int = 1) -> str:
    words = [0] * (2 + relayer.WORDS_PER_ITEM)
    words[0] = 32
    words[1] = 1
    words[2 + 9] = min_net_amount
    return relayer.SELECTOR + "".join(f"{w:064x}" for w in words)


def _decode_rlp_list(raw: bytes):
    assert raw[0] >= 0xC0, "expected RLP list"
    if raw[0] <= 0xF7:
        off, length = 1, raw[0] - 0xC0
    else:
        ll = raw[0] - 0xF7
        off = 1 + ll
        length = int.from_bytes(raw[1:off], "big")
    end = off + length
    items = []
    pos = off
    while pos < end:
        b = raw[pos]
        if b < 0x80:
            items.append(raw[pos:pos + 1])
            pos += 1
        elif b <= 0xB7:
            ln = b - 0x80
            items.append(raw[pos + 1:pos + 1 + ln])
            pos += 1 + ln
        elif b <= 0xBF:
            ll = b - 0xB7
            ln = int.from_bytes(raw[pos + 1:pos + 1 + ll], "big")
            items.append(raw[pos + 1 + ll:pos + 1 + ll + ln])
            pos += 1 + ll + ln
        else:
            raise AssertionError(f"unexpected nested list byte {b:#x}")
    assert pos == end
    return items


class TestRelayerMultichain(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "relayer.db")
        self.base_env = {
            "RELAYER_RPC_URL": "http://base-rpc.invalid",
            "BASE_SEPOLIA_FACTORY": BASE_FACTORY,
            "RELAYER_AUTH_TOKEN": "t" * 32,
            "RELAYER_PRIVATE_KEY": f"{THROWAWAY_PRIV_INT:064x}",
            "RELAYER_DB": self.db_path,
        }

    def tearDown(self):
        self.tmp.cleanup()

    def _make_relayer(self, extra_env=None):
        env = dict(self.base_env)
        if extra_env:
            env.update(extra_env)
        with mock.patch.dict(os.environ, env, clear=True):
            return relayer.Relayer()

    def test_default_bsc_payload_rejected(self):
        rel = self._make_relayer()
        self.assertEqual(sorted(rel.chains.keys()), [84532])
        with self.assertRaises(ValueError):
            rel.validate({
                "chainId": 97,
                "to": BSC_FACTORY,
                "value": "0",
                "data": _sample_calldata(),
            })

    def test_partial_bsc_config_fatal(self):
        partials = [
            {"RELAYER_ENABLE_BSC_TESTNET": "1"},
            {"RELAYER_ENABLE_BSC_TESTNET": "1", "BSC_TESTNET_RPC_URL": "http://bsc-rpc.invalid"},
            {"RELAYER_ENABLE_BSC_TESTNET": "1", "BSC_TESTNET_RPC_URL": "http://bsc-rpc.invalid", "BSC_TESTNET_FACTORY": ZERO_ADDR},
            {"RELAYER_ENABLE_BSC_TESTNET": "1", "BSC_TESTNET_RPC_URL": "http://bsc-rpc.invalid", "BSC_TESTNET_FACTORY": "not-an-addr"},
            {"BSC_TESTNET_RPC_URL": "http://bsc-rpc.invalid", "BSC_TESTNET_FACTORY": BSC_FACTORY},
            {"RELAYER_ENABLE_BSC_TESTNET": "true", "BSC_TESTNET_RPC_URL": "http://bsc-rpc.invalid", "BSC_TESTNET_FACTORY": BSC_FACTORY},
        ]
        for extra in partials:
            with self.subTest(extra=sorted(extra.keys())):
                with self.assertRaises(SystemExit):
                    self._make_relayer(extra)

    def test_enabled_bsc_validate_and_wrong_factory_rejected(self):
        rel = self._make_relayer({
            "RELAYER_ENABLE_BSC_TESTNET": "1",
            "BSC_TESTNET_RPC_URL": "http://bsc-rpc.invalid",
            "BSC_TESTNET_FACTORY": BSC_FACTORY,
        })
        self.assertEqual(sorted(rel.chains.keys()), [97, 84532])
        data = _sample_calldata()
        self.assertEqual(
            rel.validate({"chainId": 97, "to": BSC_FACTORY.upper(), "value": "0", "data": data}),
            data,
        )
        with self.assertRaises(ValueError):
            rel.validate({"chainId": 97, "to": BASE_FACTORY, "value": "0", "data": data})
        with self.assertRaises(ValueError):
            rel.validate({"chainId": 84532, "to": BSC_FACTORY, "value": "0", "data": data})

    def test_legacy_tx_v_eip155_and_type2_base(self):
        data = bytes.fromhex(_sample_calldata()[2:])
        raw_bsc, _ = relayer.build_signed_legacy_tx(
            THROWAWAY_PRIV_INT, 0, 10**9, 100_000, BSC_FACTORY, data, 97
        )
        self.assertNotEqual(raw_bsc[0], 0x02)
        items = _decode_rlp_list(raw_bsc)
        self.assertEqual(len(items), 9)
        v = int.from_bytes(items[6], "big")
        self.assertIn(v, {97 * 2 + 35, 97 * 2 + 36})

        raw_base, _ = relayer.build_signed_tx(
            THROWAWAY_PRIV_INT, 0, 1_000_000, 10**9, 100_000, BASE_FACTORY, data, 84532
        )
        self.assertEqual(raw_base[0], 0x02)

    def test_bsc_gas_price_over_cap_returns_502(self):
        rel = self._make_relayer({
            "RELAYER_ENABLE_BSC_TESTNET": "1",
            "BSC_TESTNET_RPC_URL": "http://bsc-rpc.invalid",
            "BSC_TESTNET_FACTORY": BSC_FACTORY,
        })
        def fake_rpc(chain_id, method, params):
            if method == "eth_estimateGas":
                return hex(50_000)
            if method == "eth_gasPrice":
                return hex(relayer.MAX_FEE_WEI + 1)
            raise AssertionError(f"unexpected {method}")

        rel.rpc_call = fake_rpc
        code, body = rel.submit(
            {"chainId": 97, "to": BSC_FACTORY, "value": "0", "data": _sample_calldata()},
            "k-cap",
        )
        self.assertEqual(code, 502)
        self.assertIn("cap", body["error"])

    def test_per_chain_nonce_isolation_and_migration_and_replay_rpc(self):
        # Pre-populate legacy schema DB without chain_id column.
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "CREATE TABLE submissions ("
            "idem_key TEXT PRIMARY KEY, payload_hash TEXT NOT NULL, "
            "nonce INTEGER NOT NULL, raw_tx TEXT NOT NULL, tx_hash TEXT NOT NULL, "
            "created INTEGER NOT NULL)"
        )
        conn.execute(
            "INSERT INTO submissions VALUES (?,?,?,?,?,?)",
            ("old-base", "h0", 4, "0x02aa", "0xoldhash", 1000),
        )
        conn.commit()
        conn.close()

        rel = self._make_relayer({
            "RELAYER_ENABLE_BSC_TESTNET": "1",
            "BSC_TESTNET_RPC_URL": "http://bsc-rpc.invalid",
            "BSC_TESTNET_FACTORY": BSC_FACTORY,
        })
        migrated_cid = rel.db.execute(
            "SELECT chain_id FROM submissions WHERE idem_key='old-base'"
        ).fetchone()[0]
        self.assertEqual(migrated_cid, 84532)

        calls = []
        def fake_rpc(chain_id, method, params):
            calls.append((chain_id, method))
            if method == "eth_estimateGas":
                return hex(50_000)
            if method == "eth_blockNumber":
                return "0x1"
            if method == "eth_getBlockByNumber":
                return {"baseFeePerGas": hex(100_000)}
            if method == "eth_maxPriorityFeePerGas":
                return hex(100_000)
            if method == "eth_gasPrice":
                return hex(1_000_000_000)
            if method == "eth_getBalance":
                return hex(10**18)
            if method == "eth_getTransactionCount":
                return hex(0)
            if method == "eth_sendRawTransaction":
                return "0xok"
            if method == "eth_getTransactionReceipt":
                return None
            raise AssertionError(f"unexpected {method}")

        rel.rpc_call = fake_rpc
        data = _sample_calldata()
        c1, _ = rel.submit({"chainId": 84532, "to": BASE_FACTORY, "value": "0", "data": data}, "k-base-1")
        c2, _ = rel.submit({"chainId": 97, "to": BSC_FACTORY, "value": "0", "data": data}, "k-bsc-1")
        self.assertEqual((c1, c2), (200, 200))

        n_base = rel.db.execute("SELECT nonce FROM submissions WHERE idem_key='k-base-1'").fetchone()[0]
        n_bsc = rel.db.execute("SELECT nonce FROM submissions WHERE idem_key='k-bsc-1'").fetchone()[0]
        self.assertEqual(n_base, 5)
        self.assertEqual(n_bsc, 0)

        calls.clear()
        c_rep, _ = rel.submit({"chainId": 97, "to": BSC_FACTORY, "value": "0", "data": data}, "k-bsc-1")
        self.assertEqual(c_rep, 200)
        self.assertEqual(calls, [(97, "eth_getTransactionReceipt"), (97, "eth_sendRawTransaction")])

    def test_idempotency_hash_differs_by_chain(self):
        rel = self._make_relayer({
            "RELAYER_ENABLE_BSC_TESTNET": "1",
            "BSC_TESTNET_RPC_URL": "http://bsc-rpc.invalid",
            "BSC_TESTNET_FACTORY": BASE_FACTORY,  # even with identical factory address
        })
        def fake_rpc(chain_id, method, params):
            if method == "eth_estimateGas":
                return hex(50_000)
            if method == "eth_getBlockByNumber":
                return {"baseFeePerGas": hex(100_000)}
            if method == "eth_maxPriorityFeePerGas":
                return hex(100_000)
            if method == "eth_getBalance":
                return hex(10**18)
            if method == "eth_getTransactionCount":
                return hex(0)
            if method == "eth_sendRawTransaction":
                return "0xok"
            raise AssertionError(f"unexpected {method}")

        rel.rpc_call = fake_rpc
        data = _sample_calldata()
        code1, _ = rel.submit({"chainId": 84532, "to": BASE_FACTORY, "value": "0", "data": data}, "shared-key")
        code2, _ = rel.submit({"chainId": 97, "to": BASE_FACTORY, "value": "0", "data": data}, "shared-key")
        self.assertEqual(code1, 200)
        self.assertEqual(code2, 409)

    def test_healthz_returns_enabled_chain_ids_only(self):
        rel = self._make_relayer({
            "RELAYER_ENABLE_BSC_TESTNET": "1",
            "BSC_TESTNET_RPC_URL": "http://bsc-rpc.invalid",
            "BSC_TESTNET_FACTORY": BSC_FACTORY,
        })
        handler_cls = relayer.make_handler(rel)
        h = handler_cls.__new__(handler_cls)
        h.path = "/healthz"
        h.wfile = io.BytesIO()
        h.send_response = mock.MagicMock()
        h.send_header = mock.MagicMock()
        h.end_headers = mock.MagicMock()
        h.do_GET()
        body = json.loads(h.wfile.getvalue().decode())
        self.assertEqual(body, {"status": "ok", "chainId": 84532, "chainIds": [97, 84532]})


if __name__ == "__main__":
    unittest.main(verbosity=2)
