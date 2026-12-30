#!/usr/bin/env python3
"""Golden-vector and EIP-155 cross-check tests for relayer cryptography.

All private keys in this file are disposable testnet-only test keys, never funded
and never used on any live network.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "relayer"))
import relayer  # noqa: E402

# Disposable testnet-only test keys (never funded, test-only).
TEST_KEY_1 = 0x5A7
TEST_KEY_2 = int("1234567890ABCDEF" * 4, 16)

# EIP-155 published specification example key (test-only).
EIP155_TEST_KEY = int("46" * 32, 16)

SWEEP_DATA = bytes.fromhex("de7b4662" + "00" * 64)


class TestRelayerGoldenVectors(unittest.TestCase):
    def test_keccak256_golden_vectors(self):
        cases = [
            (
                b"",
                "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
            ),
            (
                b"sweeproute",
                "d8d93051607d5de6c1720dbb8070d68785cbfb91296a393bf8f250b6f7353a83",
            ),
            (
                b"\x00\xff" * 20,
                "74108b6a6f3e32e27c8c43315a3cfc6e91f21c4acfb39ab4c0841073a23fe11a",
            ),
        ]
        for data, expected_hex in cases:
            with self.subTest(data=data):
                self.assertEqual(relayer.keccak256(data).hex(), expected_hex)

    def test_sign_hash_golden_vectors(self):
        h1 = bytes.fromhex(
            "b85c1528a6b336e5047fb78c069eb182c28c8db19263a6564c6c5642ce3f9227"
        )
        h2 = bytes.fromhex(
            "6c628f639fb2ee4926330fc1311bdecdfc27803f15cc60ef2b81941fb7a7461d"
        )
        self.assertEqual(
            relayer.sign_hash(TEST_KEY_1, h1),
            (
                1,
                96008008280864731090385938994106561773638084215066049382006567323796752728580,
                40407487369165968116745171285386427378387227315397134668794393054391356202721,
            ),
        )
        self.assertEqual(
            relayer.sign_hash(TEST_KEY_2, h2),
            (
                1,
                85241879188887579855206266300858031452814087687655421493354326828149237267585,
                14343254304384588986738405139959722698359662012340437947760412156337298524526,
            ),
        )

    def test_eip155_published_signature_vector(self):
        # EIP-155 example: chainId=1, nonce=9, gasPrice=20e9, gas=21000,
        # to=0x3535...3535, value=1e18, data=b"".
        # Signing hash: 0xdaf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53
        # Expected v=37 (y_parity=0), r=0x28ef..., s=0x67cb...
        signing_hash = bytes.fromhex(
            "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53"
        )
        rec, r, s = relayer.sign_hash(EIP155_TEST_KEY, signing_hash)
        self.assertEqual(rec, 0)
        self.assertEqual(1 * 2 + 35 + (rec & 1), 37)
        self.assertEqual(
            r,
            0x28EF61340BD939BC2195FE537567866003E1A15D3C71FF63E1590620AA636276,
        )
        self.assertEqual(
            s,
            0x67CBE9D8997F761AECB703304B3800CCF555C9F3DC64214B297FB1966A3B6D83,
        )

    def test_type2_tx_golden_vectors(self):
        raw_1, hash_1 = relayer.build_signed_tx(
            TEST_KEY_1,
            7,
            1_500_000,
            2_000_000_000,
            120_000,
            "0x1111111111111111111111111111111111111111",
            SWEEP_DATA,
            84532,
        )
        self.assertEqual(
            raw_1.hex(),
            "02f8b283014a34078316e36084773594008301d4c094111111111111111111111111111111111111111180b844de7b4662"
            + "00" * 64
            + "c001a0a6138985f1e201600cb4fdf5144b9574ffee3324d5217db8e169f4b5980b5436a007513b5d64865f714b3e0a84bfbc0c8033e3477068e0d6fef4ecc879bd7a541a",
        )
        self.assertEqual(
            hash_1,
            "0xaeaadaf8375edca5ff9577c003cb9666f3c4f217ec6f02efb01c19a305761a16",
        )

        raw_2, hash_2 = relayer.build_signed_tx(
            TEST_KEY_2,
            0,
            1_000_000,
            100_000_000,
            85_000,
            "0x1111111111111111111111111111111111111111",
            b"",
            84532,
        )
        self.assertEqual(
            raw_2.hex(),
            "02f86d83014a3480830f42408405f5e10083014c089411111111111111111111111111111111111111118080c001a0b5efcaf9eebcf43ed374860146649cc3ff81928907bb53296af6f00e0253188ea06daf4e7e5e319a4df986cb54eddbd93c72d8e27100e35e5772a81462157c7bd0",
        )
        self.assertEqual(
            hash_2,
            "0x1b2e0136cccf3b9973b68180f8e7028bb931e1a8d3eb3dde6410684294170290",
        )

    def test_legacy_tx_golden_vectors(self):
        raw_1, hash_1 = relayer.build_signed_legacy_tx(
            TEST_KEY_1,
            3,
            1_000_000_000,
            100_000,
            "0x2222222222222222222222222222222222222222",
            SWEEP_DATA,
            97,
        )
        self.assertEqual(
            raw_1.hex(),
            "f8aa03843b9aca00830186a094222222222222222222222222222222222222222280b844de7b4662"
            + "00" * 64
            + "81e5a0967743585b0770f82c2dedb6070ec73f370a24a58fb74f86dc7b62a9c7471a3ea04bfb202896b53441bdc456c7a1b6ef9951d25efcc00fd16d6023eef1219d5457",
        )
        self.assertEqual(
            hash_1,
            "0x805f5b04b36ad558e23c679d793facaf54c297161ec3bf44e576f057177341aa",
        )

        raw_2, hash_2 = relayer.build_signed_legacy_tx(
            TEST_KEY_2,
            42,
            5_000_000_000,
            210_000,
            "0x2222222222222222222222222222222222222222",
            b"\xde\xad\xbe\xef",
            97,
        )
        self.assertEqual(
            raw_2.hex(),
            "f86a2a85012a05f200830334509422222222222222222222222222222222222222228084deadbeef81e5a050af50256c989a8938863a875209d4077a8ff1704afddb4797e8f328c9d5fc76a030380b7ca90e53a4d2679bd613e1ae12ddd0f03c71bb7a38483a16b3405c486c",
        )
        self.assertEqual(
            hash_2,
            "0x52b21d5dd54c5b1b0cce1871d4fab763de7ac3f8c780bbf641736588ded617c4",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
