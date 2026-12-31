# Copyright (C) 2018-2025 The python-bitcoin-utils developers
#
# This file is part of python-bitcoin-utils
#
# It is subject to the license terms in the LICENSE file found in the top-level
# directory of this distribution.
#
# No part of python-bitcoin-utils, including this file, may be copied,
# modified, propagated, or distributed except according to the terms contained
# in the LICENSE file.


"""The OP_CODESEPARATOR position in the tapscript signature hash (BIP-342).

The expected digests were computed with TaprootSignatureHash of Bitcoin Core's
functional test framework (test/functional/test_framework/script.py).
"""

import unittest

from bitcoinutils.keys import PrivateKey
from bitcoinutils.schnorr import schnorr_verify
from bitcoinutils.script import Script
from bitcoinutils.setup import setup
from bitcoinutils.transactions import Transaction, TxInput, TxOutput

# a CHECKSIGVERIFY, then an OP_CODESEPARATOR at opcode position 2, then a CHECKSIG
LEAF = Script.from_raw(
    "205cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bcad"
    "ab205cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bcac"
)
SCRIPT_PUBKEYS = [
    Script.from_raw(
        "512082f81054c4b821c395ec039f4104714068ad472a603b8beb0252c87baf3f1660"
    ),
    Script.from_raw("5120" + "11" * 32),
]
AMOUNTS = [10000, 20000]

# sighash type: digest with codesep_pos 2
DIGESTS = {
    0x00: "9acd6cdd5e02e3d2bacecee04c073c876b3eb6426f3222592069625d1b5f1498",
    0x01: "94b74e3a2c364a5e74df6aa063ac57958a985b96eb1c141647936c4103740378",
    0x02: "33650037eff02ba7af14a6a202068bd368f9464198afc45dec674aadb920dc62",
    0x03: "73d0eb9df33fa8153cba5674bae9b9f531166c66bd95daefc1a5b3b56e66cf50",
    0x81: "65a3ff9502ce43ef3670109c4277f81e941e7b2c3e7451ba777aa6317eb16af3",
    0x82: "6f7f30d3acb07d03705d9eacf7ff224e3a5b9566419c4d7d6a5e7da30a0f5fb3",
    0x83: "de7b1a416dd6683a277b7b50334b913c28b9470a9d1baf5c094ef6969ba7cdc9",
}


class TestTaprootCodeSeparator(unittest.TestCase):
    def setUp(self):
        setup("testnet")
        self.tx = Transaction(
            [TxInput("aa" * 32, 1), TxInput("bb" * 32, 0)],
            [
                TxOutput(5000, Script(["OP_0", "22" * 20])),
                TxOutput(7000, SCRIPT_PUBKEYS[1]),
            ],
            has_segwit=True,
        )

    def digest(self, sighash, **kwargs):
        return self.tx.get_transaction_taproot_digest(
            0, SCRIPT_PUBKEYS, AMOUNTS, 1, script=LEAF, sighash=sighash, **kwargs
        )

    def test_digests(self):
        for sighash, expected in DIGESTS.items():
            with self.subTest(sighash=sighash):
                self.assertEqual(self.digest(sighash, codesep_pos=2).hex(), expected)

    def test_default_is_no_codeseparator(self):
        for sighash in DIGESTS:
            with self.subTest(sighash=sighash):
                self.assertEqual(
                    self.digest(sighash), self.digest(sighash, codesep_pos=0xFFFFFFFF)
                )
                self.assertNotEqual(
                    self.digest(sighash), self.digest(sighash, codesep_pos=2)
                )

    def test_invalid_position(self):
        for codesep_pos in (-1, 0x100000000):
            with self.assertRaises(ValueError):
                self.digest(0x00, codesep_pos=codesep_pos)

    def test_sign(self):
        key = PrivateKey(secret_exponent=7)
        sig = key.sign_taproot_input(
            self.tx,
            0,
            SCRIPT_PUBKEYS,
            AMOUNTS,
            script_path=True,
            tapleaf_script=LEAF,
            codesep_pos=2,
        )
        self.assertTrue(
            schnorr_verify(
                bytes.fromhex(DIGESTS[0x00]),
                bytes.fromhex(key.get_public_key().to_x_only_hex()),
                bytes.fromhex(sig),
            )
        )


if __name__ == "__main__":
    unittest.main()
