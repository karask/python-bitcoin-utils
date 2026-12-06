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


import unittest

from bitcoinutils.setup import setup
from bitcoinutils.script import Script
from bitcoinutils.transactions import Transaction

# from Bitcoin Core's src/test/data/sighash.json
# raw transaction, script, input index, hash type, signature hash
SIGHASH_VECTORS = [
    (
        "b240517501334021240427adb0b413433641555424f6d24647211e3e6bfbb22a8045cbda2f000000000071bac8630112717802000000000000000000",
        "6a5165abac52656551",
        0,
        1790414254,
        "2c8be597620d95abd88f9c1cf4967c1ae3ca2309f3afec8928058c9598660e9e",
    ),
    (
        "24f24cd90132b2162f938f1c22d3ca5e7daa83515883f31a61a5177aebf99d7db6bdfc398c010000000163ffffffff01d5562d0100000000016300000000",
        "5265ac5165ac5252ab",
        0,
        1055129103,
        "5eeb03e03806cd7bfd44bbba69c30f84c2c5120df9e68cd8facc605fcfbc9693",
    ),
    (
        "5ff2cac201423064a4d87a96b88f1669b33adddc6fa9acdc840c0d8a243671e0e6de49a5b00300000005ac6353655353b91db50180db5a03000000000663535151006a047a3aff",
        "52ab51ab5365005163",
        0,
        -1336626596,
        "b8db8d57fe40ab3a99cf2f8ed57da7a65050fcc1d34d4280e25faf10108d3110",
    ),
]


class TestLegacySighashCodeseparator(unittest.TestCase):
    def setUp(self):
        setup("mainnet")

    def test_core_vectors_with_codeseparator(self):
        for raw_tx, script, txin_index, sighash, expected in SIGHASH_VECTORS:
            with self.subTest(script=script):
                tx = Transaction.from_raw(raw_tx)
                digest = tx.get_transaction_digest(
                    txin_index, Script.from_raw(script), sighash
                )
                self.assertEqual(digest[::-1].hex(), expected)

    def test_pushed_data_is_kept(self):
        tx = Transaction.from_raw(SIGHASH_VECTORS[0][0])
        with_separator = Script(["abab", "OP_CODESEPARATOR", "OP_CHECKSIG"])
        without_separator = Script(["abab", "OP_CHECKSIG"])
        self.assertEqual(
            tx.get_transaction_digest(0, with_separator),
            tx.get_transaction_digest(0, without_separator),
        )
        self.assertNotEqual(
            tx.get_transaction_digest(0, without_separator),
            tx.get_transaction_digest(0, Script(["OP_CHECKSIG"])),
        )


if __name__ == "__main__":
    unittest.main()
