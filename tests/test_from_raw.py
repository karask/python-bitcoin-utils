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
from bitcoinutils.transactions import Transaction
from bitcoinutils.utils import h_to_b, parse_compact_size


class TestFromRaw(unittest.TestCase):
    def setUp(self):
        setup("mainnet")
        self.raw_coinbase_tx = "010000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff5103de940c184d696e656420627920536563506f6f6c29003b04003540adfabe6d6d95774a0bdc80e4c5864f6260f220fb71643351fbb46be5e71f4cabcd33245b2802000000000000000000601e4e000000ffffffff04220200000000000017a9144961d8e473caba262a450745c71c88204af3ff6987865a86290000000017a9146582f2551e2a47e1ae8b03fb666401ed7c4552ef870000000000000000266a24aa21a9ede553068307fd2fd504413d02ead44de3925912cfe12237e1eb85ed12293a45e100000000000000002b6a2952534b424c4f434b3a4fe216d3726a27ba0fb8b5ccc07717f7753464e51e9b0faac4ca4e1d005b0f4e0120000000000000000000000000000000000000000000000000000000000000000000000000"

    def test_coinbase_tx_from_raw(self):
        tx_from_raw = Transaction.from_raw(self.raw_coinbase_tx)

        self.assertEqual(tx_from_raw.to_hex(), self.raw_coinbase_tx)

    def test_negative_output_amount(self):
        # "Negative output" case of Bitcoin Core's tx_invalid.json; amounts are
        # signed, so the output reads as -1 and the tx serializes back the same
        raw = (
            "01000000010001000000000000000000000000000000000000000000000000000000"
            "000000000000006d4830450220063222cbb128731fc09de0d7323746539166544d6c"
            "1df84d867ccea84bcc8903022100bf568e8552844de664cd41648a031554327aa884"
            "4af34b4f27397c65b92c04de0123210243ec37dee0e2e053a9c976f43147e79bc7d9"
            "dc606ea51010af1ac80db6b069e1acffffffff01ffffffffffffffff015100000000"
        )
        tx = Transaction.from_raw(raw)
        self.assertEqual(tx.outputs[0].amount, -1)
        self.assertEqual(tx.to_hex(), raw)

    def test_tx_with_missing_or_extra_bytes(self):
        # Bitcoin Core can't decode a tx whose data ends early (here in the
        # locktime or in the last witness item) or goes on after the locktime
        raw_tx = (
            "0100000001"
            "36641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e"
            "0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc06"
            "31e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af"
            "511e6e84c138dbbd3c3ee41588ac00000000"
        )
        self.assertEqual(Transaction.from_raw(raw_tx).to_hex(), raw_tx)
        for case, raw in (
            ("locktime cut short", raw_tx[:-2]),
            ("no locktime", raw_tx[:-8]),
            ("extra byte", raw_tx + "00"),
            ("witness item cut short", self.raw_coinbase_tx[:-10]),
            ("extra bytes after segwit tx", self.raw_coinbase_tx + "00000000"),
        ):
            with self.subTest(case=case):
                with self.assertRaises(ValueError):
                    Transaction.from_raw(raw)


class TestNonCanonicalCompactSize(unittest.TestCase):
    def test_parse_compact_size(self):
        # the cases of the noncanonical test in Bitcoin Core's
        # src/test/serialize_tests.cpp
        for data in (
            "fd0000",
            "fdfc00",
            "fe00000000",
            "feffff0000",
            "ff0000000000000000",
            "ffffffff0100000000",
        ):
            with self.subTest(data=data):
                with self.assertRaises(ValueError):
                    parse_compact_size(h_to_b(data))

        for data, count in (
            ("fc", 0xFC),
            ("fdfd00", 0xFD),
            ("fdffff", 0xFFFF),
            ("fe00000100", 0x10000),
            ("ff0000000001000000", 0x100000000),
        ):
            with self.subTest(data=data):
                self.assertEqual(
                    parse_compact_size(h_to_b(data)), (count, len(data) // 2)
                )

    def test_tx_from_raw(self):
        # the input count of 1 is encoded with 3 bytes (fd0100); Bitcoin Core
        # can't decode the tx and its txid isn't the hash of these bytes
        raw = (
            "01000000fd0100"
            "36641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e"
            "0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc06"
            "31e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af"
            "511e6e84c138dbbd3c3ee41588ac00000000"
        )
        with self.assertRaises(ValueError):
            Transaction.from_raw(raw)


if __name__ == "__main__":
    unittest.main()
