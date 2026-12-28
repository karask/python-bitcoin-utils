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

from bitcoinutils.script import Script
from bitcoinutils.setup import setup


class TestScriptIntegers(unittest.TestCase):
    def setUp(self):
        setup("testnet")

    def test_integers_match_bitcoin_core(self):
        # bytes of CScript() << n in Bitcoin Core
        cases = {
            -1: "4f",
            -2: "0182",
            -16: "0190",
            -17: "0191",
            -127: "01ff",
            -128: "028080",
            -255: "02ff80",
            -256: "020081",
            -32768: "03008080",
            -2147483648: "050000008080",
            0: "00",
            1: "51",
            16: "60",
            17: "0111",
            127: "017f",
            128: "028000",
            255: "02ff00",
            32768: "03008000",
            2147483648: "050000008000",
        }
        for integer, expected in cases.items():
            with self.subTest(integer=integer):
                self.assertEqual(Script([integer]).to_hex(), expected)


if __name__ == "__main__":
    unittest.main()
