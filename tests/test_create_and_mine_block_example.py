# Copyright (C) 2018-2025 The python-bitcoin-utils developers
#
# This file is part of python-bitcoin-utils
#
# It is subject to the license terms in the LICENSE file found in the top-level
# directory of this distribution.
#
# No part of python-bitcoin-utils, including this file, may be copied, modified,
# propagated, or distributed except according to the terms contained in the
# LICENSE file.

import contextlib
import io
import os
import re
import runpy
import unittest

from bitcoinutils.setup import setup

EXAMPLE = os.path.join(
    os.path.dirname(__file__), "..", "examples", "create_and_mine_block.py"
)


class TestCreateAndMineBlockExample(unittest.TestCase):
    def tearDown(self):
        setup("testnet")

    def test_coinbase_input(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            runpy.run_path(EXAMPLE, run_name="__main__")
        raw_tx = re.search(r"Coinbase transaction : (\w+)", output.getvalue()).group(1)

        # version, segwit marker and flag, number of inputs
        coinbase_input = bytes.fromhex(raw_tx)[7:]

        # Bitcoin Core only sees a coinbase if the outpoint is null
        self.assertEqual(coinbase_input[:32], b"\x00" * 32)
        self.assertEqual(coinbase_input[32:36], b"\xff" * 4)

        # BIP-34: the scriptSig starts with the block height, here 840001
        self.assertEqual(coinbase_input[36:41].hex(), "0403" + "41d10c")


if __name__ == "__main__":
    unittest.main()
