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
import hashlib
import io
import os
import re
import runpy
import unittest

from bitcoinutils.setup import setup
from bitcoinutils.transactions import Transaction

EXAMPLE = os.path.join(
    os.path.dirname(__file__), "..", "examples", "spend_p2wsh_to_p2wpkh.py"
)


class TestSpendP2wshExample(unittest.TestCase):
    def tearDown(self):
        setup("testnet")

    def test_witness_script_matches_spent_output(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            runpy.run_path(EXAMPLE, run_name="__main__")
        raw_tx = re.search(r"Raw signed transaction:\n(\w+)", output.getvalue())
        tx = Transaction.from_raw(raw_tx.group(1))

        # scriptPubKey of output 0 of 2042195c...98e6c2 on testnet3
        spent_script_pubkey = (
            "0020267dc232481c3f6a5fe9d8c193d838c93676839c72709363f603dc8bfb297953"
        )
        witness_script = bytes.fromhex(tx.witnesses[0].stack[-1])
        self.assertEqual(
            "0020" + hashlib.sha256(witness_script).hexdigest(), spent_script_pubkey
        )

        # the change goes back to the same address
        self.assertEqual(tx.outputs[1].script_pubkey.to_hex(), spent_script_pubkey)


if __name__ == "__main__":
    unittest.main()
