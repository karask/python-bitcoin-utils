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

from bitcoinutils.keys import P2trAddress
from bitcoinutils.schnorr import G, lift_x, point_add, point_mul, tagged_hash
from bitcoinutils.setup import setup
from bitcoinutils.transactions import Transaction

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")


def run_example(name: str) -> str:
    """Runs an example and returns what it prints."""
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        runpy.run_path(os.path.join(EXAMPLES, name), run_name="__main__")
    return output.getvalue()


class TestTaprootScriptPathExamples(unittest.TestCase):
    def tearDown(self):
        setup("testnet")

    def check_control_block(self, name: str) -> None:
        """Checks the control block against the spent output as in BIP-341."""
        output = run_example(name)
        address = re.search(r"From Taproot script address (\w+)", output).group(1)
        raw_tx = re.search(r"Raw signed transaction:\n(\w+)", output).group(1)

        witness = Transaction.from_raw(raw_tx).witnesses[0].stack
        script, control = (bytes.fromhex(item) for item in witness[-2:])

        # the scripts of the examples are shorter than 253 bytes
        leaf = bytes([control[0] & 0xFE, len(script)]) + script
        node = tagged_hash("TapLeaf", leaf)
        for i in range(33, len(control), 32):
            pair = sorted([node, control[i : i + 32]])
            node = tagged_hash("TapBranch", b"".join(pair))

        internal_key = control[1:33]
        tweak = int.from_bytes(tagged_hash("TapTweak", internal_key + node), "big")
        x, y = point_add(
            lift_x(int.from_bytes(internal_key, "big")), point_mul(G, tweak)
        )

        self.assertEqual(f"{x:064x}", P2trAddress(address).to_witness_program())
        self.assertEqual(control[0] & 1, y & 1)

    def test_single_script(self):
        self.check_control_block("spend_p2tr_single_script_by_script_path.py")

    def test_two_scripts(self):
        self.check_control_block("spend_p2tr_two_scripts_by_script_path.py")

    def test_three_scripts(self):
        self.check_control_block("spend_p2tr_three_scripts_by_script_path.py")


if __name__ == "__main__":
    unittest.main()
