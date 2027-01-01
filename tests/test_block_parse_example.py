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
import runpy
import tempfile
import unittest
from unittest import mock

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
EXAMPLE = os.path.join(TESTS_DIR, "..", "examples", "block_parse.py")


def read_block(name):
    with open(os.path.join(TESTS_DIR, name)) as file:
        return bytes.fromhex(file.read().strip())


class TestBlockParseExample(unittest.TestCase):
    def setUp(self):
        self.blocks = read_block("legacy_block.txt") + read_block("segwit_v0_block.txt")

    def run_example(self, data, xor_key=None):
        with tempfile.TemporaryDirectory() as blocks_dir:
            path = os.path.join(blocks_dir, "blk00000.dat")
            with open(path, "wb") as file:
                file.write(data)
            if xor_key is not None:
                with open(os.path.join(blocks_dir, "xor.dat"), "wb") as file:
                    file.write(xor_key)
            output = io.StringIO()
            with mock.patch("sys.argv", ["block_parse.py", path]):
                with contextlib.redirect_stdout(output):
                    runpy.run_path(EXAMPLE, run_name="__main__")
        return output.getvalue()

    def check_output(self, output):
        self.assertNotIn("An error occurred", output)
        self.assertEqual(output.count("Block Hash:"), 2)
        self.assertIn("Transactions: 162\n", output)
        self.assertIn("End of file reached.", output)

    def test_plain_file(self):
        self.check_output(self.run_example(self.blocks))

    def test_zero_xor_key(self):
        # written by Bitcoin Core with -blocksxor=0
        self.check_output(self.run_example(self.blocks, bytes(8)))

    def test_file_with_xor_key(self):
        key = bytes.fromhex("b58197ccbbb9acc6")
        data = bytes(b ^ key[i % 8] for i, b in enumerate(self.blocks))
        self.check_output(self.run_example(data, key))
        # the reserved space after the last block is not XORed
        self.check_output(self.run_example(data + bytes(1000), key))

    def test_reserved_space_after_last_block(self):
        self.check_output(self.run_example(self.blocks + bytes(1000)))


if __name__ == "__main__":
    unittest.main()
