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

from bitcoinutils.constants import TYPE_ABSOLUTE_TIMELOCK
from bitcoinutils.transactions import Locktime, Sequence


class TestTimelockRange(unittest.TestCase):
    def test_locktime_bounds(self):
        self.assertEqual(Locktime(0).for_transaction().hex(), "00000000")
        self.assertEqual(Locktime(0xFFFFFFFF).for_transaction().hex(), "ffffffff")
        for value in (-1, 0x100000000):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    Locktime(value)

    def test_absolute_sequence_bounds(self):
        self.assertEqual(Sequence(TYPE_ABSOLUTE_TIMELOCK, 0xFFFFFFFF).for_script(), 0xFFFFFFFF)
        for value in (-1, 0x100000000):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    Sequence(TYPE_ABSOLUTE_TIMELOCK, value)


if __name__ == "__main__":
    unittest.main()
