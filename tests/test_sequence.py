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

from bitcoinutils.constants import TYPE_REPLACE_BY_FEE
from bitcoinutils.transactions import Sequence


class TestReplaceByFeeSequence(unittest.TestCase):
    def test_signals_rbf_without_relative_timelock(self):
        sequence = Sequence(TYPE_REPLACE_BY_FEE, 0).for_input_sequence()
        value = int.from_bytes(sequence, "little")
        # BIP-125: replaceable if it is less than 0xfffffffe
        self.assertLess(value, 0xFFFFFFFE)
        # BIP-68: no relative timelock if bit 31 is set
        self.assertTrue(value & (1 << 31))


if __name__ == "__main__":
    unittest.main()
