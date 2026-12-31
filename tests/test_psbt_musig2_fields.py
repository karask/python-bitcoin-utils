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

from bitcoinutils.keys import PrivateKey
from bitcoinutils.psbt import PSBT
from bitcoinutils.setup import setup
from bitcoinutils.transactions import Transaction, TxInput, TxOutput
from bitcoinutils.utils import h_to_b


class TestPSBTMuSig2Fields(unittest.TestCase):
    """BIP-373 fields are kept as unknown fields but checked like Bitcoin Core.
    The invalid cases are in the Bitcoin Core vectors of test_psbt_bitcoin_core."""

    @classmethod
    def setUpClass(cls):
        setup("regtest")
        cls.agg = h_to_b(PrivateKey(secret_exponent=1).get_public_key().to_hex())
        cls.p1 = h_to_b(PrivateKey(secret_exponent=2).get_public_key().to_hex())
        cls.p2 = h_to_b(PrivateKey(secret_exponent=3).get_public_key().to_hex())

    def make_psbt(self):
        txin = TxInput("01" * 32, 0)
        address = PrivateKey(secret_exponent=4).get_public_key().get_segwit_address()
        txout = TxOutput(1000, address.to_script_pub_key())
        return PSBT(Transaction([txin], [txout]))

    def test_valid_fields_are_kept(self):
        psbt = self.make_psbt()
        leaf_hash = b"\x11" * 32
        psbt.inputs[0].unknown[b"\x1a" + self.agg] = self.p1 + self.p2
        psbt.inputs[0].unknown[b"\x1b" + self.p1 + self.agg] = b"\x02" * 66
        psbt.inputs[0].unknown[b"\x1c" + self.p1 + self.agg + leaf_hash] = b"\x03" * 32
        psbt.outputs[0].unknown[b"\x08" + self.agg] = self.p1 + self.p2
        parsed = PSBT.from_base64(psbt.to_base64())
        self.assertEqual(parsed.inputs[0].unknown, psbt.inputs[0].unknown)
        self.assertEqual(parsed.outputs[0].unknown, psbt.outputs[0].unknown)

    def check_invalid(self, field, key, value, output=False):
        psbt = self.make_psbt()
        (psbt.outputs if output else psbt.inputs)[0].unknown[field + key] = value
        with self.assertRaises(ValueError):
            PSBT.from_base64(psbt.to_base64())

    def test_invalid_participants(self):
        for field, output in ((b"\x1a", False), (b"\x08", True)):
            with self.subTest(output=output):
                # aggregate key of the wrong size or not on the curve
                self.check_invalid(field, self.agg[:32], self.p1, output)
                self.check_invalid(field, b"\x02" + b"\x00" * 32, self.p1, output)
                # participant keys that are not 33 bytes each or not valid
                self.check_invalid(field, self.agg, self.p1 + b"\x02", output)
                self.check_invalid(field, self.agg, b"", output)
                self.check_invalid(field, self.agg, b"\x05" + self.p1[1:], output)

    def test_invalid_nonce_and_partial_sig(self):
        for field, size in ((b"\x1b", 66), (b"\x1c", 32)):
            with self.subTest(field=field):
                self.check_invalid(field, self.p1 + self.agg[:32], b"\x00" * size)
                self.check_invalid(field, self.p1 + self.agg, b"\x00" * (size + 1))
                self.check_invalid(
                    field, b"\x04" + self.p1[1:] + self.agg, b"\x00" * size
                )


if __name__ == "__main__":
    unittest.main()
