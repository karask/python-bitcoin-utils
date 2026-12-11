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


import hashlib
import unittest

from bitcoinutils.setup import setup
from bitcoinutils.script import Script
from bitcoinutils.transactions import Transaction, TxInput

# BIP-143's P2SH-P2WSH 6-of-6 multisig example
# https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki
RAW_TX = (
    "0100000001"
    "36641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e"
    "0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc06"
    "31e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af"
    "511e6e84c138dbbd3c3ee41588ac00000000"
)
WITNESS_SCRIPT = (
    "56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba3"
    "2103b28f0c28bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b"
    "21034b8113d703413d57761b8b9781957b8c0ac1dfe69f492580ca4195f50376ba4a"
    "21033400f6afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f4"
    "2103a6d48b1131e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac16"
    "2102d8b661b0b3302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b"
    "56ae"
)
AMOUNT = 987654321
# the example's hash preimage for ALL|ANYONECANPAY without its nHashType
PREIMAGE_ALL_ANYONECANPAY = (
    "01000000"  # nVersion
    + "00" * 32  # hashPrevouts
    + "00" * 32  # hashSequence
    + "36641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e"
    + "01000000"  # outpoint
    + "cf"
    + WITNESS_SCRIPT  # scriptCode
    + "b168de3a00000000"  # amount
    + "ffffffff"  # nSequence
    + "bc4d309071414bed932f98832b27b4d76dad7e6c1346f487a8fdbb8eb90307cc"
    + "00000000"  # nLockTime
)


def _hash256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


class TestSegwitSighashAnyoneCanPay(unittest.TestCase):
    def setUp(self):
        setup("mainnet")
        self.tx = Transaction.from_raw(RAW_TX)
        self.script = Script.from_raw(WITNESS_SCRIPT)

    def test_bip143_all_anyonecanpay(self):
        digest = self.tx.get_transaction_segwit_digest(0, self.script, AMOUNT, 0x81)
        self.assertEqual(
            digest.hex(),
            "2a67f03e63a6a422125878b40b82da593be8d4efaafe88ee528af6e5a9955c6e",
        )

    def test_other_high_bits_keep_anyonecanpay(self):
        # Bitcoin Core only checks nHashType & 0x80, so these hash the
        # ALL|ANYONECANPAY preimage with their own nHashType
        preimage = bytes.fromhex(PREIMAGE_ALL_ANYONECANPAY)
        for sighash in (0x91, 0xA1, 0xC1, 0xE1):
            with self.subTest(sighash=hex(sighash)):
                digest = self.tx.get_transaction_segwit_digest(
                    0, self.script, AMOUNT, sighash
                )
                expected = _hash256(preimage + sighash.to_bytes(4, "little"))
                self.assertEqual(digest, expected)

    def test_other_inputs_are_not_signed(self):
        before = self.tx.get_transaction_segwit_digest(0, self.script, AMOUNT, 0xC1)
        self.tx.add_input(TxInput("ab" * 32, 0))
        after = self.tx.get_transaction_segwit_digest(0, self.script, AMOUNT, 0xC1)
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
