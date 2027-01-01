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


"""BIP-39 passphrases, checked with the English test vectors of the reference
implementation (all of them use the passphrase "TREZOR"):
https://github.com/trezor/python-mnemonic/blob/master/vectors.json
"""

import unittest

from bitcoinutils.hdwallet import HDWallet
from bitcoinutils.setup import setup

# (mnemonic, master extended private key)
VECTORS = [
    (
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "xprv9s21ZrQH143K3h3fDYiay8mocZ3afhfULfb5GX8kCBdno77K4HiA15Tg23wpbeF1pLfs1c5SPmYHrEpTuuRhxMwvKDwqdKiGJS9XFKzUsAF",
    ),
    (
        "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
        "xprv9s21ZrQH143K3Y1sd2XVu9wtqxJRvybCfAetjUrMMco6r3v9qZTBeXiBZkS8JxWbcGJZyio8TrZtm6pkbzG8SYt1sxwNLh3Wx7to5pgiVFU",
    ),
    (
        "panda eyebrow bullet gorilla call smoke muffin taste mesh discover soft ostrich alcohol speed nation flash devote level hobby quick inner drive ghost inside",
        "xprv9s21ZrQH143K2WNnKmssvZYM96VAr47iHUQUTUyUXH3sAGNjhJANddnhw3i3y3pBbRAVk5M5qUGFr4rHbEWwXgX4qrvrceifCYQJbbFDems",
    ),
    (
        "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold",
        "xprv9s21ZrQH143K39rnQJknpH1WEPFJrzmAqqasiDcVrNuk926oizzJDDQkdiTvNPr2FYDYzWgiMiC63YmfPAa2oPyNB23r2g7d1yiK6WpqaQS",
    ),
]


class TestHDWalletPassphrase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup("mainnet")

    @classmethod
    def tearDownClass(cls):
        setup("testnet")

    def test_vectors(self):
        for mnemonic, xprv in VECTORS:
            with self.subTest(mnemonic=mnemonic):
                for path in ("m", "m/84'/0'/0'/0/0"):
                    expected = HDWallet(xprivate_key=xprv, path=path)
                    for hdw in (
                        HDWallet(mnemonic=mnemonic, passphrase="TREZOR", path=path),
                        HDWallet.from_mnemonic(mnemonic, passphrase="TREZOR"),
                        # the passphrase is the second positional argument
                        HDWallet.from_mnemonic(mnemonic, "TREZOR"),
                        HDWallet(None, None, mnemonic, "TREZOR"),
                    ):
                        hdw.from_path(path)
                        self.assertEqual(
                            hdw.get_private_key().to_wif(),
                            expected.get_private_key().to_wif(),
                        )

    def test_passphrase_changes_the_wallet(self):
        mnemonic = VECTORS[0][0]
        without = HDWallet(mnemonic=mnemonic, path="m")
        with_passphrase = HDWallet(mnemonic=mnemonic, passphrase="TREZOR", path="m")
        self.assertNotEqual(
            without.get_private_key().to_wif(),
            with_passphrase.get_private_key().to_wif(),
        )

    def test_passphrase_needs_a_mnemonic(self):
        with self.assertRaises(ValueError):
            HDWallet(xprivate_key=VECTORS[0][1], path="m", passphrase="TREZOR")


if __name__ == "__main__":
    unittest.main()
