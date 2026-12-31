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


"""HDWallet.from_seed, checked with the test vectors of BIP-32:
https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#test-vectors
"""

import unittest

from bitcoinutils.hdwallet import HDWallet
from bitcoinutils.setup import setup

# (seed, master xprv, deepest path of the vector, its xprv)
VECTORS = [
    # test vector 1
    (
        "000102030405060708090a0b0c0d0e0f",
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
        "m/0'/1/2'/2/1000000000",
        "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
    ),
    # test vector 2
    (
        "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
        "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U",
        "m/0/2147483647'/1/2147483646'/2",
        "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j",
    ),
    # test vector 3
    (
        "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be",
        "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6",
        "m/0'",
        "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L",
    ),
    # test vector 4
    (
        "3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678",
        "xprv9s21ZrQH143K48vGoLGRPxgo2JNkJ3J3fqkirQC2zVdk5Dgd5w14S7fRDyHH4dWNHUgkvsvNDCkvAwcSHNAQwhwgNMgZhLtQC63zxwhQmRv",
        "m/0'/1'",
        "xprv9xJocDuwtYCMNAo3Zw76WENQeAS6WGXQ55RCy7tDJ8oALr4FWkuVoHJeHVAcAqiZLE7Je3vZJHxspZdFHfnBEjHqU5hG1Jaj32dVoS6XLT1",
    ),
]


def wif_of(xprv):
    return HDWallet(xprivate_key=xprv, path="m").get_private_key().to_wif()


class TestHDWalletFromSeed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup("mainnet")

    @classmethod
    def tearDownClass(cls):
        setup("testnet")

    def test_vectors(self):
        for seed, master_xprv, path, xprv in VECTORS:
            with self.subTest(seed=seed):
                for s in (seed, bytes.fromhex(seed)):
                    hdw = HDWallet.from_seed(s)
                    self.assertEqual(hdw.get_private_key().to_wif(), wif_of(master_xprv))
                    hdw.from_path(path)
                    self.assertEqual(hdw.get_private_key().to_wif(), wif_of(xprv))
                    self.assertEqual(
                        HDWallet.from_seed(s, path).get_private_key().to_wif(),
                        wif_of(xprv),
                    )

    def test_seed_length(self):
        for length in (15, 65):
            with self.assertRaises(ValueError):
                HDWallet.from_seed(b"\x01" * length)


if __name__ == "__main__":
    unittest.main()
