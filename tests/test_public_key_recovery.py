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

import hashlib
import unittest
from base64 import b64decode, b64encode

from bitcoinutils.keys import PrivateKey, PublicKey
from bitcoinutils.setup import setup
from bitcoinutils.utils import Secp256k1Params, add_magic_prefix, b_to_i

N = Secp256k1Params._order
MESSAGE = "The test!"


def compact(header, r, s):
    return bytes([header]) + r.to_bytes(32, "big") + s.to_bytes(32, "big")


class TestPublicKeyRecovery(unittest.TestCase):
    def setUp(self):
        setup("testnet")
        self.priv = PrivateKey(secret_exponent=5)
        self.signature = b64decode(self.priv.sign_message(MESSAGE))
        self.r = b_to_i(self.signature[1:33])
        self.s = b_to_i(self.signature[33:])

    def check_invalid(self, signature):
        with self.assertRaises(ValueError):
            PublicKey.from_message_signature(MESSAGE, signature)
        address = self.priv.get_public_key().get_address().to_string()
        self.assertFalse(
            PublicKey.verify_message(address, b64encode(signature).decode(), MESSAGE)
        )

    def test_recovers_the_signing_key(self):
        for i in range(1, 11):
            priv = PrivateKey(secret_exponent=i)
            signature = b64decode(priv.sign_message(MESSAGE))
            recovered = PublicKey.from_message_signature(MESSAGE, signature)
            self.assertEqual(recovered.to_hex(), priv.get_public_key().to_hex())

    def test_second_key_recovery_ids(self):
        # R's x coordinate can be r + N only if r is very small. This never
        # happens in practice, but N + 2 is the x of a point on the curve
        for header in (33, 34):
            with self.subTest(header=header):
                signature = compact(header, 2, self.s)
                recovered = PublicKey.from_message_signature(MESSAGE, signature)
                self.assertTrue(
                    PublicKey.verify_message(
                        recovered.get_address().to_string(),
                        b64encode(signature).decode(),
                        MESSAGE,
                    )
                )

    def test_second_key_recovery_ids_with_normal_r(self):
        # r + N is larger than the field size
        for header in (33, 34):
            with self.subTest(header=header):
                self.check_invalid(compact(header, self.r, self.s))

    def test_r_and_s_out_of_range(self):
        for r, s in (
            (0, self.s),
            (N, self.s),
            (2**256 - 1, self.s),
            (self.r, 0),
            (self.r, N),
        ):
            with self.subTest(r=r, s=s):
                self.check_invalid(compact(31, r, s))

    def test_r_not_on_the_curve(self):
        # there is no point with x = 5
        self.check_invalid(compact(31, 5, self.s))

    def test_public_key_at_infinity(self):
        # with R = G and s = e the public key is r^-1 (eG - eG)
        magic = add_magic_prefix(MESSAGE)
        e = b_to_i(hashlib.sha256(hashlib.sha256(magic).digest()).digest())
        G = Secp256k1Params._G
        self.check_invalid(compact(31 + G.y() % 2, G.x(), e % N))


if __name__ == "__main__":
    unittest.main()
