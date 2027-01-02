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

from bitcoinutils.descriptors import DescriptorError, parse_descriptor
from bitcoinutils.setup import setup

KEY = "0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600"
KEY2 = "03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd"

# Key expressions of the BIP-380 test vectors with a public key
VALID_ORIGINS = ["deadbeef/0h/0h/0h", "deadbeef/0'/0'/0'", "deadbeef/0'/0h/0'"]

INVALID_KEYS = [
    f"[deadbeef/0h/0h/0h/*]{KEY}",
    f"[deadbeef/0h/0h/0h/]{KEY}",
    f"[deadbef/0h/0h/0h]{KEY}",
    f"[deadbeeef/0h/0h/0h]{KEY}",
    f"[deadbeef/0f/0f/0f]{KEY}",
    f"[deadbeef/-0/-0/-0]{KEY}",
    f"[deadbeef/0H/0H/0H]{KEY}",
    f"[aaaaaaaa][aaaaaaaa]{KEY}",
    f"aaaaaaaa]{KEY}",
    f"[gaaaaaaa]{KEY}",
    "[deadbeef]",
    # not in BIP-380, a derivation step must be below 2^31
    f"[deadbeef/2147483648]{KEY}",
    f"[deadbeef/0h{KEY}",
]


class TestDescriptorKeyOrigins(unittest.TestCase):
    def setUp(self):
        setup("mainnet")

    def test_valid(self):
        without = parse_descriptor(f"pk({KEY})").to_script_pub_key().to_hex()
        for origin in VALID_ORIGINS:
            desc = f"pk([{origin}]{KEY})"
            with self.subTest(desc=desc):
                parsed = parse_descriptor(desc)
                # the origin only describes the key, the script is the same
                self.assertEqual(parsed.to_script_pub_key().to_hex(), without)
                self.assertEqual(parsed.args[0].origin, origin)
                self.assertEqual(parsed.to_string(), desc)
                with_checksum = parsed.to_string(with_checksum=True)
                self.assertEqual(
                    parse_descriptor(with_checksum, require_checksum=True).to_string(),
                    desc,
                )

    def test_nested_and_multisig(self):
        desc = f"sh(wsh(sortedmulti(1,[deadbeef/48h/0h/0h/2h]{KEY},[12345678]{KEY2})))"
        plain = f"sh(wsh(sortedmulti(1,{KEY},{KEY2})))"
        parsed = parse_descriptor(desc)
        self.assertEqual(parsed.to_string(), desc)
        self.assertEqual(
            parsed.to_address().to_string(),
            parse_descriptor(plain).to_address().to_string(),
        )

    def test_rawtr(self):
        desc = f"rawtr([deadbeef/86h/0h/0h]{KEY})"
        parsed = parse_descriptor(desc)
        self.assertEqual(parsed.to_string(), desc)
        self.assertEqual(
            parsed.to_script_pub_key().to_hex(),
            parse_descriptor(f"rawtr({KEY})").to_script_pub_key().to_hex(),
        )

    def test_invalid(self):
        for key in INVALID_KEYS:
            with self.subTest(key=key):
                with self.assertRaises(DescriptorError):
                    parse_descriptor(f"pk({key})")

    def test_derivation_after_the_key_is_still_unsupported(self):
        with self.assertRaises(NotImplementedError):
            parse_descriptor(f"wpkh([deadbeef/84h/0h/0h]{KEY}/0/*)")


if __name__ == "__main__":
    unittest.main()
