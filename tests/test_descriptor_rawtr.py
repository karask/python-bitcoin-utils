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

KEY = "a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd"
KEY2 = "77aab6e066f8a7419c5ab714c12c67d25007ed55a43cadcacb4d7a970a093f11"

# Test vectors of BIP-394 with keys that this module supports
VALID = [
    (f"rawtr({KEY})", f"5120{KEY}"),
    (f"rawtr({KEY2})", f"5120{KEY2}"),
    (f"rawtr(03{KEY})", f"5120{KEY}"),
    (f"rawtr(02{KEY})", f"5120{KEY}"),
]

INVALID = [
    f"sh(rawtr({KEY}))",
    f"wsh(rawtr({KEY}))",
    f"rawtr(pk({KEY}))",
    f"rawtr({KEY},{KEY2})",
    f"rawtr({KEY},pk({KEY2}))",
    "rawtr(04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd"
    "5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)",
    "rawtr()",
    "rawtr(0000000000000000000000000000000000000000000000000000000000000005)",
]


class TestRawtrDescriptor(unittest.TestCase):
    def setUp(self):
        setup("mainnet")

    def test_valid(self):
        for desc, script in VALID:
            with self.subTest(desc=desc):
                parsed = parse_descriptor(desc)
                self.assertEqual(parsed.to_script_pub_key().to_hex(), script)
                self.assertEqual(
                    parsed.to_address().to_script_pub_key().to_hex(), script
                )
                self.assertEqual(parsed.to_string(), desc)
                with_checksum = parsed.to_string(with_checksum=True)
                self.assertEqual(
                    parse_descriptor(with_checksum, require_checksum=True).to_string(),
                    desc,
                )

    def test_key_is_not_tweaked(self):
        # tr() tweaks the key, rawtr() uses it as the output key
        self.assertNotEqual(
            parse_descriptor(f"tr({KEY})").to_script_pub_key().to_hex(),
            parse_descriptor(f"rawtr({KEY})").to_script_pub_key().to_hex(),
        )

    def test_invalid(self):
        for desc in INVALID:
            with self.subTest(desc=desc):
                with self.assertRaises(DescriptorError):
                    parse_descriptor(desc)


if __name__ == "__main__":
    unittest.main()
