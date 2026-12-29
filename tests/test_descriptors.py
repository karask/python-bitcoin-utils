# Copyright (C) 2018-2026 The python-bitcoin-utils developers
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

from bitcoinutils.descriptors import (
    Descriptor,
    DescriptorError,
    add_descriptor_checksum,
    descriptor_checksum,
    parse_descriptor,
)
from bitcoinutils.keys import PrivateKey, P2pkhAddress, P2shAddress, P2wpkhAddress, P2wshAddress
from bitcoinutils.script import Script
from bitcoinutils.setup import setup


PUB1 = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
PUB2 = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
PUB3 = "03f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
XONLY_PUB1 = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
UNCOMPRESSED_PUB1 = (
    "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
)
# the 16 public keys of the BIP-383 multisig test vectors
BIP383_KEYS = (
    "03669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0",
    "0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
    "0362a74e399c39ed5593852a30147f2959b56bb827dfa3e60e464b02ccf87dc5e8",
    "0261345b53de74a4d721ef877c255429961b7e43714171ac06168d7e08c542a8b8",
    "02da72e8b46901a65d4374fe6315538d8f368557dda3a1dcf9ea903f3afe7314c8",
    "0318c82dd0b53fd3a932d16e0ba9e278fcc937c582d5781be626ff16e201f72286",
    "0297ccef1ef99f9d73dec9ad37476ddb232f1238aff877af19e72ba04493361009",
    "02e502cfd5c3f972fe9a3e2a18827820638f96b6f347e54d63deb839011fd5765d",
    "03e687710f0e3ebe81c1037074da939d409c0025f17eb86adb9427d28f0f7ae0e9",
    "02c04d3a5274952acdbc76987f3184b346a483d43be40874624b29e3692c1df5af",
    "02ed06e0f418b5b43a7ec01d1d7d27290fa15f75771cb69b642a51471c29c84acd",
    "036d46073cbb9ffee90473f3da429abc8de7f8751199da44485682a989a4bebb24",
    "02f5d1ff7c9029a80a4e36b9a5497027ef7f3e73384a4a94fbfe7c4e9164eec8bc",
    "02e41deffd1b7cce11cde209a781adcffdabd1b91c0ba0375857a2bfd9302419f3",
    "02d76625f7956a7fc505ab02556c23ee72d832f1bac391bcd2d3abce5710a13d06",
    "0399eb0a5487515802dc14544cf10b3666623762fbed2ec38a3975716e2c29c232",
)


class TestDescriptors(unittest.TestCase):
    def setUp(self):
        setup("testnet")

    def tearDown(self):
        setup("testnet")

    def test_checksum_matches_bitcoin_core_example(self):
        desc = "addr(mkmZxiEcEd8ZqjQWVZuC6so5dFMKEFpN2j)"
        self.assertEqual(descriptor_checksum(desc), "02wpgw69")
        self.assertEqual(add_descriptor_checksum(desc), f"{desc}#02wpgw69")
        parsed = parse_descriptor(f"{desc}#02wpgw69", require_checksum=True)
        self.assertTrue(parsed.validate_checksum())

    def test_checksum_of_normalized_descriptor(self):
        for text in (f"pkh({PUB1.upper()})", "raw(6A02ABCD)"):
            with self.subTest(text=text):
                parsed = parse_descriptor(
                    add_descriptor_checksum(text), require_checksum=True
                )
                self.assertTrue(parsed.validate_checksum())
                self.assertEqual(
                    parsed.to_string(with_checksum=True),
                    f"{parsed.to_string()}#{parsed.checksum}",
                )

    def test_invalid_checksum_rejected(self):
        with self.assertRaises(DescriptorError):
            parse_descriptor(f"pkh({PUB1})#02wpgw69", require_checksum=True)

    def test_pkh_descriptor(self):
        desc = Descriptor.from_string(f"pkh({PUB1})")
        expected = P2pkhAddress.from_hash160(
            "751e76e8199196d454941c45d1b3a323f1433bd6"
        )
        self.assertEqual(desc.to_string(), f"pkh({PUB1})")
        self.assertEqual(desc.to_address().to_string(), expected.to_string())
        self.assertEqual(desc.to_script_pub_key(), expected.to_script_pub_key())

    def test_pkh_allows_uncompressed_key(self):
        desc = parse_descriptor(f"pkh({UNCOMPRESSED_PUB1})")
        expected = P2pkhAddress.from_hash160(
            "91b24bf9f5288532960ac687abb035127b1d28a5"
        )
        self.assertEqual(desc.to_address().to_string(), expected.to_string())

    def test_wpkh_descriptor(self):
        desc = parse_descriptor(f"wpkh({PUB1})")
        expected = P2wpkhAddress.from_witness_program(
            "751e76e8199196d454941c45d1b3a323f1433bd6"
        )
        self.assertEqual(desc.to_address().to_string(), expected.to_string())
        self.assertEqual(desc.to_script_pub_key(), expected.to_script_pub_key())

    def test_sh_wpkh_descriptor(self):
        desc = parse_descriptor(f"sh(wpkh({PUB1}))")
        redeem_script = P2wpkhAddress.from_witness_program(
            "751e76e8199196d454941c45d1b3a323f1433bd6"
        ).to_script_pub_key()
        expected = P2shAddress(script=redeem_script)
        self.assertEqual(desc.to_address().to_string(), expected.to_string())
        self.assertEqual(desc.to_script_pub_key(), expected.to_script_pub_key())

    def test_pk_descriptor_script(self):
        for key in (PUB1, UNCOMPRESSED_PUB1):
            with self.subTest(key=key):
                desc = parse_descriptor(f"pk({key})")
                self.assertEqual(desc.to_script_pub_key(), Script([key, "OP_CHECKSIG"]))
                with self.assertRaises(DescriptorError):
                    desc.to_address()

    def test_multisig_descriptor_preserves_key_order(self):
        desc = parse_descriptor(f"multi(2,{PUB2},{PUB1},{PUB3})")
        self.assertEqual(
            desc.to_script_pub_key(),
            Script(["OP_2", PUB2, PUB1, PUB3, "OP_3", "OP_CHECKMULTISIG"]),
        )

    def test_sortedmulti_descriptor_sorts_keys(self):
        desc = parse_descriptor(f"sortedmulti(2,{PUB2},{PUB1},{PUB3})")
        self.assertEqual(
            desc.to_script_pub_key(),
            Script(["OP_2", PUB1, PUB2, PUB3, "OP_3", "OP_CHECKMULTISIG"]),
        )

    def test_multisig_descriptor_accepts_a_single_key(self):
        # BIP-383: multi() and sortedmulti() take one or more public keys
        inner = Script(["OP_1", PUB1, "OP_1", "OP_CHECKMULTISIG"])
        for name in ("multi", "sortedmulti"):
            desc = parse_descriptor(f"{name}(1,{PUB1})")
            self.assertEqual(desc.to_string(), f"{name}(1,{PUB1})")
            self.assertEqual(desc.to_script_pub_key(), inner)

        wsh = parse_descriptor(f"wsh(multi(1,{PUB1}))")
        self.assertEqual(wsh.to_script_pub_key(), inner.to_p2wsh_script_pub_key())

    def test_multisig_descriptor_still_requires_a_key(self):
        for desc in ("multi(1)", f"multi(2,{PUB1})", f"multi(0,{PUB1})"):
            with self.subTest(desc=desc):
                with self.assertRaises(DescriptorError):
                    parse_descriptor(desc)

    def test_multisig_descriptor_key_limits(self):
        # BIP-383: at most 3 keys at the top level, and inside sh() the redeem
        # script must fit in 520 bytes, i.e. at most 15 compressed keys
        keys = ",".join(BIP383_KEYS)
        for name in ("multi", "sortedmulti"):
            for desc in (
                f"{name}(1,{PUB1},{PUB2},{PUB3},{BIP383_KEYS[0]})",
                f"sh({name}(16,{keys}))",  # BIP-383 invalid test vector
                f"sh({name}(1,{keys}))",
            ):
                with self.subTest(desc=desc):
                    with self.assertRaises(DescriptorError):
                        parse_descriptor(desc)

            for desc in (
                f"{name}(1,{PUB1},{PUB2},{PUB3})",
                f"sh({name}(1,{','.join(BIP383_KEYS[:15])}))",
                f"wsh({name}(1,{keys}))",
            ):
                with self.subTest(desc=desc):
                    parse_descriptor(desc)

        # BIP-383 valid test vector: 16 keys are fine inside wsh()
        desc = parse_descriptor(f"sh(wsh(multi(16,{keys})))")
        self.assertEqual(
            desc.to_script_pub_key().to_hex(),
            "a9147fc63e13dc25e8a95a3cee3d9a714ac3afd96f1e87",
        )

    def test_wsh_and_sh_wsh_multisig_descriptors(self):
        inner = Script(["OP_2", PUB1, PUB2, PUB3, "OP_3", "OP_CHECKMULTISIG"])
        wsh = parse_descriptor(f"wsh(multi(2,{PUB1},{PUB2},{PUB3}))")
        self.assertEqual(wsh.to_script_pub_key(), inner.to_p2wsh_script_pub_key())
        self.assertEqual(wsh.to_address().to_string(), P2wshAddress(script=inner).to_string())

        sh_wsh = parse_descriptor(f"sh(wsh(multi(2,{PUB1},{PUB2},{PUB3})))")
        expected = P2shAddress(script=inner.to_p2wsh_script_pub_key())
        self.assertEqual(sh_wsh.to_address().to_string(), expected.to_string())

    def test_wsh_multisig_with_up_to_20_keys(self):
        # Bitcoin Core accepts up to 20 keys (MAX_PUBKEYS_PER_MULTISIG); the
        # counts 17 to 20 are pushed as numbers, not as OP_N
        keys = [
            PrivateKey(secret_exponent=i + 1).get_public_key().to_hex()
            for i in range(21)
        ]
        witness_script = (
            "0114"
            + "".join("21" + key for key in keys[:20])
            + "0114"
            + "ae"
        )
        expected = "0020" + hashlib.sha256(bytes.fromhex(witness_script)).hexdigest()
        desc = parse_descriptor(f"wsh(multi(20,{','.join(keys[:20])}))")
        self.assertEqual(desc.to_script_pub_key().to_hex(), expected)

        desc = parse_descriptor(f"wsh(sortedmulti(17,{','.join(keys[:17])}))")
        self.assertEqual(desc.to_script_pub_key().get_script()[0], "OP_0")

        with self.assertRaises(DescriptorError):
            parse_descriptor(f"wsh(multi(1,{','.join(keys)}))")
        # 17 keys do not fit in a 520 byte P2SH redeem script
        with self.assertRaises(DescriptorError):
            parse_descriptor(f"sh(multi(1,{','.join(keys[:17])}))")

    def test_tr_descriptor(self):
        desc = parse_descriptor(f"tr({PUB1})")
        self.assertEqual(desc.to_script_pub_key().get_script()[0], "OP_1")
        self.assertEqual(desc.to_address().to_script_pub_key(), desc.to_script_pub_key())

    def test_tr_descriptor_accepts_xonly_key(self):
        desc = parse_descriptor(f"tr({XONLY_PUB1})")
        self.assertEqual(desc.to_string(), f"tr({XONLY_PUB1})")
        self.assertEqual(desc.to_script_pub_key().get_script()[0], "OP_1")

    def test_tr_descriptor_accepts_wif_like_xonly_keys(self):
        # These valid keys start with a WIF prefix and contain no zero digit.
        # Expected scripts were calculated independently using BIP 341's tweak.
        vectors = (
            (
                "59dbf46f8c94759ba21277c33784f41645f7b44f6c596a58ce92e666191abe3e",
                "5120a2ceab9f814c80d64748d223bc2a8eb402712f671e4b2ea7381554810e4e959c",
            ),
            (
                "9aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1111",
                "5120de8ca39da0cdceff823a5436a75470ac9064781227d88f698229b23a0e43280a",
            ),
            (
                "caaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1114",
                "51208a8e4c91d67a6590b305be933e4f0f5396c9cf100189e92c6853a25ec2fa8198",
            ),
        )
        for xonly, expected_script in vectors:
            for key in (xonly, xonly.upper()):
                for require_checksum in (False, True):
                    with self.subTest(key=key, require_checksum=require_checksum):
                        text = f"tr({key})"
                        if require_checksum:
                            text = add_descriptor_checksum(text)
                        desc = parse_descriptor(text, require_checksum=require_checksum)
                        self.assertEqual(desc.to_string(), f"tr({xonly})")
                        self.assertEqual(
                            desc.to_script_pub_key().to_hex(), expected_script
                        )

    def test_wif_private_keys_rejected(self):
        # Mainnet (5, K, L) and testnet (9, c), compressed and uncompressed.
        wifs = (
            "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf",
            "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            "L1WXUEobVkjAiVhi4jikoNA5yqKKmmquvGYkQNXAbVLxgYBegitj",
            "91avARGdfge8E4tZfYLoxeJ5sGBdNJQH4kvjJoQFacbgwmaKkrx",
            "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA",
        )
        for network in ("mainnet", "testnet", "testnet4", "signet", "regtest"):
            setup(network)
            for wif in wifs:
                for function in ("pk", "pkh", "wpkh", "tr"):
                    with self.subTest(network=network, wif=wif, function=function):
                        with self.assertRaisesRegex(
                            NotImplementedError,
                            "Private keys and WIF keys are not supported",
                        ):
                            parse_descriptor(f"{function}({wif})")

    def test_public_keys_with_invalid_lengths_rejected(self):
        invalid = (
            "5a",
            "9a",
            "ca",
            "aa",
            XONLY_PUB1[:-2],
            PUB1[:-1],
            PUB1 + "aa",
            UNCOMPRESSED_PUB1[:-2],
            UNCOMPRESSED_PUB1 + "aa",
        )
        for key in invalid:
            for function in ("pk", "pkh", "wpkh", "tr"):
                with self.subTest(key=key, function=function):
                    with self.assertRaises(DescriptorError):
                        parse_descriptor(f"{function}({key})")

    def test_public_keys_with_invalid_sec_prefixes_rejected(self):
        # Valid coordinates without zero digits also reproduce WIF-like inputs.
        coordinates = (
            "5aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1143"
            "67f31f88fd41a4a326ff49ed17b991b77f25477ed21e65e3224db5e88647a386"
        )
        for prefix in ("00", "02", "03", "05", "06", "07", "44", "55", "99", "cc"):
            for function in ("pk", "pkh"):
                with self.subTest(prefix=prefix, function=function):
                    with self.assertRaises(DescriptorError):
                        parse_descriptor(f"{function}({prefix}{coordinates})")

    def test_xonly_key_rejected_outside_tr(self):
        # x-only keys are only valid inside tr(). pkh() used to take one and
        # silently return the address of the uncompressed key.
        for function in ("pk", "pkh"):
            with self.subTest(function=function):
                with self.assertRaises(DescriptorError):
                    parse_descriptor(f"{function}({XONLY_PUB1})")

    def test_public_keys_with_invalid_curve_points_rejected(self):
        xonly = "5aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1111"
        invalid = (xonly, "02" + xonly, "03" + xonly, "04" + "11" * 64)
        for key in invalid:
            for function in ("pk", "pkh", "tr"):
                with self.subTest(key=key, function=function):
                    with self.assertRaises(DescriptorError):
                        parse_descriptor(f"{function}({key})")

    def test_addr_descriptor(self):
        address = P2wpkhAddress.from_witness_program(
            "751e76e8199196d454941c45d1b3a323f1433bd6"
        ).to_string()
        desc = parse_descriptor(f"addr({address})")
        self.assertEqual(desc.to_address().to_string(), address)
        self.assertEqual(
            desc.to_script_pub_key(),
            P2wpkhAddress.from_witness_program(
                "751e76e8199196d454941c45d1b3a323f1433bd6"
            ).to_script_pub_key(),
        )

    def test_addr_descriptor_accepts_future_witness_versions(self):
        # tb1 entries of Bitcoin Core's key_io_valid.json
        for address, script_hex in (
            ("tb1rgv5m6uvdk3kc7qsuz0c79v88ycr5w4wa", "53104329bd718db46d8f021c13f1e2b0e726"),
            ("tb1r0ecpfxg2udhtc556gqrpwwhk4sw3f0kc", "53107e7014990ae36ebc529a4006173af6ac"),
        ):
            with self.subTest(address=address):
                desc = parse_descriptor(f"addr({address})")
                self.assertEqual(desc.to_script_pub_key().to_hex(), script_hex)
                with self.assertRaises(DescriptorError):
                    desc.to_address()

    def test_addr_descriptor_supports_p2wsh_and_p2tr(self):
        wsh_address = parse_descriptor(
            f"wsh(multi(2,{PUB1},{PUB2},{PUB3}))"
        ).to_address().to_string()
        wsh_desc = parse_descriptor(f"addr({wsh_address})")
        self.assertEqual(wsh_desc.to_address().to_string(), wsh_address)
        self.assertEqual(wsh_desc.to_script_pub_key().get_script()[0], "OP_0")

        tr_address = parse_descriptor(f"tr({PUB1})").to_address().to_string()
        tr_desc = parse_descriptor(f"addr({tr_address})")
        self.assertEqual(tr_desc.to_address().to_string(), tr_address)
        self.assertEqual(tr_desc.to_script_pub_key().get_script()[0], "OP_1")

    def test_raw_descriptor(self):
        raw = "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac"
        desc = parse_descriptor(f"raw({raw})")
        self.assertEqual(desc.to_script_pub_key(), Script.from_raw(raw))
        with self.assertRaises(DescriptorError):
            desc.to_address()

    def test_raw_descriptor_with_only_digits(self):
        # raw(51), i.e. OP_TRUE, is the descriptor of the MiniWallet in Bitcoin
        # Core's functional tests (MiniWalletMode.RAW_OP_TRUE)
        desc = parse_descriptor("raw(51)#8lvh9jxk", require_checksum=True)
        self.assertEqual(desc.to_script_pub_key(), Script(["OP_1"]))
        self.assertEqual(desc.to_string(with_checksum=True), "raw(51)#8lvh9jxk")

        # leading zeros are part of the script
        desc = parse_descriptor("raw(0051)")
        self.assertEqual(desc.to_script_pub_key().to_hex(), "0051")
        self.assertEqual(desc.to_string(), "raw(0051)")

    def test_multisig_allows_uncompressed_keys_outside_segwit(self):
        # BIP-383 and Bitcoin Core allow uncompressed keys in bare and sh()
        # multisig, and the script must keep them uncompressed
        redeem = "51" + "41" + UNCOMPRESSED_PUB1 + "21" + PUB2 + "52ae"
        bare = parse_descriptor(f"multi(1,{UNCOMPRESSED_PUB1},{PUB2})")
        self.assertEqual(bare.to_script_pub_key().to_hex(), redeem)
        sh = parse_descriptor(f"sh(multi(1,{UNCOMPRESSED_PUB1},{PUB2}))")
        self.assertEqual(
            sh.to_address().to_string(),
            P2shAddress(script=Script.from_raw(redeem)).to_string(),
        )
        # sortedmulti sorts the keys as serialized, so 04... comes after 02...
        sorted_desc = parse_descriptor(f"sortedmulti(1,{UNCOMPRESSED_PUB1},{PUB2})")
        self.assertEqual(
            sorted_desc.to_script_pub_key().to_hex(),
            "51" + "21" + PUB2 + "41" + UNCOMPRESSED_PUB1 + "52ae",
        )
        for desc in (
            f"wsh(multi(1,{UNCOMPRESSED_PUB1},{PUB2}))",
            f"sh(wsh(multi(1,{UNCOMPRESSED_PUB1},{PUB2})))",
            f"multi(1,{XONLY_PUB1})",
        ):
            with self.subTest(desc=desc):
                with self.assertRaises(DescriptorError):
                    parse_descriptor(desc)

    def test_invalid_nesting_rejected(self):
        invalid = [
            f"wsh(wpkh({PUB1}))",
            f"wsh(pkh({PUB1}))",
            f"sh(pkh({PUB1}))",
            f"sh(sh(pkh({PUB1})))",
            f"wpkh({UNCOMPRESSED_PUB1})",
            f"sh(tr({PUB1}))",
        ]
        for desc in invalid:
            with self.subTest(desc=desc):
                with self.assertRaises(DescriptorError):
                    parse_descriptor(desc)

    def test_unsupported_syntax_rejected_clearly(self):
        unsupported = [
            "combo(" + PUB1 + ")",
            "wpkh([d34db33f/84h/1h/0h]" + PUB1 + "/0/*)",
            "wpkh(xpub661MyMwAqRbcF9F4U4XJf3r92p1)",
            "tr(" + PUB1 + ",pk(" + PUB2 + "))",
            "wsh(and_v(v:pk(" + PUB1 + "),older(10)))",
        ]
        for desc in unsupported:
            with self.subTest(desc=desc):
                with self.assertRaises((DescriptorError, NotImplementedError)):
                    parse_descriptor(desc)


if __name__ == "__main__":
    unittest.main()
