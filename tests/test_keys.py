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
import warnings
from base64 import b64decode, b64encode

from ecdsa.util import sigdecode_der  # type: ignore

from bitcoinutils.setup import setup, set_security_warnings
from bitcoinutils.keys import (
    PrivateKey,
    PublicKey,
    P2pkhAddress,
    P2shAddress,
    P2wpkhAddress,
    P2wshAddress,
    P2trAddress,
)
from bitcoinutils.script import Script
from bitcoinutils.hdwallet import HDWallet
from bitcoinutils.utils import (
    Secp256k1Params,
    add_magic_prefix,
    h_to_b,
    is_address_bech32,
)
from base64 import b64decode


class TestPrivateKeys(unittest.TestCase):
    def tearDown(self):
        set_security_warnings(True)
        setup("testnet")

    def setUp(self):
        setup("mainnet")
        self.key_wifc = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
        self.key_wif = "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf"
        self.key_bytes = (
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01"
        )
        self.public_key_bytes = (
            b"y\xbef~\xf9\xdc\xbb\xacU\xa0b\x95\xce\x87\x0b\x07\x02\x9b\xfc\xdb-\xce("
            b"\xd9Y\xf2\x81[\x16\xf8\x17\x98H:\xdaw&\xa3\xc4e]\xa4\xfb\xfc\x0e\x11"
            b"\x08\xa8\xfd\x17\xb4H\xa6\x85T\x19\x9cG\xd0\x8f\xfb\x10\xd4\xb8"
        )

    def test_wif_creation(self):
        p = PrivateKey(self.key_wifc)
        self.assertEqual(p.to_bytes(), self.key_bytes)
        self.assertEqual(p.to_wif(compressed=False), self.key_wif)

    def test_wif_with_bad_compression_flag(self):
        # from Bitcoin Core's key_io_invalid.json: a 33 byte payload whose
        # last byte is not 0x01
        setup("testnet")
        for wif in [
            "cPTVQ1hbo4qdoysf6Jx5GthqucNmdfqt6J2pZRFeXv8Ep7Kmjqud",
            "cQbR2Ny85XFBzUMx3Ed6HsTLw2pVruSgPvt5AofnBUnhiv86gYeW",
            "cQe12pqwPR6ExtZKfrKf1q4b3CTh1Qi7MwuvMvzs79nWXDvESfBJ",
        ]:
            with self.assertRaises(ValueError):
                PrivateKey.from_wif(wif)

    def test_empty_values_rejected(self):
        # empty values used to be treated as "no value" and silently
        # returned a new random key
        with self.assertRaises(ValueError):
            PrivateKey.from_wif("")
        with self.assertRaises(ValueError):
            PrivateKey.from_bytes(b"")
        with self.assertRaises(Exception):
            PrivateKey(secret_exponent=0)

    def test_exponent_creation(self):
        p = PrivateKey(secret_exponent=1)
        self.assertEqual(p.to_bytes(), self.key_bytes)
        self.assertEqual(p.to_wif(compressed=False), self.key_wif)
        self.assertEqual(p.to_wif(), self.key_wifc)

    def test_public_key(self):
        p = PrivateKey(secret_exponent=1)
        self.assertEqual(p.get_public_key().to_bytes(), self.public_key_bytes)

    def test_private_key_generation_warns_by_default(self):
        set_security_warnings(True)
        with self.assertWarnsRegex(RuntimeWarning, "not side-channel hardened"):
            PrivateKey()

    def test_private_key_warning_can_be_disabled(self):
        set_security_warnings(False)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            PrivateKey()
        self.assertEqual(caught, [])

    def test_private_key_generation_does_not_warn_on_test_networks(self):
        for network in ["testnet", "testnet4", "signet", "regtest"]:
            setup(network)
            set_security_warnings(True)
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                PrivateKey()
            self.assertEqual(caught, [])


class TestPublicKeys(unittest.TestCase):
    def setUp(self):
        setup("mainnet")
        self.public_key_hexc = (
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        )
        self.public_key_hex = (
            "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
        )
        self.public_key_bytes = (
            b"y\xbef~\xf9\xdc\xbb\xacU\xa0b\x95\xce\x87\x0b\x07\x02\x9b\xfc\xdb-\xce("
            b"\xd9Y\xf2\x81[\x16\xf8\x17\x98H:\xdaw&\xa3\xc4e]\xa4\xfb\xfc\x0e\x11"
            b"\x08\xa8\xfd\x17\xb4H\xa6\x85T\x19\x9cG\xd0\x8f\xfb\x10\xd4\xb8"
        )

        self.public_key_xonly = (
            "1baf348d377cf9a73b39807b051bd7e6921bd9e5f4e78e5640803f1fd9b90501"
        )
        self.public_key_xonly_bytes = (
            b"\x1b\xaf4\x8d7|\xf9\xa7;9\x80{\x05\x1b\xd7\xe6\x92\x1b\xd9\xe5\xf4\xe7"
            b"\x8eV@\x80?\x1f\xd9\xb9\x05\x016\xee2\x0c\xfa\xb9\xaa\x93\xb5\xbf\x82"
            b",'\xa9\xe7\xd5\xc3cN\xb9\xad~rh\xc5\xb0\x14\xaeY\xa0Y\xc4"
        )

        self.address = "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm"

        # Message public key recovery tests
        self.valid_message = "Hello, Bitcoin!"
        # 65-byte Bitcoin signature (1-byte recovery ID + 64-byte ECDSA signature)
        self.valid_signature = b'\x1f\x0c\xfc\xd8V\xec27)\xa7\xfc\x02:\xda\xcfT\xb2*\x02\x16.\xe2s\x7f\x18[&^\xb3e\xee3"KN\xfct\x011Z[\x05\xb5\xea\n!\xe8\xce\x9em\x89/\xf2\xa0\x15\x83{\x7f\x9e\xba+\xb4\xf8&\x15'
        # Known valid public key corresponding to the message + signature
        self.expected_public_key = '02649abc7094d2783670255073ccfd132677555ca84045c5a005611f25ef51fdbf'

    def test_pubkey_creation(self):
        pub1 = PublicKey(self.public_key_hex)
        self.assertEqual(pub1.to_bytes(), self.public_key_bytes)
        pub2 = PublicKey(self.public_key_hexc)
        self.assertEqual(pub2.to_bytes(), self.public_key_bytes)

    def test_pubkey_creation_xonly(self):
        xonly = PublicKey(self.public_key_xonly)
        self.assertEqual(xonly.to_bytes(), self.public_key_xonly_bytes)

    def test_pubkey_x_not_on_curve(self):
        # BIP-340 test vector 5 uses this x as a key that is not on the curve
        x = "eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34"
        for key in ("02" + x, "03" + x, x):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    PublicKey(key)

    def test_pubkey_uncompressed(self):
        pub = PublicKey(self.public_key_hex)
        self.assertEqual(pub.to_hex(compressed=False), self.public_key_hex)

    def test_pubkey_uncompressed_from_hex(self):
        pub = PublicKey.from_hex(self.public_key_hex)
        self.assertEqual(pub.to_hex(compressed=False), self.public_key_hex)

    def test_pubkey_uncompressed_with_invalid_prefix(self):
        for prefix in ("02", "05"):
            with self.subTest(prefix=prefix):
                with self.assertRaises(TypeError):
                    PublicKey(prefix + self.public_key_hex[2:])

    def test_pubkey_with_invalid_length(self):
        for length in (0, 1, 31, 34, 64, 66):
            with self.subTest(length=length):
                with self.assertRaises(ValueError):
                    PublicKey("0x" + (self.public_key_hex + "00")[: 2 * length])

    def test_get_uncompressed_address(self):
        pub = PublicKey(self.public_key_hex)
        self.assertEqual(pub.get_address(compressed=False).to_string(), self.address)

    def test_pubkey_to_hash160(self):
        pub = PublicKey(self.public_key_hex)
        self.assertEqual(pub.get_address().to_hash160(), pub.to_hash160())

    def test_pubkey_x_only(self):
        pub = PublicKey(self.public_key_hex)
        self.assertEqual(pub.to_x_only_hex(), self.public_key_hex[2:66])

    #Tests for PublicKey recovery from message and signature
    def test_public_key_recovery_valid(self):
        """Test successful public key recovery from a valid message and signature"""
        pubkey = PublicKey(message=self.valid_message, signature=self.valid_signature)
        self.assertEqual(pubkey.key.to_string("compressed").hex(), self.expected_public_key)

    def test_invalid_signature_length(self):
        """Test handling of invalid signature length (not 65 bytes)"""
        short_signature = self.valid_signature[:60]  # Truncate signature to 60 bytes
        with self.assertRaises(ValueError) as context:
            PublicKey(message=self.valid_message, signature=short_signature)
        self.assertEqual(str(context.exception), "Invalid signature length, must be exactly 65 bytes")

    def test_invalid_recovery_id(self):
        """Test handling of an invalid recovery ID"""
        invalid_signature = bytes([50]) + self.valid_signature[1:]  # Modify recovery ID to 50
        with self.assertRaises(ValueError) as context:
            PublicKey(message=self.valid_message, signature=invalid_signature)
        self.assertIn("Invalid recovery ID", str(context.exception))

    def test_missing_parameters(self):
        """Test that missing both hex_str and (message, signature) raises an error"""
        with self.assertRaises(TypeError) as context:
            PublicKey()
        self.assertEqual(str(context.exception), "Either 'hex_str' or ('message', 'signature') must be provided.")

    def test_empty_message(self):
        """Test handling of an empty message for public key recovery"""
        with self.assertRaises(ValueError) as context:
            PublicKey(message="", signature=self.valid_signature)
        self.assertEqual(str(context.exception), "Empty message provided for public key recovery.")


class TestP2pkhAddresses(unittest.TestCase):
    def setUp(self):
        setup("mainnet")
        self.hash160 = "91b24bf9f5288532960ac687abb035127b1d28a5"
        self.hash160c = "751e76e8199196d454941c45d1b3a323f1433bd6"
        self.address = "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm"
        self.addressc = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"

    def test_creation_hash(self):
        a1 = P2pkhAddress.from_hash160(self.hash160)
        self.assertEqual(a1.to_string(), self.address)
        a2 = P2pkhAddress.from_hash160(self.hash160c)
        self.assertEqual(a2.to_string(), self.addressc)

    def test_creation_address(self):
        a1 = P2pkhAddress.from_address(self.address)
        self.assertEqual(a1.to_hash160(), self.hash160)
        a2 = P2pkhAddress.from_address(self.addressc)
        self.assertEqual(a2.to_hash160(), self.hash160c)

    def test_rejects_wrong_payload_length(self):
        # valid base58check with the right version byte but a 19 or 21 byte hash
        for addr in (
            "1MSp9Dq1gadqWMGiytTxHRVkfCkQ8nCu",
            "17sJVfvMWz5aMVTuwpRkaD97VcGzqH2pF78",
        ):
            with self.assertRaises(ValueError):
                P2pkhAddress.from_address(addr)
        for addr in (
            "Tnpmmouts5GZTZc1YSKSX6gD4NtMZGNS",
            "9zuvZzutHnzhrJGNq9S6WudWVDxnFMdxijK",
        ):
            with self.assertRaises(ValueError):
                P2shAddress.from_address(addr)


class TestSignAndVerify(unittest.TestCase):
    def tearDown(self):
        set_security_warnings(True)
        setup("testnet")

    def setUp(self):
        setup("mainnet")
        self.message = "The test!"
        self.key_wifc = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
        self.priv = PrivateKey.from_wif(self.key_wifc)
        self.pub = self.priv.get_public_key()
        self.address = self.pub.get_address().to_string()
        self.external_address = "1LbxJuEHPsoFRVo3qM1YJRg7DfRD1RvUDe"
        self.deterministic_signature = (
            "IEiQ7kHfGqlxHSOcUftzR4gChjupJbuIIJCiY3Lr"
            "yQ9SXwPeRoBtJYkrNd/rgU7RP9jX6i2IaGGYMLt9bW+/bbI="
        )
        self.external_signature = (
            "H+yEsMrKoLqcdegOxYbZ4MFpQkRJligl1whXQDY2+g7"
            "EptxmOj9vC3n5ykdHkof0qEbmyV62syaKh+9C95V5R34="
        )

    def test_sign_and_verify(self):
        signature = self.priv.sign_message(self.message)
        assert signature is not None
        self.assertEqual(signature, self.deterministic_signature)
        self.assertTrue(PublicKey.verify_message(self.address, signature, self.message))

    def test_verify_invalid_signature(self):
        sig = b64decode(self.deterministic_signature)
        # r = 5 is not the x coordinate of any curve point
        bad_r = bytes([31]) + (5).to_bytes(32, "big") + sig[33:]
        bad_prefix = bytes([35]) + sig[1:]
        n = Secp256k1Params._order
        zero_s = sig[:33] + bytes(32)
        r_is_n = sig[:1] + n.to_bytes(32, "big") + sig[33:]
        x_over_p = bytes([33]) + (n - 1).to_bytes(32, "big") + sig[33:]
        for bad in (bad_r, bad_prefix, zero_s, r_is_n, x_over_p):
            s = b64encode(bad).decode()
            self.assertFalse(PublicKey.verify_message(self.address, s, self.message))

    def test_from_message_signature_compressed_and_uncompressed(self):
        set_security_warnings(False)
        for compressed in (True, False):
            sig = self.priv.sign_message(self.message, compressed=compressed)
            assert sig is not None
            raw_sig = b64decode(sig)
            if compressed:
                self.assertIn(raw_sig[0], range(31, 35))
            else:
                self.assertIn(raw_sig[0], range(27, 31))
            recovered = PublicKey.from_message_signature(self.message, raw_sig)
            self.assertEqual(
                recovered.to_hex(compressed=compressed),
                self.pub.to_hex(compressed=compressed),
            )

    def test_from_message_signature_rejects_invalid_recovery_id(self):
        raw_sig = b64decode(self.deterministic_signature)
        for bad_prefix in (26, 35):
            with self.assertRaises(ValueError):
                PublicKey.from_message_signature(
                    self.message, bytes([bad_prefix]) + raw_sig[1:]
                )

    def test_sign_message_warns_by_default(self):
        set_security_warnings(True)
        with self.assertWarnsRegex(RuntimeWarning, "not side-channel hardened"):
            self.priv.sign_message(self.message)

    def test_sign_message_warning_can_be_disabled(self):
        set_security_warnings(False)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            self.priv.sign_message(self.message)
        self.assertEqual(caught, [])

    def test_sign_message_does_not_warn_on_test_networks(self):
        for network in ["testnet", "testnet4", "signet", "regtest"]:
            setup(network)
            set_security_warnings(True)
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                self.priv.sign_message(self.message)
            self.assertEqual(caught, [])

    def test_transaction_signing_helper_warns_by_default(self):
        set_security_warnings(True)
        digest = bytes.fromhex("00" * 32)
        with self.assertWarnsRegex(RuntimeWarning, "not side-channel hardened"):
            self.priv._sign_input(digest)

    def test_taproot_signing_helper_warns_by_default(self):
        set_security_warnings(True)
        digest = bytes.fromhex("00" * 32)
        with self.assertWarnsRegex(RuntimeWarning, "not side-channel hardened"):
            self.priv._sign_taproot_input(digest)

    def test_sign_input_low_s_is_minimal_der(self):
        # for this digest S comes out high and (order - S) is only 31 bytes
        # long. DER integers must not be zero padded (BIP66) or nodes reject
        # the signature.
        set_security_warnings(False)
        digest = hashlib.sha256((191).to_bytes(4, "big")).digest()
        signature = h_to_b(self.priv._sign_input(digest))
        der, sighash = signature[:-1], signature[-1]
        self.assertEqual(sighash, 1)
        self.assertEqual(der[1], len(der) - 2)
        length_r = der[3]
        length_s = der[5 + length_r]
        s_bytes = der[6 + length_r :]
        self.assertEqual(length_s, len(s_bytes))
        self.assertEqual(length_s, 31)
        self.assertNotEqual(s_bytes[0], 0)
        self.assertTrue(
            self.pub.key.verify_digest(der, digest, sigdecode=sigdecode_der)
        )

    def test_sign_input_short_low_s_keeps_sign_byte(self):
        # for this digest (order - S) is 31 bytes long and its first byte is
        # 0xcf. Without a zero byte in front DER reads it as negative.
        set_security_warnings(False)
        digest = hashlib.sha256((491).to_bytes(4, "big")).digest()
        signature = h_to_b(self.priv._sign_input(digest))
        der = signature[:-1]
        length_r = der[3]
        length_s = der[5 + length_r]
        s_bytes = der[6 + length_r :]
        self.assertEqual(length_s, len(s_bytes))
        self.assertEqual(length_s, 32)
        self.assertEqual(s_bytes[0], 0)
        self.assertGreaterEqual(s_bytes[1], 0x80)
        self.assertTrue(self._is_strict_der(signature))
        self.assertTrue(
            self.pub.key.verify_digest(der, digest, sigdecode=sigdecode_der)
        )

    def test_sign_input_is_strict_der_for_many_digests(self):
        # covers both edge cases of the low S flip: a short S (digest 191)
        # and a short S with the high bit set (digest 491)
        set_security_warnings(False)
        half_order = Secp256k1Params._order // 2
        for i in range(2500):
            digest = hashlib.sha256(i.to_bytes(4, "big")).digest()
            signature = h_to_b(self.priv._sign_input(digest))
            self.assertTrue(self._is_strict_der(signature), f"digest {i}")
            der = signature[:-1]
            _, s = sigdecode_der(der, Secp256k1Params._order)
            self.assertLessEqual(s, half_order, f"digest {i}")
            self.assertTrue(
                self.pub.key.verify_digest(der, digest, sigdecode=sigdecode_der),
                f"digest {i}",
            )

    def test_sign_input_low_r_matches_bitcoin_core(self):
        # A signature with a high R is made again with extra entropy until R
        # is low. Bitcoin Core (CKey::Sign) passes the attempt counter as a
        # 4-byte little-endian number padded with zeros to 32 bytes. The
        # expected signatures were made with libsecp256k1 that way; these
        # digests need 0, 1, 2 and 3 more attempts.
        set_security_warnings(False)
        expected = {
            2: "304402201d82647481c0531d4059fcafa006c0ee47cb1ce132cb5850f20b6a45"
            "a6ae7399022048f29ec69584089d1423b6fbb93baeba8fd900b8f7d533b542f9"
            "8a7e53d15580",
            5: "304402201ea1244316e3a607eee641a49361bcf5779329ae8dec07bede2ca728"
            "1191b5fd022032ed92b4a6c57adb7ae5958909cdb8bf49aecd5a1fc2aff39e3b"
            "5f64ad01c6fd",
            6: "3044022046289dcd3ebbce5bd24fde37227b581fbab5a83d7aeebc86db9b4795"
            "b719a058022039de801e88c61610783819d5501714aa14e053ba5159be1080a5"
            "5393da33c0cb",
            10: "30440220507ff1bef9ddaf76501ca27452ddc3a0ecff5b88e23065f25dd50d4e"
            "10cb0afe02207e69fe83626714a811d70033d203dfb5aa7850f0ff0125c4c271"
            "cefd373aaab4",
        }
        for i, der in expected.items():
            digest = hashlib.sha256(i.to_bytes(4, "big")).digest()
            self.assertEqual(self.priv._sign_input(digest), der + "01", f"digest {i}")

    @staticmethod
    def _is_strict_der(sig: bytes) -> bool:
        """BIP66 strict encoding check for a signature with its sighash byte

        Follows IsValidSignatureEncoding of Bitcoin Core.
        """
        if len(sig) < 9 or len(sig) > 73:
            return False
        if sig[0] != 0x30 or sig[1] != len(sig) - 3:
            return False
        length_r = sig[3]
        if 5 + length_r >= len(sig):
            return False
        length_s = sig[5 + length_r]
        if length_r + length_s + 7 != len(sig):
            return False
        if sig[2] != 0x02 or length_r == 0 or sig[4] & 0x80:
            return False
        if length_r > 1 and sig[4] == 0x00 and not sig[5] & 0x80:
            return False
        if sig[length_r + 4] != 0x02 or length_s == 0 or sig[length_r + 6] & 0x80:
            return False
        if (
            length_s > 1
            and sig[length_r + 6] == 0x00
            and not sig[length_r + 7] & 0x80
        ):
            return False
        return True

    def test_verify_external(self):
        self.assertTrue(
            PublicKey.verify_message(
                self.external_address, self.external_signature, self.message
            )
        )

    def test_sign_and_verify_non_ascii(self):
        # the message length is counted in UTF-8 bytes, like Bitcoin Core does,
        # so this 9 character message is prefixed with a length of 12
        message = "caf\u00e9 \u20ac100"
        self.assertEqual(add_magic_prefix(message)[25], 12)
        # signed with libsecp256k1 over Bitcoin Core's message hash
        external_signature = (
            "HzgxtLKPoSdm3BruCoFlRSmvHkx0+euut1kMtoWXtk4h"
            "Q5jlNLTKzVG9IzKtuGDDQIP1T2iB2rwKOjO6lYSbFNk="
        )
        self.assertTrue(
            PublicKey.verify_message(self.address, external_signature, message)
        )
        signature = self.priv.sign_message(message)
        assert signature is not None
        self.assertTrue(PublicKey.verify_message(self.address, signature, message))


class TestP2shAddresses(unittest.TestCase):
    def setUp(self):
        setup("testnet")
        self.priv = PrivateKey.from_wif(
            "cTALNpTpRbbxTCJ2A5Vq88UxT44w1PE2cYqiB3n4hRvzyCev1Wwo"
        )
        self.pub = self.priv.get_public_key()
        self.p2sh_address = "2NDkr9uD2MSY5em3rsjkff8fLZcJzCfY3W1"

    def test_p2sh_creation(self):
        script = Script([self.pub.to_hex(), "OP_CHECKSIG"])
        addr = P2shAddress.from_script(script)
        self.assertTrue(addr.to_string(), self.p2sh_address)

    def test_p2shaddress_to_script_pub_key(self):
        script = Script([self.pub.to_hex(), "OP_CHECKSIG"])
        fromScript = Script.to_p2sh_script_pub_key(script).to_hex()
        addr = P2shAddress.from_script(script)
        fromP2shAddress = addr.to_script_pub_key().to_hex()
        self.assertTrue(fromScript, fromP2shAddress)


class TestP2WPKHAddresses(unittest.TestCase):
    def setUp(self):
        setup("testnet")
        self.priv = PrivateKey.from_wif(
            "cVdte9ei2xsVjmZSPtyucG43YZgNkmKTqhwiUA8M4Fc3LdPJxPmZ"
        )
        self.pub = self.priv.get_public_key()
        self.correct_p2wpkh_address = "tb1qxmt9xgewg6mxc4mvnzvrzu4f2v0gy782fydg0w"
        self.correct_p2sh_p2wpkh_address = "2N8Z5t3GyPW1hSAEJZqQ1GUkZ9ofoGhgKPf"
        self.correct_p2wsh_address = (
            "tb1qy4kdfavhluvnhpwcqmqrd8x0ge2ynnsl7mv2mdmdskx4g3fc6ckq8f44jg"
        )
        self.correct_p2sh_p2wsh_address = (
            "tb1qy4kdfavhluvnhpwcqmqrd8x0ge2ynnsl7mv2mdmdskx4g3fc6ckq8f44jg"
        )

    def test_p2wpkh_creation_pubkey(self):
        addr = P2wpkhAddress.from_witness_program(
            self.pub.get_segwit_address().to_witness_program()
        )
        self.assertTrue(self.correct_p2wpkh_address, addr.to_string())

    def test_p2sh_p2wpkh_creation_pubkey(self):
        addr = (
            PrivateKey.from_wif("cTmyBsxMQ3vyh4J3jCKYn2Au7AhTKvqeYuxxkinsg6Rz3BBPrYKK")
            .get_public_key()
            .get_segwit_address()
        )
        p2sh_addr = P2shAddress.from_script(addr.to_script_pub_key())
        self.assertTrue(p2sh_addr.to_string(), self.correct_p2sh_p2wpkh_address)

    def test_is_address_bech32(self):
        addresses = [
            self.correct_p2wpkh_address,
            self.correct_p2wsh_address,
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "tb1pk426x6qvmncj5vzhtp5f2pzhdu4qxsshszswga8ea6sycj9nulmsu7syz0",
        ]
        for address in addresses:
            for encoded in (address, address.upper()):
                with self.subTest(address=encoded):
                    self.assertTrue(is_address_bech32(encoded))

    def test_is_address_bech32_rejects_invalid_encodings(self):
        address = self.correct_p2wpkh_address
        taproot = "tb1pk426x6qvmncj5vzhtp5f2pzhdu4qxsshszswga8ea6sycj9nulmsu7syz0"
        invalid_addresses = {
            "base58": self.correct_p2sh_p2wpkh_address,
            "empty": "",
            "bad checksum": address[:-1] + "q",
            "bad bech32m checksum": taproot[:-1] + "q",
            "mixed case": "tB" + address[2:],
            "invalid HRP character": " " + address,
            "invalid data character": address[:-1] + "b",
            "missing separator": "tbqqqqqq",
            "empty HRP": "1qqqqqq",
            "short data": "tb1qqqqq",
            "overlong": "a" * 84 + "1qqqqqq",
        }
        for label, invalid in invalid_addresses.items():
            with self.subTest(case=label, address=invalid):
                self.assertFalse(is_address_bech32(invalid))

    def test_p2wsh_creation_1multisig(self):
        p2wpkh_key = PrivateKey.from_wif(
            "cNn8itYxAng4xR4eMtrPsrPpDpTdVNuw7Jb6kfhFYZ8DLSZBCg37"
        )
        script = Script(
            ["OP_1", p2wpkh_key.get_public_key().to_hex(), "OP_1", "OP_CHECKMULTISIG"]
        )
        p2wsh_addr = P2wshAddress.from_script(script)
        self.assertTrue(p2wsh_addr.to_string(), self.correct_p2wsh_address)

    def test_p2wsh_creation_address(self):
        addr = P2wshAddress.from_address(self.correct_p2wsh_address)
        self.assertEqual(addr.to_string(), self.correct_p2wsh_address)
        addr = P2wshAddress.from_witness_program(addr.to_witness_program())
        self.assertEqual(addr.to_string(), self.correct_p2wsh_address)

    def test_p2wsh_rejects_p2wpkh_address(self):
        with self.assertRaises(ValueError):
            P2wshAddress.from_address(self.correct_p2wpkh_address)

    def test_p2wpkh_rejects_p2wsh_address(self):
        with self.assertRaises(ValueError):
            P2wpkhAddress.from_address(self.correct_p2wsh_address)
        p2wsh_program = P2wshAddress.from_address(
            self.correct_p2wsh_address
        ).to_witness_program()
        with self.assertRaises(ValueError):
            P2wpkhAddress.from_witness_program(p2wsh_program)

    def test_p2sh_p2wsh_creation_1multisig(self):
        p2wpkh_key = PrivateKey.from_wif(
            "cNn8itYxAng4xR4eMtrPsrPpDpTdVNuw7Jb6kfhFYZ8DLSZBCg37"
        )
        script = Script(
            ["OP_1", p2wpkh_key.get_public_key().to_hex(), "OP_1", "OP_CHECKMULTISIG"]
        )
        p2wsh_addr = P2wshAddress.from_script(script)
        p2sh_p2wsh_addr = P2shAddress.from_script(p2wsh_addr.to_script_pub_key())
        self.assertTrue(p2sh_p2wsh_addr.to_string(), self.correct_p2sh_p2wsh_address)


class TestP2trAddresses(unittest.TestCase):
    def setUp(self):
        setup("testnet")
        self.priv_even = PrivateKey.from_wif(
            "cTLeemg1bCXXuRctid7PygEn7Svxj4zehjTcoayrbEYPsHQo248w"
        )
        self.correct_even_pk = (
            "0271fe85f75e97d22e74c2dd6425e843def8b662b928f24f724ae6a2fd0c4e0419"
        )
        self.correct_even_tr_addr = (
            "tb1pk426x6qvmncj5vzhtp5f2pzhdu4qxsshszswga8ea6sycj9nulmsu7syz0"
        )
        self.correct_even_tweaked_pk = (
            "b555a3680cdcf12a305758689504576f2a03421780a0e474f9eea04c48b3e7f7"
        )

        self.priv_odd = PrivateKey.from_wif(
            "cRPxBiKrJsH94FLugmiL4xnezMyoFqGcf4kdgNXGuypNERhMK6AT"
        )
        self.correct_odd_pk = (
            "03a957ff7ead882e4c95be2afa684ab0e84447149883aba60c067adc054472785b"
        )
        self.correct_odd_tr_addr = (
            "tb1pdr8q4tuqqeglxxhkxl3trxt0dy5jrnaqvg0ddwu7plraxvntp8dqv8kvyq"
        )
        self.correct_odd_tweaked_pk = (
            "68ce0aaf800651f31af637e2b1996f692921cfa0621ed6bb9e0fc7d3326b09da"
        )

    def test_even_taproot_pubkey(self):
        pubkey = self.priv_even.get_public_key()
        self.assertTrue(pubkey.to_hex(), self.correct_even_pk)

    def test_even_taproot_address(self):
        pubkey = self.priv_even.get_public_key()
        addr = pubkey.get_taproot_address()
        self.assertTrue(addr, self.correct_even_tr_addr)

    def test_even_taproot_pk_witness(self):
        pubkey = self.priv_even.get_public_key()
        addr = pubkey.get_taproot_address()
        self.assertTrue(addr.to_witness_program(), self.correct_even_tweaked_pk)

    def test_odd_taproot_pubkey(self):
        pubkey = self.priv_odd.get_public_key()
        self.assertTrue(pubkey.to_hex(), self.correct_odd_pk)

    def test_odd_taproot_address(self):
        pubkey = self.priv_odd.get_public_key()
        addr = pubkey.get_taproot_address()
        self.assertTrue(addr, self.correct_odd_tr_addr)

    def test_odd_taproot_pk_witness(self):
        pubkey = self.priv_odd.get_public_key()
        addr = pubkey.get_taproot_address()
        self.assertTrue(addr.to_witness_program(), self.correct_odd_tweaked_pk)

    def test_p2tr_rejects_non_32_byte_program(self):
        # BIP-350 valid v1 address with a 40 byte program. Not a taproot output
        setup("mainnet")
        v1_40_bytes = (
            "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y"
        )
        with self.assertRaises(ValueError):
            P2trAddress.from_address(v1_40_bytes)
        with self.assertRaises(ValueError):
            P2trAddress.from_witness_program("751e76e8199196d454941c45d1b3a323f1433bd6")
        setup("testnet")


class TestHDWallet(unittest.TestCase):
    def setUp(self):
        setup("testnet")
        self.mnemonic = (
            "addict weather world sense idle purity rich wagon "
            "ankle fall cheese spatial"
        )
        self.xprivkey = (
            "tprv8ZgxMBicQKsPez3VhGkU7wmGPqihEoCVeSmytmPTnZcpP"
            "4kmZXr7oFy9aVUGkXQynGuJMWWDXs5MwhHHpbj8pEBThBdt1bGGmZQKrDS8Xxg"
        )
        self.privkey_m_44h_1h_0h_0_1 = (
            "cPSitUzA63SJL7oAbN1oNDrUbmmqzc23bAL2QuF4cSBc3FXCg1Ax"
        )
        self.legacy_address_m_44_1h_0h_0_3 = "mz63brMnFrXP4ZF9V75d9VrkKPM5gUyS9H"
        self.taproot_xprivkey = (
            "tprv8ZgxMBicQKsPdQR9RuHpGGxSnNq8Jr3X4WnT6Nf2eq7FajuXyBep5KWYpYEixxx5XdTm1N"
            "tpe84f3cVcF7mZZ7mPkntaFXLGJD2tS7YJkWU"
        )
        self.taproot_wif_m_86h_1h_0h_0_1 = (
            "cTLeemg1bCXXuRctid7PygEn7Svxj4zehjTcoayrbEYPsHQo248w"
        )
        self.taproot_wif_m_86h_1h_0h_0_5 = (
            "cNxX8M7XU8VNa5ofd8yk1eiZxaxNrQQyb7xNpwAmsrzEhcVwtCjs"
        )

    def test_legacy_address_from_xprivkey(self):
        hdw = HDWallet(xprivate_key=self.xprivkey, path="m/44'/1'/0'/0/1")
        self.assertEqual(
            hdw.get_private_key().to_wif(), self.privkey_m_44h_1h_0h_0_1
        )

    def test_legacy_address_from_mnemonic(self):
        hdw = HDWallet(mnemonic=self.mnemonic)
        hdw.from_path("m/44'/1'/0'/0/3")
        address = hdw.get_private_key().get_public_key().get_address()
        self.assertEqual(address.to_string(), self.legacy_address_m_44_1h_0h_0_3)

    def test_valid_mnemonics(self):
        # 12, 18 and 24 words, from the test vectors of BIP-39
        for mnemonic in (
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage "
            "absurd amount doctor acoustic avoid letter always",
            "zoo " * 23 + "vote",
        ):
            with self.subTest(mnemonic=mnemonic):
                HDWallet.from_mnemonic(mnemonic)

    def test_invalid_mnemonics(self):
        words = self.mnemonic.split(" ")
        cases = {
            "unknown word": ["adict"] + words[1:],
            "other word": ["add"] + words[1:],
            "other order": words[1:] + words[:1],
            "missing word": words[:-1],
            "double space": words[:1] + [""] + words[1:],
            "new line": words[:-1] + ["spatial\n"],
        }
        for name, case in cases.items():
            with self.subTest(name):
                with self.assertRaises(ValueError):
                    HDWallet.from_mnemonic(" ".join(case))

    def test_mnemonic_in_other_language(self):
        # Spanish mnemonic of 128 zero bits, address calculated with embit
        mnemonic = "ábaco " * 11 + "abierto"
        with self.assertRaises(ValueError):
            HDWallet.from_mnemonic(mnemonic)
        hdw = HDWallet.from_mnemonic(mnemonic, check_mnemonic=False)
        hdw.from_path("m/44'/1'/0'/0/0")
        address = hdw.get_private_key().get_public_key().get_address()
        self.assertEqual(address.to_string(), "mqMJRGBQETppeaYKTK9aU9J9A6ZkZmhu5Y")

    def test_legacy_address_from_mnemonic_and_path(self):
        hdw = HDWallet(mnemonic=self.mnemonic, path="m/44'/1'/0'/0/3")
        address = hdw.get_private_key().get_public_key().get_address()
        self.assertEqual(address.to_string(), self.legacy_address_m_44_1h_0h_0_3)

    def test_taproot_example_xprivkey_paths(self):
        hdw = HDWallet(
            xprivate_key=self.taproot_xprivkey,
            path="m/86'/1'/0'/0/1",
        )
        self.assertEqual(
            hdw.get_private_key().to_wif(), self.taproot_wif_m_86h_1h_0h_0_1
        )

        hdw.from_path("m/86'/1'/0'/0/5")
        self.assertEqual(
            hdw.get_private_key().to_wif(), self.taproot_wif_m_86h_1h_0h_0_5
        )

    def test_invalid_hd_path(self):
        hdw = HDWallet(mnemonic=self.mnemonic)
        with self.assertRaises(ValueError):
            hdw.from_path("44'/1'/0'/0/3")

    def test_bip32_test_vector_5_invalid_xprvs(self):
        # the extended private keys of BIP-32 test vector 5, all invalid
        invalid_xprvs = [
            # prvkey version / pubkey mismatch
            "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGTQQD3dC4H2"
            "D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH",
            # invalid prvkey prefix 04
            "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGpWnsj83BHt"
            "Ey5Zt8CcDr1UiRXuWCmTQLxEK9vbz5gPstX92JQ",
            # invalid prvkey prefix 01
            "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGC"
            "qWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J",
            # zero depth with non-zero parent fingerprint
            "xprv9s2SPatNQ9Vc6GTbVMFPFo7jsaZySyzk7L8n2uqKXJen3KUmvQNTuLh3fhZMBoG3G4ZW"
            "1N2kZuHEPY53qmbZzCHshoQnNf4GvELZfqTUrcv",
            # zero depth with non-zero index
            "xprv9s21ZrQH4r4TsiLvyLXqM9P7k1K3EYhA1kkD6xuquB5i39AU8KF42acDyL3qsDbU9NmZ"
            "n6MsGSUYZEsuoePmjzsB3eFKSUEh3Gu1N3cqVUN",
            # unknown extended key version
            "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmf"
            "o4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4",
            "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHPmHJiEDXkTi"
            "JTVV9rHEBUem2mwVbbNfvT2MTcAqj3nesx8uBf9",
            # private key 0 not in 1..n-1
            "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF93Y5wvzdUay"
            "hgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx",
            # private key n not in 1..n-1
            "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGC"
            "qWLTAPLcMtD5SDKr24z3aiUvKr9bJpdrcLg1y3G",
            # invalid checksum
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJx"
            "WUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL",
        ]
        for xprv in invalid_xprvs:
            with self.subTest(xprv=xprv):
                with self.assertRaises(ValueError):
                    HDWallet(xprivate_key=xprv, path="m")

    def test_non_master_xprv_is_accepted(self):
        # BIP-32 test vector 1, chain m/0H: depth 1 with a parent fingerprint
        xprv = (
            "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6K"
            "CesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7"
        )
        hdw = HDWallet(xprivate_key=xprv, path="m")
        self.assertEqual(
            hdw.get_private_key().to_bytes().hex(),
            "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea",
        )

if __name__ == "__main__":
    unittest.main()
