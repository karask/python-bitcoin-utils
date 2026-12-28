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

from bitcoinutils.setup import setup
from bitcoinutils.keys import PrivateKey
from bitcoinutils.constants import SIGHASH_ALL, SIGHASH_SINGLE, SIGHASH_ANYONECANPAY
from bitcoinutils.transactions import TxInput, TxOutput, Transaction, TxWitnessInput
from bitcoinutils.script import Script
from bitcoinutils.utils import to_satoshis, h_to_b, b_to_h
from bitcoinutils.psbt import PSBT, PSBTInput, _is_p2pkh, _is_p2wpkh, _is_p2sh, _is_p2wsh


class TestPSBTCreator(unittest.TestCase):
    """Test PSBT creation from an unsigned transaction."""

    def setUp(self):
        setup("testnet")
        self.txin = TxInput(
            "fb48f4e23bf6ddf606714141ac78c3e921c8c0bebeb7c8abb2c799e9ff96ce6c", 0
        )
        self.txout = TxOutput(
            to_satoshis(0.1),
            Script(
                [
                    "OP_DUP",
                    "OP_HASH160",
                    "fd337ad3bf81e086d96a68e1f8d6a0a510f8c24a",
                    "OP_EQUALVERIFY",
                    "OP_CHECKSIG",
                ]
            ),
        )
        self.tx = Transaction([self.txin], [self.txout])

    def test_create_psbt(self):
        psbt = PSBT(self.tx)
        self.assertEqual(len(psbt.inputs), 1)
        self.assertEqual(len(psbt.outputs), 1)
        # Unsigned tx should have empty scriptSigs
        self.assertEqual(psbt.tx.inputs[0].script_sig.script, [])
        self.assertFalse(psbt.tx.has_segwit)

    def test_create_from_transaction_method(self):
        psbt = self.tx.to_psbt()
        self.assertIsInstance(psbt, PSBT)
        self.assertEqual(len(psbt.inputs), 1)


class TestPSBTSerialization(unittest.TestCase):
    """Test round-trip serialization."""

    def setUp(self):
        setup("testnet")
        self.txin = TxInput(
            "fb48f4e23bf6ddf606714141ac78c3e921c8c0bebeb7c8abb2c799e9ff96ce6c", 0
        )
        self.txout = TxOutput(
            to_satoshis(0.1),
            Script(
                [
                    "OP_DUP",
                    "OP_HASH160",
                    "fd337ad3bf81e086d96a68e1f8d6a0a510f8c24a",
                    "OP_EQUALVERIFY",
                    "OP_CHECKSIG",
                ]
            ),
        )
        self.tx = Transaction([self.txin], [self.txout])

    def test_round_trip_bytes(self):
        psbt = PSBT(self.tx)
        raw = psbt.to_bytes()
        psbt2 = PSBT.from_bytes(raw)
        self.assertEqual(psbt2.to_bytes(), raw)

    def test_round_trip_base64(self):
        psbt = PSBT(self.tx)
        b64 = psbt.to_base64()
        psbt2 = PSBT.from_base64(b64)
        self.assertEqual(psbt2.to_base64(), b64)

    def test_round_trip_hex(self):
        psbt = PSBT(self.tx)
        hex_str = psbt.to_hex()
        psbt2 = PSBT.from_hex(hex_str)
        self.assertEqual(psbt2.to_hex(), hex_str)

    def test_magic_bytes(self):
        psbt = PSBT(self.tx)
        raw = psbt.to_bytes()
        self.assertTrue(raw.startswith(b"psbt\xff"))

    def test_invalid_magic(self):
        with self.assertRaises(ValueError):
            PSBT.from_bytes(b"invalid_data")

    def test_base64_characters(self):
        b64 = PSBT(self.tx).to_base64()
        # a line break is fine, e.g. from reading a file
        psbt = PSBT.from_base64(b64[:20] + "\n" + b64[20:] + "\n")
        self.assertEqual(psbt.to_base64(), b64)
        # characters that are not base64 must not be ignored
        with self.assertRaises(ValueError):
            PSBT.from_base64(b64[:20] + "<" + b64[20:])

    def test_extra_data(self):
        raw = PSBT(self.tx).to_bytes()
        for extra in (b"\x00", raw):
            with self.subTest(extra=extra):
                with self.assertRaisesRegex(ValueError, "Extra data"):
                    PSBT.from_bytes(raw + extra)

    def test_round_trip_no_inputs_one_output(self):
        # the unsigned tx is serialized as version, 0x00 (no inputs), 0x01 (one
        # output), which must not be read as a segwit marker and flag
        psbt = PSBT(Transaction([], [self.txout]))
        raw = psbt.to_bytes()
        psbt2 = PSBT.from_bytes(raw)
        self.assertEqual(len(psbt2.tx.inputs), 0)
        self.assertEqual(len(psbt2.tx.outputs), 1)
        self.assertEqual(psbt2.tx.outputs[0].amount, to_satoshis(0.1))
        self.assertEqual(psbt2.to_bytes(), raw)

    def test_bitcoin_core_psbt_no_inputs_one_output(self):
        # a valid PSBT from Bitcoin Core's test/functional/data/rpc_psbt.json
        b64 = (
            "cHNidP8BACoCAAAAAAFAQg8AAAAAABepFG6Rty1Vk+fUOR4v9E6R6YXDFkHwhwAAAAAAAA=="
        )
        psbt = PSBT.from_base64(b64)
        self.assertEqual(len(psbt.tx.inputs), 0)
        self.assertEqual(len(psbt.tx.outputs), 1)
        self.assertEqual(psbt.tx.outputs[0].amount, 1000000)
        self.assertEqual(
            psbt.tx.outputs[0].script_pubkey.to_hex(),
            "a9146e91b72d5593e7d4391e2ff44e91e985c31641f087",
        )
        self.assertEqual(psbt.to_base64(), b64)

    def test_from_raw_without_witness(self):
        raw = (
            "02000000000140420f000000000017a9146e91b72d5593e7d4391e2ff44e91e985c316"
            "41f08700000000"
        )
        tx = Transaction.from_raw(raw, allow_witness=False)
        self.assertFalse(tx.has_segwit)
        self.assertEqual(len(tx.inputs), 0)
        self.assertEqual(len(tx.outputs), 1)
        self.assertEqual(tx.to_hex(), raw)


class TestPSBTSignP2PKH(unittest.TestCase):
    """Full lifecycle: create -> update -> sign -> finalize -> extract for P2PKH."""

    def setUp(self):
        setup("testnet")
        self.sk = PrivateKey("cRvyLwCPLU88jsyj94L7iJjQX5C2f8koG4G2gevN4BeSGcEvfKe9")
        self.from_addr = self.sk.get_public_key().get_address()

        # Build the previous transaction for non-witness UTXO
        prev_txout = TxOutput(
            to_satoshis(0.4),
            self.from_addr.to_script_pub_key(),
        )
        self.prev_tx = Transaction(
            [TxInput("01" * 32, 0)],
            [prev_txout],
        )

        # The input spends output 0 of the previous transaction
        self.txin = TxInput(
            self.prev_tx.get_txid(),
            0,
            sequence=b"\xff\xff\xff\xff",
        )
        self.txout = TxOutput(
            to_satoshis(0.1),
            Script(
                [
                    "OP_DUP",
                    "OP_HASH160",
                    "fd337ad3bf81e086d96a68e1f8d6a0a510f8c24a",
                    "OP_EQUALVERIFY",
                    "OP_CHECKSIG",
                ]
            ),
        )
        self.change_txout = TxOutput(
            to_satoshis(0.29),
            Script(
                [
                    "OP_DUP",
                    "OP_HASH160",
                    "c992931350c9ba48538003706953831402ea34ea",
                    "OP_EQUALVERIFY",
                    "OP_CHECKSIG",
                ]
            ),
        )

    def test_p2pkh_full_lifecycle(self):
        tx = Transaction([self.txin], [self.txout, self.change_txout])
        psbt = PSBT(tx)

        # Update with non-witness UTXO
        psbt.update_input(0, non_witness_utxo=self.prev_tx)

        # Sign
        signed = psbt.sign_input(0, self.sk)
        self.assertTrue(signed)
        self.assertEqual(len(psbt.inputs[0].partial_sigs), 1)

        # Finalize
        psbt.finalize_input(0)
        self.assertIsNotNone(psbt.inputs[0].final_scriptsig)

        # Extract
        final_tx = psbt.extract_transaction()
        self.assertIsInstance(final_tx, Transaction)
        # Should have a non-empty scriptSig
        self.assertTrue(len(final_tx.inputs[0].script_sig.script) > 0)

    def test_p2pkh_matches_direct_signing(self):
        """Verify PSBT-signed tx matches directly-signed tx."""
        tx = Transaction(
            [self.txin], [self.txout, self.change_txout]
        )

        # Direct signing
        from_script = self.from_addr.to_script_pub_key()
        sig = self.sk.sign_input(tx, 0, from_script)
        pk_hex = self.sk.get_public_key().to_hex()
        tx.inputs[0].script_sig = Script([sig, pk_hex])
        direct_hex = tx.serialize()

        # PSBT signing
        tx2 = Transaction(
            [
                TxInput(
                    self.prev_tx.get_txid(),
                    0,
                    sequence=b"\xff\xff\xff\xff",
                )
            ],
            [self.txout, self.change_txout],
        )
        psbt = PSBT(tx2)
        psbt.update_input(0, non_witness_utxo=self.prev_tx)
        psbt.sign_input(0, self.sk)
        psbt.finalize_input(0)
        final_tx = psbt.extract_transaction()
        psbt_hex = final_tx.serialize()

        self.assertEqual(psbt_hex, direct_hex)


class TestPSBTSignUncompressedKey(unittest.TestCase):
    """Test legacy inputs whose script uses an uncompressed public key."""

    def setUp(self):
        setup("testnet")
        # the private keys 1 and 2
        self.sk = PrivateKey(secret_exponent=1)
        self.sk2 = PrivateKey(secret_exponent=2)
        self.pub = self.sk.get_public_key().to_hex(compressed=False)
        self.pub2 = self.sk2.get_public_key().to_hex(compressed=True)

    def _create_psbt(self, script_pubkey):
        prev_tx = Transaction(
            [TxInput("ab" * 32, 0)], [TxOutput(to_satoshis(0.1), script_pubkey)]
        )
        tx = Transaction(
            [TxInput(prev_tx.get_txid(), 0)],
            [TxOutput(to_satoshis(0.09), Script(["OP_1"]))],
        )
        psbt = PSBT(tx)
        psbt.update_input(0, non_witness_utxo=prev_tx)
        return psbt

    def test_p2pkh_uncompressed(self):
        # hash160 of the uncompressed public key of private key 1, i.e. of the
        # address 1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm
        script_pubkey = Script(
            [
                "OP_DUP",
                "OP_HASH160",
                "91b24bf9f5288532960ac687abb035127b1d28a5",
                "OP_EQUALVERIFY",
                "OP_CHECKSIG",
            ]
        )
        psbt = self._create_psbt(script_pubkey)
        psbt.sign_input(0, self.sk)
        self.assertEqual(list(psbt.inputs[0].partial_sigs), [h_to_b(self.pub)])

        psbt.finalize()
        sig = self.sk.sign_input(psbt.tx, 0, script_pubkey)
        final_tx = psbt.extract_transaction()
        self.assertEqual(final_tx.inputs[0].script_sig.script, [sig, self.pub])

    def test_p2sh_multisig_with_uncompressed_key(self):
        redeem = Script(["OP_2", self.pub, self.pub2, "OP_2", "OP_CHECKMULTISIG"])
        psbt = self._create_psbt(redeem.to_p2sh_script_pub_key())
        psbt.update_input(0, redeem_script=redeem)
        psbt.sign_input(0, self.sk)
        psbt.sign_input(0, self.sk2)

        psbt.finalize()
        sig = self.sk.sign_input(psbt.tx, 0, redeem)
        sig2 = self.sk2.sign_input(psbt.tx, 0, redeem)
        final_tx = psbt.extract_transaction()
        self.assertEqual(
            final_tx.inputs[0].script_sig.script,
            ["OP_0", sig, sig2, redeem.to_hex()],
        )


class TestPSBTNonWitnessUTXO(unittest.TestCase):
    """A non-witness UTXO must be the transaction that the input spends."""

    # Invalid PSBTs from Bitcoin Core's test/functional/data/rpc_psbt.json:
    # the first valid PSBT of BIP-174 with one byte of the input's prevout
    # changed, in the txid for the first one and in the output index for the
    # second one
    OTHER_TXID = (
        "cHNidP8BAHUCAAAAAQCBcTce3/KF6Tet7qSze3gADAVmy7OtZGQXE8pCFxv2AAAAAAD+"
        "////AtPf9QUAAAAAGXapFNDFmQPFusKGh2DpD9UhpGZap2UgiKwA4fUFAAAAABepFDVF"
        "5uM7gyxHBQ8k0+65PJwDlIvHh7MuEwAAAQD9pQEBAAAAAAECiaPHHqtNIOA3G7ukzGmP"
        "opXJRjr6Ljl/hTPMti+VZ+UBAAAAFxYAFL4Y0VKpsBIDna89p95PUzSe7LmF/////4b4"
        "qkOnHf8USIk6UwpyN+9rRgi7st0tAXHmOuxqSJC0AQAAABcWABT+Pp7xp0XpdNkCxDVZ"
        "Q6vLNL1TU/////8CAMLrCwAAAAAZdqkUhc/xCX/Z4Ai7NK9wnGIZeziXikiIrHL++E4s"
        "AAAAF6kUM5cluiHv1irHU6m80GfWx6ajnQWHAkcwRAIgJxK+IuAnDzlPVoMR3Hyppolw"
        "uAJf3TskAinwf4pfOiQCIAGLONfc0xTnNMkna9b7QPZzMlvEuqFEyADS8vAtsnZcASED"
        "0uFWdJQbrUqZY3LLh+GFbTZSYG2YVi/jnF6efkE/IQUCSDBFAiEA0SuFLYXc2WHS9fSr"
        "ZgZU327tzHlMDDPOXMMJ/7X85Y0CIGczio4OFyXBl/saiK9Z9R5E5CVbIBZ8hoQDHAXR"
        "8lkqASECI7cr7vCWXRC+B3jv7NYfysb3mk6haTkzgHNEZPhPKrMAAAAAAAAA"
    )
    NO_SUCH_OUTPUT = (
        "cHNidP8BAHUCAAAAASaBcTce3/KF6Tet7qSze3gADAVmy7OtZGQXE8pCFxv2AAAAAgD+"
        "////AtPf9QUAAAAAGXapFNDFmQPFusKGh2DpD9UhpGZap2UgiKwA4fUFAAAAABepFDVF"
        "5uM7gyxHBQ8k0+65PJwDlIvHh7MuEwAAAQD9pQEBAAAAAAECiaPHHqtNIOA3G7ukzGmP"
        "opXJRjr6Ljl/hTPMti+VZ+UBAAAAFxYAFL4Y0VKpsBIDna89p95PUzSe7LmF/////4b4"
        "qkOnHf8USIk6UwpyN+9rRgi7st0tAXHmOuxqSJC0AQAAABcWABT+Pp7xp0XpdNkCxDVZ"
        "Q6vLNL1TU/////8CAMLrCwAAAAAZdqkUhc/xCX/Z4Ai7NK9wnGIZeziXikiIrHL++E4s"
        "AAAAF6kUM5cluiHv1irHU6m80GfWx6ajnQWHAkcwRAIgJxK+IuAnDzlPVoMR3Hyppolw"
        "uAJf3TskAinwf4pfOiQCIAGLONfc0xTnNMkna9b7QPZzMlvEuqFEyADS8vAtsnZcASED"
        "0uFWdJQbrUqZY3LLh+GFbTZSYG2YVi/jnF6efkE/IQUCSDBFAiEA0SuFLYXc2WHS9fSr"
        "ZgZU327tzHlMDDPOXMMJ/7X85Y0CIGczio4OFyXBl/saiK9Z9R5E5CVbIBZ8hoQDHAXR"
        "8lkqASECI7cr7vCWXRC+B3jv7NYfysb3mk6haTkzgHNEZPhPKrMAAAAAAAAA"
    )

    def setUp(self):
        setup("testnet")
        self.sk = PrivateKey("cRvyLwCPLU88jsyj94L7iJjQX5C2f8koG4G2gevN4BeSGcEvfKe9")
        script_pubkey = self.sk.get_public_key().get_address().to_script_pub_key()
        self.prev_tx = Transaction(
            [TxInput("01" * 32, 0)], [TxOutput(to_satoshis(0.4), script_pubkey)]
        )
        self.txout = TxOutput(to_satoshis(0.39), script_pubkey)

    def test_parse_non_witness_utxo_with_other_txid(self):
        with self.assertRaises(ValueError):
            PSBT.from_base64(self.OTHER_TXID)

    def test_parse_non_witness_utxo_without_spent_output(self):
        with self.assertRaises(ValueError):
            PSBT.from_base64(self.NO_SUCH_OUTPUT)

    def test_sign_non_witness_utxo_with_other_txid(self):
        psbt = PSBT(Transaction([TxInput("fb" * 32, 0)], [self.txout]))
        psbt.update_input(0, non_witness_utxo=self.prev_tx)
        with self.assertRaises(ValueError):
            psbt.sign_input(0, self.sk)
        self.assertEqual(psbt.inputs[0].partial_sigs, {})

    def test_sign_non_witness_utxo_without_spent_output(self):
        txin = TxInput(self.prev_tx.get_txid(), 1)
        psbt = PSBT(Transaction([txin], [self.txout]))
        psbt.update_input(0, non_witness_utxo=self.prev_tx)
        with self.assertRaises(ValueError):
            psbt.sign_input(0, self.sk)
        self.assertEqual(psbt.inputs[0].partial_sigs, {})

    def test_witness_utxo_does_not_match(self):
        script_pubkey = self.sk.get_public_key().get_segwit_address().to_script_pub_key()
        prev_tx = Transaction(
            [TxInput("01" * 32, 0)], [TxOutput(70000, script_pubkey)]
        )
        tx = Transaction([TxInput(prev_tx.get_txid(), 0)], [self.txout])
        psbt = PSBT(tx)
        for witness_utxo in (
            TxOutput(10, script_pubkey),
            TxOutput(70000, self.txout.script_pubkey),
        ):
            with self.subTest(witness_utxo=witness_utxo):
                psbt.update_input(
                    0, non_witness_utxo=prev_tx, witness_utxo=witness_utxo
                )
                with self.assertRaisesRegex(ValueError, "Witness UTXO of input 0"):
                    psbt.sign_input(0, self.sk)
                self.assertEqual(psbt.inputs[0].partial_sigs, {})
                with self.assertRaisesRegex(ValueError, "Witness UTXO of input 0"):
                    PSBT.from_bytes(psbt.to_bytes())

        psbt.update_input(0, witness_utxo=TxOutput(70000, script_pubkey))
        self.assertTrue(psbt.sign_input(0, self.sk))
        self.assertEqual(PSBT.from_bytes(psbt.to_bytes()).to_hex(), psbt.to_hex())


class TestPSBTLegacyWitnessUTXO(unittest.TestCase):
    """Legacy inputs need the whole previous transaction to be signed.

    Their signatures don't commit to the amount, so a wrong one in the witness
    UTXO would not be noticed.
    """

    def setUp(self):
        setup("testnet")
        self.sk = PrivateKey(secret_exponent=1)
        self.pubkey = self.sk.get_public_key()

    def test_only_witness_utxo(self):
        p2pkh = self.pubkey.get_address().to_script_pub_key()
        redeem_script = Script([self.pubkey.to_hex(), "OP_CHECKSIG"])
        p2sh = redeem_script.to_p2sh_script_pub_key()
        for script_pubkey, redeem in ((p2pkh, None), (p2sh, redeem_script)):
            with self.subTest(script_pubkey=script_pubkey):
                utxo = TxOutput(70000, script_pubkey)
                prev_tx = Transaction([TxInput("aa" * 32, 0)], [utxo])
                txin = TxInput(prev_tx.get_txid(), 0)
                psbt = PSBT(Transaction([txin], [TxOutput(60000, p2pkh)]))
                psbt.update_input(0, witness_utxo=utxo, redeem_script=redeem)
                with self.assertRaisesRegex(ValueError, "requires non_witness_utxo"):
                    psbt.sign_input(0, self.sk)
                self.assertEqual(psbt.inputs[0].partial_sigs, {})
                psbt.update_input(0, non_witness_utxo=prev_tx)
                self.assertTrue(psbt.sign_input(0, self.sk))


class TestPSBTSignP2WPKH(unittest.TestCase):
    """Full lifecycle for native segwit P2WPKH."""

    def setUp(self):
        setup("testnet")
        self.sk = PrivateKey.from_wif(
            "cTALNpTpRbbxTCJ2A5Vq88UxT44w1PE2cYqiB3n4hRvzyCev1Wwo"
        )
        self.pubkey = self.sk.get_public_key()
        self.p2wpkh_addr = self.pubkey.get_segwit_address()
        self.p2pkh_addr = self.pubkey.get_address()

        self.txin = TxInput(
            "b3ca1c4cc778380d1e5376a5517445104e46e97176e40741508a3b07a6483ad3",
            0,
            sequence=b"\xff\xff\xff\xff",
        )
        self.txin_amount = to_satoshis(0.0099)
        self.txout = TxOutput(
            to_satoshis(0.0098), self.p2pkh_addr.to_script_pub_key()
        )

    def test_p2wpkh_full_lifecycle(self):
        tx = Transaction([self.txin], [self.txout], has_segwit=True)
        psbt = PSBT(tx)

        witness_utxo = TxOutput(
            self.txin_amount, self.p2wpkh_addr.to_script_pub_key()
        )
        psbt.update_input(0, witness_utxo=witness_utxo)

        signed = psbt.sign_input(0, self.sk)
        self.assertTrue(signed)

        psbt.finalize_input(0)
        self.assertIsNotNone(psbt.inputs[0].final_scriptwitness)
        self.assertEqual(len(psbt.inputs[0].final_scriptwitness), 2)
        # BIP-174: an empty scriptSig should remain unset
        self.assertIsNone(psbt.inputs[0].final_scriptsig)

        final_tx = psbt.extract_transaction()
        self.assertTrue(final_tx.has_segwit)
        self.assertEqual(len(final_tx.witnesses), 1)

    def test_p2wpkh_matches_direct_signing(self):
        tx = Transaction([self.txin], [self.txout], has_segwit=True)
        p2pkh_redeem = Script(
            [
                "OP_DUP",
                "OP_HASH160",
                self.p2pkh_addr.to_hash160(),
                "OP_EQUALVERIFY",
                "OP_CHECKSIG",
            ]
        )
        sig = self.sk.sign_segwit_input(tx, 0, p2pkh_redeem, self.txin_amount)
        pk_hex = self.pubkey.to_hex()
        tx.witnesses = [TxWitnessInput([sig, pk_hex])]
        direct_hex = tx.serialize()

        tx2 = Transaction(
            [
                TxInput(
                    "b3ca1c4cc778380d1e5376a5517445104e46e97176e40741508a3b07a6483ad3",
                    0,
                    sequence=b"\xff\xff\xff\xff",
                )
            ],
            [self.txout],
            has_segwit=True,
        )
        psbt = PSBT(tx2)
        witness_utxo = TxOutput(
            self.txin_amount, self.p2wpkh_addr.to_script_pub_key()
        )
        psbt.update_input(0, witness_utxo=witness_utxo)
        psbt.sign_input(0, self.sk)
        psbt.finalize_input(0)
        final_tx = psbt.extract_transaction()
        psbt_hex = final_tx.serialize()

        self.assertEqual(psbt_hex, direct_hex)


class TestPSBTSignP2SHP2WPKH(unittest.TestCase):
    """Full lifecycle for P2SH-wrapped segwit P2WPKH."""

    def setUp(self):
        setup("testnet")
        self.sk = PrivateKey.from_wif(
            "cTALNpTpRbbxTCJ2A5Vq88UxT44w1PE2cYqiB3n4hRvzyCev1Wwo"
        )
        self.pubkey = self.sk.get_public_key()
        self.p2wpkh_addr = self.pubkey.get_segwit_address()
        self.p2pkh_addr = self.pubkey.get_address()

        # The redeem script is the P2WPKH scriptPubKey
        self.redeem_script = self.p2wpkh_addr.to_script_pub_key()

        # The P2SH address wraps the P2WPKH
        self.p2sh_script = self.redeem_script.to_p2sh_script_pub_key()

        self.txin = TxInput(
            "a3ca1c4cc778380d1e5376a5517445104e46e97176e40741508a3b07a6483ad3",
            0,
            sequence=b"\xff\xff\xff\xff",
        )
        self.txin_amount = to_satoshis(0.01)
        self.txout = TxOutput(
            to_satoshis(0.0099), self.p2pkh_addr.to_script_pub_key()
        )

    def test_p2sh_p2wpkh_lifecycle(self):
        tx = Transaction([self.txin], [self.txout], has_segwit=True)
        psbt = PSBT(tx)

        witness_utxo = TxOutput(self.txin_amount, self.p2sh_script)
        psbt.update_input(
            0,
            witness_utxo=witness_utxo,
            redeem_script=self.redeem_script,
        )

        signed = psbt.sign_input(0, self.sk)
        self.assertTrue(signed)

        psbt.finalize_input(0)
        psi = psbt.inputs[0]
        self.assertIsNotNone(psi.final_scriptsig)
        self.assertIsNotNone(psi.final_scriptwitness)

        final_tx = psbt.extract_transaction()
        self.assertTrue(final_tx.has_segwit)
        # scriptSig should push the redeem script
        self.assertTrue(len(final_tx.inputs[0].script_sig.script) > 0)


class TestPSBTSignP2WSH(unittest.TestCase):
    """2-of-2 multisig P2WSH: two signers, combine, finalize."""

    def setUp(self):
        setup("testnet")
        self.sk1 = PrivateKey.from_wif(
            "cTALNpTpRbbxTCJ2A5Vq88UxT44w1PE2cYqiB3n4hRvzyCev1Wwo"
        )
        self.sk2 = PrivateKey.from_wif(
            "cRvyLwCPLU88jsyj94L7iJjQX5C2f8koG4G2gevN4BeSGcEvfKe9"
        )
        self.pk1 = self.sk1.get_public_key()
        self.pk2 = self.sk2.get_public_key()
        pk1_hex = self.pk1.to_hex()
        pk2_hex = self.pk2.to_hex()

        # 2-of-2 multisig witness script
        self.witness_script = Script(["OP_2", pk1_hex, pk2_hex, "OP_2", "OP_CHECKMULTISIG"])
        self.p2wsh_script = self.witness_script.to_p2wsh_script_pub_key()

        self.txin = TxInput(
            "c3ca1c4cc778380d1e5376a5517445104e46e97176e40741508a3b07a6483ad3",
            0,
            sequence=b"\xff\xff\xff\xff",
        )
        self.txin_amount = to_satoshis(0.01)
        self.txout = TxOutput(
            to_satoshis(0.0099),
            Script(
                [
                    "OP_DUP",
                    "OP_HASH160",
                    "fd337ad3bf81e086d96a68e1f8d6a0a510f8c24a",
                    "OP_EQUALVERIFY",
                    "OP_CHECKSIG",
                ]
            ),
        )

    def test_p2wsh_two_signers(self):
        tx = Transaction([self.txin], [self.txout], has_segwit=True)

        # Signer 1
        psbt1 = PSBT(tx)
        witness_utxo = TxOutput(self.txin_amount, self.p2wsh_script)
        psbt1.update_input(0, witness_utxo=witness_utxo, witness_script=self.witness_script)
        psbt1.sign_input(0, self.sk1)

        # Signer 2
        psbt2 = PSBT(tx)
        psbt2.update_input(0, witness_utxo=witness_utxo, witness_script=self.witness_script)
        psbt2.sign_input(0, self.sk2)

        # Combine
        combined = psbt1.combine(psbt2)
        self.assertEqual(len(combined.inputs[0].partial_sigs), 2)

        # Finalize
        combined.finalize_input(0)
        psi = combined.inputs[0]
        self.assertIsNotNone(psi.final_scriptwitness)
        # witness: OP_0 (empty), sig1, sig2, witness_script
        self.assertEqual(len(psi.final_scriptwitness), 4)
        self.assertIsNone(psi.final_scriptsig)

        # Extract
        final_tx = combined.extract_transaction()
        self.assertTrue(final_tx.has_segwit)

    def test_p2wsh_witness_script_does_not_match(self):
        # the same multisig with the keys in the other order has another hash
        other_script = Script(
            ["OP_2", self.pk2.to_hex(), self.pk1.to_hex(), "OP_2", "OP_CHECKMULTISIG"]
        )
        tx = Transaction([self.txin], [self.txout], has_segwit=True)
        psbt = PSBT(tx)
        witness_utxo = TxOutput(self.txin_amount, self.p2wsh_script)
        psbt.update_input(0, witness_utxo=witness_utxo, witness_script=other_script)
        with self.assertRaises(ValueError):
            psbt.sign_input(0, self.sk1)
        self.assertEqual(psbt.inputs[0].partial_sigs, {})


class TestPSBTSighashType(unittest.TestCase):
    """The signer must use the sighash type stored in the PSBT (BIP-174)."""

    def setUp(self):
        setup("testnet")
        self.sk = PrivateKey.from_wif(
            "cTALNpTpRbbxTCJ2A5Vq88UxT44w1PE2cYqiB3n4hRvzyCev1Wwo"
        )
        pubkey = self.sk.get_public_key()
        self.pubkey_bytes = h_to_b(pubkey.to_hex())
        script_pubkey = pubkey.get_segwit_address().to_script_pub_key()
        tx = Transaction(
            [
                TxInput(
                    "b3ca1c4cc778380d1e5376a5517445104e46e97176e40741508a3b07a6483ad3",
                    0,
                )
            ],
            [TxOutput(to_satoshis(0.0098), script_pubkey)],
            has_segwit=True,
        )
        psbt = PSBT(tx)
        psbt.update_input(
            0,
            witness_utxo=TxOutput(to_satoshis(0.0099), script_pubkey),
            sighash_type=SIGHASH_SINGLE,
        )
        self.b64 = psbt.to_base64()

    def test_sign_with_other_sighash_type_fails(self):
        psbt = PSBT.from_base64(self.b64)
        with self.assertRaises(ValueError):
            psbt.sign_input(0, self.sk)
        with self.assertRaises(ValueError):
            psbt.sign_input(0, self.sk, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY)
        self.assertEqual(psbt.inputs[0].partial_sigs, {})

    def test_sign_with_stored_sighash_type(self):
        psbt = PSBT.from_base64(self.b64)
        self.assertTrue(psbt.sign_input(0, self.sk, SIGHASH_SINGLE))
        sig = psbt.inputs[0].partial_sigs[self.pubkey_bytes]
        self.assertEqual(sig[-1], SIGHASH_SINGLE)

    def test_sign_adds_the_sighash_type(self):
        # Bitcoin Core only finalizes signatures with the sighash type of the
        # PSBT, which is SIGHASH_ALL if there is none
        for sighash, stored in (
            (SIGHASH_ALL, None),
            (SIGHASH_SINGLE, SIGHASH_SINGLE),
            (SIGHASH_ALL | SIGHASH_ANYONECANPAY, SIGHASH_ALL | SIGHASH_ANYONECANPAY),
        ):
            with self.subTest(sighash=sighash):
                psbt = PSBT.from_base64(self.b64)
                psbt.inputs[0].sighash_type = None
                psbt.sign_input(0, self.sk, sighash)
                self.assertEqual(psbt.inputs[0].sighash_type, stored)

    def test_sign_with_other_type_than_existing_signature_fails(self):
        # an input has one sighash type, so with both signatures the PSBT
        # couldn't be finalized
        for first, second in (
            (SIGHASH_ALL, SIGHASH_SINGLE),
            (SIGHASH_SINGLE, SIGHASH_ALL),
        ):
            with self.subTest(first=first, second=second):
                psbt = PSBT.from_base64(self.b64)
                psbt.inputs[0].sighash_type = None
                psbt.sign_input(0, self.sk, first)
                psbt.inputs[0].sighash_type = None
                before = psbt.to_bytes()
                with self.assertRaisesRegex(ValueError, "does not use the sighash"):
                    psbt.sign_input(0, self.sk, second)
                self.assertEqual(psbt.to_bytes(), before)
                # another signature of the same type is fine
                self.assertTrue(psbt.sign_input(0, self.sk, first))

    def test_finalize_with_other_sighash_type_fails(self):
        # a SIGHASH_ALL signature from a copy of the PSBT without the sighash
        # type, combined into the PSBT that asks for SIGHASH_SINGLE
        psbt = PSBT.from_base64(self.b64)
        other = PSBT.from_base64(self.b64)
        other.inputs[0].sighash_type = None
        other.sign_input(0, self.sk)
        combined = psbt.combine(other)
        self.assertEqual(combined.inputs[0].sighash_type, SIGHASH_SINGLE)
        with self.assertRaises(ValueError):
            combined.finalize_input(0)
        self.assertIsNone(combined.inputs[0].final_scriptwitness)

    def test_finalize_with_stored_sighash_type(self):
        psbt = PSBT.from_base64(self.b64)
        psbt.sign_input(0, self.sk, SIGHASH_SINGLE)
        psbt.finalize_input(0)
        self.assertEqual(psbt.inputs[0].final_scriptwitness[0][-1], SIGHASH_SINGLE)


class TestPSBTSignWithOtherKey(unittest.TestCase):
    """A key that the script doesn't have can't sign the input."""

    def setUp(self):
        setup("testnet")
        # the private keys 1, 2 and 3
        self.sk = PrivateKey(secret_exponent=1)
        self.sk2 = PrivateKey(secret_exponent=2)
        self.other_sk = PrivateKey(secret_exponent=3)
        pub = self.sk.get_public_key()
        pub2 = self.sk2.get_public_key()
        multisig = Script(
            ["OP_2", pub.to_hex(), pub2.to_hex(), "OP_2", "OP_CHECKMULTISIG"]
        )
        p2pkh = pub.get_address().to_script_pub_key()
        p2wpkh = pub.get_segwit_address().to_script_pub_key()
        p2wsh = multisig.to_p2wsh_script_pub_key()
        # scriptPubKey, redeem script and witness script
        self.scripts = {
            "p2pkh": (p2pkh, None, None),
            "p2wpkh": (p2wpkh, None, None),
            "p2sh": (multisig.to_p2sh_script_pub_key(), multisig, None),
            "p2wsh": (p2wsh, None, multisig),
            "p2sh-p2wpkh": (p2wpkh.to_p2sh_script_pub_key(), p2wpkh, None),
            "p2sh-p2wsh": (p2wsh.to_p2sh_script_pub_key(), p2wsh, multisig),
        }

    def test_sign_with_other_key_fails(self):
        for name, (script_pubkey, redeem, witness) in self.scripts.items():
            with self.subTest(script=name):
                prev_tx = Transaction(
                    [TxInput("ab" * 32, 0)], [TxOutput(1000, script_pubkey)]
                )
                tx = Transaction(
                    [TxInput(prev_tx.get_txid(), 0)], [TxOutput(900, script_pubkey)]
                )
                psbt = PSBT(tx)
                psbt.update_input(
                    0,
                    non_witness_utxo=prev_tx,
                    redeem_script=redeem,
                    witness_script=witness,
                )
                with self.assertRaisesRegex(ValueError, "does not have the public key"):
                    psbt.sign_input(0, self.other_sk)
                self.assertEqual(psbt.inputs[0].partial_sigs, {})
                self.assertTrue(psbt.sign_input(0, self.sk))


class TestPSBTFinalizeP2SH(unittest.TestCase):
    """Legacy P2SH inputs with a redeem script that needs one signature."""

    def setUp(self):
        setup("testnet")
        # the private key 1
        self.sk = PrivateKey(secret_exponent=1)
        self.pub = self.sk.get_public_key()

    def _sign(self, redeem):
        prev_tx = Transaction(
            [TxInput("ab" * 32, 0)], [TxOutput(1000, redeem.to_p2sh_script_pub_key())]
        )
        tx = Transaction([TxInput(prev_tx.get_txid(), 0)], [TxOutput(900, redeem)])
        psbt = PSBT(tx)
        psbt.update_input(0, non_witness_utxo=prev_tx, redeem_script=redeem)
        psbt.sign_input(0, self.sk)
        return psbt, self.sk.sign_input(tx, 0, redeem)

    def test_p2pk(self):
        redeem = Script([self.pub.to_hex(), "OP_CHECKSIG"])
        psbt, sig = self._sign(redeem)
        psbt.finalize()
        self.assertEqual(
            psbt.extract_transaction().inputs[0].script_sig.script,
            [sig, redeem.to_hex()],
        )

    def test_p2pkh(self):
        redeem = self.pub.get_address().to_script_pub_key()
        psbt, sig = self._sign(redeem)
        psbt.finalize()
        self.assertEqual(
            psbt.extract_transaction().inputs[0].script_sig.script,
            [sig, self.pub.to_hex(), redeem.to_hex()],
        )

    def test_other_script_fails(self):
        # the public key in the scriptSig would make this spend invalid
        redeem = Script(
            [
                "OP_10",
                "OP_CHECKSEQUENCEVERIFY",
                "OP_DROP",
                self.pub.to_hex(),
                "OP_CHECKSIG",
            ]
        )
        psbt, _ = self._sign(redeem)
        with self.assertRaisesRegex(ValueError, "only supports"):
            psbt.finalize()
        # the signature is still there for another finalizer
        self.assertEqual(len(psbt.inputs[0].partial_sigs), 1)
        self.assertIsNone(psbt.inputs[0].final_scriptsig)


class TestPSBTCombiner(unittest.TestCase):
    """Test combining PSBTs from different signers."""

    def setUp(self):
        setup("testnet")
        self.sk1 = PrivateKey.from_wif(
            "cTALNpTpRbbxTCJ2A5Vq88UxT44w1PE2cYqiB3n4hRvzyCev1Wwo"
        )
        self.sk2 = PrivateKey.from_wif(
            "cRvyLwCPLU88jsyj94L7iJjQX5C2f8koG4G2gevN4BeSGcEvfKe9"
        )

    def test_combine_mismatched_tx(self):
        tx1 = Transaction(
            [TxInput("a" * 64, 0)],
            [TxOutput(1000, Script(["OP_DUP", "OP_HASH160", "ab" * 20, "OP_EQUALVERIFY", "OP_CHECKSIG"]))],
        )
        tx2 = Transaction(
            [TxInput("b" * 64, 0)],
            [TxOutput(1000, Script(["OP_DUP", "OP_HASH160", "ab" * 20, "OP_EQUALVERIFY", "OP_CHECKSIG"]))],
        )
        psbt1 = PSBT(tx1)
        psbt2 = PSBT(tx2)
        with self.assertRaises(ValueError):
            psbt1.combine(psbt2)

    def test_combine_round_trip(self):
        """Combine, serialize, deserialize, compare."""
        pk1_hex = self.sk1.get_public_key().to_hex()
        pk2_hex = self.sk2.get_public_key().to_hex()
        ws = Script(["OP_2", pk1_hex, pk2_hex, "OP_2", "OP_CHECKMULTISIG"])
        p2wsh = ws.to_p2wsh_script_pub_key()

        tx = Transaction(
            [TxInput("d3ca1c4cc778380d1e5376a5517445104e46e97176e40741508a3b07a6483ad3", 0)],
            [TxOutput(to_satoshis(0.009), Script(["OP_DUP", "OP_HASH160", "ab" * 20, "OP_EQUALVERIFY", "OP_CHECKSIG"]))],
            has_segwit=True,
        )
        witness_utxo = TxOutput(to_satoshis(0.01), p2wsh)

        psbt1 = PSBT(tx)
        psbt1.update_input(0, witness_utxo=witness_utxo, witness_script=ws)
        psbt1.sign_input(0, self.sk1)

        psbt2 = PSBT(tx)
        psbt2.update_input(0, witness_utxo=witness_utxo, witness_script=ws)
        psbt2.sign_input(0, self.sk2)

        combined = psbt1.combine(psbt2)
        b64 = combined.to_base64()
        restored = PSBT.from_base64(b64)
        self.assertEqual(len(restored.inputs[0].partial_sigs), 2)
        self.assertEqual(restored.to_base64(), b64)


class TestPSBTEdgeCases(unittest.TestCase):
    """Edge cases and error handling."""

    def setUp(self):
        setup("testnet")

    def test_extract_before_finalization(self):
        tx = Transaction(
            [TxInput("ab" * 32, 0)],
            [TxOutput(1000, Script(["OP_DUP", "OP_HASH160", "cd" * 20, "OP_EQUALVERIFY", "OP_CHECKSIG"]))],
        )
        psbt = PSBT(tx)
        with self.assertRaises(ValueError):
            psbt.extract_transaction()

    def test_sign_without_utxo(self):
        sk = PrivateKey.from_wif("cTALNpTpRbbxTCJ2A5Vq88UxT44w1PE2cYqiB3n4hRvzyCev1Wwo")
        tx = Transaction(
            [TxInput("ab" * 32, 0)],
            [TxOutput(1000, Script(["OP_DUP", "OP_HASH160", "cd" * 20, "OP_EQUALVERIFY", "OP_CHECKSIG"]))],
        )
        psbt = PSBT(tx)
        with self.assertRaises(ValueError):
            psbt.sign_input(0, sk)

    def test_already_finalized(self):
        """Finalize should be a no-op on already finalized input."""
        tx = Transaction(
            [TxInput("ab" * 32, 0)],
            [TxOutput(1000, Script(["OP_DUP", "OP_HASH160", "cd" * 20, "OP_EQUALVERIFY", "OP_CHECKSIG"]))],
        )
        psbt = PSBT(tx)
        # Manually set final_scriptsig
        psbt.inputs[0].final_scriptsig = Script(["aa" * 32])
        # Should not raise
        psbt.finalize_input(0)


class TestScriptDetection(unittest.TestCase):
    """Test script type detection helpers."""

    def test_p2pkh(self):
        s = Script(["OP_DUP", "OP_HASH160", "ab" * 20, "OP_EQUALVERIFY", "OP_CHECKSIG"])
        self.assertTrue(_is_p2pkh(s))
        self.assertFalse(_is_p2sh(s))
        self.assertFalse(_is_p2wpkh(s))

    def test_p2sh(self):
        s = Script(["OP_HASH160", "ab" * 20, "OP_EQUAL"])
        self.assertTrue(_is_p2sh(s))
        self.assertFalse(_is_p2pkh(s))

    def test_p2wpkh(self):
        s = Script(["OP_0", "ab" * 20])
        self.assertTrue(_is_p2wpkh(s))
        self.assertFalse(_is_p2wsh(s))

    def test_p2wsh(self):
        s = Script(["OP_0", "ab" * 32])
        self.assertTrue(_is_p2wsh(s))
        self.assertFalse(_is_p2wpkh(s))


if __name__ == "__main__":
    unittest.main()
