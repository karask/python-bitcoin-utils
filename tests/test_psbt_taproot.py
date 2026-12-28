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

"""Tests of the PSBT roles for taproot inputs and outputs (BIP-371).

The official test vectors are in test_psbt_bip371_vectors.py for the fields and
in test_psbt_bip341_vectors.py for the key path signatures.
"""

import hashlib
import unittest

from bitcoinutils.constants import (
    SIGHASH_ALL,
    SIGHASH_ANYONECANPAY,
    SIGHASH_NONE,
    SIGHASH_SINGLE,
    TAPROOT_SIGHASH_ALL,
)
from bitcoinutils.keys import PrivateKey, PublicKey
from bitcoinutils.psbt import (
    PSBT,
    PSBT_IN_TAP_BIP32_DERIVATION,
    PSBT_IN_TAP_LEAF_SCRIPT,
    PSBT_OUT_TAP_BIP32_DERIVATION,
    PSBT_OUT_TAP_TREE,
    PSBT_HAS_SIGHASH_SINGLE,
    PSBT_INPUTS_MODIFIABLE,
    PSBT_OUTPUTS_MODIFIABLE,
    _parse_tapscript_multisig,
    _write_kv,
)
from bitcoinutils.ripemd160 import ripemd160
from bitcoinutils.schnorr import schnorr_verify
from bitcoinutils.script import Script
from bitcoinutils.setup import setup
from bitcoinutils.transactions import Transaction, TxInput, TxOutput
from bitcoinutils.utils import (
    ControlBlock,
    b_to_h,
    h_to_b,
    tapleaf_tagged_hash,
    tweak_taproot_privkey,
    calculate_tweak,
)

# A public key without a known private key, which BIP-341 suggests for the
# internal key when there is no key path
NO_KEY = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"

ALL_SIGHASH_TYPES = [TAPROOT_SIGHASH_ALL] + [
    output_type | inputs_type
    for output_type in (SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE)
    for inputs_type in (0, SIGHASH_ANYONECANPAY)
]


class TaprootPSBTTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        setup("testnet")
        # the private keys 1 to 6
        cls.keys = [PrivateKey(secret_exponent=n) for n in range(1, 7)]
        cls.pubs = [key.get_public_key() for key in cls.keys]
        cls.x_only = [pub.to_x_only_hex() for pub in cls.pubs]
        cls.no_key = PublicKey.from_hex(NO_KEY)
        # tapscripts for one key, 2 of 3 and another key
        cls.single = Script([cls.x_only[1], "OP_CHECKSIG"])
        cls.multisig = Script(
            [cls.x_only[2], "OP_CHECKSIG"]
            + [cls.x_only[3], "OP_CHECKSIGADD"]
            + [cls.x_only[4], "OP_CHECKSIGADD"]
            + ["OP_2", "OP_NUMEQUAL"]
        )
        cls.other = Script([cls.x_only[5], "OP_CHECKSIG"])
        cls.scripts = [[cls.single, cls.multisig], cls.other]

    def new_psbt(self, internal_key, scripts=None, version=0, num_inputs=1):
        """A PSBT that spends outputs of the address to the same address."""
        script_pubkey = internal_key.get_taproot_address(scripts).to_script_pub_key()
        psbt = PSBT(
            Transaction(
                [TxInput("aa" * 32, i) for i in range(num_inputs)],
                [TxOutput(900, script_pubkey), TxOutput(50, script_pubkey)],
            ),
            version,
        )
        for i in range(num_inputs):
            psbt.update_input(i, witness_utxo=TxOutput(1000 + i, script_pubkey))
            psbt.update_taproot_input(i, internal_key, scripts)
        if version == 2:
            psbt.tx_modifiable = PSBT_INPUTS_MODIFIABLE | PSBT_OUTPUTS_MODIFIABLE
        return psbt

    def check_signature(self, psbt, sig, pubkey, script=None, index=0):
        """Check a signature against the digest that BIP-341 defines."""
        utxos = [psi.witness_utxo for psi in psbt.inputs]
        digest = psbt.tx.get_transaction_taproot_digest(
            index,
            [utxo.script_pubkey for utxo in utxos],
            [utxo.amount for utxo in utxos],
            ext_flag=0 if script is None else 1,
            script=script,
            sighash=sig[64] if len(sig) == 65 else TAPROOT_SIGHASH_ALL,
        )
        self.assertTrue(schnorr_verify(digest, h_to_b(pubkey), sig[:64]))


class TestUpdater(TaprootPSBTTestCase):

    def test_input_without_scripts(self):
        psi = self.new_psbt(self.pubs[0]).inputs[0]
        self.assertEqual(b_to_h(psi.tap_internal_key), self.x_only[0])
        self.assertIsNone(psi.tap_merkle_root)
        self.assertEqual(psi.tap_leaf_scripts, {})

    def test_input_with_scripts(self):
        psi = self.new_psbt(self.pubs[0], self.scripts).inputs[0]
        is_odd = self.pubs[0].get_taproot_address(self.scripts).is_odd()
        self.assertEqual(
            {k: (s.to_hex(), v) for k, (s, v) in psi.tap_leaf_scripts.items()},
            {
                ControlBlock(self.pubs[0], self.scripts, i, is_odd).to_bytes(): (
                    script.to_hex(),
                    0xC0,
                )
                for i, script in enumerate([self.single, self.multisig, self.other])
            },
        )

    def test_input_again_replaces_the_scripts(self):
        psbt = self.new_psbt(self.pubs[0])
        psbt.inputs[0].witness_utxo = None
        psbt.update_taproot_input(0, self.pubs[0], self.scripts)
        psbt.update_taproot_input(0, self.pubs[0], self.single)
        self.assertEqual(len(psbt.inputs[0].tap_leaf_scripts), 1)
        self.assertEqual(
            psbt.inputs[0].tap_merkle_root, tapleaf_tagged_hash(self.single)
        )
        psbt.update_taproot_input(0, self.pubs[0])
        self.assertEqual(psbt.inputs[0].tap_leaf_scripts, {})
        self.assertIsNone(psbt.inputs[0].tap_merkle_root)

    def test_output(self):
        for version in (0, 2):
            with self.subTest(version=version):
                psbt = self.new_psbt(self.pubs[0], self.scripts, version)
                psbt.update_taproot_output(1, self.pubs[0], self.scripts)
                pso = PSBT.from_bytes(psbt.to_bytes()).outputs[1]
                self.assertEqual(b_to_h(pso.tap_internal_key), self.x_only[0])
                self.assertEqual(
                    [(d, v, s.to_hex()) for d, v, s in pso.tap_tree],
                    [
                        (2, 0xC0, self.single.to_hex()),
                        (2, 0xC0, self.multisig.to_hex()),
                        (1, 0xC0, self.other.to_hex()),
                    ],
                )

    def test_output_without_scripts(self):
        psbt = self.new_psbt(self.pubs[0])
        psbt.update_taproot_output(0, self.pubs[0])
        self.assertIsNone(psbt.outputs[0].tap_tree)

    def test_other_key_or_scripts_fail(self):
        for name, internal_key, scripts in (
            ("key", self.pubs[1], self.scripts),
            ("no scripts", self.pubs[0], None),
            ("other scripts", self.pubs[0], [self.single, self.multisig]),
        ):
            with self.subTest(name):
                psbt = self.new_psbt(self.pubs[0], self.scripts)
                before = psbt.to_bytes()
                with self.assertRaisesRegex(ValueError, "input 0 do not match"):
                    psbt.update_taproot_input(0, internal_key, scripts)
                with self.assertRaisesRegex(ValueError, "output 1 do not match"):
                    psbt.update_taproot_output(1, internal_key, scripts)
                self.assertEqual(psbt.to_bytes(), before)

    def test_not_taproot_fails(self):
        script_pubkey = self.pubs[0].get_segwit_address().to_script_pub_key()
        txout = TxOutput(1000, script_pubkey)
        psbt = PSBT(Transaction([TxInput("aa" * 32, 0)], [txout]))
        psbt.update_input(0, witness_utxo=txout)
        with self.assertRaisesRegex(ValueError, "input 0 is not taproot"):
            psbt.update_taproot_input(0, self.pubs[0])
        with self.assertRaisesRegex(ValueError, "output 0 is not taproot"):
            psbt.update_taproot_output(0, self.pubs[0])

    def test_derivations(self):
        psbt = self.new_psbt(self.pubs[0], self.scripts)
        # the internal key isn't in any script, so it has no leaf hashes
        derivs = {
            h_to_b(self.x_only[0]): ([], h_to_b("01020304"), [0x80000056, 1]),
            h_to_b(self.x_only[1]): (
                [tapleaf_tagged_hash(self.single)],
                h_to_b("0a0b0c0d"),
                [],
            ),
        }
        psbt.update_input(0, tap_bip32_derivs=derivs)
        psbt.update_output(1, tap_bip32_derivs=derivs)
        parsed = PSBT.from_bytes(psbt.to_bytes())
        self.assertEqual(parsed.inputs[0].tap_bip32_derivs, derivs)
        self.assertEqual(parsed.outputs[1].tap_bip32_derivs, derivs)
        self.assertEqual(parsed.outputs[0].tap_bip32_derivs, {})


class TestKeyPath(TaprootPSBTTestCase):

    def test_all_sighash_types(self):
        for i, sighash in enumerate(ALL_SIGHASH_TYPES):
            # signing is slow, so use the two versions in turns
            version = 2 * (i % 2)
            with self.subTest(version=version, sighash=sighash):
                psbt = self.new_psbt(self.pubs[0], self.scripts, version)
                self.assertTrue(psbt.sign_input(0, self.keys[0], sighash))
                psi = psbt.inputs[0]
                # the default type isn't in the signature or in the PSBT
                self.assertEqual(len(psi.tap_key_sig), 65 if sighash else 64)
                self.assertEqual(psi.sighash_type, sighash or None)
                self.assertEqual(psi.tap_script_sigs, {})
                self.assertEqual(psi.partial_sigs, {})
                output_key = psi.witness_utxo.script_pubkey.script[1]
                self.check_signature(psbt, psi.tap_key_sig, output_key)

                psbt = PSBT.from_bytes(psbt.to_bytes())
                psbt.finalize()
                self.assertEqual(
                    psbt.inputs[0].final_scriptwitness, [psi.tap_key_sig]
                )

    def test_odd_internal_key(self):
        # the internal key has no parity, so both kinds of private key must work
        self.assertNotEqual(self.pubs[4].is_y_even(), self.pubs[5].is_y_even())
        for i in (4, 5):
            for scripts in (None, self.scripts):
                psbt = self.new_psbt(self.pubs[i], scripts)
                psbt.sign_input(0, self.keys[i])
                psi = psbt.inputs[0]
                output_key = psi.witness_utxo.script_pubkey.script[1]
                self.check_signature(psbt, psi.tap_key_sig, output_key)

    def test_default_sighash_type(self):
        psbt = self.new_psbt(self.pubs[0])
        psbt.sign_input(0, self.keys[0])
        self.assertEqual(len(psbt.inputs[0].tap_key_sig), 64)
        # SIGHASH_ALL signs the same but it isn't the default, so it is stored
        psbt = self.new_psbt(self.pubs[0])
        psbt.sign_input(0, self.keys[0], SIGHASH_ALL)
        self.assertEqual(psbt.inputs[0].tap_key_sig[64:], b"\x01")
        self.assertEqual(psbt.inputs[0].sighash_type, SIGHASH_ALL)

    def test_other_sighash_type_than_stored_fails(self):
        psbt = self.new_psbt(self.pubs[0])
        psbt.update_input(0, sighash_type=SIGHASH_SINGLE)
        for sighash in (None, SIGHASH_ALL):
            with self.assertRaisesRegex(ValueError, "does not match the sighash"):
                psbt.sign_input(0, self.keys[0], sighash)
        self.assertTrue(psbt.sign_input(0, self.keys[0], SIGHASH_SINGLE))

    def test_invalid_sighash_type_fails(self):
        psbt = self.new_psbt(self.pubs[0])
        with self.assertRaisesRegex(ValueError, "Invalid taproot sighash type"):
            psbt.sign_input(0, self.keys[0], 0x04)
        self.assertIsNone(psbt.inputs[0].sighash_type)

    def test_without_the_internal_key(self):
        # the internal key is optional; the scriptPubKey shows if it is this one
        psbt = self.new_psbt(self.pubs[0], self.scripts)
        psbt.inputs[0].tap_internal_key = None
        self.assertTrue(psbt.sign_input(0, self.keys[0]))
        self.assertIsNotNone(psbt.inputs[0].tap_key_sig)

        # a key that is only in a script still signs for the script
        psbt.inputs[0].tap_key_sig = None
        self.assertTrue(psbt.sign_input(0, self.keys[1]))
        self.assertIsNone(psbt.inputs[0].tap_key_sig)
        self.assertEqual(len(psbt.inputs[0].tap_script_sigs), 1)

        with self.assertRaisesRegex(ValueError, "does not have the public key"):
            psbt.sign_input(0, PrivateKey(secret_exponent=99))

    def test_wrong_merkle_root_fails(self):
        for merkle_root in (None, bytes(32)):
            with self.subTest(merkle_root=merkle_root):
                psbt = self.new_psbt(self.pubs[0], self.scripts)
                psbt.inputs[0].tap_merkle_root = merkle_root
                with self.assertRaisesRegex(ValueError, "merkle root of input 0"):
                    psbt.sign_input(0, self.keys[0])

    def test_output_key(self):
        # a private key that already has the tweak, so it is for the output key
        tweak = calculate_tweak(self.pubs[0], self.scripts)
        tweaked = PrivateKey.from_bytes(
            tweak_taproot_privkey(self.keys[0].to_bytes(), tweak)
        )
        psbt = self.new_psbt(self.pubs[0], self.scripts)
        psbt.sign_input(0, tweaked)
        other = self.new_psbt(self.pubs[0], self.scripts)
        other.sign_input(0, self.keys[0])
        self.assertEqual(psbt.inputs[0].tap_key_sig, other.inputs[0].tap_key_sig)


class TestScriptPath(TaprootPSBTTestCase):

    def test_single_key(self):
        for i, sighash in enumerate(ALL_SIGHASH_TYPES):
            # signing is slow, so use the two versions in turns
            version = 2 * (i % 2)
            with self.subTest(version=version, sighash=sighash):
                psbt = self.new_psbt(self.no_key, self.scripts, version)
                self.assertTrue(psbt.sign_input(0, self.keys[1], sighash))
                psi = psbt.inputs[0]
                self.assertIsNone(psi.tap_key_sig)
                self.assertEqual(psi.sighash_type, sighash or None)
                ((pubkey, leaf_hash), sig), = psi.tap_script_sigs.items()
                self.assertEqual(b_to_h(pubkey), self.x_only[1])
                self.assertEqual(leaf_hash, tapleaf_tagged_hash(self.single))
                self.assertEqual(len(sig), 65 if sighash else 64)
                self.check_signature(psbt, sig, self.x_only[1], self.single)

                final = PSBT.from_bytes(psbt.to_bytes())
                final.finalize()
                is_odd = self.no_key.get_taproot_address(self.scripts).is_odd()
                self.assertEqual(
                    final.inputs[0].final_scriptwitness,
                    [
                        sig,
                        self.single.to_bytes(),
                        ControlBlock(
                            self.no_key, self.scripts, 0, is_odd
                        ).to_bytes(),
                    ],
                )

    def test_multisig_with_separate_signers(self):
        # each signer has its own copy and then the copies are combined
        control_block = ControlBlock(
            self.no_key,
            self.scripts,
            1,
            self.no_key.get_taproot_address(self.scripts).is_odd(),
        ).to_bytes()
        leaf_hash = tapleaf_tagged_hash(self.multisig)
        for signers in ((2, 3), (4, 2), (2, 3, 4)):
            with self.subTest(signers=signers):
                original = self.new_psbt(self.no_key, self.scripts)
                combined = original
                for i in signers:
                    copy = PSBT.from_bytes(original.to_bytes())
                    copy.sign_input(0, self.keys[i])
                    combined = combined.combine(copy)
                sigs = combined.inputs[0].tap_script_sigs
                self.assertEqual(len(sigs), len(signers))
                combined.finalize()

                # The witness is a stack, so the last key is first. The script
                # needs exactly two signatures and the other one must be empty.
                expected = [
                    sigs.get((h_to_b(self.x_only[i]), leaf_hash), b"")
                    for i in (4, 3, 2)
                ]
                if len(signers) == 3:
                    expected[0] = b""
                self.assertEqual(
                    combined.inputs[0].final_scriptwitness,
                    expected + [self.multisig.to_bytes(), control_block],
                )

    def test_multisig_without_enough_signatures_fails(self):
        psbt = self.new_psbt(self.no_key, self.scripts)
        psbt.sign_input(0, self.keys[2])
        before = psbt.to_bytes()
        with self.assertRaisesRegex(ValueError, "P2TR finalization requires"):
            psbt.finalize()
        self.assertEqual(psbt.to_bytes(), before)

    def test_key_in_many_scripts(self):
        # the signature is for a script, so there must be one for each
        with_timelock = Script(
            [self.x_only[1], "OP_CHECKSIGVERIFY", "OP_10", "OP_CHECKSEQUENCEVERIFY"]
        )
        scripts = [[self.single, with_timelock], self.other]
        psbt = self.new_psbt(self.no_key, scripts)
        psbt.sign_input(0, self.keys[1])
        sigs = psbt.inputs[0].tap_script_sigs
        self.assertEqual(len(sigs), 2)
        for script in (self.single, with_timelock):
            sig = sigs[(h_to_b(self.x_only[1]), tapleaf_tagged_hash(script))]
            self.check_signature(psbt, sig, self.x_only[1], script)

    def test_smallest_script_is_used(self):
        psbt = self.new_psbt(self.no_key, self.scripts)
        for i in (1, 2, 3, 5):
            psbt.sign_input(0, self.keys[i])
        psbt.finalize()
        # it has the shortest merkle path
        self.assertEqual(
            psbt.inputs[0].final_scriptwitness[1], self.other.to_bytes()
        )

    def test_key_path_is_preferred(self):
        psbt = self.new_psbt(self.pubs[0], self.scripts)
        psbt.sign_input(0, self.keys[1])
        psbt.sign_input(0, self.keys[0])
        sig = psbt.inputs[0].tap_key_sig
        psbt.finalize()
        self.assertEqual(psbt.inputs[0].final_scriptwitness, [sig])

    def test_unsupported_script_is_signed_but_not_finalized(self):
        # a finalizer that knows the script can use the signature
        script = Script(
            ["OP_10", "OP_CHECKSEQUENCEVERIFY", "OP_DROP"]
            + [self.x_only[1], "OP_CHECKSIG"]
        )
        psbt = self.new_psbt(self.no_key, script)
        psbt.sign_input(0, self.keys[1])
        self.assertEqual(len(psbt.inputs[0].tap_script_sigs), 1)
        with self.assertRaisesRegex(ValueError, "it only supports"):
            psbt.finalize()

    def test_public_key_hash(self):
        # the script can have the hash of the x-only public key
        x_only = h_to_b(self.x_only[1])
        pubkey_hash = ripemd160(hashlib.sha256(x_only).digest())
        script = Script(
            ["OP_DUP", "OP_HASH160", b_to_h(pubkey_hash)]
            + ["OP_EQUALVERIFY", "OP_CHECKSIG"]
        )
        psbt = self.new_psbt(self.no_key, script)
        self.assertTrue(psbt.sign_input(0, self.keys[1]))
        sig = psbt.inputs[0].tap_script_sigs[(x_only, tapleaf_tagged_hash(script))]
        self.check_signature(psbt, sig, self.x_only[1], script)

    def test_other_key_fails(self):
        psbt = self.new_psbt(self.no_key, self.scripts)
        before = psbt.to_bytes()
        with self.assertRaisesRegex(ValueError, "does not have the public key"):
            psbt.sign_input(0, self.keys[0])
        self.assertEqual(psbt.to_bytes(), before)

    def test_script_that_the_output_does_not_have_fails(self):
        psbt = self.new_psbt(self.no_key, self.scripts)
        leaves = psbt.inputs[0].tap_leaf_scripts
        control_block = next(iter(leaves))
        # another script with the control block of the first one
        leaves[control_block] = (Script([self.x_only[0], "OP_CHECKSIG"]), 0xC0)
        for key in (self.keys[0], self.keys[5]):
            with self.assertRaisesRegex(ValueError, "do not match its scriptPubKey"):
                psbt.sign_input(0, key)
        self.assertEqual(psbt.inputs[0].tap_script_sigs, {})

    def test_wrong_parity_in_control_block_fails(self):
        psbt = self.new_psbt(self.no_key, self.single)
        ((control_block, leaf),) = psbt.inputs[0].tap_leaf_scripts.items()
        wrong = bytes([control_block[0] ^ 1]) + control_block[1:]
        psbt.inputs[0].tap_leaf_scripts = {wrong: leaf}
        with self.assertRaisesRegex(ValueError, "Invalid first byte 0xc"):
            psbt.sign_input(0, self.keys[1])

    def test_other_leaf_version_is_not_signed(self):
        # nobody knows yet what the rules of the other versions will be
        psbt = self.new_psbt(self.no_key, self.single)
        ((control_block, (script, _)),) = psbt.inputs[0].tap_leaf_scripts.items()
        psbt.inputs[0].tap_leaf_scripts = {
            bytes([0xC2]) + control_block[1:]: (script, 0xC2)
        }
        psbt = PSBT.from_bytes(psbt.to_bytes())
        self.assertEqual(psbt.inputs[0].tap_leaf_scripts.popitem()[1][1], 0xC2)
        with self.assertRaisesRegex(ValueError, "does not have the public key"):
            psbt.sign_input(0, self.keys[1])


class TestSpentOutputs(TaprootPSBTTestCase):
    """Taproot signatures commit to the outputs that all the inputs spend."""

    def test_all_inputs(self):
        # one of the inputs isn't taproot
        psbt = self.new_psbt(self.pubs[0], num_inputs=3)
        psbt.inputs[1].tap_internal_key = None
        p2wpkh = self.pubs[1].get_segwit_address().to_script_pub_key()
        psbt.update_input(1, witness_utxo=TxOutput(5000, p2wpkh))
        psbt.sign_input(0, self.keys[0])
        psbt.sign_input(1, self.keys[1])
        psbt.sign_input(2, self.keys[0])
        for i in (0, 2):
            self.check_signature(
                psbt,
                psbt.inputs[i].tap_key_sig,
                psbt.inputs[i].witness_utxo.script_pubkey.script[1],
                index=i,
            )
        psbt.finalize()
        witnesses = psbt.extract_transaction().witnesses
        self.assertEqual([len(witness.stack) for witness in witnesses], [1, 2, 1])

    def test_same_sighash_type_for_all_inputs(self):
        # TAPROOT_SIGHASH_ALL isn't valid in the signature of a P2WPKH input
        psbt = self.new_psbt(self.pubs[0], num_inputs=2)
        psbt.inputs[1].tap_internal_key = None
        p2wpkh = self.pubs[0].get_segwit_address().to_script_pub_key()
        psbt.update_input(1, witness_utxo=TxOutput(5000, p2wpkh))
        for i in range(2):
            psbt.sign_input(i, self.keys[0], TAPROOT_SIGHASH_ALL)
            self.assertIsNone(psbt.inputs[i].sighash_type)
        self.assertEqual(len(psbt.inputs[0].tap_key_sig), 64)
        ((_, sig),) = psbt.inputs[1].partial_sigs.items()
        self.assertEqual(sig[-1], SIGHASH_ALL)

    def test_other_input_without_utxo(self):
        for sighash in ALL_SIGHASH_TYPES:
            with self.subTest(sighash=sighash):
                psbt = self.new_psbt(self.pubs[0], num_inputs=2)
                utxo = psbt.inputs[1].witness_utxo
                psbt.inputs[1].witness_utxo = None
                if sighash & SIGHASH_ANYONECANPAY:
                    # it only commits to its own input
                    psbt.sign_input(0, self.keys[0], sighash)
                    psbt.inputs[1].witness_utxo = utxo
                    self.check_signature(
                        psbt,
                        psbt.inputs[0].tap_key_sig,
                        utxo.script_pubkey.script[1],
                    )
                else:
                    with self.assertRaisesRegex(ValueError, "but input 1 has none"):
                        psbt.sign_input(0, self.keys[0], sighash)
                    self.assertIsNone(psbt.inputs[0].sighash_type)

    def test_non_witness_utxo(self):
        script_pubkey = self.pubs[0].get_taproot_address().to_script_pub_key()
        prev_tx = Transaction(
            [TxInput("ab" * 32, 0)],
            [TxOutput(7, Script([])), TxOutput(9, script_pubkey)],
        )
        tx = Transaction(
            [TxInput(prev_tx.get_txid(), 1)], [TxOutput(8, script_pubkey)]
        )
        sigs = []
        for utxo in (
            {"non_witness_utxo": prev_tx},
            {"witness_utxo": prev_tx.outputs[1]},
        ):
            psbt = PSBT(tx)
            psbt.update_input(0, **utxo)
            psbt.sign_input(0, self.keys[0])
            sigs.append(psbt.inputs[0].tap_key_sig)
        self.assertEqual(sigs[0], sigs[1])


class TestSignatureEffects(TaprootPSBTTestCase):

    def test_modifiable_flags(self):
        # TAPROOT_SIGHASH_ALL commits to everything, like SIGHASH_ALL
        for sighash, flags in (
            (TAPROOT_SIGHASH_ALL, 0),
            (SIGHASH_ALL | SIGHASH_ANYONECANPAY, PSBT_INPUTS_MODIFIABLE),
            (SIGHASH_NONE, PSBT_OUTPUTS_MODIFIABLE),
            (SIGHASH_SINGLE, PSBT_HAS_SIGHASH_SINGLE),
        ):
            with self.subTest(sighash=sighash):
                psbt = self.new_psbt(self.pubs[0], version=2)
                psbt.sign_input(0, self.keys[0], sighash)
                self.assertEqual(psbt.tx_modifiable, flags)

    def test_sequence_cannot_change_after_signing(self):
        for key, internal_key in (
            (self.keys[0], self.pubs[0]),
            (self.keys[1], self.no_key),
        ):
            psbt = self.new_psbt(internal_key, self.scripts, version=2)
            psbt.update_input(0, sequence=5)
            psbt.sign_input(0, key)
            with self.assertRaisesRegex(ValueError, "already has signatures"):
                psbt.update_input(0, sequence=6)

    def test_other_sighash_type_than_existing_signature_fails(self):
        for first, second in (
            (TAPROOT_SIGHASH_ALL, SIGHASH_ALL),
            (SIGHASH_ALL, TAPROOT_SIGHASH_ALL),
        ):
            with self.subTest(first=first):
                psbt = self.new_psbt(self.no_key, self.scripts)
                psbt.sign_input(0, self.keys[2], first)
                psbt.inputs[0].sighash_type = None
                with self.assertRaisesRegex(ValueError, "does not use the sighash"):
                    psbt.sign_input(0, self.keys[3], second)
                self.assertTrue(psbt.sign_input(0, self.keys[3], first))

    def test_convert_version(self):
        for key, internal_key in (
            (self.keys[0], self.pubs[0]),
            (self.keys[1], self.no_key),
        ):
            psbt = self.new_psbt(internal_key, self.scripts)
            psbt.update_taproot_output(0, internal_key, self.scripts)
            psbt.sign_input(0, key)
            v2 = psbt.to_version(2)
            self.assertEqual(v2.to_version(0).to_bytes(), psbt.to_bytes())
            psbt.finalize()
            v2.finalize()
            self.assertEqual(
                v2.extract_transaction().serialize(),
                psbt.extract_transaction().serialize(),
            )


class TestFinalizer(TaprootPSBTTestCase):

    def test_other_fields_are_removed(self):
        psbt = self.new_psbt(self.pubs[0], self.scripts)
        psbt.update_input(
            0,
            tap_bip32_derivs={h_to_b(self.x_only[0]): ([], bytes(4), [])},
        )
        psbt.sign_input(0, self.keys[1], SIGHASH_ALL)
        psbt.sign_input(0, self.keys[0], SIGHASH_ALL)
        psbt.finalize()
        psi = psbt.inputs[0]
        self.assertIsNone(psi.sighash_type)
        self.assertIsNone(psi.tap_key_sig)
        self.assertEqual(psi.tap_script_sigs, {})
        self.assertEqual(psi.tap_leaf_scripts, {})
        self.assertEqual(psi.tap_bip32_derivs, {})
        self.assertIsNone(psi.tap_internal_key)
        self.assertIsNone(psi.tap_merkle_root)
        # finalizing again doesn't change anything
        before = psbt.to_bytes()
        psbt.finalize()
        self.assertEqual(psbt.to_bytes(), before)

    def test_without_signature_fails(self):
        psbt = self.new_psbt(self.pubs[0])
        with self.assertRaisesRegex(ValueError, "P2TR finalization requires"):
            psbt.finalize()

    def test_other_sighash_type_than_stored_fails(self):
        psbt = self.new_psbt(self.pubs[0])
        psbt.sign_input(0, self.keys[0])
        psbt.inputs[0].sighash_type = SIGHASH_ALL
        with self.assertRaisesRegex(ValueError, "does not use the sighash type 0x1"):
            psbt.finalize()

    def test_default_sighash_type_in_signature_fails(self):
        # BIP-341: a signature with the default type must not have it as a byte
        for i in (0, 1):
            psbt = self.new_psbt(self.pubs[0], self.scripts)
            psbt.sign_input(0, self.keys[i])
            psi = psbt.inputs[0]
            if i == 0:
                psi.tap_key_sig += b"\x00"
            else:
                ((key, sig),) = psi.tap_script_sigs.items()
                psi.tap_script_sigs[key] = sig + b"\x00"
            with self.assertRaisesRegex(ValueError, "not a valid taproot signature"):
                psbt.finalize()


class TestParseMultisig(TaprootPSBTTestCase):

    def multisig_script(self, m, n):
        keys = [f"{i:064x}" for i in range(n)]
        script = [keys[0], "OP_CHECKSIG"]
        for key in keys[1:]:
            script += [key, "OP_CHECKSIGADD"]
        return Script(script + [m, "OP_NUMEQUAL"]), keys

    def test_valid(self):
        # numbers above 16 don't have an opcode, so they are pushed as bytes
        for m, n in ((1, 1), (1, 2), (2, 3), (16, 16), (17, 20), (200, 256)):
            with self.subTest(m=m, n=n):
                script, keys = self.multisig_script(m, n)
                self.assertEqual(_parse_tapscript_multisig(script), (m, keys))

    def test_single(self):
        self.assertEqual(
            _parse_tapscript_multisig(self.single), (1, [self.x_only[1]])
        )

    def test_other_scripts(self):
        key = self.x_only[0]
        for script in (
            [],
            ["OP_1"],
            ["OP_1", "OP_CHECKSIG"],
            # a compressed key and not an x-only one
            [self.pubs[0].to_hex(), "OP_CHECKSIG"],
            [key, "OP_CHECKSIGVERIFY"],
            [key, "OP_CHECKSIGADD", "OP_1", "OP_NUMEQUAL"],
            [key, "OP_CHECKSIG", key, "OP_CHECKSIG", "OP_1", "OP_NUMEQUAL"],
            [key, "OP_CHECKSIG", key, "OP_CHECKSIGADD", "OP_1", "OP_NUMEQUALVERIFY"],
            [key, "OP_CHECKSIG", key, "OP_CHECKSIGADD", "OP_0", "OP_NUMEQUAL"],
            [key, "OP_CHECKSIG", key, "OP_CHECKSIGADD", "OP_3", "OP_NUMEQUAL"],
            [key, "OP_CHECKSIG", key, "OP_CHECKSIGADD", "OP_DUP", "OP_NUMEQUAL"],
            ["OP_10", "OP_CHECKSEQUENCEVERIFY", "OP_DROP", key, "OP_CHECKSIG"],
        ):
            with self.subTest(script=script):
                self.assertIsNone(_parse_tapscript_multisig(Script(script)))


class TestParse(TaprootPSBTTestCase):

    def parse(self, input_kv=b"", output_kv=b""):
        """Parse a PSBT that has the given fields in its input and output."""
        psbt = PSBT(Transaction([TxInput("aa" * 32, 0)], [TxOutput(1, Script([]))]))
        data = psbt.to_bytes()
        # without the separators of the empty maps
        self.assertEqual(data[-3:], b"\x00\x00\x00")
        data = data[:-2] + input_kv + b"\x00" + output_kv + b"\x00"
        parsed = PSBT.from_bytes(data)
        self.assertEqual(parsed.to_bytes(), data)
        return parsed

    @staticmethod
    def tree(*leaves):
        """A tree with the given (depth, leaf version) and empty scripts."""
        value = b"".join(bytes([*leaf, 0]) for leaf in leaves)
        return _write_kv(PSBT_OUT_TAP_TREE, b"", value)

    def test_complete_trees(self):
        for depths in (
            [0],
            [1, 1],
            [2, 2, 1],
            [1, 2, 2],
            [2, 2, 2, 2],
            [1, 3, 3, 2],
            [*range(1, 128), 128, 128],
        ):
            with self.subTest(depths=depths):
                kv = self.tree(*[(depth, 0xC0) for depth in depths])
                pso = self.parse(output_kv=kv).outputs[0]
                self.assertEqual([leaf[0] for leaf in pso.tap_tree], depths)

    def test_incomplete_trees_fail(self):
        for depths in (
            [],
            [1],
            [0, 0],
            [0, 1, 1],
            [1, 1, 1],
            [2, 2],
            [1, 1, 2, 2],
            # not in depth first order
            [2, 1, 2],
        ):
            with self.subTest(depths=depths):
                kv = self.tree(*[(depth, 0xC0) for depth in depths])
                with self.assertRaisesRegex(ValueError, "do not make a complete tree"):
                    self.parse(output_kv=kv)

    def test_invalid_trees_fail(self):
        too_deep = [(depth, 0xC0) for depth in [*range(1, 129), 129, 129]]
        for error, kv in (
            ("Depth 129", self.tree(*too_deep)),
            ("Invalid leaf version 0xc1", self.tree((0, 0xC1))),
            ("Truncated script", _write_kv(PSBT_OUT_TAP_TREE, b"", h_to_b("00c002ac"))),
            ("Invalid length 0 of a leaf", _write_kv(PSBT_OUT_TAP_TREE, b"", b"\x00")),
        ):
            with self.subTest(error):
                with self.assertRaisesRegex(ValueError, error):
                    self.parse(output_kv=kv)

    def test_derivations(self):
        fingerprint = b"\x01\x02\x03\x04"
        for value, expected in (
            (b"\x00" + fingerprint, ([], fingerprint, [])),
            (
                b"\x01" + bytes(32) + fingerprint + b"\x05\x00\x00\x80",
                ([bytes(32)], fingerprint, [0x80000005]),
            ),
        ):
            psbt = self.parse(
                _write_kv(PSBT_IN_TAP_BIP32_DERIVATION, bytes(32), value),
                _write_kv(PSBT_OUT_TAP_BIP32_DERIVATION, bytes(32), value),
            )
            self.assertEqual(psbt.inputs[0].tap_bip32_derivs, {bytes(32): expected})
            self.assertEqual(psbt.outputs[0].tap_bip32_derivs, {bytes(32): expected})

    def test_invalid_derivations_fail(self):
        for error, value in (
            ("end of stream", b""),
            ("Invalid length 0 of the key origin", b"\x00"),
            ("Invalid length 5 of the key origin", b"\x00" + bytes(5)),
            ("Invalid length 0 of the key origin", b"\x01" + bytes(32)),
            ("The 2 leaf hashes .* are truncated", b"\x02" + bytes(36)),
            ("leaf hashes .* are truncated", b"\xff" * 9 + bytes(36)),
        ):
            input_kv = _write_kv(PSBT_IN_TAP_BIP32_DERIVATION, bytes(32), value)
            output_kv = _write_kv(PSBT_OUT_TAP_BIP32_DERIVATION, bytes(32), value)
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, error):
                    self.parse(input_kv=input_kv)
                with self.assertRaisesRegex(ValueError, error):
                    self.parse(output_kv=output_kv)

    def test_leaf_script_without_leaf_version_fails(self):
        with self.assertRaisesRegex(ValueError, "at least a leaf version"):
            self.parse(_write_kv(PSBT_IN_TAP_LEAF_SCRIPT, bytes(33), b""))
        # an empty script is fine
        psbt = self.parse(_write_kv(PSBT_IN_TAP_LEAF_SCRIPT, bytes(33), b"\xc0"))
        script, leaf_version = psbt.inputs[0].tap_leaf_scripts[bytes(33)]
        self.assertEqual((script.script, leaf_version), ([], 0xC0))


if __name__ == "__main__":
    unittest.main()
