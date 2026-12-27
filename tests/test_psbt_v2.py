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

"""Tests of the PSBT version 2 (BIP-370) roles.

The parsing is tested in test_psbt_bip370_vectors.py.
"""

import unittest

from bitcoinutils.constants import (
    SIGHASH_ALL,
    SIGHASH_ANYONECANPAY,
    SIGHASH_NONE,
    SIGHASH_SINGLE,
    TYPE_RELATIVE_TIMELOCK,
)
from bitcoinutils.keys import PrivateKey
from bitcoinutils.psbt import (
    LOCKTIME_THRESHOLD,
    PSBT,
    PSBT_HAS_SIGHASH_SINGLE,
    PSBT_INPUTS_MODIFIABLE,
    PSBT_OUTPUTS_MODIFIABLE,
)
from bitcoinutils.script import Script
from bitcoinutils.setup import setup
from bitcoinutils.transactions import (
    Locktime,
    Sequence,
    Transaction,
    TxInput,
    TxOutput,
)

ALL_MODIFIABLE = PSBT_INPUTS_MODIFIABLE | PSBT_OUTPUTS_MODIFIABLE


class PSBTv2TestCase(unittest.TestCase):
    """Two P2WPKH inputs, of different owners, and two outputs."""

    @classmethod
    def setUpClass(cls):
        setup("testnet")
        cls.keys = [PrivateKey(secret_exponent=n) for n in (1, 2)]
        cls.scripts = [
            key.get_public_key().get_segwit_address().to_script_pub_key()
            for key in cls.keys
        ]
        cls.utxos = [TxOutput(70000, script) for script in cls.scripts]
        cls.txins = [TxInput("aa" * 32, 0), TxInput("bb" * 32, 1)]
        cls.txouts = [TxOutput(60000, script) for script in cls.scripts]

    def new_psbt(self, num_inputs=2, num_outputs=2, **kwargs):
        psbt = PSBT.create_v2(**kwargs)
        for i in range(num_inputs):
            self.assertEqual(psbt.add_input(self.txins[i]), i)
            psbt.update_input(i, witness_utxo=self.utxos[i])
        for i in range(num_outputs):
            self.assertEqual(psbt.add_output(self.txouts[i]), i)
        return psbt


class TestCreator(PSBTv2TestCase):

    def test_starts_empty_and_modifiable(self):
        psbt = PSBT.create_v2(fallback_locktime=100)
        self.assertEqual(psbt.version, 2)
        self.assertEqual(psbt.inputs, [])
        self.assertEqual(psbt.outputs, [])
        self.assertEqual(psbt.tx_modifiable, ALL_MODIFIABLE)
        self.assertEqual(
            psbt.to_hex(),
            "70736274ff"  # magic bytes
            "010204" "02000000"  # transaction version
            "010304" "64000000"  # fallback locktime
            "010401" "00"  # input count
            "010501" "00"  # output count
            "010601" "03"  # modifiable flags
            "01fb04" "02000000"  # PSBT version
            "00",
        )
        self.assertEqual(PSBT.from_hex(psbt.to_hex()).to_hex(), psbt.to_hex())

    def test_transaction_version_must_be_at_least_2(self):
        with self.assertRaisesRegex(ValueError, "at least 2"):
            PSBT.create_v2(tx_version=1)

    def test_from_transaction(self):
        tx = Transaction(
            self.txins,
            self.txouts,
            locktime=Locktime(800000).for_transaction(),
            version=b"\x01\x00\x00\x00",
        )
        psbt = tx.to_psbt(version=2)
        self.assertEqual(psbt.version, 2)
        self.assertEqual(psbt.tx_version, 1)
        self.assertEqual(psbt.fallback_locktime, 800000)
        # All the inputs and outputs are there, so there is nothing to add
        self.assertIsNone(psbt.tx_modifiable)
        parsed = PSBT.from_base64(psbt.to_base64())
        self.assertEqual(parsed.tx.serialize(), tx.serialize())
        self.assertEqual(parsed.get_unique_id(), psbt.get_unique_id())

    def test_unsupported_versions(self):
        for version in (1, 3):
            with self.subTest(version=version):
                with self.assertRaisesRegex(ValueError, "Unsupported PSBT version"):
                    PSBT(Transaction(self.txins, self.txouts), version)
                data = PSBT.create_v2().to_hex()
                data = data.replace("01fb0402", f"01fb04{version:02x}")
                with self.assertRaisesRegex(ValueError, "Unsupported PSBT version"):
                    PSBT.from_hex(data)


class TestConstructor(PSBTv2TestCase):

    def test_same_transaction_as_version_0(self):
        psbt = self.new_psbt(fallback_locktime=100)
        tx = Transaction(
            self.txins, self.txouts, locktime=Locktime(100).for_transaction()
        )
        self.assertEqual(psbt.tx.serialize(), tx.serialize())

    def test_version_0_is_fixed(self):
        psbt = PSBT(Transaction(self.txins[:1], self.txouts[:1]))
        with self.assertRaisesRegex(ValueError, "version 0"):
            psbt.add_input(self.txins[1])
        with self.assertRaisesRegex(ValueError, "version 0"):
            psbt.add_output(self.txouts[1])

    def test_modifiable_flags(self):
        # (flags, can add an input, can add an output)
        for flags, inputs, outputs in (
            (None, False, False),
            (0, False, False),
            (PSBT_INPUTS_MODIFIABLE, True, False),
            (PSBT_OUTPUTS_MODIFIABLE, False, True),
            (PSBT_HAS_SIGHASH_SINGLE, False, False),
            (ALL_MODIFIABLE, True, True),
        ):
            with self.subTest(flags=flags):
                psbt = PSBT.create_v2()
                psbt.tx_modifiable = flags
                for allowed, add, item in (
                    (inputs, psbt.add_input, self.txins[0]),
                    (outputs, psbt.add_output, self.txouts[0]),
                ):
                    if allowed:
                        add(item)
                    else:
                        with self.assertRaisesRegex(ValueError, "not modifiable"):
                            add(item)
                self.assertEqual(len(psbt.inputs), int(inputs))
                self.assertEqual(len(psbt.outputs), int(outputs))

    def test_duplicate_input(self):
        psbt = self.new_psbt()
        with self.assertRaisesRegex(ValueError, "Input 1 already spends"):
            psbt.add_input(TxInput("BB" * 32, 1, sequence="00000000"))
        self.assertEqual(len(psbt.inputs), 2)
        # Another output of the same transaction is fine
        psbt.add_input(TxInput("bb" * 32, 2))

    def test_invalid_required_locktimes(self):
        psbt = PSBT.create_v2()
        for time in (0, LOCKTIME_THRESHOLD - 1, 2**32):
            with self.subTest(time=time):
                with self.assertRaisesRegex(ValueError, "is not a time"):
                    psbt.add_input(self.txins[0], required_time_locktime=time)
        for height in (0, LOCKTIME_THRESHOLD):
            with self.subTest(height=height):
                with self.assertRaisesRegex(ValueError, "is not a block height"):
                    psbt.add_input(self.txins[0], required_height_locktime=height)
        self.assertEqual(psbt.inputs, [])

    def test_required_locktimes(self):
        """The cases of Bitcoin Core's psbt2_addinput unit test."""
        psbt = self.new_psbt(fallback_locktime=50)
        self.assertEqual(psbt.get_locktime(), 50)

        # An input that accepts both types, so it is a height
        psbt.add_input(TxInput("cc" * 32, 0), LOCKTIME_THRESHOLD, 100)
        self.assertEqual(psbt.get_locktime(), 100)

        # An input that only accepts a time, so it can't be a height any more
        psbt.add_input(TxInput("cc" * 32, 1), LOCKTIME_THRESHOLD + 1)
        self.assertEqual(psbt.get_locktime(), LOCKTIME_THRESHOLD + 1)

        # An input that only accepts a height is not compatible with that
        before = psbt.to_hex()
        with self.assertRaisesRegex(ValueError, "Cannot determine the locktime"):
            psbt.add_input(TxInput("cc" * 32, 2), required_height_locktime=100)
        self.assertEqual(psbt.to_hex(), before)

        # With a signature, only inputs that don't change the locktime are fine
        psbt.sign_input(0, self.keys[0], SIGHASH_ALL | SIGHASH_ANYONECANPAY)
        before = psbt.to_hex()
        with self.assertRaisesRegex(ValueError, "changes the locktime"):
            psbt.add_input(TxInput("cc" * 32, 3), LOCKTIME_THRESHOLD + 2)
        self.assertEqual(psbt.to_hex(), before)
        psbt.add_input(TxInput("cc" * 32, 4), LOCKTIME_THRESHOLD)
        self.assertEqual(psbt.get_locktime(), LOCKTIME_THRESHOLD + 1)

    def test_locktime_types_do_not_depend_on_the_order(self):
        height, time = (None, 100), (LOCKTIME_THRESHOLD, None)
        for first, second in ((height, time), (time, height)):
            with self.subTest(first=first, second=second):
                psbt = PSBT.create_v2()
                psbt.add_input(self.txins[0], *first)
                with self.assertRaisesRegex(ValueError, "Cannot determine"):
                    psbt.add_input(self.txins[1], *second)


class TestUpdater(PSBTv2TestCase):

    def test_sequence(self):
        psbt = self.new_psbt()
        unique_id = psbt.get_unique_id()
        psbt.update_input(1, sequence=144)
        self.assertEqual(psbt.tx.inputs[1].sequence, b"\x90\x00\x00\x00")
        self.assertEqual(psbt.tx.inputs[0].sequence, self.txins[0].sequence)
        # The id doesn't depend on the sequences, unlike the txid
        self.assertEqual(psbt.get_unique_id(), unique_id)
        self.assertNotEqual(psbt.tx.get_txid(), unique_id)

    def test_sequence_as_bytes(self):
        psbt = self.new_psbt()
        sequence = Sequence(TYPE_RELATIVE_TIMELOCK, 200).for_input_sequence()
        psbt.update_input(0, sequence=sequence)
        self.assertEqual(psbt.inputs[0].sequence, 200)
        self.assertEqual(psbt.tx.inputs[0].sequence, sequence)

    def test_sequence_is_final_by_default(self):
        psbt = self.new_psbt()
        psbt.inputs[0].sequence = None
        self.assertEqual(psbt.tx.inputs[0].sequence, b"\xff\xff\xff\xff")
        self.assertIsNone(PSBT.from_hex(psbt.to_hex()).inputs[0].sequence)

    def test_no_sequence_after_signing(self):
        psbt = self.new_psbt()
        psbt.sign_input(0, self.keys[0])
        with self.assertRaisesRegex(ValueError, "already has signatures"):
            psbt.update_input(1, sequence=144)

    def test_no_sequence_in_version_0(self):
        psbt = PSBT(Transaction(self.txins, self.txouts))
        with self.assertRaisesRegex(ValueError, "version 0"):
            psbt.update_input(0, sequence=144)


class TestSigner(PSBTv2TestCase):

    def test_modifiable_flags_after_signing(self):
        # What each sighash type leaves modifiable, starting with everything
        for sighash, flags in (
            (SIGHASH_ALL, 0),
            (SIGHASH_NONE, PSBT_OUTPUTS_MODIFIABLE),
            (SIGHASH_SINGLE, PSBT_HAS_SIGHASH_SINGLE),
            (SIGHASH_ALL | SIGHASH_ANYONECANPAY, PSBT_INPUTS_MODIFIABLE),
            (SIGHASH_NONE | SIGHASH_ANYONECANPAY, ALL_MODIFIABLE),
            (
                SIGHASH_SINGLE | SIGHASH_ANYONECANPAY,
                PSBT_INPUTS_MODIFIABLE | PSBT_HAS_SIGHASH_SINGLE,
            ),
        ):
            with self.subTest(sighash=sighash):
                psbt = self.new_psbt()
                psbt.sign_input(0, self.keys[0], sighash)
                self.assertEqual(psbt.tx_modifiable, flags)

    def test_modifiable_flags_are_never_added(self):
        psbt = self.new_psbt()
        psbt.tx_modifiable = None
        psbt.sign_input(0, self.keys[0], SIGHASH_NONE | SIGHASH_ANYONECANPAY)
        self.assertIsNone(psbt.tx_modifiable)

    def test_failed_signing_does_not_change_the_flags(self):
        psbt = self.new_psbt()
        with self.assertRaises(ValueError):
            psbt.sign_input(0, self.keys[1])
        self.assertEqual(psbt.tx_modifiable, ALL_MODIFIABLE)


class TestCombiner(PSBTv2TestCase):

    def test_combine_signatures(self):
        psbt_b64 = self.new_psbt().to_base64()
        signed = []
        for i, key in enumerate(self.keys):
            psbt = PSBT.from_base64(psbt_b64)
            psbt.sign_input(i, key)
            signed.append(psbt)
        combined = signed[0].combine(signed[1])
        self.assertEqual(combined.version, 2)
        self.assertEqual(combined.tx_modifiable, 0)
        for psi in combined.inputs:
            self.assertEqual(len(psi.partial_sigs), 1)

    def test_modifiable_flags(self):
        for flags1, flags2, combined in (
            (None, None, None),
            (ALL_MODIFIABLE, None, 0),
            (ALL_MODIFIABLE, PSBT_INPUTS_MODIFIABLE, PSBT_INPUTS_MODIFIABLE),
            (
                ALL_MODIFIABLE,
                PSBT_INPUTS_MODIFIABLE | PSBT_HAS_SIGHASH_SINGLE,
                PSBT_INPUTS_MODIFIABLE | PSBT_HAS_SIGHASH_SINGLE,
            ),
            (None, PSBT_HAS_SIGHASH_SINGLE, PSBT_HAS_SIGHASH_SINGLE),
        ):
            with self.subTest(flags1=flags1, flags2=flags2):
                psbt1, psbt2 = self.new_psbt(), self.new_psbt()
                psbt1.tx_modifiable = flags1
                psbt2.tx_modifiable = flags2
                self.assertEqual(psbt1.combine(psbt2).tx_modifiable, combined)
                self.assertEqual(psbt2.combine(psbt1).tx_modifiable, combined)

    def test_optional_fields(self):
        psbt1 = PSBT.create_v2(fallback_locktime=0)
        psbt1.add_input(self.txins[0], LOCKTIME_THRESHOLD, 100)
        psbt1.add_output(self.txouts[0])
        psbt2 = PSBT.from_hex(psbt1.to_hex())
        psbt2.fallback_locktime = None
        psbt2.inputs[0].sequence = None
        psbt2.inputs[0].required_time_locktime = None
        for combined in (psbt1.combine(psbt2), psbt2.combine(psbt1)):
            self.assertEqual(combined.to_hex(), psbt1.to_hex())
        # A sequence that neither has is not made explicit
        self.assertIsNone(psbt2.combine(psbt2).inputs[0].sequence)

    def test_different_versions(self):
        psbt = self.new_psbt()
        with self.assertRaisesRegex(ValueError, "version 2 PSBT with a version 0"):
            psbt.combine(psbt.to_version(0))

    def test_different_transactions(self):
        with self.assertRaisesRegex(ValueError, "different unsigned transactions"):
            self.new_psbt().combine(self.new_psbt(num_outputs=1))


class TestFinalizerAndExtractor(PSBTv2TestCase):

    def test_same_transaction_as_version_0(self):
        extracted = []
        for version in (0, 2):
            psbt = PSBT(Transaction(self.txins, self.txouts), version)
            for i, key in enumerate(self.keys):
                psbt.update_input(i, witness_utxo=self.utxos[i])
                psbt.sign_input(i, key)
            psbt.finalize()
            psbt = PSBT.from_base64(psbt.to_base64())
            extracted.append(psbt.extract_transaction().serialize())
        self.assertEqual(extracted[0], extracted[1])

    def test_finalizer_keeps_the_input(self):
        psbt = PSBT.create_v2()
        psbt.add_input(self.txins[0], LOCKTIME_THRESHOLD, 100)
        psbt.add_output(self.txouts[0])
        psbt.update_input(0, witness_utxo=self.utxos[0], sequence=5)
        psbt.sign_input(0, self.keys[0])
        psbt.finalize()
        psi = PSBT.from_base64(psbt.to_base64()).inputs[0]
        self.assertEqual(psi.partial_sigs, {})
        self.assertEqual(psi.previous_txid, self.txins[0].txid)
        self.assertEqual(psi.output_index, self.txins[0].txout_index)
        self.assertEqual(psi.sequence, 5)
        self.assertEqual(psi.required_time_locktime, LOCKTIME_THRESHOLD)
        self.assertEqual(psi.required_height_locktime, 100)
        tx = psbt.extract_transaction()
        self.assertEqual(tx.locktime, Locktime(100).for_transaction())
        self.assertEqual(tx.inputs[0].sequence, b"\x05\x00\x00\x00")

    def test_input_added_after_signing(self):
        """A signature with ANYONECANPAY allows others to add inputs."""
        psbt = self.new_psbt(num_inputs=1)
        psbt.sign_input(0, self.keys[0], SIGHASH_ALL | SIGHASH_ANYONECANPAY)
        psbt = PSBT.from_base64(psbt.to_base64())
        psbt.add_input(self.txins[1])
        psbt.update_input(1, witness_utxo=self.utxos[1])
        psbt.sign_input(1, self.keys[1])
        with self.assertRaisesRegex(ValueError, "not modifiable"):
            psbt.add_input(TxInput("cc" * 32, 0))
        psbt.finalize()

        # Signing the final transaction gives the same signatures, so the one
        # from before the second input is still valid
        final = PSBT(Transaction(self.txins, self.txouts))
        for i, sighash in enumerate((SIGHASH_ALL | SIGHASH_ANYONECANPAY, SIGHASH_ALL)):
            final.update_input(i, witness_utxo=self.utxos[i])
            final.sign_input(i, self.keys[i], sighash)
        final.finalize()
        self.assertEqual(
            psbt.extract_transaction().serialize(),
            final.extract_transaction().serialize(),
        )


class TestConverter(PSBTv2TestCase):

    def test_signed_psbt(self):
        psbt = self.new_psbt(fallback_locktime=100)
        psbt.sign_input(0, self.keys[0])
        psbt.unknown_global[b"\xf0\x01"] = b"global"
        psbt.inputs[1].unknown[b"\xf0\x02"] = b"input"
        psbt.outputs[1].unknown[b"\xf0\x03"] = b"output"
        psbt.update_output(0, redeem_script=Script(["OP_1"]))

        converted = PSBT.from_base64(psbt.to_version(0).to_base64())
        self.assertEqual(converted.version, 0)
        self.assertEqual(converted.tx.serialize(), psbt.tx.serialize())
        self.assertEqual(converted.inputs[0].partial_sigs, psbt.inputs[0].partial_sigs)

        # Everything is back in version 2, but nothing can be added any more
        back = PSBT.from_base64(converted.to_version(2).to_base64())
        self.assertIsNone(back.tx_modifiable)
        back.tx_modifiable = psbt.tx_modifiable
        self.assertEqual(back.to_base64(), psbt.to_base64())

    def test_required_locktime_becomes_the_locktime(self):
        psbt = PSBT.create_v2()
        psbt.add_input(self.txins[0], required_height_locktime=100)
        converted = psbt.to_version(0)
        self.assertEqual(converted.get_locktime(), 100)
        self.assertEqual(converted.to_version(2).fallback_locktime, 100)

    def test_same_version_is_a_copy(self):
        for version in (0, 2):
            psbt = PSBT(Transaction(self.txins, self.txouts), version)
            copy = psbt.to_version(version)
            self.assertEqual(copy.to_hex(), psbt.to_hex())
            copy.update_input(0, witness_utxo=self.utxos[0])
            self.assertIsNone(psbt.inputs[0].witness_utxo)


class TestInvalidValues(PSBTv2TestCase):

    def test_wrong_lengths(self):
        data = self.new_psbt(num_inputs=1, num_outputs=1).to_hex()
        for field, invalid in (
            ("0102040200000", "01020302000"),  # transaction version
            ("01030400000000", "010303000000"),  # fallback locktime
            ("01040101", "0104020100"),  # input count
            ("01060103", "0106020300"),  # modifiable flags
            ("010f0400000000", "010f03000000"),  # output index
            ("011004fdffffff", "011003fdffff"),  # sequence
            ("01030860ea000000000000", "01030760ea0000000000"),  # amount
        ):
            with self.subTest(field=field):
                self.assertEqual(data.count(field), 1)
                with self.assertRaises(ValueError):
                    PSBT.from_hex(data.replace(field, invalid))

    def test_wrong_txid_length(self):
        data = self.new_psbt(num_inputs=1, num_outputs=1).to_hex()
        with self.assertRaisesRegex(ValueError, "previous txid"):
            PSBT.from_hex(data.replace("010e20" + "aa" * 32, "010e1f" + "aa" * 31))

    def test_wrong_counts(self):
        data = self.new_psbt(num_inputs=1, num_outputs=1).to_hex()
        for field, invalid in (
            ("01040101", "01040102"),
            ("01040101", "01040100"),
            ("01050101", "01050102"),
            ("01050101", "01050100"),
        ):
            with self.subTest(field=field, invalid=invalid):
                with self.assertRaises(ValueError):
                    PSBT.from_hex(data.replace(field, invalid))

    def test_keys_with_extra_data(self):
        data = PSBT.create_v2().to_hex()
        for key_type in ("02", "03", "04", "05", "06", "fb"):
            with self.subTest(key_type=key_type):
                with self.assertRaisesRegex(ValueError, "must be a single byte"):
                    PSBT.from_hex(
                        data.replace(f"01{key_type}", f"02{key_type}00", 1)
                    )

    def test_non_witness_utxo_must_match(self):
        psbt = self.new_psbt(num_inputs=1)
        psbt.inputs[0].non_witness_utxo = Transaction(self.txins, self.txouts)
        with self.assertRaisesRegex(ValueError, "outpoint hash"):
            PSBT.from_hex(psbt.to_hex())


if __name__ == "__main__":
    unittest.main()
