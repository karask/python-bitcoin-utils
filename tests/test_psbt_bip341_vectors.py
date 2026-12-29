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

"""The BIP-341 (taproot) wallet test vectors, with PSBT doing the work.

bitcoin_core_bip341_wallet_vectors.json is an unmodified copy of the file that
Bitcoin Core 32.1 tests its own taproot code with (also under the MIT license):
https://github.com/bitcoin/bitcoin/blob/v32.1/src/test/data/bip341_wallet_vectors.json

The vectors are the ones of the BIP:
https://github.com/bitcoin/bips/blob/master/bip-0341/wallet-test-vectors.json
"""

import json
import os
import unittest

from bitcoinutils.keys import PrivateKey, PublicKey
from bitcoinutils.psbt import PSBT
from bitcoinutils.script import Script
from bitcoinutils.setup import setup
from bitcoinutils.transactions import Transaction, TxInput, TxOutput
from bitcoinutils.utils import b_to_h, h_to_b

VECTORS_FILE = os.path.join(
    os.path.dirname(__file__), "bitcoin_core_bip341_wallet_vectors.json"
)


def get_leaves(tree):
    """Get the leaves of a script tree of the vectors in depth first order."""
    if tree is None:
        return []
    if isinstance(tree, dict):
        return [tree]
    return get_leaves(tree[0]) + get_leaves(tree[1])


def get_scripts(tree):
    """Convert a script tree of the vectors to the one that the library uses."""
    if tree is None:
        return None
    if isinstance(tree, dict):
        script = Script.from_raw(tree["script"])
        if tree["leafVersion"] != 0xC0:
            return (script, tree["leafVersion"])
        return script
    return [get_scripts(tree[0]), get_scripts(tree[1])]


class TestBIP341Vectors(unittest.TestCase):

    maxDiff = None

    @classmethod
    def setUpClass(cls):
        setup("mainnet")
        with open(VECTORS_FILE) as f:
            cls.vectors = json.load(f)

    @classmethod
    def tearDownClass(cls):
        setup("testnet")

    def test_updater(self):
        tested = 0
        for i, vector in enumerate(self.vectors["scriptPubKey"]):
            tree = vector["given"]["scriptTree"]
            leaves = get_leaves(tree)
            tested += 1
            with self.subTest(vector=i):
                internal_key = PublicKey.from_hex(vector["given"]["internalPubkey"])
                script_pubkey = Script.from_raw(vector["expected"]["scriptPubKey"])
                txout = TxOutput(1000, script_pubkey)
                psbt = PSBT(Transaction([TxInput("aa" * 32, 0)], [txout]))
                psbt.update_input(0, witness_utxo=txout)
                psbt.update_taproot_input(0, internal_key, get_scripts(tree))
                psbt.update_taproot_output(0, internal_key, get_scripts(tree))
                psbt = PSBT.from_bytes(psbt.to_bytes())

                psi = psbt.inputs[0]
                pso = psbt.outputs[0]
                for psi_or_pso in (psi, pso):
                    self.assertEqual(
                        b_to_h(psi_or_pso.tap_internal_key),
                        vector["given"]["internalPubkey"],
                    )
                merkle_root = vector["intermediary"]["merkleRoot"]
                self.assertEqual(
                    psi.tap_merkle_root, merkle_root and h_to_b(merkle_root)
                )
                control_blocks = vector["expected"].get("scriptPathControlBlocks", [])
                self.assertEqual(
                    {
                        b_to_h(control_block): (script.to_hex(), leaf_version)
                        for control_block, (
                            script,
                            leaf_version,
                        ) in psi.tap_leaf_scripts.items()
                    },
                    {
                        control_block: (leaf["script"], leaf["leafVersion"])
                        for control_block, leaf in zip(control_blocks, leaves)
                    },
                )
                self.assertEqual(
                    [
                        (script.to_hex(), leaf_version)
                        for _, leaf_version, script in pso.tap_tree or []
                    ],
                    [(leaf["script"], leaf["leafVersion"]) for leaf in leaves],
                )
        self.assertEqual(tested, 7)

    def test_key_path_signatures(self):
        # one transaction with nine inputs. Seven of them are taproot, with and
        # without scripts, and each is signed with another sighash type.
        (vector,) = self.vectors["keyPathSpending"]
        tx = Transaction.from_raw(vector["given"]["rawUnsignedTx"])
        signed_tx = Transaction.from_raw(vector["auxiliary"]["fullySignedTx"])
        for version in (0, 2):
            psbt = PSBT(tx, version)
            for i, utxo in enumerate(vector["given"]["utxosSpent"]):
                script_pubkey = Script.from_raw(utxo["scriptPubKey"])
                psbt.update_input(
                    i, witness_utxo=TxOutput(utxo["amountSats"], script_pubkey)
                )

            for spending in vector["inputSpending"]:
                given = spending["given"]
                index = given["txinIndex"]
                with self.subTest(version=version, input=index):
                    private_key = PrivateKey.from_bytes(
                        h_to_b(given["internalPrivkey"])
                    )
                    psi = psbt.inputs[index]
                    psi.tap_internal_key = h_to_b(
                        spending["intermediary"]["internalPubkey"]
                    )
                    if given["merkleRoot"] is not None:
                        psi.tap_merkle_root = h_to_b(given["merkleRoot"])

                    psbt.sign_input(index, private_key, given["hashType"])
                    self.assertEqual(psi.sighash_type, given["hashType"] or None)
                    psbt.finalize_input(index)
                    self.assertEqual(
                        [b_to_h(item) for item in psi.final_scriptwitness],
                        spending["expected"]["witness"],
                    )

            # the other two inputs are not taproot, so take their signatures
            for i, psi in enumerate(psbt.inputs):
                if psi.final_scriptwitness is None:
                    if signed_tx.inputs[i].script_sig.script:
                        psi.final_scriptsig = signed_tx.inputs[i].script_sig
                    else:
                        psi.final_scriptwitness = [
                            h_to_b(item) for item in signed_tx.witnesses[i].stack
                        ]
            self.assertEqual(
                PSBT.from_bytes(psbt.to_bytes()).extract_transaction().serialize(),
                vector["auxiliary"]["fullySignedTx"],
            )


if __name__ == "__main__":
    unittest.main()
