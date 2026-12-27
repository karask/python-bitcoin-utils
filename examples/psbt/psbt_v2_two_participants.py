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

"""
PSBT version 2 (BIP-370) - Two Participants Build a Transaction Together
========================================================================

Alice and Bob pay Carol together, each with an input of their own. Nobody knows
the whole transaction in advance: each of them adds their part and passes the
PSBT on.

This is not possible with version 0 (BIP-174). It has the unsigned transaction
in the PSBT, so all the inputs and outputs must be known when it is created.
Version 2 has the parts of the transaction instead, and flags for what can still
be added.

The example is offline. The UTXOs are made up, so the final transaction is
correct but can't be broadcast.

Usage:
    python psbt_v2_two_participants.py
"""

from bitcoinutils.keys import PrivateKey
from bitcoinutils.psbt import PSBT, PSBT_INPUTS_MODIFIABLE, PSBT_OUTPUTS_MODIFIABLE
from bitcoinutils.setup import setup
from bitcoinutils.transactions import TxInput, TxOutput


def print_modifiable(psbt):
    """Print what can still be added to the PSBT."""
    flags = psbt.tx_modifiable or 0
    print(f"  Inputs modifiable:  {bool(flags & PSBT_INPUTS_MODIFIABLE)}")
    print(f"  Outputs modifiable: {bool(flags & PSBT_OUTPUTS_MODIFIABLE)}")


def main():
    # always remember to setup the network
    setup("testnet")

    alice_key = PrivateKey(secret_exponent=1)
    bob_key = PrivateKey(secret_exponent=2)
    carol_key = PrivateKey(secret_exponent=3)

    # P2WPKH scripts, where the coins of each one are locked
    alice_script, bob_script, carol_script = (
        key.get_public_key().get_segwit_address().to_script_pub_key()
        for key in (alice_key, bob_key, carol_key)
    )

    # The coins that Alice and Bob will spend, 0.001 BTC each
    alice_txin = TxInput("aa" * 32, 0)
    alice_utxo = TxOutput(100000, alice_script)
    bob_txin = TxInput("bb" * 32, 1)
    bob_utxo = TxOutput(100000, bob_script)

    # ------------------------------------------------------------------
    # 1. Creator: Alice starts with an empty PSBT
    # ------------------------------------------------------------------
    psbt = PSBT.create_v2()
    print("Alice created an empty PSBT:")
    print_modifiable(psbt)

    # ------------------------------------------------------------------
    # 2. Constructor: Alice adds the payment to Carol and her own input
    # ------------------------------------------------------------------
    # The locktime of the transaction is also open. If an input needs one, e.g.
    # because of OP_CHECKLOCKTIMEVERIFY, add_input has arguments for it.
    psbt.add_output(TxOutput(150000, carol_script))
    index = psbt.add_input(alice_txin)

    # Updater: a segwit input also needs the output that it spends to be signed
    psbt.update_input(index, witness_utxo=alice_utxo)
    psbt_b64 = psbt.to_base64()
    print(f"\nAlice sends the PSBT to Bob:\n{psbt_b64}")

    # ------------------------------------------------------------------
    # 3. Constructor: Bob adds his input and his change
    # ------------------------------------------------------------------
    psbt = PSBT.from_base64(psbt_b64)
    index = psbt.add_input(bob_txin)
    psbt.update_input(index, witness_utxo=bob_utxo)
    psbt.add_output(TxOutput(49000, bob_script))

    # There is nothing else to add, so don't allow it any more
    psbt.tx_modifiable = 0
    print("\nBob added his part:")
    print_modifiable(psbt)
    psbt_b64 = psbt.to_base64()
    print(f"\nBob sends the PSBT to Alice:\n{psbt_b64}")

    # ------------------------------------------------------------------
    # 4. Signers: both check the transaction and sign their input
    # ------------------------------------------------------------------
    # The PSBT has no transaction, but it can be built from its fields
    print(f"\nUnsigned transaction:\n{psbt.tx.serialize()}")

    # Each one has a copy, so they can sign at the same time
    alice_psbt = PSBT.from_base64(psbt_b64)
    alice_psbt.sign_input(0, alice_key)
    bob_psbt = PSBT.from_base64(psbt_b64)
    bob_psbt.sign_input(1, bob_key)

    # ------------------------------------------------------------------
    # 5. Combiner, Finalizer and Extractor
    # ------------------------------------------------------------------
    combined = alice_psbt.combine(bob_psbt)
    combined.finalize()
    tx = combined.extract_transaction()
    print(f"\nSigned transaction:\n{tx.serialize()}")

    # ------------------------------------------------------------------
    # 6. Older software may only know version 0
    # ------------------------------------------------------------------
    # The transaction is complete, so the PSBT can be converted. It is the same
    # transaction, so the signatures are still valid.
    psbt_v0 = combined.to_version(0)
    print(f"\nThe same PSBT in version 0:\n{psbt_v0.to_base64()}")
    assert psbt_v0.extract_transaction().serialize() == tx.serialize()


if __name__ == "__main__":
    main()
