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
Taproot PSBT (BIP-371) - Spend with the Key Path or with a Script
=================================================================

Alice has coins in a taproot address. She can spend them alone, with the key
path. If she loses her key, any two of Bob, Carol and Dave can spend them
together, with the script path:

    internal key:  Alice
    scripts:       a multisig, 2 of Bob, Carol and Dave

The same PSBT works for both. It is first signed by Alice and then, as if she had
lost her key, by Bob and Dave.

The example is offline. The UTXO is made up, so the final transactions are
correct but can't be broadcast.

Usage:
    python psbt_taproot_key_and_script_path.py
"""

from bitcoinutils.keys import PrivateKey
from bitcoinutils.psbt import PSBT
from bitcoinutils.script import Script
from bitcoinutils.setup import setup
from bitcoinutils.transactions import Transaction, TxInput, TxOutput


def main():
    # always remember to setup the network
    setup("testnet")

    alice_key = PrivateKey(secret_exponent=1)
    bob_key = PrivateKey(secret_exponent=2)
    carol_key = PrivateKey(secret_exponent=3)
    dave_key = PrivateKey(secret_exponent=4)
    alice_pub = alice_key.get_public_key()

    # ------------------------------------------------------------------
    # 1. The address, from the key of Alice and the script of the others
    # ------------------------------------------------------------------
    # Tapscript has no OP_CHECKMULTISIG. Each key is checked separately and
    # OP_CHECKSIGADD counts the valid signatures (BIP-342). Taproot scripts use
    # x-only public keys.
    multisig = Script(
        [
            bob_key.get_public_key().to_x_only_hex(),
            "OP_CHECKSIG",
            carol_key.get_public_key().to_x_only_hex(),
            "OP_CHECKSIGADD",
            dave_key.get_public_key().to_x_only_hex(),
            "OP_CHECKSIGADD",
            "OP_2",
            "OP_NUMEQUAL",
        ]
    )
    address = alice_pub.get_taproot_address([multisig])
    print(f"Taproot address: {address.to_string()}")

    # The coins to spend, 0.001 BTC
    txin = TxInput("aa" * 32, 0)
    utxo = TxOutput(100000, address.to_script_pub_key())

    # ------------------------------------------------------------------
    # 2. Creator: send half to somebody and the rest back to the address
    # ------------------------------------------------------------------
    to_address = PrivateKey(secret_exponent=5).get_public_key().get_segwit_address()
    tx = Transaction(
        [txin],
        [
            TxOutput(50000, to_address.to_script_pub_key()),
            TxOutput(49000, address.to_script_pub_key()),
        ],
    )
    psbt = PSBT(tx)

    # ------------------------------------------------------------------
    # 3. Updater: add what the output key doesn't show
    # ------------------------------------------------------------------
    # A taproot signature commits to the amounts and scripts of all the coins
    # that are spent, so every input needs its UTXO
    psbt.update_input(0, witness_utxo=utxo)

    # The internal key and the scripts. This also adds the merkle root, for the
    # key path, and the control block of each script, for the script path.
    psbt.update_taproot_input(0, alice_pub, [multisig])

    # The same for the change, so that a Signer can recognize it
    psbt.update_taproot_output(1, alice_pub, [multisig])

    psi = psbt.inputs[0]
    print(f"Internal key:    {psi.tap_internal_key.hex()}")
    print(f"Merkle root:     {psi.tap_merkle_root.hex()}")
    for control_block, (script, _) in psi.tap_leaf_scripts.items():
        print(f"Script:          {script.to_hex()}")
        print(f"Control block:   {control_block.hex()}")
    psbt_b64 = psbt.to_base64()
    print(f"\nThe PSBT to sign:\n{psbt_b64}")

    # ------------------------------------------------------------------
    # 4. Key path: Alice signs alone
    # ------------------------------------------------------------------
    # Her key is the internal key, so sign_input uses the key path. It tweaks
    # the private key with the merkle root to sign for the output key.
    alice_psbt = PSBT.from_base64(psbt_b64)
    alice_psbt.sign_input(0, alice_key)
    alice_psbt.finalize()
    key_path_tx = alice_psbt.extract_transaction()

    # Nobody can see from the witness that there was also a script
    print("\nKey path, the witness has only a signature:")
    print_witness(key_path_tx)

    # ------------------------------------------------------------------
    # 5. Script path: Bob and Dave sign the multisig
    # ------------------------------------------------------------------
    # Their keys are in a script, so sign_input uses the script path. Each one
    # has a copy, so they can sign at the same time.
    bob_psbt = PSBT.from_base64(psbt_b64)
    bob_psbt.sign_input(0, bob_key)
    dave_psbt = PSBT.from_base64(psbt_b64)
    dave_psbt.sign_input(0, dave_key)

    combined = bob_psbt.combine(dave_psbt)
    combined.finalize()
    script_path_tx = combined.extract_transaction()

    # The first key takes the last signature, since the witness is a stack. There
    # is an empty element for Carol, who didn't sign.
    print("\nScript path, the witness has the signatures, script and control block:")
    print_witness(script_path_tx)

    # Both spend the same coins in the same way, and the key path is cheaper
    print(f"\nKey path:    {key_path_tx.get_vsize()} vbytes")
    print(f"Script path: {script_path_tx.get_vsize()} vbytes")
    assert key_path_tx.get_txid() == script_path_tx.get_txid()


def print_witness(tx):
    """Print the witness of the only input of the transaction."""
    for item in tx.witnesses[0].stack:
        print(f"  {item or '(empty)'}")


if __name__ == "__main__":
    main()
