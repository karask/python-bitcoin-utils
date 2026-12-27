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
from bitcoinutils.keys import PrivateKey, P2pkhAddress
from bitcoinutils.constants import TYPE_RELATIVE_TIMELOCK
from bitcoinutils.transactions import TxInput, TxOutput, Transaction, Sequence
from bitcoinutils.script import Script
from bitcoinutils.psbt import PSBT
from bitcoinutils.utils import to_satoshis


class TestCreateP2shTransaction(unittest.TestCase):
    def setUp(self):
        setup("testnet")
        self.txin = TxInput(
            "76464c2b9e2af4d63ef38a77964b3b77e629dddefc5cb9eb1a3645b1608b790f", 0, sequence=b"\xff\xff\xff\xff"
        )
        self.from_addr = P2pkhAddress("n4bkvTyU1dVdzsrhWBqBw8fEMbHjJvtmJR")
        self.sk = PrivateKey("cTALNpTpRbbxTCJ2A5Vq88UxT44w1PE2cYqiB3n4hRvzyCev1Wwo")
        self.p2pk_sk = PrivateKey(
            "cRvyLwCPLU88jsyj94L7iJjQX5C2f8koG4G2gevN4BeSGcEvfKe9"
        )
        self.p2pk_redeem_script = Script(
            [self.p2pk_sk.get_public_key().to_hex(), "OP_CHECKSIG"]
        )
        self.txout = TxOutput(
            to_satoshis(0.09), self.p2pk_redeem_script.to_p2sh_script_pub_key()
        )
        self.create_p2sh_and_send_result = (
            "02000000010f798b60b145361aebb95cfcdedd29e6773b4b96778af33ed6f42a9e2b4c4676"
            "000000006a4730440220441707c82b27b0b4585f294b83ef6aa84f5aa5be031aa2bf5c716d"
            "d81b1f2e37022001e26f1a6346862cfc55b7de5264142ad5c66a86e8d30031c2318803acd5"
            "0038012102d82c9860e36f15d7b72aa59e29347f951277c21cd4d34822acdeeadbcff8a546"
            "ffffffff01405489000000000017a9142910fc0b1b7ab6c9789c5a67c22c5bcde5b9039087"
            "00000000"
        )

        self.txin_spend = TxInput(
            "7db363d5a7fabb64ccce154e906588f1936f34481223ea8c1f2c935b0a0c945b", 0, sequence=b"\xff\xff\xff\xff"
        )
        # self.p2pk_sk , self.p2pk_redeem_script from above
        self.to_addr = self.from_addr
        self.txout2 = TxOutput(to_satoshis(0.08), self.to_addr.to_script_pub_key())
        self.spend_p2sh_result = (
            "02000000015b940c0a5b932c1f8cea231248346f93f18865904e15cecc64bbfaa7d563b37d"
            "000000006c47304402204984c2089bf55d5e24851520ea43c431b0d79f90d464359899f27f"
            "b40a11fbd302201cc2099bfdc18c3a412afb2ef1625abad8a2c6b6ae0bf35887b787269a6f"
            "2d4d01232103a2fef1829e0742b89c218c51898d9e7cb9d51201ba2bf9d9e9214ebb6af327"
            "08acffffffff0100127a00000000001976a914fd337ad3bf81e086d96a68e1f8d6a0a510f8"
            "c24a88ac00000000"
        )

        # P2SH(CSV+P2PKH)
        self.sk_csv_p2pkh = PrivateKey(
            "cRvyLwCPLU88jsyj94L7iJjQX5C2f8koG4G2gevN4BeSGcEvfKe9"
        )
        self.seq = Sequence(TYPE_RELATIVE_TIMELOCK, 200)
        self.seq_for_n_seq = self.seq.for_input_sequence()
        assert self.seq_for_n_seq is not None
        self.txin_seq = TxInput(
            "f557c623e55f0affc696b742630770df2342c4aac395e0ed470923247bc51b95",
            0,
            sequence=self.seq_for_n_seq,
        )
        self.another_addr = P2pkhAddress("n4bkvTyU1dVdzsrhWBqBw8fEMbHjJvtmJR")
        self.spend_p2sh_csv_p2pkh_result = (
            "0200000001951bc57b24230947ede095c3aac44223df70076342b796c6ff0a5fe523c657f5"
            "0000000089473044022036bce042957a51df6e11f5dc0256e06792eb0b73ab9b8aface3fc3"
            "055b1bb1c00220584afab6ce21039419103ee47987b8d0e97b260e6b0c32de54910265cd9a"
            "5bf0012103a2fef1829e0742b89c218c51898d9e7cb9d51201ba2bf9d9e9214ebb6af32708"
            "1e02c800b27576a914c3f8e5b0f8455a2b02c29c4488a550278209b66988acc80000000100"
            "ab9041000000001976a914fd337ad3bf81e086d96a68e1f8d6a0a510f8c24a88ac00000000"
        )

    def test_signed_send_to_p2sh(self):
        tx = Transaction([self.txin], [self.txout])
        sig = self.sk.sign_input(tx, 0, self.from_addr.to_script_pub_key())
        pk = self.sk.get_public_key().to_hex()
        self.txin.script_sig = Script([sig, pk])
        self.assertEqual(tx.serialize(), self.create_p2sh_and_send_result)

    def test_spend_p2sh(self):
        tx = Transaction([self.txin_spend], [self.txout2])
        sig = self.p2pk_sk.sign_input(tx, 0, self.p2pk_redeem_script)
        self.txin_spend.script_sig = Script([sig, self.p2pk_redeem_script.to_hex()])
        self.assertEqual(tx.serialize(), self.spend_p2sh_result)

    def test_spend_p2sh_with_psbt(self):
        prev_tx = Transaction([self.txin], [self.txout])
        txin = TxInput(prev_tx.get_txid(), 0)
        psbt = PSBT(Transaction([txin], [self.txout2]))
        psbt.update_input(
            0, non_witness_utxo=prev_tx, redeem_script=self.p2pk_redeem_script
        )
        psbt.sign_input(0, self.p2pk_sk)
        psbt.finalize()
        tx = psbt.extract_transaction()
        # the same as in test_spend_p2sh, where the transaction is signed directly
        sig = self.p2pk_sk.sign_input(psbt.tx, 0, self.p2pk_redeem_script)
        self.assertEqual(
            tx.inputs[0].script_sig.script, [sig, self.p2pk_redeem_script.to_hex()]
        )

    def test_spend_p2sh_uncompressed_with_psbt(self):
        pk = self.p2pk_sk.get_public_key().to_hex(compressed=False)
        redeem_script = Script([pk, "OP_CHECKSIG"])
        txout = TxOutput(to_satoshis(0.09), redeem_script.to_p2sh_script_pub_key())
        prev_tx = Transaction([self.txin], [txout])
        txin = TxInput(prev_tx.get_txid(), 0)
        psbt = PSBT(Transaction([txin], [self.txout2]))
        psbt.update_input(0, non_witness_utxo=prev_tx, redeem_script=redeem_script)
        psbt.sign_input(0, self.p2pk_sk)
        psbt.finalize()
        script_sig = psbt.extract_transaction().inputs[0].script_sig.script
        self.assertEqual(script_sig[1:], [redeem_script.to_hex()])

    def test_spend_p2sh_csv_p2pkh(self):
        redeem_script = Script(
            [
                self.seq.for_script(),
                "OP_CHECKSEQUENCEVERIFY",
                "OP_DROP",
                "OP_DUP",
                "OP_HASH160",
                self.sk_csv_p2pkh.get_public_key().to_hash160(),
                "OP_EQUALVERIFY",
                "OP_CHECKSIG",
            ]
        )
        txout = TxOutput(to_satoshis(11), self.another_addr.to_script_pub_key())
        tx = Transaction([self.txin_seq], [txout])
        sig = self.sk_csv_p2pkh.sign_input(tx, 0, redeem_script)
        self.txin_seq.script_sig = Script(
            [sig, self.sk_csv_p2pkh.get_public_key().to_hex(), redeem_script.to_hex()]
        )
        self.assertEqual(tx.serialize(), self.spend_p2sh_csv_p2pkh_result)


if __name__ == "__main__":
    unittest.main()
