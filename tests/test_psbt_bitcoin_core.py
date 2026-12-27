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

"""The PSBT test vectors of Bitcoin Core.

bitcoin_core_rpc_psbt.json is an unmodified copy of the file that Bitcoin Core
32.1 tests its PSBT RPCs with (also under the MIT license):
https://github.com/bitcoin/bitcoin/blob/v32.1/test/functional/data/rpc_psbt.json

It has the vectors of the PSBT BIPs and more. The tests here do the same as
test/functional/rpc_psbt.py does with it.
"""

import base64
import json
import os
import unittest
from io import BytesIO

from bitcoinutils.keys import P2wpkhAddress, PrivateKey
from bitcoinutils.psbt import PSBT, _read_kv_pair
from bitcoinutils.setup import setup
from bitcoinutils.transactions import Transaction, TxInput, TxOutput
from bitcoinutils.utils import h_to_b, to_satoshis

VECTORS_FILE = os.path.join(os.path.dirname(__file__), "bitcoin_core_rpc_psbt.json")

# Vectors with invalid fields of BIP-371 (taproot), which are unknown fields for
# the library, so it keeps them as they are
TAPROOT_INVALID = {28, 29, 30, 31, 32, 33, 34, 35, 37, 38, 41}
TAPROOT_INVALID_WITH_MSG = {1}

# The same for the fields of BIP-373 (MuSig2)
MUSIG2_INVALID_WITH_MSG = set(range(2, 20))


def read_maps(psbt_b64):
    """Read the maps of a PSBT without interpreting them.

    The order of the fields in a map has no meaning, so two PSBTs are the same if
    their maps are.
    """
    data = base64.b64decode(psbt_b64)
    stream = BytesIO(data[5:])
    maps = [{}]
    while stream.tell() < len(data) - 5:
        kv = _read_kv_pair(stream)
        if kv is None:
            maps.append({})
        else:
            maps[-1][kv[0]] = kv[1]
    return maps


class TestBitcoinCorePSBTVectors(unittest.TestCase):

    maxDiff = None

    @classmethod
    def setUpClass(cls):
        setup("regtest")
        with open(VECTORS_FILE) as f:
            cls.vectors = json.load(f)

    def test_invalid(self):
        for i, psbt_b64 in enumerate(self.vectors["invalid"]):
            if i in TAPROOT_INVALID:
                continue
            with self.subTest(vector=i):
                with self.assertRaises(ValueError):
                    PSBT.from_base64(psbt_b64)

    def test_invalid_with_message(self):
        for i, (psbt_b64, message) in enumerate(self.vectors["invalid_with_msg"]):
            if i in TAPROOT_INVALID_WITH_MSG or i in MUSIG2_INVALID_WITH_MSG:
                continue
            with self.subTest(vector=i, message=message):
                with self.assertRaises(ValueError):
                    PSBT.from_base64(psbt_b64)

    def test_valid(self):
        for i, psbt_b64 in enumerate(self.vectors["valid"]):
            with self.subTest(vector=i):
                maps = read_maps(psbt_b64)
                # Version 0 is the default, so it isn't written
                if maps[0].get(b"\xfb") == b"\x00\x00\x00\x00":
                    del maps[0][b"\xfb"]
                psbt = PSBT.from_base64(psbt_b64)
                self.assertEqual(read_maps(psbt.to_base64()), maps)

    def test_creator(self):
        for i, vector in enumerate(self.vectors["creator"]):
            with self.subTest(vector=i):
                inputs = [
                    TxInput(txin["txid"], txin["vout"], sequence="ffffffff")
                    for txin in vector["inputs"]
                ]
                outputs = [
                    TxOutput(
                        to_satoshis(amount), P2wpkhAddress(address).to_script_pub_key()
                    )
                    for txout in vector["outputs"]
                    for address, amount in txout.items()
                ]
                psbt = PSBT(Transaction(inputs, outputs), vector["version"])
                self.assertEqual(psbt.to_base64(), vector["result"])

    def test_signer(self):
        for i, vector in enumerate(self.vectors["signer"]):
            with self.subTest(vector=i):
                psbt = PSBT.from_base64(vector["psbt"])
                for wif in vector["privkeys"]:
                    private_key = PrivateKey(wif)
                    pubkey = h_to_b(private_key.get_public_key().to_hex())
                    for input_index, psi in enumerate(psbt.inputs):
                        # Bitcoin Core doesn't replace existing signatures
                        if pubkey in psi.partial_sigs:
                            continue
                        # Some keys are for another input and some inputs must
                        # not be signed. The result shows if it was the right one.
                        try:
                            psbt.sign_input(input_index, private_key)
                        except ValueError:
                            pass
                self.assertEqual(
                    read_maps(psbt.to_base64()), read_maps(vector["result"])
                )

    def test_combiner(self):
        for i, vector in enumerate(self.vectors["combiner"]):
            with self.subTest(vector=i):
                first, *others = [PSBT.from_base64(p) for p in vector["combine"]]
                combined = first
                for other in others:
                    combined = combined.combine(other)
                self.assertEqual(
                    read_maps(combined.to_base64()), read_maps(vector["result"])
                )

    def test_finalizer(self):
        for i, vector in enumerate(self.vectors["finalizer"]):
            with self.subTest(vector=i):
                psbt = PSBT.from_base64(vector["finalize"])
                psbt.finalize()
                self.assertEqual(
                    read_maps(psbt.to_base64()), read_maps(vector["result"])
                )

    def test_extractor(self):
        for i, vector in enumerate(self.vectors["extractor"]):
            with self.subTest(vector=i):
                psbt = PSBT.from_base64(vector["extract"])
                self.assertEqual(
                    psbt.extract_transaction().serialize(), vector["result"]
                )


if __name__ == "__main__":
    unittest.main()
