import json
import os
import unittest

from bitcoinutils.keys import PublicKey
from bitcoinutils.script import Script
from bitcoinutils.setup import setup
from bitcoinutils.utils import ControlBlock, tapleaf_tagged_hash

VECTORS_FILE = os.path.join(
    os.path.dirname(__file__), "bitcoin_core_bip341_wallet_vectors.json"
)


def to_tree(tree):
    """Converts a vector script tree, keeping leaf versions other than 0xc0."""
    if tree is None:
        return None
    if isinstance(tree, dict):
        script = Script.from_raw(tree["script"])
        if tree["leafVersion"] == 0xC0:
            return script
        return (script, tree["leafVersion"])
    return [to_tree(tree[0]), to_tree(tree[1])]


class TestTaprootLeafVersion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup("mainnet")
        with open(VECTORS_FILE) as f:
            cls.vectors = json.load(f)["scriptPubKey"]

    @classmethod
    def tearDownClass(cls):
        setup("testnet")

    def test_bip341_script_trees(self):
        for vector in self.vectors:
            given, expected = vector["given"], vector["expected"]
            scripts = to_tree(given["scriptTree"])
            if scripts is not None and not isinstance(scripts, list):
                scripts = [scripts]
            pubkey = PublicKey("02" + given["internalPubkey"])
            self.assertEqual(
                pubkey.get_taproot_address(scripts).to_string(),
                expected["bip350Address"],
            )
            for index, control_block in enumerate(
                expected.get("scriptPathControlBlocks", [])
            ):
                is_odd = int(control_block[:2], 16) & 1 == 1
                self.assertEqual(
                    ControlBlock(pubkey, scripts, index, is_odd=is_odd).to_hex(),
                    control_block,
                )

    def test_invalid_leaf_version(self):
        script = Script(["OP_TRUE"])
        for leaf_version in [0xC1, 0x100, -2]:
            with self.assertRaises(ValueError):
                tapleaf_tagged_hash((script, leaf_version))


if __name__ == "__main__":
    unittest.main()
