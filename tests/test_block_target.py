import unittest

from bitcoinutils.block import BlockHeader


def target_hex(bits):
    return BlockHeader(target_bits=bits).get_target_hex()


class TestBlockTarget(unittest.TestCase):
    def test_compact_bits_match_bitcoin_core(self):
        # SetCompact cases from Bitcoin Core's arith_uint256_tests.cpp
        cases = {
            0x00000000: 0,
            0x00123456: 0,
            0x01003456: 0,
            0x02000056: 0,
            0x03000000: 0,
            0x04000000: 0,
            0x00923456: 0,
            0x01803456: 0,
            0x02800056: 0,
            0x03800000: 0,
            0x04800000: 0,
            0x01123456: 0x12,
            0x02123456: 0x1234,
            0x03123456: 0x123456,
            0x04123456: 0x12345600,
            0x05009234: 0x92340000,
            0x20123456: 0x123456 << (8 * 29),
        }
        for bits, target in cases.items():
            with self.subTest(bits=hex(bits)):
                self.assertEqual(target_hex(bits), f"{target:064x}")

    def test_negative_and_overflowing_bits_rejected(self):
        for bits in (0x01FEDCBA, 0x04923456, 0xFF123456):
            with self.subTest(bits=hex(bits)):
                with self.assertRaises(ValueError):
                    target_hex(bits)


if __name__ == "__main__":
    unittest.main()
