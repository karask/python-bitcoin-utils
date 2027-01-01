import os
import struct
import sys

# Dynamically add the root path to sys.path
root_path = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if root_path not in sys.path:
    sys.path.append(root_path)

from bitcoinutils.block import Block
from bitcoinutils.constants import BLOCK_MAGIC_NUMBER

def read_xor_key(filename):
    # Bitcoin Core 28.0 and later XOR the block files with the key that is
    # stored in xor.dat in the same directory
    xor_path = os.path.join(os.path.dirname(filename), 'xor.dat')
    if not os.path.exists(xor_path):
        return b''
    with open(xor_path, 'rb') as file:
        return file.read()

def remove_xor(data, key, offset):
    # offset is the position of data in the file
    if not any(key):
        return data
    start = offset % len(key)
    pad = (key * (len(data) // len(key) + 2))[start:start + len(data)]
    result = int.from_bytes(data, 'big') ^ int.from_bytes(pad, 'big')
    return result.to_bytes(len(data), 'big')

def main():
    if len(sys.argv) != 2:
        print("Usage: python script.py <path_to_blkNNNNN.dat>")
        return

    filename = sys.argv[1]

    try:
        xor_key = read_xor_key(filename)
        with open(filename, 'rb') as file:
            block_height = 0
            while True:
                # Read 8 bytes: 4 for magic number and 4 for block size
                offset = file.tell()
                preamble = file.read(8)
                # the space reserved for the next blocks is filled with zeros
                if len(preamble) < 8 or not any(preamble):
                    print("End of file reached.")
                    break
                preamble = remove_xor(preamble, xor_key, offset)

                magic, size = struct.unpack('<4sI', preamble)
                magic_hex = magic.hex()

                if magic_hex not in BLOCK_MAGIC_NUMBER:
                    raise ValueError(f"Unknown or unsupported network magic number: {magic_hex}")

                network = BLOCK_MAGIC_NUMBER[magic_hex]
                print(f"\n[{network}] Block #{block_height}")

                block_data = file.read(size)
                if len(block_data) < size:
                    print("Warning: Truncated block data.")
                    break
                block_data = remove_xor(block_data, xor_key, offset + 8)

                raw_block = preamble + block_data
                block = Block.from_raw(raw_block)

                # Output block info
                print("Block Hash:", block.get_block_header().get_block_hash())
                print("Transactions:", block.get_transactions_count())

                block_height += 1

    except FileNotFoundError:
        print(f"Error: File '{filename}' not found.")
    except Exception as e:
        print(f"An error occurred: {e}")

if __name__ == '__main__':
    main()
