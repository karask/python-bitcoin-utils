# Copyright (C) 2018-2025 The python-bitcoin-utils developers
#
# This file is part of python-bitcoin-utils
#
# It is subject to the license terms in the LICENSE file found in the top-level
# directory of this distribution.
#
# No part of python-bitcoin-utils, including this file, may be copied, modified,
# propagated, or distributed except according to the terms contained in the
# LICENSE file.

"""Partially Signed Bitcoin Transaction (PSBT) support.

Implements both versions of PSBT:

- version 0, https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki
- version 2, https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki

and the taproot fields, which both versions can have:

- https://github.com/bitcoin/bips/blob/master/bip-0371.mediawiki

A version 0 PSBT has the complete unsigned transaction in its global map, so
the inputs and outputs are fixed from the start. A version 2 PSBT has no
transaction; its parts are in the maps of the inputs and outputs that they
belong to, so that inputs and outputs can still be added. There is no version 1.
"""

import hashlib
import struct
from io import BytesIO
from typing import Optional, Union
import base64

from bitcoinutils.constants import (
    FINAL_TX_SEQUENCE,
    LEAF_VERSION_TAPSCRIPT,
    SIGHASH_ALL,
    SIGHASH_ANYONECANPAY,
    SIGHASH_NONE,
    SIGHASH_SINGLE,
    TAPROOT_SIGHASH_ALL,
)
from bitcoinutils.keys import PublicKey
from bitcoinutils.ripemd160 import ripemd160
from bitcoinutils.script import (
    Script,
    is_p2pkh as _is_p2pkh,
    is_p2sh as _is_p2sh,
    is_p2wpkh as _is_p2wpkh,
    is_p2wsh as _is_p2wsh,
    is_p2tr as _is_p2tr,
)
from bitcoinutils.transactions import (
    Transaction,
    TxInput,
    TxOutput,
    TxWitnessInput,
)
from bitcoinutils.utils import (
    ControlBlock,
    encode_varint,
    get_tag_hashed_merkle_root,
    tapbranch_tagged_hash,
    tapleaf_tagged_hash,
    h_to_b,
    b_to_h,
    _split_leaf,
)

# PSBT magic bytes
PSBT_MAGIC = b"psbt\xff"

# Global types
PSBT_GLOBAL_UNSIGNED_TX = 0x00
PSBT_GLOBAL_XPUB = 0x01
PSBT_GLOBAL_TX_VERSION = 0x02
PSBT_GLOBAL_FALLBACK_LOCKTIME = 0x03
PSBT_GLOBAL_INPUT_COUNT = 0x04
PSBT_GLOBAL_OUTPUT_COUNT = 0x05
PSBT_GLOBAL_TX_MODIFIABLE = 0x06
PSBT_GLOBAL_VERSION = 0xFB

# Per-input types
PSBT_IN_NON_WITNESS_UTXO = 0x00
PSBT_IN_WITNESS_UTXO = 0x01
PSBT_IN_PARTIAL_SIG = 0x02
PSBT_IN_SIGHASH_TYPE = 0x03
PSBT_IN_REDEEM_SCRIPT = 0x04
PSBT_IN_WITNESS_SCRIPT = 0x05
PSBT_IN_BIP32_DERIVATION = 0x06
PSBT_IN_FINAL_SCRIPTSIG = 0x07
PSBT_IN_FINAL_SCRIPTWITNESS = 0x08
PSBT_IN_PREVIOUS_TXID = 0x0E
PSBT_IN_OUTPUT_INDEX = 0x0F
PSBT_IN_SEQUENCE = 0x10
PSBT_IN_REQUIRED_TIME_LOCKTIME = 0x11
PSBT_IN_REQUIRED_HEIGHT_LOCKTIME = 0x12
PSBT_IN_TAP_KEY_SIG = 0x13
PSBT_IN_TAP_SCRIPT_SIG = 0x14
PSBT_IN_TAP_LEAF_SCRIPT = 0x15
PSBT_IN_TAP_BIP32_DERIVATION = 0x16
PSBT_IN_TAP_INTERNAL_KEY = 0x17
PSBT_IN_TAP_MERKLE_ROOT = 0x18
# BIP-373
PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS = 0x1A
PSBT_IN_MUSIG2_PUB_NONCE = 0x1B
PSBT_IN_MUSIG2_PARTIAL_SIG = 0x1C

# Per-output types
PSBT_OUT_REDEEM_SCRIPT = 0x00
PSBT_OUT_WITNESS_SCRIPT = 0x01
PSBT_OUT_BIP32_DERIVATION = 0x02
PSBT_OUT_AMOUNT = 0x03
PSBT_OUT_SCRIPT = 0x04
PSBT_OUT_TAP_INTERNAL_KEY = 0x05
PSBT_OUT_TAP_TREE = 0x06
PSBT_OUT_TAP_BIP32_DERIVATION = 0x07
# BIP-373
PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS = 0x08

# Flags of PSBT_GLOBAL_TX_MODIFIABLE
PSBT_INPUTS_MODIFIABLE = 0x01  # inputs can be added
PSBT_OUTPUTS_MODIFIABLE = 0x02  # outputs can be added
PSBT_HAS_SIGHASH_SINGLE = 0x04  # an input is signed with SIGHASH_SINGLE

# A transaction locktime below this is a block height, otherwise it is a time
LOCKTIME_THRESHOLD = 500_000_000

# BIP-341 allows up to 128 hashes in a merkle path, so no tapleaf is deeper
TAPROOT_MAX_DEPTH = 128

# Sets of known key types for validation
_KNOWN_GLOBAL_SINGLE_BYTE_KEYS = {
    PSBT_GLOBAL_UNSIGNED_TX,
    PSBT_GLOBAL_TX_VERSION,
    PSBT_GLOBAL_FALLBACK_LOCKTIME,
    PSBT_GLOBAL_INPUT_COUNT,
    PSBT_GLOBAL_OUTPUT_COUNT,
    PSBT_GLOBAL_TX_MODIFIABLE,
    PSBT_GLOBAL_VERSION,
}

_KNOWN_INPUT_SINGLE_BYTE_KEYS = {
    PSBT_IN_NON_WITNESS_UTXO,
    PSBT_IN_WITNESS_UTXO,
    PSBT_IN_SIGHASH_TYPE,
    PSBT_IN_REDEEM_SCRIPT,
    PSBT_IN_WITNESS_SCRIPT,
    PSBT_IN_FINAL_SCRIPTSIG,
    PSBT_IN_FINAL_SCRIPTWITNESS,
    PSBT_IN_PREVIOUS_TXID,
    PSBT_IN_OUTPUT_INDEX,
    PSBT_IN_SEQUENCE,
    PSBT_IN_REQUIRED_TIME_LOCKTIME,
    PSBT_IN_REQUIRED_HEIGHT_LOCKTIME,
    PSBT_IN_TAP_KEY_SIG,
    PSBT_IN_TAP_INTERNAL_KEY,
    PSBT_IN_TAP_MERKLE_ROOT,
}

_KNOWN_INPUT_PUBKEY_KEYS = {
    PSBT_IN_PARTIAL_SIG,
    PSBT_IN_BIP32_DERIVATION,
}

_KNOWN_OUTPUT_SINGLE_BYTE_KEYS = {
    PSBT_OUT_REDEEM_SCRIPT,
    PSBT_OUT_WITNESS_SCRIPT,
    PSBT_OUT_AMOUNT,
    PSBT_OUT_SCRIPT,
    PSBT_OUT_TAP_INTERNAL_KEY,
    PSBT_OUT_TAP_TREE,
}

_KNOWN_OUTPUT_PUBKEY_KEYS = {
    PSBT_OUT_BIP32_DERIVATION,
}

# Key types that BIP-370 added; they are not allowed in version 0
_V2_GLOBAL_KEYS = {
    PSBT_GLOBAL_TX_VERSION,
    PSBT_GLOBAL_FALLBACK_LOCKTIME,
    PSBT_GLOBAL_INPUT_COUNT,
    PSBT_GLOBAL_OUTPUT_COUNT,
    PSBT_GLOBAL_TX_MODIFIABLE,
}

_V2_INPUT_KEYS = {
    PSBT_IN_PREVIOUS_TXID,
    PSBT_IN_OUTPUT_INDEX,
    PSBT_IN_SEQUENCE,
    PSBT_IN_REQUIRED_TIME_LOCKTIME,
    PSBT_IN_REQUIRED_HEIGHT_LOCKTIME,
}

_V2_OUTPUT_KEYS = {
    PSBT_OUT_AMOUNT,
    PSBT_OUT_SCRIPT,
}


def _validate_pubkey_length(pubkey: bytes, context: str) -> None:
    """Validate that a pubkey is 33 (compressed) or 65 (uncompressed) bytes."""
    if len(pubkey) not in (33, 65):
        raise ValueError(
            f"Invalid public key length {len(pubkey)} in {context}: "
            "expected 33 (compressed) or 65 (uncompressed)"
        )


def _check_length(value: bytes, lengths: tuple[int, ...], context: str) -> None:
    """Validate that a value has one of the allowed lengths."""
    if len(value) not in lengths:
        expected = " or ".join(str(length) for length in lengths)
        raise ValueError(
            f"Invalid length {len(value)} of {context}: expected {expected}"
        )


def _check_musig2_pubkey(pubkey: bytes, context: str) -> None:
    """Validate a compressed public key of a BIP-373 MuSig2 field."""
    _check_length(pubkey, (33,), context)
    try:
        if pubkey[0] not in (2, 3):
            raise ValueError
        PublicKey(b_to_h(pubkey))
    except Exception:
        raise ValueError(f"Invalid {context}") from None


def _check_musig2_participants(key_data: bytes, value_data: bytes) -> None:
    """Validate a BIP-373 participant pubkeys field, the aggregate public key
    in the key and the public keys of the participants in the value."""
    _check_musig2_pubkey(key_data[1:], "MuSig2 aggregate public key")
    if len(value_data) == 0 or len(value_data) % 33 != 0:
        raise ValueError(
            f"Invalid length {len(value_data)} of MuSig2 participant public keys: "
            "expected a multiple of 33"
        )
    for i in range(0, len(value_data), 33):
        _check_musig2_pubkey(value_data[i : i + 33], "MuSig2 participant public key")


def _check_musig2_signer_key(key_data: bytes, context: str) -> None:
    """Validate the key of a BIP-373 pubnonce or partial signature field: the
    participant and aggregate public keys and an optional leaf hash."""
    _check_length(key_data[1:], (66, 98), f"the key of {context}")
    _check_musig2_pubkey(key_data[1:34], "MuSig2 participant public key")
    _check_musig2_pubkey(key_data[34:67], "MuSig2 aggregate public key")


def _has_pubkey(script: Script, pubkey: bytes) -> bool:
    """Check if the script contains the public key or its HASH160."""
    pubkey_hash = ripemd160(hashlib.sha256(pubkey).digest())
    script_bytes = script.to_bytes()
    return pubkey in script_bytes or pubkey_hash in script_bytes


# Map OP_n strings to integer n
_OP_N_MAP = {f"OP_{i}": i for i in range(1, 17)}


def _parse_multisig(script: Script):
    """Parse a bare multisig script.

    Returns (m, n, [pubkey_hex_strings]) or None if not multisig.
    """
    s = script.script
    if len(s) < 4:
        return None
    if s[-1] != "OP_CHECKMULTISIG":
        return None
    m_op = s[0]
    n_op = s[-2]
    m = _OP_N_MAP.get(m_op)
    n = _OP_N_MAP.get(n_op)
    if m is None or n is None:
        return None
    pubkeys = s[1:-2]
    if len(pubkeys) != n:
        return None
    return (m, n, pubkeys)


def _parse_tapscript_multisig(script: Script) -> Optional[tuple[int, list[str]]]:
    """Parse a tapscript that needs m signatures from n public keys.

    Tapscript doesn't have OP_CHECKMULTISIG. With OP_CHECKSIGADD, BIP-342 checks
    the signatures one by one and counts the valid ones:

        <key 1> OP_CHECKSIG <key 2> OP_CHECKSIGADD ... <key n> OP_CHECKSIGADD
        <m> OP_NUMEQUAL

    A script with a single key only has <key> OP_CHECKSIG.

    Returns (m, [x_only_pubkey_hex_strings]) or None if not such a script.
    """
    # Get the pushes as they are parsed, e.g. a 17 as "11"
    s = Script.from_raw(script.to_bytes()).script
    if len(s) == 2:
        m = 1
    elif len(s) >= 4 and len(s) % 2 == 0 and s[-1] == "OP_NUMEQUAL":
        m_op = s[-2]
        if m_op in _OP_N_MAP:
            m = _OP_N_MAP[m_op]
        elif m_op.startswith("OP_"):
            return None
        else:
            # Numbers above 16 are pushed as little-endian bytes
            m = int.from_bytes(h_to_b(m_op), "little")
        s = s[:-2]
    else:
        return None

    pubkeys = s[0::2]
    check_ops = s[1::2]
    if check_ops != ["OP_CHECKSIG"] + ["OP_CHECKSIGADD"] * (len(pubkeys) - 1):
        return None
    if any(pubkey.startswith("OP_") or len(pubkey) != 64 for pubkey in pubkeys):
        return None
    if not 1 <= m <= len(pubkeys):
        return None
    return m, pubkeys


def _get_taproot_sighash(sig: bytes) -> Optional[int]:
    """Get the sighash type of a taproot signature or None if it is not valid.

    BIP-341: the default type is left out, to save a byte. If there is a byte it
    can't be the default, otherwise anyone could change the size of the witness.
    """
    if len(sig) == 64:
        return TAPROOT_SIGHASH_ALL
    if len(sig) == 65 and sig[64] != TAPROOT_SIGHASH_ALL:
        return sig[64]
    return None


def _get_control_block_output(
    control_block: bytes, script: Script
) -> tuple[bytes, bool]:
    """Get the output key that a control block and its tapleaf script commit to.

    This is how BIP-341 checks a script path spend. A control block has:

    - 1 byte with the leaf version and the parity of the output key's y
    - 32 bytes with the internal key
    - 32 bytes for every hash of the merkle path, from the leaf to the root

    Returns the x-only output key and if its y is odd.
    """
    internal_key = control_block[1:33]
    merkle_path = control_block[33:]

    # Hash the leaf with its sibling, then the result with the sibling of that
    # and so on. The last one is the merkle root.
    node = tapleaf_tagged_hash(script)
    for i in range(0, len(merkle_path), 32):
        node = tapbranch_tagged_hash(node, merkle_path[i : i + 32])

    # The output key is the internal key tweaked with the merkle root
    output_key, is_odd = PublicKey.from_hex(b_to_h(internal_key)).to_taproot_hex(node)
    return h_to_b(output_key), is_odd


def _get_tap_tree(scripts, depth: int = 0) -> list[tuple[int, int, Script]]:
    """Get the leaves of a script tree as PSBT_OUT_TAP_TREE describes them.

    The scripts are a tree as in PublicKey.get_taproot_address, e.g. [[A, B], C]
    becomes A and B with depth 2, then C with depth 1.
    """
    if not isinstance(scripts, list):
        script, leaf_version = _split_leaf(scripts)
        return [(depth, leaf_version, script)]
    if len(scripts) == 1:
        # There is nothing to hash the script with, so it isn't a branch
        return _get_tap_tree(scripts[0], depth)
    left, right = scripts
    return _get_tap_tree(left, depth + 1) + _get_tap_tree(right, depth + 1)


def _check_tap_tree(tree: list[tuple[int, int, Script]]) -> None:
    """Check that the leaves of a PSBT_OUT_TAP_TREE make a complete tree.

    The leaves are in depth first order. So, two consecutive nodes with the same
    depth are the children of a node that is one level above, and going on like
    this only the root must be left, with depth 0.
    """
    depths: list[int] = []
    for depth, leaf_version, _ in tree:
        if depth > TAPROOT_MAX_DEPTH:
            raise ValueError(
                f"Depth {depth} in a taproot tree is above {TAPROOT_MAX_DEPTH}"
            )
        # The lowest bit is the one that a control block uses for the parity
        if leaf_version & 1:
            raise ValueError(
                f"Invalid leaf version {leaf_version:#x} in a taproot tree"
            )
        depths.append(depth)
        while len(depths) > 1 and depths[-1] == depths[-2]:
            depths.pop()
            depths[-1] -= 1
    if depths != [0]:
        raise ValueError("The leaves of a taproot tree do not make a complete tree")


def _check_taproot_output(
    script_pubkey: Script, output_key: bytes, context: str
) -> None:
    """Check that a scriptPubKey is the taproot output with the given key."""
    if not _is_p2tr(script_pubkey):
        raise ValueError(f"The scriptPubKey of {context} is not taproot")
    if h_to_b(script_pubkey.script[1]) != output_key:
        raise ValueError(
            f"The taproot keys and scripts of {context} do not match its scriptPubKey"
        )


def _check_non_witness_utxo(
    prev_tx: Transaction,
    witness_utxo: Optional[TxOutput],
    txin: TxInput,
    input_index: int,
) -> None:
    """Check that a non-witness UTXO is the transaction the input spends.

    If the input also has a witness UTXO, it must be the output it spends.
    """
    if h_to_b(prev_tx.get_txid()) != h_to_b(txin.txid):
        raise ValueError(
            f"Non-witness UTXO of input {input_index} does not match the "
            "input's outpoint hash"
        )
    if txin.txout_index >= len(prev_tx.outputs):
        raise ValueError(
            f"Input {input_index} spends output {txin.txout_index}, which does "
            "not exist in its non-witness UTXO"
        )
    spent_output = prev_tx.outputs[txin.txout_index]
    if witness_utxo is not None and witness_utxo.to_bytes() != spent_output.to_bytes():
        raise ValueError(
            f"Witness UTXO of input {input_index} does not match its non-witness UTXO"
        )


def _check_required_locktimes(
    time_locktime: Optional[int], height_locktime: Optional[int]
) -> None:
    """Check that the required locktimes of an input are of the right type.

    A locktime is a time if it is at least LOCKTIME_THRESHOLD, otherwise it is a
    block height.
    """
    if time_locktime is not None:
        if not LOCKTIME_THRESHOLD <= time_locktime <= 0xFFFFFFFF:
            raise ValueError(
                f"Required time locktime {time_locktime} is not a time: it must "
                f"be from {LOCKTIME_THRESHOLD} to {0xFFFFFFFF}"
            )
    if height_locktime is not None:
        if not 0 < height_locktime < LOCKTIME_THRESHOLD:
            raise ValueError(
                f"Required height locktime {height_locktime} is not a block "
                f"height: it must be above 0 and below {LOCKTIME_THRESHOLD}"
            )


def _unpack(value_format: str, value: bytes, context: str) -> int:
    """Unpack an integer that must take up the whole value."""
    if len(value) != struct.calcsize(value_format):
        raise ValueError(
            f"Invalid length {len(value)} of {context}: "
            f"expected {struct.calcsize(value_format)}"
        )
    return struct.unpack(value_format, value)[0]


def _unpack_compact_size(value: bytes, context: str) -> int:
    """Unpack a compact size integer that must take up the whole value."""
    stream = BytesIO(value)
    number = _read_compact_size_from_stream(stream)
    if stream.read(1):
        raise ValueError(f"Extra data after the compact size integer of {context}")
    return number


def _read_compact_size_from_stream(stream: BytesIO) -> int:
    """Read a compact size integer from a BytesIO stream."""
    first = stream.read(1)
    if len(first) == 0:
        raise ValueError("Unexpected end of stream reading compact size")
    fb = first[0]
    if fb < 0xFD:
        return fb
    elif fb == 0xFD:
        return _unpack("<H", stream.read(2), "a compact size")
    elif fb == 0xFE:
        return _unpack("<I", stream.read(4), "a compact size")
    else:
        return _unpack("<Q", stream.read(8), "a compact size")


def _read_kv_pair(stream: BytesIO):
    """Read a key-value pair from PSBT stream.

    Returns (key_bytes, value_bytes) or None if separator (0x00) encountered.
    """
    key_len = _read_compact_size_from_stream(stream)
    if key_len == 0:
        return None
    key_data = stream.read(key_len)
    if len(key_data) != key_len:
        raise ValueError("Truncated PSBT key data")
    value_len = _read_compact_size_from_stream(stream)
    value_data = stream.read(value_len)
    if len(value_data) != value_len:
        raise ValueError("Truncated PSBT value data")
    return (key_data, value_data)


def _parse_key_origin(value: bytes, context: str) -> tuple[bytes, list[int]]:
    """Parse the fingerprint of a master key and a derivation path from it."""
    # 4 bytes for the fingerprint and 4 for each step of the path
    if len(value) == 0 or len(value) % 4 != 0:
        raise ValueError(
            f"Invalid length {len(value)} of the key origin in {context}: "
            "expected a multiple of 4"
        )
    path = [index for (index,) in struct.iter_unpack("<I", value[4:])]
    return value[:4], path


def _serialize_key_origin(fingerprint: bytes, path: list[int]) -> bytes:
    """Serialize the fingerprint of a master key and a derivation path from it."""
    value = fingerprint
    for index in path:
        value += struct.pack("<I", index)
    return value


def _parse_tap_key_origin(
    value: bytes, context: str
) -> tuple[list[bytes], bytes, list[int]]:
    """Parse a taproot derivation: the hashes of the leaves and the key origin."""
    stream = BytesIO(value)
    num_hashes = _read_compact_size_from_stream(stream)
    if num_hashes * 32 > len(value):
        raise ValueError(f"The {num_hashes} leaf hashes in {context} are truncated")
    leaf_hashes = [stream.read(32) for _ in range(num_hashes)]
    fingerprint, path = _parse_key_origin(stream.read(), context)
    return leaf_hashes, fingerprint, path


def _serialize_tap_key_origin(
    leaf_hashes: list[bytes], fingerprint: bytes, path: list[int]
) -> bytes:
    """Serialize a taproot derivation: the hashes of the leaves and the key origin."""
    value = encode_varint(len(leaf_hashes)) + b"".join(leaf_hashes)
    return value + _serialize_key_origin(fingerprint, path)


def _parse_tap_tree(value: bytes) -> list[tuple[int, int, Script]]:
    """Parse the leaves of a taproot tree: depth, leaf version and script."""
    stream = BytesIO(value)
    tree = []
    while stream.tell() < len(value):
        depth = _unpack("<B", stream.read(1), "a depth in a taproot tree")
        leaf_version = _unpack("<B", stream.read(1), "a leaf version in a taproot tree")
        script_len = _read_compact_size_from_stream(stream)
        script_data = stream.read(script_len)
        if len(script_data) != script_len:
            raise ValueError("Truncated script in a taproot tree")
        tree.append((depth, leaf_version, Script.from_raw(script_data)))
    _check_tap_tree(tree)
    return tree


def _serialize_tap_tree(tree: list[tuple[int, int, Script]]) -> bytes:
    """Serialize the leaves of a taproot tree: depth, leaf version and script."""
    value = b""
    for depth, leaf_version, script in tree:
        script_data = script.to_bytes()
        value += bytes([depth, leaf_version])
        value += encode_varint(len(script_data)) + script_data
    return value


def _write_kv(key_type: int, key_data: bytes, value: bytes) -> bytes:
    """Serialize a single PSBT key-value pair."""
    key = bytes([key_type]) + key_data
    return encode_varint(len(key)) + key + encode_varint(len(value)) + value


def _write_kv_simple(key_type: int, value: bytes) -> bytes:
    """Serialize a key-value pair where the key is just the type byte."""
    key = bytes([key_type])
    return encode_varint(len(key)) + key + encode_varint(len(value)) + value


# ---------------------------------------------------------------------------
# PSBTInput / PSBTOutput data containers
# ---------------------------------------------------------------------------

class PSBTInput:
    """Data associated with a single PSBT input.

    The fields from previous_txid to required_height_locktime are only for
    version 2, where they describe the input itself. They stay None in version
    0, which has the input in its unsigned transaction.

    The fields that start with tap are for taproot inputs. All their public keys
    are x-only, i.e. 32 bytes.
    """

    def __init__(self):
        self.non_witness_utxo: Optional[Transaction] = None
        self.witness_utxo: Optional[TxOutput] = None
        self.partial_sigs: dict[bytes, bytes] = {}  # pubkey -> sig
        self.sighash_type: Optional[int] = None
        self.redeem_script: Optional[Script] = None
        self.witness_script: Optional[Script] = None
        self.bip32_derivs: dict[bytes, tuple[bytes, list[int]]] = {}
        self.final_scriptsig: Optional[Script] = None
        self.final_scriptwitness: Optional[list[bytes]] = None
        self.previous_txid: Optional[str] = None  # as displayed, like TxInput
        self.output_index: Optional[int] = None
        self.sequence: Optional[int] = None  # None means final (0xffffffff)
        self.required_time_locktime: Optional[int] = None
        self.required_height_locktime: Optional[int] = None
        self.tap_key_sig: Optional[bytes] = None  # for the key path
        # (pubkey, leaf hash) -> sig, for the script path
        self.tap_script_sigs: dict[tuple[bytes, bytes], bytes] = {}
        # control block -> (script, leaf version)
        self.tap_leaf_scripts: dict[bytes, tuple[Script, int]] = {}
        # pubkey -> (hashes of the leaves that have it, fingerprint, path)
        self.tap_bip32_derivs: dict[bytes, tuple[list[bytes], bytes, list[int]]] = {}
        self.tap_internal_key: Optional[bytes] = None
        self.tap_merkle_root: Optional[bytes] = None  # None if there are no scripts
        self.unknown: dict[bytes, bytes] = {}


class PSBTOutput:
    """Data associated with a single PSBT output.

    The amount and the script (the scriptPubKey) are only for version 2. They
    stay None in version 0, which has the output in its unsigned transaction.

    The fields that start with tap are for taproot outputs.
    """

    def __init__(self):
        self.redeem_script: Optional[Script] = None
        self.witness_script: Optional[Script] = None
        self.bip32_derivs: dict[bytes, tuple[bytes, list[int]]] = {}
        self.amount: Optional[int] = None
        self.script: Optional[Script] = None
        self.tap_internal_key: Optional[bytes] = None
        # (depth, leaf version, script) of all leaves in depth first order
        self.tap_tree: Optional[list[tuple[int, int, Script]]] = None
        # pubkey -> (hashes of the leaves that have it, fingerprint, path)
        self.tap_bip32_derivs: dict[bytes, tuple[list[bytes], bytes, list[int]]] = {}
        self.unknown: dict[bytes, bytes] = {}


# ---------------------------------------------------------------------------
# Main PSBT class
# ---------------------------------------------------------------------------

class PSBT:
    """Partially Signed Bitcoin Transaction (BIP-174, BIP-370 and BIP-371).

    Attributes
    ----------
    version : int
        The version of the PSBT, 0 (BIP-174) or 2 (BIP-370).
    tx : Transaction
        The unsigned transaction (no scriptSigs, no segwit flag). A version 0
        PSBT contains it. In version 2 it is built from the fields of the PSBT
        every time, so change those fields and not the transaction.
    inputs : list[PSBTInput]
        Per-input metadata, partial signatures, etc.
    outputs : list[PSBTOutput]
        Per-output metadata.
    unknown_global : dict[bytes, bytes]
        Unknown global key-value pairs.
    tx_version : int
        The version of the transaction (only in version 2).
    fallback_locktime : int
        The locktime to use if no input requires one (only in version 2). None
        means 0.
    tx_modifiable : int
        Flags for what can still change in the transaction (only in version 2):
        PSBT_INPUTS_MODIFIABLE, PSBT_OUTPUTS_MODIFIABLE and
        PSBT_HAS_SIGHASH_SINGLE. None means that nothing can be added.
    """

    def __init__(self, tx: Transaction, version: int = 0):
        """Create a PSBT for a transaction, with all its inputs and outputs.

        Use create_v2 to start without them.

        Parameters
        ----------
        tx : Transaction
            The transaction to sign.
        version : int
            The version of the PSBT, 0 (default) or 2.
        """
        if version not in (0, 2):
            raise ValueError(f"Unsupported PSBT version {version}: it must be 0 or 2")
        self.version = version

        # Deep copy and strip scriptSigs / segwit data
        unsigned_tx = Transaction.copy(tx)
        for inp in unsigned_tx.inputs:
            inp.script_sig = Script([])
        unsigned_tx.has_segwit = False
        unsigned_tx.witnesses = []

        self.inputs: list[PSBTInput] = [PSBTInput() for _ in unsigned_tx.inputs]
        self.outputs: list[PSBTOutput] = [PSBTOutput() for _ in unsigned_tx.outputs]
        self.unknown_global: dict[bytes, bytes] = {}

        self._tx: Optional[Transaction] = None
        self.tx_version: Optional[int] = None
        self.fallback_locktime: Optional[int] = None
        self.tx_modifiable: Optional[int] = None

        if version == 0:
            self._tx = unsigned_tx
            return

        # Version 2 doesn't keep the transaction, so split it to its parts
        self.tx_version = struct.unpack("<i", unsigned_tx.version)[0]
        self.fallback_locktime = struct.unpack("<I", unsigned_tx.locktime)[0]
        for psi, txin in zip(self.inputs, unsigned_tx.inputs):
            psi.previous_txid = txin.txid
            psi.output_index = txin.txout_index
            psi.sequence = struct.unpack("<I", txin.sequence)[0]
        for pso, txout in zip(self.outputs, unsigned_tx.outputs):
            pso.amount = txout.amount
            pso.script = txout.script_pubkey

    # ------------------------------------------------------------------
    # Unsigned transaction
    # ------------------------------------------------------------------

    @property
    def tx(self) -> Transaction:
        """The unsigned transaction.

        Raises
        ------
        ValueError
            If the inputs of a version 2 PSBT require locktimes that no single
            transaction can have.
        """
        if self._tx is not None:
            return self._tx
        return Transaction(
            inputs=[self._get_tx_input(i) for i in range(len(self.inputs))],
            outputs=[TxOutput(pso.amount, pso.script) for pso in self.outputs],
            locktime=struct.pack("<I", self.get_locktime()),
            version=struct.pack("<i", self.tx_version),
        )

    def _get_tx_input(self, input_index: int) -> TxInput:
        """Get the given input of the unsigned transaction."""
        if self._tx is not None:
            return self._tx.inputs[input_index]
        psi = self.inputs[input_index]
        sequence = FINAL_TX_SEQUENCE
        if psi.sequence is not None:
            sequence = struct.pack("<I", psi.sequence)
        return TxInput(psi.previous_txid, psi.output_index, sequence=sequence)

    def get_locktime(self) -> int:
        """Get the locktime of the transaction.

        A transaction has a single locktime, but in version 2 each input can
        require its own, e.g. because its script has OP_CHECKLOCKTIMEVERIFY. A
        locktime is either a block height or a time and an input can accept one
        type or both. BIP-370 selects the locktime as follows:

        - if no input requires one, it is the fallback locktime
        - otherwise it has a type that all the inputs that require one accept,
          and it is the maximum of their values, so that it is enough for all
        - if both types are possible, it is a block height

        Raises
        ------
        ValueError
            If some inputs only accept a block height and others only a time.
        """
        if self._tx is not None:
            return struct.unpack("<I", self._tx.locktime)[0]

        heights = []
        times = []
        for psi in self.inputs:
            height = psi.required_height_locktime
            time = psi.required_time_locktime
            # Inputs that don't require a locktime accept any
            if height is not None or time is not None:
                heights.append(height)
                times.append(time)

        if not heights:
            return self.fallback_locktime or 0
        # A None is an input that doesn't accept the type
        if None not in heights:
            return max(heights)
        if None not in times:
            return max(times)
        raise ValueError(
            "Cannot determine the locktime: some inputs require a block height "
            "and others a time"
        )

    def get_unique_id(self) -> str:
        """Get the id that all PSBTs for the same transaction share.

        It is the txid of the unsigned transaction. The sequence numbers of a
        version 2 PSBT can still change, so its id is with all of them set to 0.
        """
        tx = self.tx
        if self.version == 2:
            for txin in tx.inputs:
                txin.sequence = struct.pack("<I", 0)
        return tx.get_txid()

    # ------------------------------------------------------------------
    # Creator
    # ------------------------------------------------------------------

    @classmethod
    def create_v2(
        cls,
        tx_version: int = 2,
        fallback_locktime: int = 0,
        tx_modifiable: int = PSBT_INPUTS_MODIFIABLE | PSBT_OUTPUTS_MODIFIABLE,
    ) -> "PSBT":
        """Create a version 2 PSBT without inputs and outputs.

        Add them with add_input and add_output.

        Parameters
        ----------
        tx_version : int
            The version of the transaction (default 2).
        fallback_locktime : int
            The locktime to use if no input requires one (default 0).
        tx_modifiable : int
            What can be added to the PSBT, PSBT_INPUTS_MODIFIABLE and/or
            PSBT_OUTPUTS_MODIFIABLE (default both).
        """
        # BIP-370: others can add inputs that need version 2 (relative
        # timelocks do), so don't start with less
        if tx_version < 2:
            raise ValueError(
                f"Transaction version {tx_version} is not allowed: it must be at "
                "least 2 for inputs and outputs to be added"
            )
        psbt = cls(Transaction(), version=2)
        psbt.tx_version = tx_version
        psbt.fallback_locktime = fallback_locktime
        psbt.tx_modifiable = tx_modifiable
        return psbt

    # ------------------------------------------------------------------
    # Constructor
    # ------------------------------------------------------------------

    def add_input(
        self,
        txin: TxInput,
        required_time_locktime: Optional[int] = None,
        required_height_locktime: Optional[int] = None,
    ) -> int:
        """Add an input to a version 2 PSBT.

        Parameters
        ----------
        txin : TxInput
            The input to add. Its scriptSig is ignored.
        required_time_locktime : int
            The time (Unix timestamp) that the transaction's locktime must have
            reached for this input to be valid.
        required_height_locktime : int
            The block height that the transaction's locktime must have reached
            for this input to be valid. Give both if the input accepts either.

        Returns
        -------
        int
            The index of the input, e.g. for update_input.

        Raises
        ------
        ValueError
            If inputs can't be added to this PSBT, or if this one can't be with
            the existing ones.
        """
        self._check_modifiable(PSBT_INPUTS_MODIFIABLE, "inputs")
        _check_required_locktimes(required_time_locktime, required_height_locktime)
        for i, psi in enumerate(self.inputs):
            if (h_to_b(psi.previous_txid), psi.output_index) == (
                h_to_b(txin.txid),
                txin.txout_index,
            ):
                raise ValueError(f"Input {i} already spends the same output")

        new_psi = PSBTInput()
        new_psi.previous_txid = txin.txid
        new_psi.output_index = txin.txout_index
        new_psi.sequence = struct.unpack("<I", txin.sequence)[0]
        new_psi.required_time_locktime = required_time_locktime
        new_psi.required_height_locktime = required_height_locktime

        # The new input can require a locktime that the others don't accept. It
        # can also change the locktime, and all signatures commit to that one.
        old_locktime = self.get_locktime()
        self.inputs.append(new_psi)
        try:
            new_locktime = self.get_locktime()
            if new_locktime != old_locktime and self._has_signatures():
                raise ValueError(
                    f"The input changes the locktime from {old_locktime} to "
                    f"{new_locktime}, but the PSBT already has signatures"
                )
        except ValueError:
            self.inputs.pop()
            raise

        # An input signed with SIGHASH_SINGLE must keep the same index as its
        # output. New inputs and outputs go to the end, so none of them moves.
        return len(self.inputs) - 1

    def add_output(self, txout: TxOutput) -> int:
        """Add an output to a version 2 PSBT.

        Parameters
        ----------
        txout : TxOutput
            The output to add.

        Returns
        -------
        int
            The index of the output, e.g. for update_output.

        Raises
        ------
        ValueError
            If outputs can't be added to this PSBT.
        """
        self._check_modifiable(PSBT_OUTPUTS_MODIFIABLE, "outputs")
        new_pso = PSBTOutput()
        new_pso.amount = txout.amount
        new_pso.script = Script.copy(txout.script_pubkey)
        self.outputs.append(new_pso)
        return len(self.outputs) - 1

    def _check_modifiable(self, flag: int, what: str) -> None:
        """Check that a flag of PSBT_GLOBAL_TX_MODIFIABLE allows an addition."""
        if self.version == 0:
            raise ValueError(
                f"Cannot add {what} to a version 0 PSBT: its transaction is fixed"
            )
        if not (self.tx_modifiable or 0) & flag:
            raise ValueError(f"The {what} of this PSBT are not modifiable")

    def _has_signatures(self) -> bool:
        """Check if any input has a signature, partial or final."""
        return any(
            psi.partial_sigs
            or psi.tap_key_sig is not None
            or psi.tap_script_sigs
            or psi.final_scriptsig is not None
            or psi.final_scriptwitness is not None
            for psi in self.inputs
        )

    # ------------------------------------------------------------------
    # Serialization
    # ------------------------------------------------------------------

    def to_bytes(self) -> bytes:
        """Serialize this PSBT to binary format."""
        result = PSBT_MAGIC

        # --- Global map ---
        if self.version == 0:
            # Unsigned transaction (non-segwit serialization)
            tx_bytes = self.tx.to_bytes(False)
            result += _write_kv_simple(PSBT_GLOBAL_UNSIGNED_TX, tx_bytes)
        else:
            result += self._serialize_global_v2()
        for k, v in self.unknown_global.items():
            result += encode_varint(len(k)) + k + encode_varint(len(v)) + v
        result += b"\x00"  # separator

        # --- Input maps ---
        for psi in self.inputs:
            result += self._serialize_input(psi, self.version)
            result += b"\x00"  # separator

        # --- Output maps ---
        for pso in self.outputs:
            result += self._serialize_output(pso, self.version)
            result += b"\x00"  # separator

        return result

    def _serialize_global_v2(self) -> bytes:
        data = _write_kv_simple(
            PSBT_GLOBAL_TX_VERSION, struct.pack("<i", self.tx_version)
        )
        if self.fallback_locktime is not None:
            data += _write_kv_simple(
                PSBT_GLOBAL_FALLBACK_LOCKTIME, struct.pack("<I", self.fallback_locktime)
            )
        # There is no transaction to count the inputs and outputs from, so a
        # parser needs these to know how many maps follow
        data += _write_kv_simple(
            PSBT_GLOBAL_INPUT_COUNT, encode_varint(len(self.inputs))
        )
        data += _write_kv_simple(
            PSBT_GLOBAL_OUTPUT_COUNT, encode_varint(len(self.outputs))
        )
        if self.tx_modifiable is not None:
            data += _write_kv_simple(
                PSBT_GLOBAL_TX_MODIFIABLE, struct.pack("<B", self.tx_modifiable)
            )
        data += _write_kv_simple(PSBT_GLOBAL_VERSION, struct.pack("<I", self.version))
        return data

    @staticmethod
    def _serialize_input(psi: PSBTInput, version: int) -> bytes:
        data = b""
        if psi.non_witness_utxo is not None:
            tx_bytes = psi.non_witness_utxo.to_bytes(psi.non_witness_utxo.has_segwit)
            data += _write_kv_simple(PSBT_IN_NON_WITNESS_UTXO, tx_bytes)
        if psi.witness_utxo is not None:
            data += _write_kv_simple(PSBT_IN_WITNESS_UTXO, psi.witness_utxo.to_bytes())
        for pubkey, sig in psi.partial_sigs.items():
            data += _write_kv(PSBT_IN_PARTIAL_SIG, pubkey, sig)
        if psi.sighash_type is not None:
            data += _write_kv_simple(
                PSBT_IN_SIGHASH_TYPE, struct.pack("<I", psi.sighash_type)
            )
        if psi.redeem_script is not None:
            data += _write_kv_simple(PSBT_IN_REDEEM_SCRIPT, psi.redeem_script.to_bytes())
        if psi.witness_script is not None:
            data += _write_kv_simple(
                PSBT_IN_WITNESS_SCRIPT, psi.witness_script.to_bytes()
            )
        for pubkey, (fp, path) in psi.bip32_derivs.items():
            data += _write_kv(
                PSBT_IN_BIP32_DERIVATION, pubkey, _serialize_key_origin(fp, path)
            )
        if psi.tap_key_sig is not None:
            data += _write_kv_simple(PSBT_IN_TAP_KEY_SIG, psi.tap_key_sig)
        for (pubkey, leaf_hash), sig in psi.tap_script_sigs.items():
            data += _write_kv(PSBT_IN_TAP_SCRIPT_SIG, pubkey + leaf_hash, sig)
        for control_block, (script, leaf_version) in psi.tap_leaf_scripts.items():
            data += _write_kv(
                PSBT_IN_TAP_LEAF_SCRIPT,
                control_block,
                script.to_bytes() + bytes([leaf_version]),
            )
        for pubkey, (leaf_hashes, fp, path) in psi.tap_bip32_derivs.items():
            data += _write_kv(
                PSBT_IN_TAP_BIP32_DERIVATION,
                pubkey,
                _serialize_tap_key_origin(leaf_hashes, fp, path),
            )
        if psi.tap_internal_key is not None:
            data += _write_kv_simple(PSBT_IN_TAP_INTERNAL_KEY, psi.tap_internal_key)
        if psi.tap_merkle_root is not None:
            data += _write_kv_simple(PSBT_IN_TAP_MERKLE_ROOT, psi.tap_merkle_root)
        if psi.final_scriptsig is not None:
            data += _write_kv_simple(
                PSBT_IN_FINAL_SCRIPTSIG, psi.final_scriptsig.to_bytes()
            )
        if psi.final_scriptwitness is not None:
            wit_data = encode_varint(len(psi.final_scriptwitness))
            for item in psi.final_scriptwitness:
                wit_data += encode_varint(len(item)) + item
            data += _write_kv_simple(PSBT_IN_FINAL_SCRIPTWITNESS, wit_data)
        if version == 2:
            # The txid is in the byte order of a serialized transaction, which is
            # the reverse of how it is displayed
            data += _write_kv_simple(
                PSBT_IN_PREVIOUS_TXID, h_to_b(psi.previous_txid)[::-1]
            )
            data += _write_kv_simple(
                PSBT_IN_OUTPUT_INDEX, struct.pack("<I", psi.output_index)
            )
            if psi.sequence is not None:
                data += _write_kv_simple(
                    PSBT_IN_SEQUENCE, struct.pack("<I", psi.sequence)
                )
            if psi.required_time_locktime is not None:
                data += _write_kv_simple(
                    PSBT_IN_REQUIRED_TIME_LOCKTIME,
                    struct.pack("<I", psi.required_time_locktime),
                )
            if psi.required_height_locktime is not None:
                data += _write_kv_simple(
                    PSBT_IN_REQUIRED_HEIGHT_LOCKTIME,
                    struct.pack("<I", psi.required_height_locktime),
                )
        for k, v in psi.unknown.items():
            data += encode_varint(len(k)) + k + encode_varint(len(v)) + v
        return data

    @staticmethod
    def _serialize_output(pso: PSBTOutput, version: int) -> bytes:
        data = b""
        if pso.redeem_script is not None:
            data += _write_kv_simple(PSBT_OUT_REDEEM_SCRIPT, pso.redeem_script.to_bytes())
        if pso.witness_script is not None:
            data += _write_kv_simple(
                PSBT_OUT_WITNESS_SCRIPT, pso.witness_script.to_bytes()
            )
        for pubkey, (fp, path) in pso.bip32_derivs.items():
            data += _write_kv(
                PSBT_OUT_BIP32_DERIVATION, pubkey, _serialize_key_origin(fp, path)
            )
        if version == 2:
            data += _write_kv_simple(PSBT_OUT_AMOUNT, struct.pack("<q", pso.amount))
            data += _write_kv_simple(PSBT_OUT_SCRIPT, pso.script.to_bytes())
        if pso.tap_internal_key is not None:
            data += _write_kv_simple(PSBT_OUT_TAP_INTERNAL_KEY, pso.tap_internal_key)
        if pso.tap_tree is not None:
            data += _write_kv_simple(
                PSBT_OUT_TAP_TREE, _serialize_tap_tree(pso.tap_tree)
            )
        for pubkey, (leaf_hashes, fp, path) in pso.tap_bip32_derivs.items():
            data += _write_kv(
                PSBT_OUT_TAP_BIP32_DERIVATION,
                pubkey,
                _serialize_tap_key_origin(leaf_hashes, fp, path),
            )
        for k, v in pso.unknown.items():
            data += encode_varint(len(k)) + k + encode_varint(len(v)) + v
        return data

    def to_base64(self) -> str:
        """Serialize to base64 string."""
        return base64.b64encode(self.to_bytes()).decode("ascii")

    def to_hex(self) -> str:
        """Serialize to hex string."""
        return b_to_h(self.to_bytes())

    # ------------------------------------------------------------------
    # Deserialization
    # ------------------------------------------------------------------

    @classmethod
    def from_bytes(cls, data: bytes) -> "PSBT":
        """Deserialize a PSBT from raw bytes."""
        if data[:5] != PSBT_MAGIC:
            raise ValueError("Invalid PSBT magic bytes")
        stream = BytesIO(data[5:])

        # --- Global map ---
        # The version can be anywhere in the map and the rest depends on it, so
        # read the whole map first
        global_map: dict[bytes, bytes] = {}

        while True:
            kv = _read_kv_pair(stream)
            if kv is None:
                break
            key_data, value_data = kv
            if key_data in global_map:
                raise ValueError("Duplicate key in global map")
            key_type = key_data[0]
            if key_type in _KNOWN_GLOBAL_SINGLE_BYTE_KEYS and len(key_data) != 1:
                raise ValueError(
                    f"Global key type 0x{key_type:02x} must be a single byte, "
                    f"got {len(key_data)} bytes"
                )
            global_map[key_data] = value_data

        psbt = cls(Transaction())
        if bytes([PSBT_GLOBAL_VERSION]) in global_map:
            psbt.version = _unpack(
                "<I", global_map.pop(bytes([PSBT_GLOBAL_VERSION])), "the PSBT version"
            )

        if psbt.version == 0:
            num_inputs, num_outputs = psbt._parse_global_v0(global_map)
        elif psbt.version == 2:
            num_inputs, num_outputs = psbt._parse_global_v2(global_map)
        else:
            raise ValueError(f"Unsupported PSBT version {psbt.version}")
        psbt.unknown_global = global_map

        # --- Input maps ---
        for inp_idx in range(num_inputs):
            psi = PSBTInput()
            seen_keys: set[bytes] = set()
            while True:
                kv = _read_kv_pair(stream)
                if kv is None:
                    break
                key_data, value_data = kv
                if key_data in seen_keys:
                    raise ValueError(
                        f"Duplicate key in input {inp_idx}"
                    )
                seen_keys.add(key_data)
                key_type = key_data[0]
                if psbt.version == 0 and key_type in _V2_INPUT_KEYS:
                    raise ValueError(
                        f"Input key type 0x{key_type:02x} is not allowed in a "
                        "version 0 PSBT"
                    )
                cls._parse_input_kv(psi, key_type, key_data, value_data)
            if psbt.version == 2:
                if psi.previous_txid is None or psi.output_index is None:
                    raise ValueError(
                        f"Input {inp_idx} of a version 2 PSBT must have the txid "
                        "and the index of the output it spends"
                    )
            psbt.inputs.append(psi)
            if psi.non_witness_utxo is not None:
                _check_non_witness_utxo(
                    psi.non_witness_utxo,
                    psi.witness_utxo,
                    psbt._get_tx_input(inp_idx),
                    inp_idx,
                )

        # --- Output maps ---
        for out_idx in range(num_outputs):
            pso = PSBTOutput()
            seen_keys = set()
            while True:
                kv = _read_kv_pair(stream)
                if kv is None:
                    break
                key_data, value_data = kv
                if key_data in seen_keys:
                    raise ValueError(
                        f"Duplicate key in output {out_idx}"
                    )
                seen_keys.add(key_data)
                key_type = key_data[0]
                if psbt.version == 0 and key_type in _V2_OUTPUT_KEYS:
                    raise ValueError(
                        f"Output key type 0x{key_type:02x} is not allowed in a "
                        "version 0 PSBT"
                    )
                cls._parse_output_kv(pso, key_type, key_data, value_data)
            if psbt.version == 2 and (pso.amount is None or pso.script is None):
                raise ValueError(
                    f"Output {out_idx} of a version 2 PSBT must have an amount "
                    "and a script"
                )
            psbt.outputs.append(pso)

        if stream.read(1):
            raise ValueError("Extra data after the PSBT")

        return psbt

    def _parse_global_v0(self, global_map: dict[bytes, bytes]) -> tuple[int, int]:
        """Parse the global fields of version 0 and remove them from the map.

        Returns the number of inputs and outputs, which are the ones of the
        unsigned transaction.
        """
        for key_type in _V2_GLOBAL_KEYS:
            if bytes([key_type]) in global_map:
                raise ValueError(
                    f"Global key type 0x{key_type:02x} is not allowed in a "
                    "version 0 PSBT"
                )

        tx_data = global_map.pop(bytes([PSBT_GLOBAL_UNSIGNED_TX]), None)
        if tx_data is None:
            raise ValueError("PSBT missing global unsigned transaction")

        # The unsigned tx never uses the witness serialization, so
        # 0x00 0x01 after the version means zero inputs and one output
        try:
            unsigned_tx = Transaction.from_raw(tx_data, allow_witness=False)
        except (ValueError, IndexError, struct.error) as e:
            if tx_data[4:6] == b"\x00\x01":
                raise ValueError(
                    "PSBT unsigned tx must not use witness serialization"
                ) from e
            raise
        unsigned_tx.has_segwit = False
        unsigned_tx.witnesses = []

        # Verify the unsigned tx has no scriptSigs
        for inp in unsigned_tx.inputs:
            if inp.script_sig.script:
                raise ValueError(
                    "PSBT global unsigned tx must have empty scriptSigs"
                )

        self._tx = unsigned_tx
        return len(unsigned_tx.inputs), len(unsigned_tx.outputs)

    def _parse_global_v2(self, global_map: dict[bytes, bytes]) -> tuple[int, int]:
        """Parse the global fields of version 2 and remove them from the map.

        Returns the number of inputs and outputs.
        """
        if bytes([PSBT_GLOBAL_UNSIGNED_TX]) in global_map:
            raise ValueError(
                "A version 2 PSBT must not have a global unsigned transaction"
            )
        self._tx = None

        tx_version = global_map.pop(bytes([PSBT_GLOBAL_TX_VERSION]), None)
        if tx_version is None:
            raise ValueError("Version 2 PSBT missing global transaction version")
        self.tx_version = _unpack("<i", tx_version, "the transaction version")

        locktime = global_map.pop(bytes([PSBT_GLOBAL_FALLBACK_LOCKTIME]), None)
        if locktime is not None:
            self.fallback_locktime = _unpack("<I", locktime, "the fallback locktime")

        modifiable = global_map.pop(bytes([PSBT_GLOBAL_TX_MODIFIABLE]), None)
        if modifiable is not None:
            self.tx_modifiable = _unpack("<B", modifiable, "the modifiable flags")

        num_inputs = global_map.pop(bytes([PSBT_GLOBAL_INPUT_COUNT]), None)
        if num_inputs is None:
            raise ValueError("Version 2 PSBT missing global input count")
        num_outputs = global_map.pop(bytes([PSBT_GLOBAL_OUTPUT_COUNT]), None)
        if num_outputs is None:
            raise ValueError("Version 2 PSBT missing global output count")
        return (
            _unpack_compact_size(num_inputs, "the input count"),
            _unpack_compact_size(num_outputs, "the output count"),
        )

    @staticmethod
    def _parse_input_kv(
        psi: PSBTInput, key_type: int, key_data: bytes, value_data: bytes
    ):
        # Validate key format for known types
        if key_type in _KNOWN_INPUT_SINGLE_BYTE_KEYS:
            if len(key_data) != 1:
                raise ValueError(
                    f"Input key type 0x{key_type:02x} must be a single byte, "
                    f"got {len(key_data)} bytes"
                )
        if key_type in _KNOWN_INPUT_PUBKEY_KEYS:
            _validate_pubkey_length(
                key_data[1:], f"input key type 0x{key_type:02x}"
            )

        if key_type == PSBT_IN_NON_WITNESS_UTXO and len(key_data) == 1:
            psi.non_witness_utxo = Transaction.from_raw(value_data)
        elif key_type == PSBT_IN_WITNESS_UTXO and len(key_data) == 1:
            psi.witness_utxo = TxOutput.from_raw(value_data, 0)[0]
        elif key_type == PSBT_IN_PARTIAL_SIG:
            pubkey = key_data[1:]  # strip key type byte
            psi.partial_sigs[pubkey] = value_data
        elif key_type == PSBT_IN_SIGHASH_TYPE and len(key_data) == 1:
            psi.sighash_type = _unpack("<I", value_data, "a sighash type")
        elif key_type == PSBT_IN_REDEEM_SCRIPT and len(key_data) == 1:
            psi.redeem_script = Script.from_raw(value_data)
        elif key_type == PSBT_IN_WITNESS_SCRIPT and len(key_data) == 1:
            psi.witness_script = Script.from_raw(value_data)
        elif key_type == PSBT_IN_BIP32_DERIVATION:
            pubkey = key_data[1:]
            psi.bip32_derivs[pubkey] = _parse_key_origin(
                value_data, f"input key type 0x{key_type:02x}"
            )
        elif key_type == PSBT_IN_FINAL_SCRIPTSIG and len(key_data) == 1:
            psi.final_scriptsig = Script.from_raw(value_data)
        elif key_type == PSBT_IN_FINAL_SCRIPTWITNESS and len(key_data) == 1:
            wit_stream = BytesIO(value_data)
            num_items = _read_compact_size_from_stream(wit_stream)
            items = []
            for _ in range(num_items):
                item_len = _read_compact_size_from_stream(wit_stream)
                items.append(wit_stream.read(item_len))
            psi.final_scriptwitness = items
        elif key_type == PSBT_IN_PREVIOUS_TXID:
            if len(value_data) != 32:
                raise ValueError(
                    f"Invalid length {len(value_data)} of a previous txid: expected 32"
                )
            # Reverse it to the byte order that txids are displayed in
            psi.previous_txid = b_to_h(value_data[::-1])
        elif key_type == PSBT_IN_OUTPUT_INDEX:
            psi.output_index = _unpack("<I", value_data, "an output index")
        elif key_type == PSBT_IN_SEQUENCE:
            psi.sequence = _unpack("<I", value_data, "a sequence")
        elif key_type == PSBT_IN_REQUIRED_TIME_LOCKTIME:
            locktime = _unpack("<I", value_data, "a required time locktime")
            _check_required_locktimes(locktime, None)
            psi.required_time_locktime = locktime
        elif key_type == PSBT_IN_REQUIRED_HEIGHT_LOCKTIME:
            locktime = _unpack("<I", value_data, "a required height locktime")
            _check_required_locktimes(None, locktime)
            psi.required_height_locktime = locktime
        elif key_type == PSBT_IN_TAP_KEY_SIG:
            _check_length(value_data, (64, 65), "a taproot key path signature")
            psi.tap_key_sig = value_data
        elif key_type == PSBT_IN_TAP_SCRIPT_SIG:
            _check_length(key_data[1:], (64,), "the public key and leaf hash")
            _check_length(value_data, (64, 65), "a taproot script path signature")
            pubkey, leaf_hash = key_data[1:33], key_data[33:]
            psi.tap_script_sigs[(pubkey, leaf_hash)] = value_data
        elif key_type == PSBT_IN_TAP_LEAF_SCRIPT:
            control_block = key_data[1:]
            if len(control_block) < 33 or (len(control_block) - 33) % 32 != 0:
                raise ValueError(
                    f"Invalid length {len(control_block)} of a control block: "
                    "expected 33 and 32 for each hash of the merkle path"
                )
            if len(value_data) == 0:
                raise ValueError("A tapleaf script must have at least a leaf version")
            # The leaf version comes after the script
            script, leaf_version = Script.from_raw(value_data[:-1]), value_data[-1]
            psi.tap_leaf_scripts[control_block] = (script, leaf_version)
        elif key_type == PSBT_IN_TAP_BIP32_DERIVATION:
            pubkey = key_data[1:]
            _check_length(pubkey, (32,), "an x-only public key")
            psi.tap_bip32_derivs[pubkey] = _parse_tap_key_origin(
                value_data, f"input key type 0x{key_type:02x}"
            )
        elif key_type == PSBT_IN_TAP_INTERNAL_KEY:
            _check_length(value_data, (32,), "a taproot internal key")
            psi.tap_internal_key = value_data
        elif key_type == PSBT_IN_TAP_MERKLE_ROOT:
            _check_length(value_data, (32,), "a taproot merkle root")
            psi.tap_merkle_root = value_data
        else:
            # The BIP-373 MuSig2 fields are kept as unknown fields, but they
            # are checked like Bitcoin Core does
            if key_type == PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS:
                _check_musig2_participants(key_data, value_data)
            elif key_type == PSBT_IN_MUSIG2_PUB_NONCE:
                _check_musig2_signer_key(key_data, "a MuSig2 public nonce")
                _check_length(value_data, (66,), "a MuSig2 public nonce")
            elif key_type == PSBT_IN_MUSIG2_PARTIAL_SIG:
                _check_musig2_signer_key(key_data, "a MuSig2 partial signature")
                _check_length(value_data, (32,), "a MuSig2 partial signature")
            psi.unknown[key_data] = value_data

    @staticmethod
    def _parse_output_kv(
        pso: PSBTOutput, key_type: int, key_data: bytes, value_data: bytes
    ):
        # Validate key format for known types
        if key_type in _KNOWN_OUTPUT_SINGLE_BYTE_KEYS:
            if len(key_data) != 1:
                raise ValueError(
                    f"Output key type 0x{key_type:02x} must be a single byte, "
                    f"got {len(key_data)} bytes"
                )
        if key_type in _KNOWN_OUTPUT_PUBKEY_KEYS:
            _validate_pubkey_length(
                key_data[1:], f"output key type 0x{key_type:02x}"
            )

        if key_type == PSBT_OUT_REDEEM_SCRIPT and len(key_data) == 1:
            pso.redeem_script = Script.from_raw(value_data)
        elif key_type == PSBT_OUT_WITNESS_SCRIPT and len(key_data) == 1:
            pso.witness_script = Script.from_raw(value_data)
        elif key_type == PSBT_OUT_BIP32_DERIVATION:
            pubkey = key_data[1:]
            pso.bip32_derivs[pubkey] = _parse_key_origin(
                value_data, f"output key type 0x{key_type:02x}"
            )
        elif key_type == PSBT_OUT_AMOUNT:
            pso.amount = _unpack("<q", value_data, "an output amount")
        elif key_type == PSBT_OUT_SCRIPT:
            pso.script = Script.from_raw(value_data)
        elif key_type == PSBT_OUT_TAP_INTERNAL_KEY:
            _check_length(value_data, (32,), "a taproot internal key")
            pso.tap_internal_key = value_data
        elif key_type == PSBT_OUT_TAP_TREE:
            pso.tap_tree = _parse_tap_tree(value_data)
        elif key_type == PSBT_OUT_TAP_BIP32_DERIVATION:
            pubkey = key_data[1:]
            _check_length(pubkey, (32,), "an x-only public key")
            pso.tap_bip32_derivs[pubkey] = _parse_tap_key_origin(
                value_data, f"output key type 0x{key_type:02x}"
            )
        else:
            # Kept as an unknown field, but checked like Bitcoin Core does
            if key_type == PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS:
                _check_musig2_participants(key_data, value_data)
            pso.unknown[key_data] = value_data

    @classmethod
    def from_base64(cls, b64_str: str) -> "PSBT":
        """Deserialize a PSBT from a base64 string."""
        # Whitespace is fine, e.g. the new line at the end of a file. Any other
        # character is an error, but Python would just ignore it by default.
        b64_str = "".join(b64_str.split())
        return cls.from_bytes(base64.b64decode(b64_str, validate=True))

    @classmethod
    def from_hex(cls, hex_str: str) -> "PSBT":
        """Deserialize a PSBT from a hex string."""
        return cls.from_bytes(h_to_b(hex_str))

    # ------------------------------------------------------------------
    # Updater
    # ------------------------------------------------------------------

    def update_input(
        self,
        index: int,
        non_witness_utxo: Optional[Transaction] = None,
        witness_utxo: Optional[TxOutput] = None,
        redeem_script: Optional[Script] = None,
        witness_script: Optional[Script] = None,
        sighash_type: Optional[int] = None,
        bip32_derivs: Optional[dict[bytes, tuple[bytes, list[int]]]] = None,
        sequence: Optional[Union[int, bytes]] = None,
        tap_bip32_derivs: Optional[
            dict[bytes, tuple[list[bytes], bytes, list[int]]]
        ] = None,
    ):
        """Add UTXO and script metadata for an input.

        The sequence number of the input can only be set in version 2. It is an
        integer or bytes as in TxInput, e.g. from Sequence.for_input_sequence.

        For the keys and scripts of a taproot input see update_taproot_input.
        """
        psi = self.inputs[index]
        if sequence is not None:
            if self.version == 0:
                raise ValueError(
                    "Cannot set a sequence in a version 0 PSBT: its transaction "
                    "is fixed"
                )
            # Signatures commit to the sequence, so they would become invalid
            if self._has_signatures():
                raise ValueError(
                    "Cannot set a sequence: the PSBT already has signatures"
                )
            if isinstance(sequence, bytes):
                sequence = _unpack("<I", sequence, "a sequence")
            psi.sequence = sequence
        if non_witness_utxo is not None:
            psi.non_witness_utxo = non_witness_utxo
        if witness_utxo is not None:
            psi.witness_utxo = witness_utxo
        if redeem_script is not None:
            psi.redeem_script = redeem_script
        if witness_script is not None:
            psi.witness_script = witness_script
        if sighash_type is not None:
            psi.sighash_type = sighash_type
        if bip32_derivs is not None:
            psi.bip32_derivs.update(bip32_derivs)
        if tap_bip32_derivs is not None:
            psi.tap_bip32_derivs.update(tap_bip32_derivs)

    def update_taproot_input(
        self,
        index: int,
        internal_key: PublicKey,
        scripts: Optional[Union[Script, list]] = None,
    ):
        """Add what is needed to spend a taproot input.

        The key path needs the internal key and the merkle root of the scripts.
        The script path needs a script and the control block that proves that it
        is one of them, so add these for every script.

        Parameters
        ----------
        index : int
            The index of the input.
        internal_key : PublicKey
            The public key that the address was created from.
        scripts : Script or list
            The scripts that the address was created from, as they were given to
            PublicKey.get_taproot_address.

        Raises
        ------
        ValueError
            If the input spends an output with other keys or scripts.
        """
        psi = self.inputs[index]
        output_key, is_odd = internal_key.to_taproot_hex(scripts)
        # Without the UTXO this is checked later, by the Signer
        script_pubkey = self._get_script_pubkey(index)
        if script_pubkey is not None:
            _check_taproot_output(script_pubkey, h_to_b(output_key), f"input {index}")

        psi.tap_internal_key = h_to_b(internal_key.to_x_only_hex())
        psi.tap_merkle_root = None
        psi.tap_leaf_scripts = {}
        if scripts:
            psi.tap_merkle_root = get_tag_hashed_merkle_root(scripts)
            for i, (_, leaf_version, script) in enumerate(_get_tap_tree(scripts)):
                control_block = ControlBlock(internal_key, scripts, i, is_odd)
                psi.tap_leaf_scripts[control_block.to_bytes()] = (script, leaf_version)

    def update_output(
        self,
        index: int,
        redeem_script: Optional[Script] = None,
        witness_script: Optional[Script] = None,
        bip32_derivs: Optional[dict[bytes, tuple[bytes, list[int]]]] = None,
        tap_bip32_derivs: Optional[
            dict[bytes, tuple[list[bytes], bytes, list[int]]]
        ] = None,
    ):
        """Add script metadata for an output.

        For the keys and scripts of a taproot output see update_taproot_output.
        """
        pso = self.outputs[index]
        if redeem_script is not None:
            pso.redeem_script = redeem_script
        if witness_script is not None:
            pso.witness_script = witness_script
        if bip32_derivs is not None:
            pso.bip32_derivs.update(bip32_derivs)
        if tap_bip32_derivs is not None:
            pso.tap_bip32_derivs.update(tap_bip32_derivs)

    def update_taproot_output(
        self,
        index: int,
        internal_key: PublicKey,
        scripts: Optional[Union[Script, list]] = None,
    ):
        """Add what a taproot output commits to.

        The output only shows a tweaked key. With the internal key and the
        scripts a Signer can check what it pays to, e.g. that it is its change.

        Parameters
        ----------
        index : int
            The index of the output.
        internal_key : PublicKey
            The public key that the address was created from.
        scripts : Script or list
            The scripts that the address was created from, as they were given to
            PublicKey.get_taproot_address.

        Raises
        ------
        ValueError
            If the output has other keys or scripts.
        """
        pso = self.outputs[index]
        output_key, _ = internal_key.to_taproot_hex(scripts)
        script_pubkey = self.tx.outputs[index].script_pubkey
        _check_taproot_output(script_pubkey, h_to_b(output_key), f"output {index}")

        pso.tap_internal_key = h_to_b(internal_key.to_x_only_hex())
        pso.tap_tree = _get_tap_tree(scripts) if scripts else None

    # ------------------------------------------------------------------
    # Signer
    # ------------------------------------------------------------------

    def sign_input(
        self, input_index: int, private_key, sighash: Optional[int] = None
    ) -> bool:
        """Sign a PSBT input using the library's signing methods.

        A taproot input is signed for the key path, if private_key is for the
        internal key. Otherwise it is signed for all the scripts that have its
        public key.

        Parameters
        ----------
        input_index : int
            Index of the input to sign.
        private_key : PrivateKey
            The private key to sign with.
        sighash : int
            Sighash type (default SIGHASH_ALL, or TAPROOT_SIGHASH_ALL for a
            taproot input). If the input has a PSBT_IN_SIGHASH_TYPE, it must be
            the same. Otherwise, any type other than the default is added to the
            input.

        Returns
        -------
        bool
            True if a signature was produced.

        Raises
        ------
        ValueError
            If the input can't be signed, e.g. because its script doesn't have
            the public key of private_key.
        """
        psi = self.inputs[input_index]
        pubkey_bytes = h_to_b(private_key.get_public_key().to_hex(compressed=True))

        # Determine the script type and sign accordingly
        script_pubkey = self._get_script_pubkey(input_index)
        if script_pubkey is None:
            raise ValueError(
                f"Cannot determine scriptPubKey for input {input_index}. "
                "Provide non_witness_utxo or witness_utxo."
            )

        # Taproot has its own default type, which signs the same as SIGHASH_ALL
        # but with a signature that is one byte smaller
        is_taproot = _is_p2tr(script_pubkey)
        default_sighash = TAPROOT_SIGHASH_ALL if is_taproot else SIGHASH_ALL
        # TAPROOT_SIGHASH_ALL doesn't exist for the other inputs, where it also
        # means the default. So, it can sign all the inputs of a transaction.
        if sighash is None or sighash == TAPROOT_SIGHASH_ALL:
            sighash = default_sighash

        # BIP-174: signatures for this input must use the sighash type in the
        # PSBT, so never sign with another one (as Bitcoin Core does)
        if psi.sighash_type is not None and psi.sighash_type != sighash:
            raise ValueError(
                f"Sighash type {sighash:#x} does not match the sighash type "
                f"{psi.sighash_type:#x} stored in the PSBT for input {input_index}"
            )
        # The PSBT has one sighash type per input. With signatures of different
        # types it couldn't be finalized, so don't add one that doesn't match.
        self._check_sighash_types(input_index, sighash)

        # Unlike the segwit ones, legacy signatures don't commit to the amount of
        # the input. A wrong one in the witness UTXO would go unnoticed and the
        # difference would become fees, so BIP-174 doesn't allow signing with it
        if psi.non_witness_utxo is None:
            if self._is_legacy(script_pubkey, psi.redeem_script):
                raise ValueError(
                    f"Input {input_index} does not use segwit, so it requires "
                    "non_witness_utxo and not only witness_utxo"
                )

        if is_taproot:
            self._sign_taproot_input(input_index, private_key, sighash)
            if sighash != default_sighash:
                psi.sighash_type = sighash
            self._update_tx_modifiable(sighash)
            return True

        # The script that checks the signature
        script = script_pubkey
        sig_hex = None

        if _is_p2pkh(script_pubkey):
            pubkey_bytes = self._get_legacy_pubkey(private_key, script_pubkey)
            sig_hex = private_key.sign_input(self.tx, input_index, script_pubkey, sighash)

        elif _is_p2wpkh(script_pubkey):
            amount = self._get_witness_amount(input_index)
            p2pkh_script = self._p2wpkh_to_p2pkh_script(script_pubkey)
            sig_hex = private_key.sign_segwit_input(
                self.tx, input_index, p2pkh_script, amount, sighash
            )

        elif _is_p2sh(script_pubkey):
            # Could be P2SH-P2WPKH, P2SH-P2WSH, or P2SH legacy
            redeem = psi.redeem_script
            if redeem is None:
                raise ValueError(
                    f"P2SH input {input_index} requires redeem_script"
                )
            # BIP-174: the scriptPubKey must be for the redeemScript
            if redeem.to_p2sh_script_pub_key().to_bytes() != script_pubkey.to_bytes():
                raise ValueError(
                    f"redeem_script of input {input_index} does not match "
                    "its scriptPubKey"
                )
            script = redeem
            if _is_p2wpkh(redeem):
                # P2SH-P2WPKH
                amount = self._get_witness_amount(input_index)
                p2pkh_script = self._p2wpkh_to_p2pkh_script(redeem)
                sig_hex = private_key.sign_segwit_input(
                    self.tx, input_index, p2pkh_script, amount, sighash
                )
            elif _is_p2wsh(redeem):
                # P2SH-P2WSH
                ws = psi.witness_script
                if ws is None:
                    raise ValueError(
                        f"P2SH-P2WSH input {input_index} requires witness_script"
                    )
                # BIP-174: the redeemScript must be for the witnessScript
                if ws.to_p2wsh_script_pub_key().to_bytes() != redeem.to_bytes():
                    raise ValueError(
                        f"witness_script of input {input_index} does not match "
                        "its redeem_script"
                    )
                script = ws
                amount = self._get_witness_amount(input_index)
                sig_hex = private_key.sign_segwit_input(
                    self.tx, input_index, ws, amount, sighash
                )
            else:
                # Legacy P2SH
                pubkey_bytes = self._get_legacy_pubkey(private_key, redeem)
                sig_hex = private_key.sign_input(
                    self.tx, input_index, redeem, sighash
                )

        elif _is_p2wsh(script_pubkey):
            ws = psi.witness_script
            if ws is None:
                raise ValueError(
                    f"P2WSH input {input_index} requires witness_script"
                )
            # BIP-174: the scriptPubKey must be for the witnessScript
            if ws.to_p2wsh_script_pub_key().to_bytes() != script_pubkey.to_bytes():
                raise ValueError(
                    f"witness_script of input {input_index} does not match "
                    "its scriptPubKey"
                )
            script = ws
            amount = self._get_witness_amount(input_index)
            sig_hex = private_key.sign_segwit_input(
                self.tx, input_index, ws, amount, sighash
            )

        else:
            raise ValueError(
                f"Unsupported script type for input {input_index}"
            )

        # A signature can only be valid if its public key is in the script, where
        # it can also be uncompressed
        uncompressed = h_to_b(private_key.get_public_key().to_hex(compressed=False))
        if not (
            _has_pubkey(script, pubkey_bytes) or uncompressed in script.to_bytes()
        ):
            raise ValueError(
                f"The script of input {input_index} does not have the public key "
                f"{b_to_h(pubkey_bytes)}"
            )

        if sig_hex is not None:
            psi.partial_sigs[pubkey_bytes] = h_to_b(sig_hex)
            # Finalizers, e.g. Bitcoin Core, expect SIGHASH_ALL signatures unless
            # the PSBT has another sighash type
            if sighash != default_sighash:
                psi.sighash_type = sighash
            self._update_tx_modifiable(sighash)
            return True
        return False

    def _check_sighash_types(self, input_index: int, sighash: int) -> None:
        """Check that all the signatures of an input use the given sighash type."""
        psi = self.inputs[input_index]
        # The sighash type is the last byte of a signature
        used = [sig[-1] if sig else None for sig in psi.partial_sigs.values()]
        # but a taproot signature doesn't always have it
        used += [_get_taproot_sighash(sig) for sig in psi.tap_script_sigs.values()]
        if psi.tap_key_sig is not None:
            used.append(_get_taproot_sighash(psi.tap_key_sig))

        if any(sig_sighash != sighash for sig_sighash in used):
            raise ValueError(
                f"A signature of input {input_index} does not use the "
                f"sighash type {sighash:#x}"
            )

    def _sign_taproot_input(self, input_index: int, private_key, sighash: int) -> None:
        """Sign a taproot input for the key path or else for the script path."""
        psi = self.inputs[input_index]
        tx = self.tx
        script_pubkeys, amounts = self._get_spent_outputs(input_index, sighash)
        output_key = script_pubkeys[input_index].script[1]
        pubkey = private_key.get_public_key()
        x_only_pubkey = h_to_b(pubkey.to_x_only_hex())

        # Key path: the output key is the internal key tweaked with the merkle
        # root of the scripts, so the private key needs the same tweak. If the
        # PSBT doesn't have the internal key, see if it is this one.
        if psi.tap_internal_key in (x_only_pubkey, None):
            merkle_root = psi.tap_merkle_root or b""
            if pubkey.to_taproot_hex(merkle_root)[0] == output_key:
                sig_hex = private_key.sign_taproot_input(
                    tx,
                    input_index,
                    script_pubkeys,
                    amounts,
                    tapleaf_scripts=merkle_root,
                    sighash=sighash,
                )
                psi.tap_key_sig = h_to_b(sig_hex)
                return
            if psi.tap_internal_key is not None:
                raise ValueError(
                    f"The internal key and the merkle root of input {input_index} "
                    "do not match its scriptPubKey"
                )

        # The output key can also be used as it is, e.g. if the private key was
        # already tweaked
        if x_only_pubkey == h_to_b(output_key):
            sig_hex = private_key.sign_taproot_input(
                tx, input_index, script_pubkeys, amounts, sighash=sighash, tweak=False
            )
            psi.tap_key_sig = h_to_b(sig_hex)
            return

        # Script path: the keys in the scripts are not tweaked. A signature
        # commits to the hash of its leaf, so each script needs its own.
        signed = False
        for _, script, leaf_hash in self._get_tapscripts(input_index):
            if _has_pubkey(script, x_only_pubkey):
                sig_hex = private_key.sign_taproot_input(
                    tx,
                    input_index,
                    script_pubkeys,
                    amounts,
                    script_path=True,
                    tapleaf_script=script,
                    sighash=sighash,
                )
                psi.tap_script_sigs[(x_only_pubkey, leaf_hash)] = h_to_b(sig_hex)
                signed = True
        if not signed:
            raise ValueError(
                f"Taproot input {input_index} does not have the public key "
                f"{b_to_h(x_only_pubkey)} as its internal key or in its scripts"
            )

    def _get_spent_outputs(
        self, input_index: int, sighash: int
    ) -> tuple[list[Script], list[int]]:
        """Get the scriptPubKeys and the amounts that a taproot signature needs.

        BIP-341: it commits to those of all the inputs, so that nobody can lie to
        the Signer about them. With ANYONECANPAY it is only about its own input.
        """
        script_pubkeys = []
        amounts = []
        for i in range(len(self.inputs)):
            script_pubkey = self._get_script_pubkey(i)
            if script_pubkey is not None:
                script_pubkeys.append(script_pubkey)
                amounts.append(self._get_witness_amount(i))
            elif sighash & SIGHASH_ANYONECANPAY:
                # Nothing uses it, but the rest must keep their positions
                script_pubkeys.append(Script([]))
                amounts.append(0)
            else:
                raise ValueError(
                    f"To sign taproot input {input_index} the UTXOs of all inputs "
                    f"are required, but input {i} has none"
                )
        return script_pubkeys, amounts

    def _get_tapscripts(self, input_index: int) -> list[tuple[bytes, Script, bytes]]:
        """Get the control block, script and leaf hash of the input's tapscripts."""
        script_pubkey = self._get_script_pubkey(input_index)
        tapscripts = []
        for control_block, (script, version) in self.inputs[
            input_index
        ].tap_leaf_scripts.items():
            # Only tapscripts (BIP-342) have rules, the other versions are for
            # future upgrades
            if version != LEAF_VERSION_TAPSCRIPT:
                continue
            # Never sign a script that the output doesn't have
            output_key, is_odd = _get_control_block_output(control_block, script)
            _check_taproot_output(script_pubkey, output_key, f"input {input_index}")
            if control_block[0] != version + is_odd:
                raise ValueError(
                    f"Invalid first byte {control_block[0]:#x} in a control block "
                    f"of input {input_index}: expected {version + is_odd:#x}"
                )
            tapscripts.append((control_block, script, tapleaf_tagged_hash(script)))
        return tapscripts

    def _update_tx_modifiable(self, sighash: int) -> None:
        """Update what can still be added, after signing with a sighash type.

        A signature stays valid only while what it commits to doesn't change.
        """
        if self.version == 0:
            return
        flags = self.tx_modifiable or 0
        # The five lowest bits are the part that selects the outputs
        output_type = sighash & 0x1F

        # Without ANYONECANPAY the signature commits to all the inputs
        if not sighash & SIGHASH_ANYONECANPAY:
            flags &= ~PSBT_INPUTS_MODIFIABLE
        # Only with NONE it doesn't commit to any output
        if output_type != SIGHASH_NONE:
            flags &= ~PSBT_OUTPUTS_MODIFIABLE
        # With SINGLE it commits to the output with the index of the input, so
        # tell the Constructors to keep the two together
        if output_type == SIGHASH_SINGLE:
            flags |= PSBT_HAS_SIGHASH_SINGLE

        # The field is optional, so don't add it just to say that nothing can
        # be modified
        if self.tx_modifiable is not None or flags:
            self.tx_modifiable = flags

    def _get_script_pubkey(self, input_index: int) -> Optional[Script]:
        """Get the scriptPubKey for the given input from UTXO data."""
        psi = self.inputs[input_index]
        # BIP-174: before signing, check that the non-witness UTXO is the
        # transaction the input spends, as its outputs can't be trusted otherwise
        if psi.non_witness_utxo is not None:
            _check_non_witness_utxo(
                psi.non_witness_utxo,
                psi.witness_utxo,
                self.tx.inputs[input_index],
                input_index,
            )
        if psi.witness_utxo is not None:
            return psi.witness_utxo.script_pubkey
        if psi.non_witness_utxo is not None:
            txin = self.tx.inputs[input_index]
            prev_tx = psi.non_witness_utxo
            return prev_tx.outputs[txin.txout_index].script_pubkey
        return None

    @staticmethod
    def _is_legacy(script_pubkey: Script, redeem_script: Optional[Script]) -> bool:
        """Check if the input that spends the scriptPubKey doesn't use segwit."""
        script = script_pubkey
        if _is_p2sh(script_pubkey):
            # Only the redeemScript can tell
            if redeem_script is None:
                return False
            script = redeem_script
        return not (_is_p2wpkh(script) or _is_p2wsh(script) or _is_p2tr(script))

    def _get_witness_amount(self, input_index: int) -> int:
        """Get the amount for segwit signing."""
        psi = self.inputs[input_index]
        if psi.witness_utxo is not None:
            return psi.witness_utxo.amount
        if psi.non_witness_utxo is not None:
            txin = self.tx.inputs[input_index]
            return psi.non_witness_utxo.outputs[txin.txout_index].amount
        raise ValueError(f"No UTXO data for input {input_index}")

    @staticmethod
    def _get_legacy_pubkey(private_key, script: Script) -> bytes:
        """Get the signer's public key in the form the script commits to.

        Legacy scripts can use an uncompressed key, or its hash. The key of a
        partial signature has to be that one or the script will not accept it.
        """
        public_key = private_key.get_public_key()
        uncompressed = h_to_b(public_key.to_hex(compressed=False))
        uncompressed_hash = h_to_b(public_key.to_hash160(compressed=False))
        script_bytes = script.to_bytes()
        if uncompressed in script_bytes or uncompressed_hash in script_bytes:
            return uncompressed
        return h_to_b(public_key.to_hex(compressed=True))

    @staticmethod
    def _p2wpkh_to_p2pkh_script(wpkh_script: Script) -> Script:
        """Convert a P2WPKH scriptPubKey to P2PKH-equivalent for segwit signing."""
        keyhash = wpkh_script.script[1]
        return Script(["OP_DUP", "OP_HASH160", keyhash, "OP_EQUALVERIFY", "OP_CHECKSIG"])

    # ------------------------------------------------------------------
    # Combiner
    # ------------------------------------------------------------------

    def combine(self, other: "PSBT") -> "PSBT":
        """Combine this PSBT with another, returning a new merged PSBT.

        Both PSBTs must have the same version and be for the same transaction. If
        both have a value for the same field, the one of other is used.
        """
        if self.version != other.version:
            raise ValueError(
                f"Cannot combine a version {self.version} PSBT with a version "
                f"{other.version} PSBT: convert one of them with to_version"
            )
        if self.get_unique_id() != other.get_unique_id():
            raise ValueError("Cannot combine PSBTs with different unsigned transactions")

        combined = PSBT(self.tx, self.version)
        combined._merge_metadata(self)
        combined._merge_metadata(other)
        if self.version == 2:
            combined._combine_v2_fields(self, other)
        return combined

    def _merge_metadata(self, other: "PSBT") -> None:
        """Merge the fields that are common to all versions from another PSBT."""
        self.unknown_global.update(other.unknown_global)

        for dst, src in zip(self.inputs, other.inputs):
            if src.non_witness_utxo is not None:
                dst.non_witness_utxo = src.non_witness_utxo
            if src.witness_utxo is not None:
                dst.witness_utxo = src.witness_utxo
            dst.partial_sigs.update(src.partial_sigs)
            if src.sighash_type is not None:
                dst.sighash_type = src.sighash_type
            if src.redeem_script is not None:
                dst.redeem_script = src.redeem_script
            if src.witness_script is not None:
                dst.witness_script = src.witness_script
            dst.bip32_derivs.update(src.bip32_derivs)
            if src.tap_key_sig is not None:
                dst.tap_key_sig = src.tap_key_sig
            dst.tap_script_sigs.update(src.tap_script_sigs)
            dst.tap_leaf_scripts.update(src.tap_leaf_scripts)
            dst.tap_bip32_derivs.update(src.tap_bip32_derivs)
            if src.tap_internal_key is not None:
                dst.tap_internal_key = src.tap_internal_key
            if src.tap_merkle_root is not None:
                dst.tap_merkle_root = src.tap_merkle_root
            if src.final_scriptsig is not None:
                dst.final_scriptsig = src.final_scriptsig
            if src.final_scriptwitness is not None:
                dst.final_scriptwitness = src.final_scriptwitness
            dst.unknown.update(src.unknown)

        for dst, src in zip(self.outputs, other.outputs):
            if src.redeem_script is not None:
                dst.redeem_script = src.redeem_script
            if src.witness_script is not None:
                dst.witness_script = src.witness_script
            dst.bip32_derivs.update(src.bip32_derivs)
            if src.tap_internal_key is not None:
                dst.tap_internal_key = src.tap_internal_key
            if src.tap_tree is not None:
                dst.tap_tree = src.tap_tree
            dst.tap_bip32_derivs.update(src.tap_bip32_derivs)
            dst.unknown.update(src.unknown)

    def _combine_v2_fields(self, first: "PSBT", second: "PSBT") -> None:
        """Set the version 2 fields that can differ between two PSBTs."""
        self.fallback_locktime = first.fallback_locktime
        if second.fallback_locktime is not None:
            self.fallback_locktime = second.fallback_locktime

        # Something can be added only if both allow it, as either can have a
        # signature that doesn't. SIGHASH_SINGLE is in use if either has it.
        if first.tx_modifiable is None and second.tx_modifiable is None:
            self.tx_modifiable = None
        else:
            flags1 = first.tx_modifiable or 0
            flags2 = second.tx_modifiable or 0
            has_single = (flags1 | flags2) & PSBT_HAS_SIGHASH_SINGLE
            self.tx_modifiable = (flags1 & flags2) | has_single

        for dst, src1, src2 in zip(self.inputs, first.inputs, second.inputs):
            dst.sequence = None  # the input has the one of the transaction
            for src in (src1, src2):
                if src.sequence is not None:
                    dst.sequence = src.sequence
                if src.required_time_locktime is not None:
                    dst.required_time_locktime = src.required_time_locktime
                if src.required_height_locktime is not None:
                    dst.required_height_locktime = src.required_height_locktime

    # ------------------------------------------------------------------
    # Converter
    # ------------------------------------------------------------------

    def to_version(self, version: int) -> "PSBT":
        """Convert this PSBT to a version, returning a new PSBT.

        The transaction stays the same, so any signatures remain valid. Version
        0 can't keep the required locktimes of the inputs or what is modifiable,
        so converting to it fixes the transaction as it is now.

        Parameters
        ----------
        version : int
            The version to convert to, 0 or 2.
        """
        if version == self.version:
            return PSBT.from_bytes(self.to_bytes())
        converted = PSBT(self.tx, version)
        converted._merge_metadata(self)
        return converted

    # ------------------------------------------------------------------
    # Finalizer
    # ------------------------------------------------------------------

    def finalize_input(self, input_index: int):
        """Finalize a single input, constructing final scriptSig / witness."""
        psi = self.inputs[input_index]

        # Already finalized?
        if psi.final_scriptsig is not None or psi.final_scriptwitness is not None:
            return

        # BIP-174: don't finalize with a signature that doesn't use the
        # sighash type stored in the PSBT
        if psi.sighash_type is not None:
            self._check_sighash_types(input_index, psi.sighash_type)

        script_pubkey = self._get_script_pubkey(input_index)
        if script_pubkey is None:
            raise ValueError(f"Cannot determine script type for input {input_index}")

        if _is_p2pkh(script_pubkey):
            self._finalize_p2pkh(psi)
        elif _is_p2wpkh(script_pubkey):
            self._finalize_p2wpkh(psi)
        elif _is_p2sh(script_pubkey):
            redeem = psi.redeem_script
            if redeem is None:
                raise ValueError("P2SH input requires redeem_script for finalization")
            if _is_p2wpkh(redeem):
                self._finalize_p2sh_p2wpkh(psi)
            elif _is_p2wsh(redeem):
                self._finalize_p2sh_p2wsh(psi)
            else:
                self._finalize_p2sh_legacy(psi)
        elif _is_p2wsh(script_pubkey):
            self._finalize_p2wsh(psi)
        elif _is_p2tr(script_pubkey):
            self._finalize_p2tr(input_index)
        else:
            raise ValueError("Unsupported script type for finalization")

        # Clear non-final fields after finalization. The version 2 fields that
        # describe the input stay, since the transaction is built from them.
        psi.partial_sigs = {}
        psi.sighash_type = None
        psi.redeem_script = None
        psi.witness_script = None
        psi.bip32_derivs = {}
        psi.tap_key_sig = None
        psi.tap_script_sigs = {}
        psi.tap_leaf_scripts = {}
        psi.tap_bip32_derivs = {}
        psi.tap_internal_key = None
        psi.tap_merkle_root = None

    def finalize(self):
        """Finalize all inputs."""
        for i in range(len(self.inputs)):
            self.finalize_input(i)

    @staticmethod
    def _finalize_p2pkh(psi: PSBTInput):
        if len(psi.partial_sigs) != 1:
            raise ValueError("P2PKH finalization requires exactly one signature")
        pubkey, sig = next(iter(psi.partial_sigs.items()))
        psi.final_scriptsig = Script([b_to_h(sig), b_to_h(pubkey)])

    @staticmethod
    def _finalize_p2wpkh(psi: PSBTInput):
        if len(psi.partial_sigs) != 1:
            raise ValueError("P2WPKH finalization requires exactly one signature")
        pubkey, sig = next(iter(psi.partial_sigs.items()))
        # BIP-174: an empty scriptSig should remain unset
        psi.final_scriptwitness = [sig, pubkey]

    @staticmethod
    def _finalize_p2sh_p2wpkh(psi: PSBTInput):
        if len(psi.partial_sigs) != 1:
            raise ValueError("P2SH-P2WPKH finalization requires exactly one signature")
        pubkey, sig = next(iter(psi.partial_sigs.items()))
        psi.final_scriptsig = Script([psi.redeem_script.to_hex()])
        psi.final_scriptwitness = [sig, pubkey]

    @staticmethod
    def _finalize_p2wsh(psi: PSBTInput):
        ws = psi.witness_script
        if ws is None:
            raise ValueError("P2WSH finalization requires witness_script")
        ms = _parse_multisig(ws)
        if ms is None:
            raise ValueError("P2WSH finalization currently only supports multisig")
        m, n, script_pubkeys = ms
        ordered_sigs = _order_sigs_for_multisig(psi.partial_sigs, script_pubkeys, m)
        # BIP-174: an empty scriptSig should remain unset
        psi.final_scriptwitness = [b""] + ordered_sigs + [ws.to_bytes()]

    @staticmethod
    def _finalize_p2sh_p2wsh(psi: PSBTInput):
        ws = psi.witness_script
        if ws is None:
            raise ValueError("P2SH-P2WSH finalization requires witness_script")
        ms = _parse_multisig(ws)
        if ms is None:
            raise ValueError("P2SH-P2WSH finalization currently only supports multisig")
        m, n, script_pubkeys = ms
        ordered_sigs = _order_sigs_for_multisig(psi.partial_sigs, script_pubkeys, m)
        psi.final_scriptsig = Script([psi.redeem_script.to_hex()])
        psi.final_scriptwitness = [b""] + ordered_sigs + [ws.to_bytes()]

    @staticmethod
    def _finalize_p2sh_legacy(psi: PSBTInput):
        rs = psi.redeem_script
        if rs is None:
            raise ValueError("P2SH finalization requires redeem_script")
        ms = _parse_multisig(rs)
        if ms is not None:
            m, n, script_pubkeys = ms
            ordered_sigs = _order_sigs_for_multisig(psi.partial_sigs, script_pubkeys, m)
            sig_hexes = [b_to_h(s) for s in ordered_sigs]
            psi.final_scriptsig = Script(["OP_0"] + sig_hexes + [rs.to_hex()])
        elif len(psi.partial_sigs) == 1:
            pubkey, sig = next(iter(psi.partial_sigs.items()))
            if (
                len(rs.script) == 2
                and rs.script[1] == "OP_CHECKSIG"
                and isinstance(rs.script[0], str)
                and len(h_to_b(rs.script[0])) in (33, 65)
            ):
                psi.final_scriptsig = Script([b_to_h(sig), rs.to_hex()])
            elif _is_p2pkh(rs):
                psi.final_scriptsig = Script(
                    [b_to_h(sig), b_to_h(pubkey), rs.to_hex()]
                )
            else:
                # Other scripts can need any input, so don't guess it
                raise ValueError(
                    "P2SH finalization only supports multisig, P2PK and P2PKH"
                )
        else:
            raise ValueError("Cannot finalize P2SH input: unsupported script pattern")

    def _finalize_p2tr(self, input_index: int):
        psi = self.inputs[input_index]
        sigs = list(psi.tap_script_sigs.values())
        if psi.tap_key_sig is not None:
            sigs.append(psi.tap_key_sig)
        if any(_get_taproot_sighash(sig) is None for sig in sigs):
            raise ValueError(
                f"A signature of input {input_index} is not a valid taproot signature"
            )

        # The key path is always the smallest and it doesn't reveal the scripts
        if psi.tap_key_sig is not None:
            psi.final_scriptwitness = [psi.tap_key_sig]
            return

        # Script path: the witness has what the script needs, the script and its
        # control block. If several scripts are complete, use the smallest one.
        witnesses = []
        for control_block, script, leaf_hash in self._get_tapscripts(input_index):
            stack = self._satisfy_tapscript(psi, script, leaf_hash)
            if stack is not None:
                witnesses.append(stack + [script.to_bytes(), control_block])
        if not witnesses:
            raise ValueError(
                "P2TR finalization requires a key path signature or enough "
                "signatures for one of the scripts, where it only supports "
                "<key> OP_CHECKSIG and multisig with OP_CHECKSIGADD"
            )
        psi.final_scriptwitness = min(
            witnesses, key=lambda witness: sum(len(item) for item in witness)
        )

    @staticmethod
    def _satisfy_tapscript(
        psi: PSBTInput, script: Script, leaf_hash: bytes
    ) -> Optional[list[bytes]]:
        """Get the witness elements that a tapscript needs, None if not possible."""
        ms = _parse_tapscript_multisig(script)
        if ms is None:
            return None
        m, script_pubkeys = ms
        sigs = []
        for pubkey in script_pubkeys:
            sig = psi.tap_script_sigs.get((h_to_b(pubkey), leaf_hash))
            # Every key needs an element and it is empty if it doesn't sign.
            # Exactly m must sign, so leave out any extra signature.
            if sig is None or m == 0:
                sigs.append(b"")
            else:
                sigs.append(sig)
                m -= 1
        if m > 0:
            return None
        # The first key takes the top element of the stack, i.e. the last one
        return sigs[::-1]

    # ------------------------------------------------------------------
    # Extractor
    # ------------------------------------------------------------------

    def extract_transaction(self) -> Transaction:
        """Extract the fully signed transaction.

        Returns
        -------
        Transaction
            The complete, signed transaction ready for broadcast.
        """
        has_witness = False
        for psi in self.inputs:
            if psi.final_scriptsig is None and psi.final_scriptwitness is None:
                raise ValueError(
                    "Cannot extract: not all inputs are finalized"
                )
            if psi.final_scriptwitness is not None:
                has_witness = True

        unsigned_tx = self.tx
        inputs = []
        for i, txin in enumerate(unsigned_tx.inputs):
            new_in = TxInput(txin.txid, txin.txout_index, sequence=txin.sequence)
            psi = self.inputs[i]
            if psi.final_scriptsig is not None:
                new_in.script_sig = psi.final_scriptsig
            inputs.append(new_in)

        outputs = [
            TxOutput(txout.amount, txout.script_pubkey) for txout in unsigned_tx.outputs
        ]

        witnesses = []
        if has_witness:
            for i in range(len(inputs)):
                psi = self.inputs[i]
                if psi.final_scriptwitness is not None:
                    stack = [b_to_h(item) for item in psi.final_scriptwitness]
                    witnesses.append(TxWitnessInput(stack))
                else:
                    witnesses.append(TxWitnessInput([]))

        return Transaction(
            inputs=inputs,
            outputs=outputs,
            locktime=unsigned_tx.locktime,
            version=unsigned_tx.version,
            has_segwit=has_witness,
            witnesses=witnesses,
        )


def _order_sigs_for_multisig(
    partial_sigs: dict[bytes, bytes],
    script_pubkeys: list[str],
    m: int,
) -> list[bytes]:
    """Order partial signatures to match the pubkey order in a multisig script.

    Returns m signatures ordered by their pubkey position in the script.
    """
    ordered = []
    for pk_hex in script_pubkeys:
        pk_bytes = h_to_b(pk_hex)
        if pk_bytes in partial_sigs:
            ordered.append(partial_sigs[pk_bytes])
    if len(ordered) < m:
        raise ValueError(
            f"Not enough signatures for multisig: have {len(ordered)}, need {m}"
        )
    return ordered[:m]
