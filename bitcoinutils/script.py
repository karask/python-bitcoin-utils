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

import copy
import hashlib
import struct
from typing import Any, Optional, Union

from bitcoinutils.ripemd160 import ripemd160
from bitcoinutils.utils import b_to_h, h_to_b

# import bitcoinutils.keys


# Bitcoin's op codes. Complete list at: https://en.bitcoin.it/wiki/Script
# Disabled, reserved and unassigned op codes are included as well so that
# scripts using them can be parsed with Script.from_raw() and serialized back
# unchanged.
OP_CODES = {
    # constants
    "OP_0": b"\x00",
    "OP_FALSE": b"\x00",
    "OP_PUSHDATA1": b"\x4c",
    "OP_PUSHDATA2": b"\x4d",
    "OP_PUSHDATA4": b"\x4e",
    "OP_1NEGATE": b"\x4f",
    "OP_RESERVED": b"\x50",
    "OP_1": b"\x51",
    "OP_TRUE": b"\x51",
    "OP_2": b"\x52",
    "OP_3": b"\x53",
    "OP_4": b"\x54",
    "OP_5": b"\x55",
    "OP_6": b"\x56",
    "OP_7": b"\x57",
    "OP_8": b"\x58",
    "OP_9": b"\x59",
    "OP_10": b"\x5a",
    "OP_11": b"\x5b",
    "OP_12": b"\x5c",
    "OP_13": b"\x5d",
    "OP_14": b"\x5e",
    "OP_15": b"\x5f",
    "OP_16": b"\x60",
    # flow control
    "OP_NOP": b"\x61",
    "OP_VER": b"\x62",
    "OP_IF": b"\x63",
    "OP_NOTIF": b"\x64",
    "OP_VERIF": b"\x65",
    "OP_VERNOTIF": b"\x66",
    "OP_ELSE": b"\x67",
    "OP_ENDIF": b"\x68",
    "OP_VERIFY": b"\x69",
    "OP_RETURN": b"\x6a",
    # stack
    "OP_TOALTSTACK": b"\x6b",
    "OP_FROMALTSTACK": b"\x6c",
    "OP_IFDUP": b"\x73",
    "OP_DEPTH": b"\x74",
    "OP_DROP": b"\x75",
    "OP_DUP": b"\x76",
    "OP_NIP": b"\x77",
    "OP_OVER": b"\x78",
    "OP_PICK": b"\x79",
    "OP_ROLL": b"\x7a",
    "OP_ROT": b"\x7b",
    "OP_SWAP": b"\x7c",
    "OP_TUCK": b"\x7d",
    "OP_2DROP": b"\x6d",
    "OP_2DUP": b"\x6e",
    "OP_3DUP": b"\x6f",
    "OP_2OVER": b"\x70",
    "OP_2ROT": b"\x71",
    "OP_2SWAP": b"\x72",
    # splice
    "OP_CAT": b"\x7e",
    "OP_SUBSTR": b"\x7f",
    "OP_LEFT": b"\x80",
    "OP_RIGHT": b"\x81",
    "OP_SIZE": b"\x82",
    # bitwise logic
    "OP_INVERT": b"\x83",
    "OP_AND": b"\x84",
    "OP_OR": b"\x85",
    "OP_XOR": b"\x86",
    "OP_EQUAL": b"\x87",
    "OP_EQUALVERIFY": b"\x88",
    "OP_RESERVED1": b"\x89",
    "OP_RESERVED2": b"\x8a",
    # arithmetic
    "OP_1ADD": b"\x8b",
    "OP_1SUB": b"\x8c",
    "OP_2MUL": b"\x8d",
    "OP_2DIV": b"\x8e",
    "OP_NEGATE": b"\x8f",
    "OP_ABS": b"\x90",
    "OP_NOT": b"\x91",
    "OP_0NOTEQUAL": b"\x92",
    "OP_ADD": b"\x93",
    "OP_SUB": b"\x94",
    "OP_MUL": b"\x95",
    "OP_DIV": b"\x96",
    "OP_MOD": b"\x97",
    "OP_LSHIFT": b"\x98",
    "OP_RSHIFT": b"\x99",
    "OP_BOOLAND": b"\x9a",
    "OP_BOOLOR": b"\x9b",
    "OP_NUMEQUAL": b"\x9c",
    "OP_NUMEQUALVERIFY": b"\x9d",
    "OP_NUMNOTEQUAL": b"\x9e",
    "OP_LESSTHAN": b"\x9f",
    "OP_GREATERTHAN": b"\xa0",
    "OP_LESSTHANOREQUAL": b"\xa1",
    "OP_GREATERTHANOREQUAL": b"\xa2",
    "OP_MIN": b"\xa3",
    "OP_MAX": b"\xa4",
    "OP_WITHIN": b"\xa5",
    # crypto
    "OP_RIPEMD160": b"\xa6",
    "OP_SHA1": b"\xa7",
    "OP_SHA256": b"\xa8",
    "OP_HASH160": b"\xa9",
    "OP_HASH256": b"\xaa",
    "OP_CODESEPARATOR": b"\xab",
    "OP_CHECKSIG": b"\xac",
    "OP_CHECKSIGVERIFY": b"\xad",
    "OP_CHECKMULTISIG": b"\xae",
    "OP_CHECKMULTISIGVERIFY": b"\xaf",
    "OP_CHECKSIGADD": b"\xba",             # added this new OPCODE
    # locktime
    "OP_NOP2": b"\xb1",
    "OP_CHECKLOCKTIMEVERIFY": b"\xb1",
    "OP_NOP3": b"\xb2",
    "OP_CHECKSEQUENCEVERIFY": b"\xb2",
    # expansion
    "OP_NOP1": b"\xb0",
    "OP_NOP4": b"\xb3",
    "OP_NOP5": b"\xb4",
    "OP_NOP6": b"\xb5",
    "OP_NOP7": b"\xb6",
    "OP_NOP8": b"\xb7",
    "OP_NOP9": b"\xb8",
    "OP_NOP10": b"\xb9",
    # unassigned, named by their decimal value (OP_SUCCESSx in tapscript, BIP-342)
    **{f"OP_UNKNOWN{i}": bytes([i]) for i in range(0xBB, 0xFF)},
    "OP_INVALIDOPCODE": b"\xff",
}

CODE_OPS = {
    # constants
    b"\x00": "OP_0",
    b"\x4c": "OP_PUSHDATA1",
    b"\x4d": "OP_PUSHDATA2",
    b"\x4e": "OP_PUSHDATA4",
    b"\x4f": "OP_1NEGATE",
    b"\x50": "OP_RESERVED",
    b"\x51": "OP_1",
    b"\x52": "OP_2",
    b"\x53": "OP_3",
    b"\x54": "OP_4",
    b"\x55": "OP_5",
    b"\x56": "OP_6",
    b"\x57": "OP_7",
    b"\x58": "OP_8",
    b"\x59": "OP_9",
    b"\x5a": "OP_10",
    b"\x5b": "OP_11",
    b"\x5c": "OP_12",
    b"\x5d": "OP_13",
    b"\x5e": "OP_14",
    b"\x5f": "OP_15",
    b"\x60": "OP_16",
    # flow control
    b"\x61": "OP_NOP",
    b"\x62": "OP_VER",
    b"\x63": "OP_IF",
    b"\x64": "OP_NOTIF",
    b"\x65": "OP_VERIF",
    b"\x66": "OP_VERNOTIF",
    b"\x67": "OP_ELSE",
    b"\x68": "OP_ENDIF",
    b"\x69": "OP_VERIFY",
    b"\x6a": "OP_RETURN",
    # stack
    b"\x6b": "OP_TOALTSTACK",
    b"\x6c": "OP_FROMALTSTACK",
    b"\x73": "OP_IFDUP",
    b"\x74": "OP_DEPTH",
    b"\x75": "OP_DROP",
    b"\x76": "OP_DUP",
    b"\x77": "OP_NIP",
    b"\x78": "OP_OVER",
    b"\x79": "OP_PICK",
    b"\x7a": "OP_ROLL",
    b"\x7b": "OP_ROT",
    b"\x7c": "OP_SWAP",
    b"\x7d": "OP_TUCK",
    b"\x6d": "OP_2DROP",
    b"\x6e": "OP_2DUP",
    b"\x6f": "OP_3DUP",
    b"\x70": "OP_2OVER",
    b"\x71": "OP_2ROT",
    b"\x72": "OP_2SWAP",
    # splice
    b"\x7e": "OP_CAT",
    b"\x7f": "OP_SUBSTR",
    b"\x80": "OP_LEFT",
    b"\x81": "OP_RIGHT",
    b"\x82": "OP_SIZE",
    # bitwise logic
    b"\x83": "OP_INVERT",
    b"\x84": "OP_AND",
    b"\x85": "OP_OR",
    b"\x86": "OP_XOR",
    b"\x87": "OP_EQUAL",
    b"\x88": "OP_EQUALVERIFY",
    b"\x89": "OP_RESERVED1",
    b"\x8a": "OP_RESERVED2",
    # arithmetic
    b"\x8b": "OP_1ADD",
    b"\x8c": "OP_1SUB",
    b"\x8d": "OP_2MUL",
    b"\x8e": "OP_2DIV",
    b"\x8f": "OP_NEGATE",
    b"\x90": "OP_ABS",
    b"\x91": "OP_NOT",
    b"\x92": "OP_0NOTEQUAL",
    b"\x93": "OP_ADD",
    b"\x94": "OP_SUB",
    b"\x95": "OP_MUL",
    b"\x96": "OP_DIV",
    b"\x97": "OP_MOD",
    b"\x98": "OP_LSHIFT",
    b"\x99": "OP_RSHIFT",
    b"\x9a": "OP_BOOLAND",
    b"\x9b": "OP_BOOLOR",
    b"\x9c": "OP_NUMEQUAL",
    b"\x9d": "OP_NUMEQUALVERIFY",
    b"\x9e": "OP_NUMNOTEQUAL",
    b"\x9f": "OP_LESSTHAN",
    b"\xa0": "OP_GREATERTHAN",
    b"\xa1": "OP_LESSTHANOREQUAL",
    b"\xa2": "OP_GREATERTHANOREQUAL",
    b"\xa3": "OP_MIN",
    b"\xa4": "OP_MAX",
    b"\xa5": "OP_WITHIN",
    # crypto
    b"\xa6": "OP_RIPEMD160",
    b"\xa7": "OP_SHA1",
    b"\xa8": "OP_SHA256",
    b"\xa9": "OP_HASH160",
    b"\xaa": "OP_HASH256",
    b"\xab": "OP_CODESEPARATOR",
    b"\xac": "OP_CHECKSIG",
    b"\xad": "OP_CHECKSIGVERIFY",
    b"\xae": "OP_CHECKMULTISIG",
    b"\xaf": "OP_CHECKMULTISIGVERIFY",
    b"\xba": "OP_CHECKSIGADD", # added this new OPCODE
    # locktime
    # This used to be OP_NOP2
    b"\xb1": "OP_CHECKLOCKTIMEVERIFY",  
    # This used to be OP_NOP3
    b"\xb2": "OP_CHECKSEQUENCEVERIFY",  
    # expansion
    b"\xb0": "OP_NOP1",
    b"\xb3": "OP_NOP4",
    b"\xb4": "OP_NOP5",
    b"\xb5": "OP_NOP6",
    b"\xb6": "OP_NOP7",
    b"\xb7": "OP_NOP8",
    b"\xb8": "OP_NOP9",
    b"\xb9": "OP_NOP10",
    # unassigned, named by their decimal value (OP_SUCCESSx in tapscript, BIP-342)
    **{bytes([i]): f"OP_UNKNOWN{i}" for i in range(0xBB, 0xFF)},
    b"\xff": "OP_INVALIDOPCODE",
}


class Script:
    """Represents any script in Bitcoin

    A Script contains just a list of OP_CODES and also knows how to serialize
    into bytes

    Attributes
    ----------
    script : list
        the list with all the script OP_CODES and data

    Methods
    -------
    to_bytes()
        returns a serialized byte version of the script

    to_hex()
        returns a serialized version of the script in hex

    get_script()
        returns the list of strings that makes up this script

    copy()
        creates a copy of the object (classmethod)

    from_raw()

    to_p2sh_script_pub_key()
        converts script to p2sh scriptPubKey (locking script)

    to_p2wsh_script_pub_key()
        converts script to p2wsh scriptPubKey (locking script)

    Raises
    ------
    ValueError
        If string data is too large or integer is negative
    """

    def __init__(self, script: list[Any]):
        """See Script description"""

        self.script: list[Any] = script
        # set by from_raw(): the bytes the script was parsed from and the
        # commands parsed from them (see to_bytes())
        self._raw: Optional[bytes] = None
        self._raw_commands: list[Any] = []

    @classmethod
    def copy(cls, script: "Script") -> "Script":
        """Deep copy of Script"""
        scripts = copy.deepcopy(script.script)
        script_copy = cls(scripts)
        script_copy._raw = script._raw
        script_copy._raw_commands = list(script._raw_commands)
        return script_copy

    def _op_push_data(self, data: str) -> bytes:
        """Converts data to appropriate OP_PUSHDATA OP code including length

        0x01-0x4b           -> just length plus data bytes
        0x4c-0xff           -> OP_PUSHDATA1 plus 1-byte-length plus data bytes
        0x0100-0xffff       -> OP_PUSHDATA2 plus 2-byte-length plus data bytes
        0x010000-0xffffffff -> OP_PUSHDATA4 plus 4-byte-length plus data bytes

        Also note that according to standarardness rules (BIP-62) the minimum
        possible PUSHDATA operator must be used!
        """
        data_bytes = h_to_b(data)

        if len(data_bytes) < 0x4C:
            return bytes([len(data_bytes)]) + data_bytes
        elif len(data_bytes) <= 0xFF:
            return b"\x4c" + bytes([len(data_bytes)]) + data_bytes
        elif len(data_bytes) <= 0xFFFF:
            return b"\x4d" + struct.pack("<H", len(data_bytes)) + data_bytes
        elif len(data_bytes) <= 0xFFFFFFFF:
            return b"\x4e" + struct.pack("<I", len(data_bytes)) + data_bytes
        else:
            raise ValueError("Data too large. Cannot push into script")

    def _push_integer(self, integer: int) -> bytes:
        """Converts integer to bytes; as signed little-endian integer

        Uses the sign and magnitude encoding of Bitcoin Core's CScriptNum,
        so -1 is 0x81 and -128 is 0x8080.
        """

        negative = integer < 0
        magnitude = abs(integer)

        # bytes required to represent the magnitude
        number_of_bytes = (magnitude.bit_length() + 7) // 8

        # convert to little-endian bytes
        integer_bytes = magnitude.to_bytes(number_of_bytes, byteorder="little")

        # the top bit of the last byte is the sign, if the magnitude already
        # uses it add a byte for the sign, else set it for negative numbers
        if magnitude & (1 << number_of_bytes * 8 - 1):
            integer_bytes += b"\x80" if negative else b"\x00"
        elif negative:
            integer_bytes = integer_bytes[:-1] + bytes([integer_bytes[-1] | 0x80])

        return self._op_push_data(b_to_h(integer_bytes))

    def to_bytes(self) -> bytes:
        """Converts the script to bytes

        If an OP code the appropriate byte is included according to:
        https://en.bitcoin.it/wiki/Script
        If not consider it data (signature, public key, public key hash, etc.) and
        and include with appropriate OP_PUSHDATA OP code plus length

        A script created with from_raw() is converted back to the exact bytes it
        was parsed from while its commands are unchanged. Those bytes can push
        data in ways the commands do not record, e.g. with a larger OP_PUSHDATA
        than needed or with a push cut short by the end of the script.
        """
        if self._raw is not None and self.script == self._raw_commands:
            return self._raw

        script_bytes = b""
        for token in self.script:
            # add op codes directly
            if token in OP_CODES:
                script_bytes += OP_CODES[token]
            # if integer between 0 and 16 add the appropriate op code
            elif isinstance(token, int) and token >= 0 and token <= 16:
                script_bytes += OP_CODES["OP_" + str(token)]
            elif isinstance(token, int) and token == -1:
                script_bytes += OP_CODES["OP_1NEGATE"]
            # it is data, so add accordingly
            else:
                if isinstance(token, int):
                    script_bytes += self._push_integer(token)
                else:
                    script_bytes += self._op_push_data(token)

        return script_bytes

    def to_hex(self) -> str:
        """Converts the script to hexadecimal"""
        return b_to_h(self.to_bytes())

    @staticmethod
    def from_raw(scriptrawhex: Union[str, bytes], has_segwit: bool = False):
        """Import a Script commands list from raw hexadecimal data.

        Parameters
        ----------
        scriptrawhex : str or bytes
            The raw script as hexadecimal text or bytes.
        has_segwit : bool
            Ignored; kept for backward compatibility. Scripts are parsed the
            same way regardless of the transaction's serialization format.
        """
        if isinstance(scriptrawhex, str):
            scriptraw = h_to_b(scriptrawhex)
        elif isinstance(scriptrawhex, bytes):
            scriptraw = scriptrawhex
        else:
            raise TypeError("Input must be a hexadecimal string or bytes")
        
        commands = []
        index = 0

        while index < len(scriptraw):
            byte = scriptraw[index]
            # 0x01-0x4b push data directly; the op code is the number of bytes
            if 0x01 <= byte <= 0x4B:
                index = index + 1
                commands.append(scriptraw[index : index + byte].hex())
                index = index + byte
            # any other byte is an op code (CODE_OPS contains all of them)
            else:
                if (
                    bytes([byte]) != b"\x4c"
                    and bytes([byte]) != b"\x4d"
                    and bytes([byte]) != b"\x4e"
                ):
                    commands.append(CODE_OPS[bytes([byte])])
                index = index + 1
                # handle the 3 special bytes 0x4c,0x4d,0x4e
                if bytes([byte]) == b"\x4c":
                    bytes_to_read = int.from_bytes(
                        scriptraw[index : index + 1], "little"
                    )
                    index = index + 1
                    commands.append(scriptraw[index : index + bytes_to_read].hex())
                    index = index + bytes_to_read
                elif bytes([byte]) == b"\x4d":
                    bytes_to_read = int.from_bytes(
                        scriptraw[index : index + 2], "little"
                    )
                    index = index + 2
                    commands.append(scriptraw[index : index + bytes_to_read].hex())
                    index = index + bytes_to_read
                elif bytes([byte]) == b"\x4e":
                    bytes_to_read = int.from_bytes(
                        scriptraw[index : index + 4], "little"
                    )
                    index = index + 4
                    commands.append(scriptraw[index : index + bytes_to_read].hex())
                    index = index + bytes_to_read

        script = Script(script=commands)
        script._raw = scriptraw
        # a copy, since script.script is the commands list itself
        script._raw_commands = list(commands)
        return script

    def get_script(self) -> list[Any]:
        """Returns script as array of strings"""
        return self.script

    def to_p2sh_script_pub_key(self) -> "Script":
        """Converts script to p2sh scriptPubKey (locking script)

        Calculates hash160 of the script and uses it to construct a P2SH script.
        """

        script_hash160 = ripemd160(hashlib.sha256(self.to_bytes()).digest())
        hex_hash160 = b_to_h(script_hash160)
        return Script(["OP_HASH160", hex_hash160, "OP_EQUAL"])

    def to_p2wsh_script_pub_key(self) -> "Script":
        """Converts script to p2wsh scriptPubKey (locking script)

        Calculates the sha256 of the script and uses it to construct a P2WSH script.
        """
        sha256 = hashlib.sha256(self.to_bytes()).digest()
        return Script(["OP_0", b_to_h(sha256)])

    def __str__(self) -> str:
        return str(self.script)

    def __repr__(self) -> str:
        return self.__str__()

    def __eq__(self, _other: object) -> bool:
        if not isinstance(_other, Script):
            return False
        return self.script == _other.script


def is_p2pkh(script: Script) -> bool:
    """Returns True for a P2PKH scriptPubKey."""

    s = script.script
    return (
        len(s) == 5
        and s[0] == "OP_DUP"
        and s[1] == "OP_HASH160"
        and isinstance(s[2], str)
        and len(s[2]) == 40
        and s[3] == "OP_EQUALVERIFY"
        and s[4] == "OP_CHECKSIG"
    )


def is_p2sh(script: Script) -> bool:
    """Returns True for OP_HASH160 <20-byte-hash> OP_EQUAL."""

    s = script.script
    return (
        len(s) == 3
        and s[0] == "OP_HASH160"
        and isinstance(s[1], str)
        and len(s[1]) == 40
        and s[2] == "OP_EQUAL"
    )


def is_p2wpkh(script: Script) -> bool:
    """Returns True for OP_0 <20-byte-hash>."""

    s = script.script
    return (
        len(s) == 2
        and s[0] == "OP_0"
        and isinstance(s[1], str)
        and len(s[1]) == 40
    )


def is_p2wsh(script: Script) -> bool:
    """Returns True for OP_0 <32-byte-hash>."""

    s = script.script
    return (
        len(s) == 2
        and s[0] == "OP_0"
        and isinstance(s[1], str)
        and len(s[1]) == 64
    )


def is_p2tr(script: Script) -> bool:
    """Returns True for OP_1 <32-byte-key>."""

    s = script.script
    return (
        len(s) == 2
        and s[0] == "OP_1"
        and isinstance(s[1], str)
        and len(s[1]) == 64
    )
