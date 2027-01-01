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

"""Minimal BIP-32/BIP-39 HD wallet support.

This module intentionally implements only the functionality used by
bitcoinutils: deriving private keys from a mnemonic or an extended private key
and returning them as :class:`bitcoinutils.keys.PrivateKey` objects or as
extended keys.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import unicodedata
from typing import Optional, Union

from base58check import b58decode, b58encode  # type: ignore

from bitcoinutils.bip39_english import ENGLISH_WORDS
from bitcoinutils.keys import PrivateKey
from bitcoinutils.ripemd160 import ripemd160
from bitcoinutils.setup import get_network
from bitcoinutils.utils import h_to_b


_HARDENED_OFFSET = 0x80000000
_EXTENDED_KEY_PAYLOAD_LENGTH = 78
_XPRV_VERSION = bytes.fromhex("0488ade4")
_TPRV_VERSION = bytes.fromhex("04358394")
_XPUB_VERSION = bytes.fromhex("0488b21e")
_TPUB_VERSION = bytes.fromhex("043587cf")

# Order of the secp256k1 generator point.
_SECP256K1_ORDER = int(
    "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16
)


def _normalize_bip39_text(text: str) -> str:
    """Normalize mnemonic/passphrase text as required by BIP-39."""

    return unicodedata.normalize("NFKD", text)


def _check_mnemonic(mnemonic: str) -> None:
    """Check the words and the checksum of an English BIP-39 mnemonic.

    Any text gives a seed, so without this check a typo gives another wallet.
    """

    words = _normalize_bip39_text(mnemonic).split(" ")
    if len(words) not in (12, 15, 18, 21, 24):
        raise ValueError(
            "A mnemonic has 12, 15, 18, 21 or 24 words separated by single "
            f"spaces, not {len(words)}"
        )

    # each word stands for 11 bits
    bits = ""
    for position, word in enumerate(words, start=1):
        if word not in ENGLISH_WORDS:
            raise ValueError(
                f"Word {position} of the mnemonic is not in the English BIP-39 "
                "word list"
            )
        bits += f"{ENGLISH_WORDS.index(word):011b}"

    # the bits are the entropy followed by its checksum, which is the first bits
    # of the entropy's SHA-256, 1 for every 32 bits of entropy
    checksum_length = len(bits) // 33
    entropy = int(bits[:-checksum_length], 2).to_bytes(checksum_length * 4, "big")
    first_hash_byte = hashlib.sha256(entropy).digest()[0]
    if bits[-checksum_length:] != f"{first_hash_byte:08b}"[:checksum_length]:
        raise ValueError(
            "Invalid mnemonic checksum: a word is wrong or in the wrong position"
        )


def entropy_to_mnemonic(entropy: Union[str, bytes]) -> str:
    """Return the English BIP-39 mnemonic of some entropy (hex string or bytes).

    The entropy has 16, 20, 24, 28 or 32 bytes, for 12 to 24 words.
    """

    if isinstance(entropy, str):
        entropy = h_to_b(entropy)
    if len(entropy) not in (16, 20, 24, 28, 32):
        raise ValueError("The entropy has 16, 20, 24, 28 or 32 bytes")

    # the checksum is the first bits of the entropy's SHA-256, 1 for every 32
    # bits of entropy, and each word stands for 11 bits
    checksum_length = len(entropy) // 4
    first_hash_byte = hashlib.sha256(entropy).digest()[0]
    bits = "".join(f"{byte:08b}" for byte in entropy)
    bits += f"{first_hash_byte:08b}"[:checksum_length]
    return " ".join(
        ENGLISH_WORDS[int(bits[i : i + 11], 2)] for i in range(0, len(bits), 11)
    )


def generate_mnemonic(words: int = 12) -> str:
    """Return a new random English BIP-39 mnemonic of 12, 15, 18, 21 or 24 words."""

    if words not in (12, 15, 18, 21, 24):
        raise ValueError("A mnemonic has 12, 15, 18, 21 or 24 words")
    return entropy_to_mnemonic(secrets.token_bytes(words * 4 // 3))


def _pbkdf2_hmac_sha512(password: bytes, salt: bytes, iterations: int) -> bytes:
    """Derive a 64-byte key from a password with PBKDF2-HMAC-SHA512 (RFC 8018).

    PBKDF2 repeats HMAC many times, so that guessing passwords becomes slow. Each
    HMAC takes the previous result as its message, and all results are XORed.

    Python normally has this as ``hashlib.pbkdf2_hmac``, but that needs OpenSSL.
    This version is for where it is missing, like Pyodide (Python in the browser).
    """

    # PBKDF2 creates its output in blocks as long as the hash. 64 bytes are just
    # one block of SHA-512, so only block number 1 is needed
    block_number = (1).to_bytes(4, "big")
    previous = hmac.new(password, salt + block_number, hashlib.sha512).digest()
    result = int.from_bytes(previous, "big")
    for _ in range(iterations - 1):
        previous = hmac.new(password, previous, hashlib.sha512).digest()
        result ^= int.from_bytes(previous, "big")
    return result.to_bytes(64, "big")


def _mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """Create a BIP-39 seed from a mnemonic and an optional passphrase."""

    password = _normalize_bip39_text(mnemonic).encode("utf-8")
    salt = ("mnemonic" + _normalize_bip39_text(passphrase)).encode("utf-8")
    if hasattr(hashlib, "pbkdf2_hmac"):
        return hashlib.pbkdf2_hmac("sha512", password, salt, 2048)
    return _pbkdf2_hmac_sha512(password, salt, 2048)


def _decode_base58check(data: str) -> bytes:
    """Decode Base58Check and verify the checksum."""

    decoded = b58decode(data.encode("utf-8"))
    if len(decoded) < 4:
        raise ValueError("Invalid Base58Check data")

    payload = decoded[:-4]
    checksum = decoded[-4:]
    expected = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if checksum != expected:
        raise ValueError("Invalid Base58Check checksum")
    return payload


def _parse_xprivate_key(xprivate_key: str) -> tuple[bytes, bytes]:
    """Return ``(private_key, chain_code)`` from an xprv/tprv string."""

    payload = _decode_base58check(xprivate_key)
    if len(payload) != _EXTENDED_KEY_PAYLOAD_LENGTH:
        raise ValueError("Invalid extended private key length")

    version = payload[:4]
    if version not in (_XPRV_VERSION, _TPRV_VERSION):
        raise ValueError("Unsupported extended private key version")

    # like Bitcoin Core, a master key (depth 0) must have a zero parent
    # fingerprint and a zero child number (BIP-32 test vector 5)
    depth = payload[4]
    if depth == 0 and (payload[5:9] != b"\x00" * 4 or payload[9:13] != b"\x00" * 4):
        raise ValueError("Invalid extended private key: depth 0 must be a master key")

    key_data = payload[45:78]
    if key_data[0] != 0:
        raise ValueError("Invalid extended private key payload")

    private_key = key_data[1:]
    _validate_private_key(private_key)
    chain_code = payload[13:45]
    return private_key, chain_code


def _master_key_from_seed(seed: bytes) -> tuple[bytes, bytes]:
    """Create BIP-32 master private key and chain code from a BIP-39 seed."""

    digest = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    private_key = digest[:32]
    chain_code = digest[32:]
    _validate_private_key(private_key)
    return private_key, chain_code


def _validate_private_key(private_key: bytes) -> None:
    if len(private_key) != 32:
        raise ValueError("Private key must be 32 bytes")
    value = int.from_bytes(private_key, "big")
    if value == 0 or value >= _SECP256K1_ORDER:
        raise ValueError("Invalid private key")


def _parse_path(path: str) -> list[int]:
    """Parse derivation paths like ``m/44'/1'/0'/0/3``."""

    if path in ("m", "M"):
        return []
    if not path or path[0] not in ("m", "M") or not path.startswith(("m/", "M/")):
        raise ValueError("Derivation path must start with 'm/'")

    indexes: list[int] = []
    for raw_component in path.split("/")[1:]:
        if raw_component == "":
            raise ValueError("Derivation path contains an empty component")

        hardened = raw_component[-1] in ("'", "h", "H")
        component = raw_component[:-1] if hardened else raw_component
        if not component.isdigit():
            raise ValueError(f"Invalid derivation path component: {raw_component}")

        index = int(component)
        if index >= _HARDENED_OFFSET:
            raise ValueError("Derivation path index is too large")
        if hardened:
            index += _HARDENED_OFFSET
        indexes.append(index)

    return indexes


def _derive_child_private_key(
    parent_private_key: bytes, parent_chain_code: bytes, index: int
) -> tuple[bytes, bytes]:
    """Derive one BIP-32 private child key."""

    if index >= _HARDENED_OFFSET:
        data = b"\x00" + parent_private_key + index.to_bytes(4, "big")
    else:
        parent_public_key = h_to_b(
            PrivateKey(b=parent_private_key).get_public_key().to_hex(compressed=True)
        )
        data = parent_public_key + index.to_bytes(4, "big")

    digest = hmac.new(parent_chain_code, data, hashlib.sha512).digest()
    left = int.from_bytes(digest[:32], "big")
    if left >= _SECP256K1_ORDER:
        raise ValueError("Invalid child private key")

    parent = int.from_bytes(parent_private_key, "big")
    child = (left + parent) % _SECP256K1_ORDER
    if child == 0:
        raise ValueError("Invalid child private key")

    return child.to_bytes(32, "big"), digest[32:]


def _encode_base58check(payload: bytes) -> str:
    """Encode with Base58Check."""

    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return b58encode(payload + checksum).decode("utf-8")


def _public_key_bytes(private_key: bytes) -> bytes:
    """Return the compressed public key of a private key."""

    return h_to_b(PrivateKey(b=private_key).get_public_key().to_hex(compressed=True))


def _derive_path(
    root_private_key: bytes, root_chain_code: bytes, path: str
) -> tuple[bytes, bytes]:
    """Derive an absolute BIP-32 path from root private key material."""

    private_key = root_private_key
    chain_code = root_chain_code
    for index in _parse_path(path):
        private_key, chain_code = _derive_child_private_key(
            private_key, chain_code, index
        )
    return private_key, chain_code


class HDWallet:
    """Minimal HD wallet wrapper used by bitcoinutils examples and tests.

    The wrapper supports deriving Bitcoin private keys from a BIP-39 mnemonic
    or an extended private key. It does not implement the full external
    ``hdwallet`` package API.

    A mnemonic must be a valid English one, otherwise a ``ValueError`` is raised.
    Pass ``check_mnemonic=False`` for other languages, or for a wallet that was
    created from a text that is not a valid mnemonic.

    The optional BIP-39 ``passphrase`` (sometimes called the 25th word) is
    used with the mnemonic to create the seed. It is empty by default.
    """

    def __init__(
        self,
        xprivate_key: Optional[str] = None,
        path: Optional[str] = None,
        mnemonic: Optional[str] = None,
        passphrase: str = "",
        check_mnemonic: bool = True,
    ):
        if mnemonic and xprivate_key:
            raise ValueError("Pass either mnemonic or xprivate_key, not both")
        if passphrase and not mnemonic:
            raise ValueError("A passphrase can only be used with a mnemonic")

        self._root_private_key: Optional[bytes] = None
        self._root_chain_code: Optional[bytes] = None
        self._private_key: Optional[bytes] = None
        self._chain_code: Optional[bytes] = None
        # where the root key is in its tree, as an extended key gives it
        self._root_testnet = get_network() != "mainnet"
        self._root_depth = 0
        self._root_parent_fingerprint = b"\x00" * 4
        self._root_child_number = b"\x00" * 4
        self._path: list[int] = []

        if mnemonic:
            if check_mnemonic:
                _check_mnemonic(mnemonic)
            self._root_private_key, self._root_chain_code = _master_key_from_seed(
                _mnemonic_to_seed(mnemonic, passphrase)
            )
            self._private_key = self._root_private_key
            self._chain_code = self._root_chain_code
            if path is not None:
                self.from_path(path)

        if xprivate_key:
            if path is None:
                raise ValueError("Path must be provided with xprivate key")
            self._root_private_key, self._root_chain_code = _parse_xprivate_key(
                xprivate_key
            )
            payload = _decode_base58check(xprivate_key)
            self._root_testnet = payload[:4] == _TPRV_VERSION
            self._root_depth = payload[4]
            self._root_parent_fingerprint = payload[5:9]
            self._root_child_number = payload[9:13]
            self.from_path(path)

    @classmethod
    def from_mnemonic(
        cls, mnemonic: str, passphrase: str = "", check_mnemonic: bool = True
    ):
        """Instantiate from a BIP-39 mnemonic code and an optional passphrase."""

        return cls(
            mnemonic=mnemonic, passphrase=passphrase, check_mnemonic=check_mnemonic
        )

    @classmethod
    def from_seed(cls, seed: Union[str, bytes], path: Optional[str] = None):
        """Instantiate from a BIP-32 seed (hex string or bytes), for example a
        BIP-39 seed or the seed of the BIP-32 test vectors."""

        if isinstance(seed, str):
            seed = h_to_b(seed)
        # BIP-32 seeds are between 128 and 512 bits
        if not 16 <= len(seed) <= 64:
            raise ValueError("A BIP-32 seed has 16 to 64 bytes")

        hdw = cls()
        hdw._root_private_key, hdw._root_chain_code = _master_key_from_seed(seed)
        hdw._private_key = hdw._root_private_key
        hdw._chain_code = hdw._root_chain_code
        if path is not None:
            hdw.from_path(path)
        return hdw

    @classmethod
    def from_xprivate_key(cls, xprivate_key: str, path: Optional[str] = None):
        """Instantiate from an extended private key and derivation path."""

        if path is None:
            raise ValueError("Path must be provided with xprivate key")
        return cls(xprivate_key=xprivate_key, path=path)

    def from_path(self, path: str):
        """Derive and select a private key from an absolute BIP-32 path."""

        if self._root_private_key is None or self._root_chain_code is None:
            raise ValueError("No mnemonic or extended private key available")
        self._private_key, self._chain_code = _derive_path(
            self._root_private_key, self._root_chain_code, path
        )
        self._path = _parse_path(path)

    def get_private_key(self):
        """Return a PrivateKey object used throughout bitcoinutils."""

        if self._private_key is None:
            raise ValueError("No private key has been derived")
        return PrivateKey(b=self._private_key)

    def _extended_key(self, private: bool) -> str:
        """Serialize the selected key as BIP-32 describes."""

        if self._private_key is None or self._chain_code is None:
            raise ValueError("No private key has been derived")
        assert self._root_private_key is not None
        assert self._root_chain_code is not None

        depth = self._root_depth + len(self._path)
        if depth > 255:
            raise ValueError("An extended key has a depth of at most 255")
        if self._path:
            parent_private_key = self._root_private_key
            parent_chain_code = self._root_chain_code
            for index in self._path[:-1]:
                parent_private_key, parent_chain_code = _derive_child_private_key(
                    parent_private_key, parent_chain_code, index
                )
            parent_fingerprint = ripemd160(
                hashlib.sha256(_public_key_bytes(parent_private_key)).digest()
            )[:4]
            child_number = self._path[-1].to_bytes(4, "big")
        else:
            parent_fingerprint = self._root_parent_fingerprint
            child_number = self._root_child_number

        if private:
            version = _TPRV_VERSION if self._root_testnet else _XPRV_VERSION
            key_data = b"\x00" + self._private_key
        else:
            version = _TPUB_VERSION if self._root_testnet else _XPUB_VERSION
            key_data = _public_key_bytes(self._private_key)
        return _encode_base58check(
            version
            + bytes([depth])
            + parent_fingerprint
            + child_number
            + self._chain_code
            + key_data
        )

    def get_xprivate_key(self) -> str:
        """Return the selected key as an extended private key (xprv or tprv)."""

        return self._extended_key(private=True)

    def get_xpublic_key(self) -> str:
        """Return the selected key as an extended public key (xpub or tpub)."""

        return self._extended_key(private=False)
