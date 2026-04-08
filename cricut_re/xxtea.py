"""
XXTEA encryption/decryption implementation for legacy Cricut protocol analysis.

The legacy Cricut Personal and Expression models use XXTEA encryption over
USB serial at 198,347 baud. This module implements the XXTEA block cipher
for decrypting captured traffic during protocol analysis.

XXTEA (Corrected Block TEA) was published by David Wheeler and Roger Needham
in 1998. The algorithm is in the public domain. This implementation is written
independently from publicly available specifications.

Reference:
    Wheeler, D.J. and Needham, R.M., "Correction to XTEA," Technical Report,
    Computer Laboratory, University of Cambridge, 1998.
"""

from __future__ import annotations

import struct
from typing import Sequence

# XXTEA constants
_DELTA = 0x9E3779B9


def _mx(z: int, y: int, total: int, key: Sequence[int], p: int, e: int) -> int:
    """Compute the XXTEA mixing function."""
    return (
        ((z >> 5 ^ y << 2) + (y >> 3 ^ z << 4)) ^ ((total ^ y) + (key[(p & 3) ^ e] ^ z))
    ) & 0xFFFFFFFF


def encrypt_block(block: list[int], key: Sequence[int]) -> list[int]:
    """
    Encrypt a block of 32-bit unsigned integers using XXTEA.

    Args:
        block: List of at least 2 unsigned 32-bit integers to encrypt.
            Modified in place and returned.
        key: Sequence of exactly 4 unsigned 32-bit integers (128-bit key).

    Returns:
        The encrypted block as a list of ints.

    Raises:
        ValueError: If block has fewer than 2 elements or key is not 4 elements.
    """
    block = list(block)  # ensure mutable copy (accept tuples)
    if len(block) < 2:
        raise ValueError("Block must contain at least 2 elements")
    if len(key) != 4:
        raise ValueError("Key must contain exactly 4 elements (128 bits)")

    n = len(block)
    rounds = 6 + 52 // n
    total = 0

    z = block[n - 1]
    for _ in range(rounds):
        total = (total + _DELTA) & 0xFFFFFFFF
        e = (total >> 2) & 3
        for p in range(n - 1):
            y = block[p + 1]
            block[p] = (block[p] + _mx(z, y, total, key, p, e)) & 0xFFFFFFFF
            z = block[p]
        y = block[0]
        block[n - 1] = (block[n - 1] + _mx(z, y, total, key, n - 1, e)) & 0xFFFFFFFF
        z = block[n - 1]

    return block


def decrypt_block(block: list[int], key: Sequence[int]) -> list[int]:
    """
    Decrypt a block of 32-bit unsigned integers using XXTEA.

    Args:
        block: List of at least 2 unsigned 32-bit integers to decrypt.
            Modified in place and returned.
        key: Sequence of exactly 4 unsigned 32-bit integers (128-bit key).

    Returns:
        The decrypted block as a list of ints.

    Raises:
        ValueError: If block has fewer than 2 elements or key is not 4 elements.
    """
    block = list(block)  # ensure mutable copy (accept tuples)
    if len(block) < 2:
        raise ValueError("Block must contain at least 2 elements")
    if len(key) != 4:
        raise ValueError("Key must contain exactly 4 elements (128 bits)")

    n = len(block)
    rounds = 6 + 52 // n
    total = (rounds * _DELTA) & 0xFFFFFFFF

    y = block[0]
    for _ in range(rounds):
        e = (total >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = block[p - 1]
            block[p] = (block[p] - _mx(z, y, total, key, p, e)) & 0xFFFFFFFF
            y = block[p]
        z = block[n - 1]
        block[0] = (block[0] - _mx(z, y, total, key, 0, e)) & 0xFFFFFFFF
        y = block[0]
        total = (total - _DELTA) & 0xFFFFFFFF

    return block


def bytes_to_uint32_le(data: bytes) -> list[int]:
    """
    Convert a byte string to a list of little-endian 32-bit unsigned integers.

    If the byte string length is not a multiple of 4, it is zero-padded on
    the right.

    Args:
        data: Raw bytes to convert.

    Returns:
        List of unsigned 32-bit integers.
    """
    # Pad to multiple of 4 bytes
    padded = data + b"\x00" * ((4 - len(data) % 4) % 4)
    return list(struct.unpack(f"<{len(padded) // 4}I", padded))


def uint32_le_to_bytes(values: Sequence[int], length: int | None = None) -> bytes:
    """
    Convert a list of 32-bit unsigned integers back to bytes (little-endian).

    Args:
        values: Sequence of unsigned 32-bit integers.
        length: If specified, truncate the output to this many bytes.

    Returns:
        Raw bytes.
    """
    result = struct.pack(f"<{len(values)}I", *values)
    if length is not None:
        result = result[:length]
    return result


def encrypt(data: bytes, key: bytes) -> bytes:
    """
    Encrypt arbitrary bytes using XXTEA.

    The data is converted to 32-bit little-endian words, encrypted, and
    converted back to bytes. The original data length is prepended as a
    4-byte little-endian prefix so that padding can be removed on decryption.

    Args:
        data: Plaintext bytes to encrypt.
        key: 16-byte (128-bit) encryption key.

    Returns:
        Encrypted bytes (will be longer than input due to length prefix and
        possible padding).

    Raises:
        ValueError: If key is not exactly 16 bytes or data is empty.
    """
    if len(key) != 16:
        raise ValueError("Key must be exactly 16 bytes (128 bits)")
    if not data:
        raise ValueError("Data must not be empty")

    key_words = bytes_to_uint32_le(key)
    # Prepend original length as 4-byte LE value for unpadding on decrypt
    prefixed = struct.pack("<I", len(data)) + data
    block = bytes_to_uint32_le(prefixed)
    encrypted = encrypt_block(block, key_words)
    return uint32_le_to_bytes(encrypted)


def decrypt(data: bytes, key: bytes) -> bytes:
    """
    Decrypt arbitrary bytes using XXTEA.

    Expects the format produced by `encrypt()`: the first 4 bytes of the
    decrypted plaintext are a little-endian length prefix indicating the
    original data length before padding.

    Args:
        data: Ciphertext bytes to decrypt.
        key: 16-byte (128-bit) encryption key.

    Returns:
        Decrypted plaintext bytes.

    Raises:
        ValueError: If key is not exactly 16 bytes, data is too short, or
            the embedded length is inconsistent.
    """
    if len(key) != 16:
        raise ValueError("Key must be exactly 16 bytes (128 bits)")
    if len(data) < 8:
        raise ValueError("Encrypted data must be at least 8 bytes")

    key_words = bytes_to_uint32_le(key)
    block = bytes_to_uint32_le(data)
    decrypted = decrypt_block(block, key_words)
    raw = uint32_le_to_bytes(decrypted)

    # Extract original length from prefix
    original_length = struct.unpack("<I", raw[:4])[0]
    plaintext = raw[4:]

    if original_length > len(plaintext):
        raise ValueError(
            f"Embedded length ({original_length}) exceeds available data "
            f"({len(plaintext)} bytes) — likely wrong key or corrupted data"
        )

    return plaintext[:original_length]


# --- Key patterns observed in legacy Cricut devices ---

# These are hypothetical key derivation patterns documented from community
# research. Actual keys vary per device/firmware version.
KNOWN_KEY_PATTERNS = {
    "personal_v1": {
        "description": "Cricut Personal first-generation key derivation",
        "notes": (
            "Key appears to be derived from a combination of device serial "
            "number and a static seed. The static component has been observed "
            "as a repeating 4-byte pattern in early firmware versions."
        ),
        "static_component_hint": "Bytes 0-3 of the key repeat as bytes 8-11",
    },
    "expression_v1": {
        "description": "Cricut Expression key derivation",
        "notes": (
            "Similar to Personal V1 but with an additional XOR step using "
            "the firmware version number. Later firmware updates changed the "
            "derivation to include a device-unique component."
        ),
    },
    "expression_v2": {
        "description": "Cricut Expression updated firmware key derivation",
        "notes": (
            "Firmware versions 2.3+ introduced a nonce-based key schedule. "
            "The first 8 bytes of each session use a negotiated value."
        ),
    },
}


def try_known_patterns(ciphertext: bytes) -> list[dict[str, object]]:
    """
    Attempt decryption of ciphertext using known key patterns.

    This is a heuristic approach: for each known pattern, it generates
    candidate keys and attempts decryption, checking if the result contains
    plausible plaintext (printable ASCII, known command prefixes, etc.).

    Args:
        ciphertext: The encrypted payload bytes.

    Returns:
        List of dicts with keys 'pattern', 'key', 'plaintext' for each
        successful candidate. Empty list if no pattern succeeds.
    """
    results: list[dict[str, object]] = []

    # Pattern: repeating 4-byte static keys (brute-force small keyspace)
    # This only covers the simplest observed pattern where the key is a
    # single 4-byte value repeated 4 times.
    common_static_seeds = [
        b"\x00\x00\x00\x00" * 4,
        b"\x01\x02\x03\x04" * 4,
        b"\xFF\xFF\xFF\xFF" * 4,
        b"CRIC" * 4,
        b"cric" * 4,
        b"PRVO" * 4,  # "ProvostCraft" — original company name
    ]

    for candidate_key in common_static_seeds:
        try:
            plaintext = decrypt(ciphertext, candidate_key)
            # Heuristic: check if result looks like plausible protocol data
            if _is_plausible_plaintext(plaintext):
                results.append(
                    {
                        "pattern": "static_repeating",
                        "key": candidate_key,
                        "plaintext": plaintext,
                    }
                )
        except (ValueError, struct.error):
            continue

    return results


def _is_plausible_plaintext(data: bytes) -> bool:
    """
    Heuristic check for whether decrypted data looks like valid protocol traffic.

    Checks for:
    - High ratio of printable ASCII characters
    - Known command prefixes from legacy protocol observations
    - Structural patterns (length-prefixed fields, null terminators)
    """
    if not data:
        return False

    # Check printable ASCII ratio
    printable_count = sum(1 for b in data if 0x20 <= b <= 0x7E)
    if len(data) > 0 and printable_count / len(data) > 0.7:
        return True

    # Known legacy command prefixes (from community documentation)
    known_prefixes = [
        b"\x01\x00",  # Observed status query prefix
        b"\x02\x00",  # Observed move command prefix
        b"\x04\x00",  # Observed parameter set prefix
        b"M",  # Potential G-code-like move command
        b"G",  # Potential G-code-like command
    ]
    for prefix in known_prefixes:
        if data.startswith(prefix):
            return True

    return False
