"""Ed25519 public keys that identify nobody, refused before any signature is checked.

A key that encodes a point of small order (any of its encodings) has no private key,
and under the neutral point one constant signature verifies every message. A key
whose y-coordinate is not below the field prime (``y >= p``) is undecodable under
RFC 8032 section 5.1.3, though some libraries reduce it instead. Standard library
only, so the base install needs nothing new.
"""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sm_arp import pubkey_from_did

from .pq import did_ok

#: y-coordinate encodings (bit 255, the sign of x, cleared) of the eight points of
#: order 1, 2, 4 or 8, including the non-canonical spellings ``p`` and ``p + 1``.
_SMALL_ORDER_Y = frozenset(
    bytes.fromhex(h)
    for h in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    )
)
_P = 2**255 - 19


def ed25519_key_problem(public_key: bytes) -> str | None:
    """Why ``public_key`` is refused as an Ed25519 verification key, or ``None``."""
    if len(public_key) != 32:
        return "an Ed25519 public key is 32 bytes"
    masked = bytes(public_key[:31]) + bytes([public_key[31] & 0x7F])
    if masked in _SMALL_ORDER_Y:
        return "Ed25519 public key is a small-order point"
    if int.from_bytes(masked, "little") >= _P:
        return "Ed25519 public key is not canonically encoded (y >= p)"
    return None


def verifying_key(did: str) -> Ed25519PublicKey:
    """The key ``did`` names, for verifying under it. Raises ``ValueError`` for a
    value that names no key, or a key that identifies nobody."""
    key = pubkey_from_did(did)
    problem = ed25519_key_problem(key.public_bytes_raw())
    if problem is not None:
        raise ValueError(problem)
    return key


def usable_did(value: object) -> bool:
    """Whether ``value`` is a bounded ``did:key`` naming a usable Ed25519 key. Never raises."""
    if not did_ok(value):
        return False
    try:
        verifying_key(str(value))
    except Exception:  # noqa: BLE001 - any failure means no usable key
        return False
    return True


__all__ = ["ed25519_key_problem", "usable_did", "verifying_key"]
