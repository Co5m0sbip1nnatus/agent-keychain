"""
XOR secret sharing of an arbitrary byte string.

    k1 = random(len(K));  k2 = K XOR k1;  K = k1 XOR k2

Refreshing shares (same provider token, new random pad) never assembles K:
both parties XOR the same fresh mask r into their share.
"""

import secrets


def split(secret: bytes) -> tuple[bytes, bytes]:
    k1 = secrets.token_bytes(len(secret))
    k2 = bytes(a ^ b for a, b in zip(secret, k1))
    return k1, k2


def combine(k1: bytes, k2: bytes) -> bytes:
    if len(k1) != len(k2):
        raise ValueError("share lengths differ")
    return bytes(a ^ b for a, b in zip(k1, k2))


def mask(length: int) -> bytes:
    return secrets.token_bytes(length)


def apply_mask(share: bytes, r: bytes) -> bytes:
    if len(share) != len(r):
        raise ValueError("mask length differs")
    return bytes(a ^ b for a, b in zip(share, r))
