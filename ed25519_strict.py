#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Christopher Vivian Duguay (Sweetbrier / uh-oh! TECHNIQUE)
"""
Strict Edwards25519 Canonical Encoding & Prime-Order Subgroup Guard (`ed25519_strict.py`).

Attestation: probabilistic_structural (Sweetbrier Master DAG Nodes 0, 1, 2).

Credit & Provenance:
  Hardening requirement and pure-Python pre-verification architecture inspired by
  Christopher D. Pang's `book-of-peaches` Floor v1 (`peaches_book/floor.py`, Apache-2.0),
  surfaced during our 2026-12-18 bidirectional cryptographic audit.

Why this guard is required:
  OpenSSL / Python `cryptography` performs cofactored Ed25519 verification (`[8][S]B = [8]R + [8][k]A`)
  and accepts non-canonical/small-order encodings (identity `01 00..00`, order-2/4/8 torsion keys,
  `y >= p`, non-canonical `x_sign` for `x = 0`) with trivial universal signatures such as
  `R = 01 00..00, S = 0`.

  Before delegating to `Ed25519PublicKey.verify`, this module enforces:
    1. Canonical 32-byte little-endian encoding (`y < p`, curve membership, canonical `x_sign`).
    2. Rejection of the identity point `O = (0, 1)` on public keys `A` and signature nonces `R`.
    3. Exact prime-order subgroup membership (`[L]A = O` and `[L]R = O`), eliminating all
       small-order (1, 2, 4, 8) and composite-order (`2L, 4L, 8L`) torsion components.
    4. Canonical scalar encoding (`0 <= S < L`), preventing signature malleability (`S + L`).
"""
from __future__ import annotations

from typing import Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# RFC 8032 Edwards25519 domain constants
ED25519_P: int = 2**255 - 19
ED25519_L: int = 2**252 + 27742317777372353535851937790883648493
ED25519_D: int = (-121665 * pow(121666, ED25519_P - 2, ED25519_P)) % ED25519_P
ED25519_SQRT_M1: int = pow(2, (ED25519_P - 1) // 4, ED25519_P)

_Point = Tuple[int, int, int, int]


class Ed25519SubgroupError(ValueError):
    """Raised when an Ed25519 public key or signature violates strict canonical/subgroup rules."""


def _ed25519_add(left: _Point, right: _Point) -> _Point:
    """Add two Edwards25519 points in extended homogeneous coordinates `(X, Y, Z, T)`."""
    x1, y1, z1, t1 = left
    x2, y2, z2, t2 = right
    a = ((y1 - x1) * (y2 - x2)) % ED25519_P
    b = ((y1 + x1) * (y2 + x2)) % ED25519_P
    c = (2 * ED25519_D * t1 * t2) % ED25519_P
    d = (2 * z1 * z2) % ED25519_P
    e = (b - a) % ED25519_P
    f = (d - c) % ED25519_P
    g = (d + c) % ED25519_P
    h = (b + a) % ED25519_P
    return (
        (e * f) % ED25519_P,
        (g * h) % ED25519_P,
        (f * g) % ED25519_P,
        (e * h) % ED25519_P,
    )


def _ed25519_double(point: _Point) -> _Point:
    """Double an Edwards25519 point in extended homogeneous coordinates."""
    x, y, z, _ = point
    a = (x * x) % ED25519_P
    b = (y * y) % ED25519_P
    c = (2 * z * z) % ED25519_P
    d = (-a) % ED25519_P
    e = ((x + y) * (x + y) - a - b) % ED25519_P
    g = (d + b) % ED25519_P
    f = (g - c) % ED25519_P
    h = (d - b) % ED25519_P
    return (
        (e * f) % ED25519_P,
        (g * h) % ED25519_P,
        (f * g) % ED25519_P,
        (e * h) % ED25519_P,
    )


def _ed25519_multiply(scalar: int, point: _Point) -> _Point:
    """Compute `[scalar]point` via double-and-add (used on public points only)."""
    result: _Point = (0, 1, 1, 0)
    addend = point
    n = scalar
    while n:
        if n & 1:
            result = _ed25519_add(result, addend)
        addend = _ed25519_double(addend)
        n >>= 1
    return result


def _ed25519_is_identity(point: _Point) -> bool:
    """Return True iff `point` represents the neutral element `(0 : 1 : 1 : 0)`."""
    x, y, z, _ = point
    return (
        z % ED25519_P != 0
        and x % ED25519_P == 0
        and (y - z) % ED25519_P == 0
    )


def _recover_x_coord(y: int, x_sign: int, label: str) -> int:
    """Recover canonical affine `x` coordinate from `y` and `x_sign` on Edwards25519."""
    y_sq = (y * y) % ED25519_P
    num = (y_sq - 1) % ED25519_P
    den = (ED25519_D * y_sq + 1) % ED25519_P
    if den == 0:
        raise Ed25519SubgroupError(f"{label}: point not on Edwards25519 curve")
    x_sq = (num * pow(den, ED25519_P - 2, ED25519_P)) % ED25519_P
    x = pow(x_sq, (ED25519_P + 3) // 8, ED25519_P)
    if (x * x - x_sq) % ED25519_P != 0:
        x = (x * ED25519_SQRT_M1) % ED25519_P
    if (x * x - x_sq) % ED25519_P != 0:
        raise Ed25519SubgroupError(f"{label}: point not on Edwards25519 curve")
    if x == 0 and x_sign == 1:
        raise Ed25519SubgroupError(f"{label}: non-canonical x_sign for x=0")
    if (x & 1) != x_sign:
        x = (-x) % ED25519_P
    return x


def _decode_prime_subgroup_point(encoded: bytes, *, label: str) -> _Point:
    """Strictly decode a canonical, non-identity, prime-order (`L`) Edwards25519 point."""
    if not isinstance(encoded, (bytes, bytearray)) or len(encoded) != 32:
        raise Ed25519SubgroupError(f"{label}: must be exactly 32 bytes")
    raw = bytes(encoded)
    val = int.from_bytes(raw, "little")
    x_sign = val >> 255
    y = val & ((1 << 255) - 1)
    if y >= ED25519_P:
        raise Ed25519SubgroupError(f"{label}: non-canonical y >= p")
    x = _recover_x_coord(y, x_sign, label)
    if (y | ((x & 1) << 255)).to_bytes(32, "little") != raw:
        raise Ed25519SubgroupError(f"{label}: non-canonical point encoding")
    point: _Point = (x, y, 1, (x * y) % ED25519_P)
    if _ed25519_is_identity(point):
        raise Ed25519SubgroupError(f"{label}: identity point is forbidden")
    if not _ed25519_is_identity(_ed25519_multiply(ED25519_L, point)):
        raise Ed25519SubgroupError(f"{label}: point is not in prime-order subgroup E[L]")
    return point


def validate_ed25519_public_key_bytes(public_key_bytes: bytes) -> None:
    """Validate that `public_key_bytes` is a canonical, non-identity prime-subgroup Ed25519 key."""
    _decode_prime_subgroup_point(public_key_bytes, label="ed25519_public_key")
    Ed25519PublicKey.from_public_bytes(bytes(public_key_bytes))


def validate_ed25519_signature_bytes(public_key_bytes: bytes, signature_bytes: bytes) -> None:
    """Validate strict canonical prime-subgroup encoding for both `(A, R)` and scalar `S < L`."""
    _decode_prime_subgroup_point(public_key_bytes, label="ed25519_public_key")
    if not isinstance(signature_bytes, (bytes, bytearray)) or len(signature_bytes) != 64:
        raise Ed25519SubgroupError("ed25519_signature: must be exactly 64 bytes")
    raw_sig = bytes(signature_bytes)
    _decode_prime_subgroup_point(raw_sig[:32], label="ed25519_signature_R")
    if int.from_bytes(raw_sig[32:], "little") >= ED25519_L:
        raise Ed25519SubgroupError("ed25519_signature_S: non-canonical scalar S >= L")


def verify_ed25519_strict(
    public_key_bytes: bytes, signature_bytes: bytes, message: bytes
) -> bool:
    """Verify an Ed25519 signature fail-closed with strict prime-subgroup & canonical checks."""
    try:
        validate_ed25519_signature_bytes(public_key_bytes, signature_bytes)
        pub = Ed25519PublicKey.from_public_bytes(bytes(public_key_bytes))
        pub.verify(bytes(signature_bytes), message)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False
