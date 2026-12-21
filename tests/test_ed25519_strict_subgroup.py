#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
TDD Regression Suite: Strict Edwards25519 Prime-Subgroup & Canonical Encoding Hardening.

Credit: Hardening requirement surfaced via bidirectional audit against Christopher D. Pang's
`book-of-peaches` Floor v1 (`peaches_book/floor.py`, Apache-2.0), which explicitly validates
canonical Edwards25519 point encoding, prime-order subgroup membership ([L]A = O, [L]R = O),
identity rejection, and canonical scalar S < L ahead of OpenSSL/cryptography Ed25519 verify.

Attestation: probabilistic_structural (Sweetbrier Master DAG Nodes 0, 1, 2).
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import sys

import pytest

_TESTS_DIR = Path(__file__).resolve().parent
_BOOK_DIR = _TESTS_DIR.parent
_DREAM_ROOT = _BOOK_DIR.parent
_ALA_DIR = _DREAM_ROOT / "aladdin-infra"
_BSAR_DIR = _DREAM_ROOT / "bsa-r"

for _p in (str(_BOOK_DIR), str(_ALA_DIR), str(_BSAR_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from aladdin_delegation_gate import (  # noqa: E402
        DELEGATION_CAP_TOKEN_DOMAIN,
        AladdinDelegationGate,
        DelegationGateError,
        _verify_domain_sig as aladdin_verify_domain_sig,
    )
    _HAS_ALADDIN = True
except ImportError:
    DELEGATION_CAP_TOKEN_DOMAIN = b"11E_BOOKED_DELEGATION_CAP_TOKEN_V1|"
    AladdinDelegationGate = None  # type: ignore[assignment]
    DelegationGateError = Exception  # type: ignore[assignment]
    aladdin_verify_domain_sig = None  # type: ignore[assignment]
    _HAS_ALADDIN = False
from booked_delegation import BookedDelegationEnforcer, verify_domain_digest  # noqa: E402
from cathedral_11e_adapter import (  # noqa: E402
    CHECKPOINT_SIGNING_DOMAIN,
    ExternalCheckpointVerifier,
    _sign_domain_digest_hex,
    _verify_domain_signature,
)
try:
    from infra.services.storage_vass_service import _validate_ed25519_pub_hex  # noqa: E402
except ImportError:
    _validate_ed25519_pub_hex = None  # type: ignore[assignment]
from ledger_v2 import (  # noqa: E402
    BookV2,
    PartyKeypair,
    Rejected,
    verify_ed25519_receipt_signature,
)
from nf11_francotrope import sign_mandate_digest_hex, verify_mandate_signature  # noqa: E402
import pq_ledger_v2 as pq  # noqa: E402

# Edwards25519 domain constants (RFC 8032)
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)

# Known adversarial Edwards25519 encodings:
# 1. Identity point O = (0, 1) -> little-endian 01 00..00 (order 1)
IDENTITY_PUB_HEX = "01" + "00" * 31
# 2. Universal trivial signature R = O (01 00..00), S = 0 (00..00)
UNIVERSAL_SIG_HEX = "01" + "00" * 63
# 3. Order-2 torsion point T2 = (0, p - 1) -> ec ff..ff 7f
ORDER2_PUB_HEX = (_P - 1).to_bytes(32, "little").hex()
# 4. Order-4 torsion point T4 = (sqrt(-1), 0) -> 00..00 (sign bit matches sqrt(-1) parity)
_T4_SIGN = (_SQRT_M1 & 1) << 255
ORDER4_PUB_HEX = (0 | _T4_SIGN).to_bytes(32, "little").hex()
# 5. Order-8 torsion point T8 (from RFC 8032 / Chalkias et al. "Taming the Many EdDSAs")
ORDER8_PUB_HEX = "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"
# 6. Non-canonical y = p (y >= p)
NONCANON_Y_EQ_P_HEX = _P.to_bytes(32, "little").hex()
# 7. Non-canonical x_sign = 1 for x = 0 (identity with sign bit set)
NONCANON_XSIGN_ID_HEX = (1 | (1 << 255)).to_bytes(32, "little").hex()
# 8. Non-canonical x_sign = 1 for x = 0 on T2
NONCANON_XSIGN_ORD2_HEX = ((_P - 1) | (1 << 255)).to_bytes(32, "little").hex()
# 9. Off-curve point (y = 2 has no square root x^2 = 3 / (4d + 1) mod p)
OFF_CURVE_PUB_HEX = "02" + "00" * 31

SAMPLE_DIGEST = hashlib.sha256(b"sweetbrier-ed25519-subgroup-test").hexdigest()


def _ed_add_t2(encoded_pub: bytes) -> bytes:
    """Add order-2 torsion point T2=(0, -1) to a valid point (x, y) -> (-x, -y) -> order 2L."""
    n = int.from_bytes(encoded_pub, "little")
    y = n & ((1 << 255) - 1)
    x_sign = n >> 255
    # Adding (0, -1) negates both x and y; since p is odd, (-x) mod p flips parity iff x != 0.
    neg_y = (-y) % _P
    neg_x_sign = x_sign ^ 1
    return (neg_y | (neg_x_sign << 255)).to_bytes(32, "little")


def _make_composite_2l_pub_hex() -> str:
    kp = PartyKeypair.generate("honest.for.composite")
    return _ed_add_t2(bytes.fromhex(kp.public_key_hex)).hex()


@pytest.mark.parametrize(
    "label,bad_pub_hex",
    [
        ("identity_order1", IDENTITY_PUB_HEX),
        ("torsion_order2", ORDER2_PUB_HEX),
        ("torsion_order4", ORDER4_PUB_HEX),
        ("torsion_order8", ORDER8_PUB_HEX),
        ("noncanonical_y_eq_p", NONCANON_Y_EQ_P_HEX),
        ("noncanonical_xsign_identity", NONCANON_XSIGN_ID_HEX),
        ("noncanonical_xsign_order2", NONCANON_XSIGN_ORD2_HEX),
        ("off_curve_y2", OFF_CURVE_PUB_HEX),
    ],
)
def test_verifiers_reject_small_order_and_noncanonical_public_keys(
    label: str, bad_pub_hex: str
) -> None:
    assert verify_ed25519_receipt_signature(bad_pub_hex, SAMPLE_DIGEST, UNIVERSAL_SIG_HEX) is False, label
    assert _verify_domain_signature(bad_pub_hex, CHECKPOINT_SIGNING_DOMAIN, SAMPLE_DIGEST, UNIVERSAL_SIG_HEX) is False, label
    assert verify_domain_digest(bad_pub_hex, DELEGATION_CAP_TOKEN_DOMAIN, SAMPLE_DIGEST, UNIVERSAL_SIG_HEX) is False, label
    assert verify_mandate_signature(bad_pub_hex, SAMPLE_DIGEST, UNIVERSAL_SIG_HEX) is False, label
    if _HAS_ALADDIN and aladdin_verify_domain_sig is not None:
        assert aladdin_verify_domain_sig(bad_pub_hex, DELEGATION_CAP_TOKEN_DOMAIN, SAMPLE_DIGEST, UNIVERSAL_SIG_HEX) is False, label


def test_registration_and_pinning_gates_reject_small_order_composite_and_noncanonical_keys() -> None:
    composite_hex = _make_composite_2l_pub_hex()
    bad_keys = [
        IDENTITY_PUB_HEX,
        ORDER2_PUB_HEX,
        ORDER4_PUB_HEX,
        ORDER8_PUB_HEX,
        composite_hex,
        NONCANON_Y_EQ_P_HEX,
        NONCANON_XSIGN_ID_HEX,
        NONCANON_XSIGN_ORD2_HEX,
        OFF_CURVE_PUB_HEX,
    ]

    book = BookV2(":memory:")
    enf_kp = PartyKeypair.generate("enforcer.test")
    enforcer = BookedDelegationEnforcer(enf_kp.party_id, enf_kp.public_key_hex, db_path=":memory:")
    try:
        for idx, bad_hex in enumerate(bad_keys):
            with pytest.raises(Rejected):
                book.register_party(f"attacker.book.{idx}", bad_hex)
            with pytest.raises(Rejected):
                enforcer.register_party(f"attacker.enf.{idx}", bad_hex, "human")
            if _validate_ed25519_pub_hex is not None:
                with pytest.raises(Rejected):
                    _validate_ed25519_pub_hex(bad_hex, "owner_public_key_hex")
            with pytest.raises(Rejected):
                ExternalCheckpointVerifier._validate_pinned_gate_pub(
                    bad_hex, hashlib.sha256(bytes.fromhex(bad_hex)).hexdigest()
                )
            if _HAS_ALADDIN and AladdinDelegationGate is not None:
                with pytest.raises(DelegationGateError):
                    AladdinDelegationGate(
                        enforcer_public_key_hex=bad_hex,
                        revocation_checker=lambda _mid: False,
                    )
    finally:
        enforcer.close()
        book.close()


def test_verifiers_reject_malleable_s_and_non_subgroup_r_on_honest_key() -> None:
    kp = PartyKeypair.generate("honest.malleability")
    sig_hex = _sign_domain_digest_hex(kp, CHECKPOINT_SIGNING_DOMAIN, SAMPLE_DIGEST)
    assert _verify_domain_signature(kp.public_key_hex, CHECKPOINT_SIGNING_DOMAIN, SAMPLE_DIGEST, sig_hex) is True

    sig_bytes = bytes.fromhex(sig_hex)
    r_bytes = sig_bytes[:32]
    s_int = int.from_bytes(sig_bytes[32:], "little")

    # 1. Malleable S' = S + L (S >= L)
    malleable_sig = (r_bytes + (s_int + _L).to_bytes(32, "little")).hex()
    assert _verify_domain_signature(kp.public_key_hex, CHECKPOINT_SIGNING_DOMAIN, SAMPLE_DIGEST, malleable_sig) is False
    if _HAS_ALADDIN and aladdin_verify_domain_sig is not None:
        assert aladdin_verify_domain_sig(kp.public_key_hex, CHECKPOINT_SIGNING_DOMAIN, SAMPLE_DIGEST, malleable_sig) is False

    # 2. Composite-order R' = R + T2 (order 2L)
    composite_r_sig = (_ed_add_t2(r_bytes) + sig_bytes[32:]).hex()
    assert _verify_domain_signature(kp.public_key_hex, CHECKPOINT_SIGNING_DOMAIN, SAMPLE_DIGEST, composite_r_sig) is False
    if _HAS_ALADDIN and aladdin_verify_domain_sig is not None:
        assert aladdin_verify_domain_sig(kp.public_key_hex, CHECKPOINT_SIGNING_DOMAIN, SAMPLE_DIGEST, composite_r_sig) is False

    # 3. Identity R = O
    identity_r_sig = (bytes.fromhex(IDENTITY_PUB_HEX) + sig_bytes[32:]).hex()
    assert _verify_domain_signature(kp.public_key_hex, CHECKPOINT_SIGNING_DOMAIN, SAMPLE_DIGEST, identity_r_sig) is False


def test_pq_identity_binding_rejects_identity_and_order2_ed25519_keys() -> None:
    pq_kp = pq.HybridPartyKeypair.generate("attacker.pq")
    for bad_ed_hex in (IDENTITY_PUB_HEX, ORDER2_PUB_HEX):
        tmp_binding = pq.PQKeyBinding(
            party_id="attacker.pq",
            ed25519_public_key_hex=bad_ed_hex,
            slh_dsa_public_key_hex=pq_kp.slh_dsa_public_key_hex,
            pq_algorithm=pq.slh.ALG_NAME,
            bound_at="2026-12-19T12:00:00Z",
            ed25519_sig_hex=UNIVERSAL_SIG_HEX,
            slh_dsa_sig_hex="00" * pq.slh.SIG_BYTES,
        )
        digest = tmp_binding.binding_digest_sha256()
        real_pq_sig = pq_kp.pq_keypair.sign(
            digest.encode("ascii"), ctx_bytes=pq.PQ_BINDING_CTX, deterministic=True
        ).hex()
        forged_binding = pq.PQKeyBinding(
            party_id=tmp_binding.party_id,
            ed25519_public_key_hex=bad_ed_hex,
            slh_dsa_public_key_hex=pq_kp.slh_dsa_public_key_hex,
            pq_algorithm=pq.slh.ALG_NAME,
            bound_at=tmp_binding.bound_at,
            ed25519_sig_hex=UNIVERSAL_SIG_HEX,
            slh_dsa_sig_hex=real_pq_sig,
        )
        assert forged_binding.verify_dual_signatures() is False


def test_fifty_honest_keypairs_verify_without_regression() -> None:
    book = BookV2(":memory:")
    try:
        for i in range(50):
            kp = PartyKeypair.generate(f"honest.party.{i}")
            book.register_party_public(kp)

            receipt_sig = kp.sign_receipt_hex(SAMPLE_DIGEST)
            assert verify_ed25519_receipt_signature(kp.public_key_hex, SAMPLE_DIGEST, receipt_sig) is True

            domain_sig = _sign_domain_digest_hex(kp, CHECKPOINT_SIGNING_DOMAIN, SAMPLE_DIGEST)
            assert _verify_domain_signature(kp.public_key_hex, CHECKPOINT_SIGNING_DOMAIN, SAMPLE_DIGEST, domain_sig) is True
            if _HAS_ALADDIN and aladdin_verify_domain_sig is not None:
                assert aladdin_verify_domain_sig(kp.public_key_hex, CHECKPOINT_SIGNING_DOMAIN, SAMPLE_DIGEST, domain_sig) is True

            mandate_sig = sign_mandate_digest_hex(kp, SAMPLE_DIGEST)
            assert verify_mandate_signature(kp.public_key_hex, SAMPLE_DIGEST, mandate_sig) is True
    finally:
        book.close()
