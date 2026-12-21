#!/usr/bin/env python3
"""Hostile QA Suite for Hybrid PQ Service Key Custody & Signed Revocation Oracle."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sys

import pytest

_TESTS_DIR = Path(__file__).resolve().parent
_BOOK_DIR = _TESTS_DIR.parent
_DREAM_ROOT = _BOOK_DIR.parent
_LUDICS_DIR = _DREAM_ROOT / "locus_solum"

for _p in (str(_BOOK_DIR), str(_LUDICS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from booked_delegation import AuthorityViolationError  # noqa: E402
try:
    from code_unfucker import audit_source  # noqa: E402
except ImportError:
    audit_source = None  # type: ignore[assignment]
try:
    from infra.services.enforcer_service import DELEGATION_REVOCATION_STATUS_DOMAIN  # noqa: E402
except ImportError:
    DELEGATION_REVOCATION_STATUS_DOMAIN = b"11E_BOOKED_DELEGATION_REVOCATION_STATUS_V1|"
from infra.services.pq_custody import (  # noqa: E402
    HybridPartyKeypair,
    HybridSignatureBundle,
    SUITE_CLASSICAL_ED25519,
    SUITE_HYBRID_PQ_V1,
    load_pq_service_keypair,
    provision_pq_service_keyfile,
    sign_hybrid_domain_digest,
    sign_pq_revocation_status,
    verify_hybrid_domain_digest,
    verify_pq_revocation_status,
)
from ledger_v2 import Rejected  # noqa: E402


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _flip_hex_byte(hex_str: str, byte_index: int) -> str:
    buf = bytearray(bytes.fromhex(hex_str))
    buf[byte_index] ^= 0x01
    return bytes(buf).hex()


@pytest.fixture(scope="module")
def service_kp() -> HybridPartyKeypair:
    return HybridPartyKeypair.generate("enforcer.pq.prod")


@pytest.fixture(scope="module")
def rogue_kp() -> HybridPartyKeypair:
    return HybridPartyKeypair.generate("attacker.pq.rogue")


@pytest.fixture(scope="module")
def sample_domain_bundle(service_kp: HybridPartyKeypair) -> tuple[bytes, str, HybridSignatureBundle]:
    domain = b"SWEETBRIER_PQ_CUSTODY_TEST_V1|"
    digest = _sha("hybrid-custody-payload-1")
    bundle = sign_hybrid_domain_digest(service_kp, domain, digest)
    return domain, digest, bundle


def test_provision_refuse_overwrite_load_pins_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    keyfile = tmp_path / "pq_enforcer.key.json"
    passfile = tmp_path / "pq_enforcer.passphrase"
    secret = "sweetbrier-pq-node2-correct-horse-battery"
    passfile.write_text(secret + "\n", encoding="utf-8")

    with pytest.raises(ValueError):
        provision_pq_service_keyfile("enforcer.pq", tmp_path / "short.json", "too-short")

    kp = provision_pq_service_keyfile("enforcer.pq", keyfile, secret)
    assert kp.party_id == "enforcer.pq"
    assert len(kp.classical._seed_bytes) == 32
    assert len(kp._pq_seed_48) == 48

    with pytest.raises(FileExistsError):
        provision_pq_service_keyfile("enforcer.pq", keyfile, secret)

    loaded = load_pq_service_keypair(
        keyfile_path=keyfile,
        passphrase_file=passfile,
        expected_party_id="enforcer.pq",
        expected_ed25519_public_key_hex=kp.ed25519_public_key_hex.upper() + " ",
        expected_slh_dsa_public_key_hex=kp.slh_dsa_public_key_hex.upper(),
    )
    assert loaded.ed25519_public_key_hex == kp.ed25519_public_key_hex
    assert loaded.slh_dsa_public_key_hex == kp.slh_dsa_public_key_hex
    assert loaded.classical._seed_bytes == kp.classical._seed_bytes
    assert loaded._pq_seed_48 == kp._pq_seed_48

    monkeypatch.setenv("TEST_PQ_SVC_PASS", secret)
    loaded_env = load_pq_service_keypair(
        keyfile_path=keyfile,
        passphrase_env="TEST_PQ_SVC_PASS",
        expected_party_id="enforcer.pq",
    )
    assert loaded_env.slh_dsa_public_key_hex == kp.slh_dsa_public_key_hex


def test_load_pq_service_keypair_rejects_missing_wrong_pass_pins_and_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    keyfile = tmp_path / "svc.key.json"
    passfile = tmp_path / "svc.passphrase"
    secret = "sweetbrier-pq-tamper-test-passphrase"
    passfile.write_text(secret, encoding="utf-8")
    kp = provision_pq_service_keyfile("svc.pq", keyfile, secret)

    with pytest.raises(AuthorityViolationError):
        load_pq_service_keypair(keyfile_path=tmp_path / "missing.json", passphrase_file=passfile)
    with pytest.raises(AuthorityViolationError):
        load_pq_service_keypair(keyfile_path=keyfile, passphrase_file=tmp_path / "missing.pass")
    with pytest.raises(AuthorityViolationError):
        load_pq_service_keypair(keyfile_path=keyfile)

    monkeypatch.setenv("EMPTY_PQ_PASS", "   ")
    with pytest.raises(AuthorityViolationError):
        load_pq_service_keypair(keyfile_path=keyfile, passphrase_env="EMPTY_PQ_PASS")

    bad_passfile = tmp_path / "wrong.pass"
    bad_passfile.write_text("wrong-pq-passphrase-value", encoding="utf-8")
    with pytest.raises(AuthorityViolationError):
        load_pq_service_keypair(keyfile_path=keyfile, passphrase_file=bad_passfile)

    with pytest.raises(AuthorityViolationError, match="party_id mismatch"):
        load_pq_service_keypair(keyfile_path=keyfile, passphrase_file=passfile, expected_party_id="other.svc")
    with pytest.raises(AuthorityViolationError, match="ed25519_public_key_hex mismatch"):
        load_pq_service_keypair(
            keyfile_path=keyfile,
            passphrase_file=passfile,
            expected_ed25519_public_key_hex="00" * 32,
        )
    with pytest.raises(AuthorityViolationError, match="slh_dsa_public_key_hex mismatch"):
        load_pq_service_keypair(
            keyfile_path=keyfile,
            passphrase_file=passfile,
            expected_slh_dsa_public_key_hex="ff" * 32,
        )

    bundle = json.loads(keyfile.read_text(encoding="utf-8"))
    tampered_party = tmp_path / "tampered_party.json"
    tampered_party.write_text(json.dumps({**bundle, "party_id": "attacker"}), encoding="utf-8")
    with pytest.raises(AuthorityViolationError):
        load_pq_service_keypair(keyfile_path=tampered_party, passphrase_file=passfile)

    tampered_ct = tmp_path / "tampered_ct.json"
    tampered_ct.write_text(json.dumps({**bundle, "ciphertext_b64": "AAAA"}), encoding="utf-8")
    with pytest.raises(AuthorityViolationError):
        load_pq_service_keypair(keyfile_path=tampered_ct, passphrase_file=passfile)

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not-json", encoding="utf-8")
    with pytest.raises(AuthorityViolationError):
        load_pq_service_keypair(keyfile_path=corrupt, passphrase_file=passfile)
    assert kp.party_id == "svc.pq"


def test_hybrid_bundle_serialization_and_sign_verify(
    service_kp: HybridPartyKeypair,
    rogue_kp: HybridPartyKeypair,
    sample_domain_bundle: tuple[bytes, str, HybridSignatureBundle],
) -> None:
    domain, digest, bundle = sample_domain_bundle
    assert bundle.crypto_suite == SUITE_HYBRID_PQ_V1

    roundtrip = HybridSignatureBundle.from_dict(bundle.to_dict())
    assert roundtrip == bundle
    assert verify_hybrid_domain_digest(
        service_kp.ed25519_public_key_hex,
        service_kp.slh_dsa_public_key_hex,
        domain,
        digest.upper(),
        roundtrip,
    )

    assert not verify_hybrid_domain_digest(
        rogue_kp.ed25519_public_key_hex,
        service_kp.slh_dsa_public_key_hex,
        domain,
        digest,
        bundle,
    )
    assert not verify_hybrid_domain_digest(
        service_kp.ed25519_public_key_hex,
        rogue_kp.slh_dsa_public_key_hex,
        domain,
        digest,
        bundle,
    )

    with pytest.raises(ValueError):
        HybridSignatureBundle.from_dict({"crypto_suite": SUITE_HYBRID_PQ_V1})
    with pytest.raises(ValueError):
        sign_hybrid_domain_digest(service_kp, b"", digest)
    with pytest.raises(ValueError):
        sign_hybrid_domain_digest(service_kp, b"A" * 256, digest)
    with pytest.raises(Rejected):
        sign_hybrid_domain_digest(service_kp, domain, "not-a-digest")


def test_hybrid_verify_rejects_downgrade_bitflips_and_domain_swap(
    service_kp: HybridPartyKeypair,
    sample_domain_bundle: tuple[bytes, str, HybridSignatureBundle],
) -> None:
    domain, digest, bundle = sample_domain_bundle

    downgraded = HybridSignatureBundle(
        crypto_suite=SUITE_CLASSICAL_ED25519,
        ed25519_sig_hex=bundle.ed25519_sig_hex,
        slh_dsa_sig_hex=bundle.slh_dsa_sig_hex,
    )
    assert not verify_hybrid_domain_digest(
        service_kp.ed25519_public_key_hex,
        service_kp.slh_dsa_public_key_hex,
        domain,
        digest,
        downgraded,
    )

    stripped = HybridSignatureBundle(
        crypto_suite=SUITE_HYBRID_PQ_V1,
        ed25519_sig_hex=bundle.ed25519_sig_hex,
        slh_dsa_sig_hex="",
    )
    assert not verify_hybrid_domain_digest(
        service_kp.ed25519_public_key_hex,
        service_kp.slh_dsa_public_key_hex,
        domain,
        digest,
        stripped,
    )

    ed_flipped = HybridSignatureBundle(
        crypto_suite=SUITE_HYBRID_PQ_V1,
        ed25519_sig_hex=_flip_hex_byte(bundle.ed25519_sig_hex, 0),
        slh_dsa_sig_hex=bundle.slh_dsa_sig_hex,
    )
    assert not verify_hybrid_domain_digest(
        service_kp.ed25519_public_key_hex,
        service_kp.slh_dsa_public_key_hex,
        domain,
        digest,
        ed_flipped,
    )

    pq_flipped = HybridSignatureBundle(
        crypto_suite=SUITE_HYBRID_PQ_V1,
        ed25519_sig_hex=bundle.ed25519_sig_hex,
        slh_dsa_sig_hex=_flip_hex_byte(bundle.slh_dsa_sig_hex, 9000),
    )
    assert not verify_hybrid_domain_digest(
        service_kp.ed25519_public_key_hex,
        service_kp.slh_dsa_public_key_hex,
        domain,
        digest,
        pq_flipped,
    )

    assert not verify_hybrid_domain_digest(
        service_kp.ed25519_public_key_hex,
        service_kp.slh_dsa_public_key_hex,
        b"OTHER_DOMAIN_V1|",
        digest,
        bundle,
    )
    assert not verify_hybrid_domain_digest(
        service_kp.ed25519_public_key_hex,
        service_kp.slh_dsa_public_key_hex,
        b"",
        digest,
        bundle,
    )


def test_pq_revocation_status_sign_verify_and_nonce_replay_rejection(
    service_kp: HybridPartyKeypair,
    rogue_kp: HybridPartyKeypair,
) -> None:
    now_dt = datetime(2026, 12, 18, 2, 0, tzinfo=timezone.utc)
    checked_iso = now_dt.isoformat().replace("+00:00", "Z")
    nonce_1 = "nonce-fresh-001"

    status = sign_pq_revocation_status(
        service_kp,
        enforcer_id=service_kp.party_id,
        tenant_id="booked-delegation-v1",
        mandate_id="m-pq-1",
        revoked=False,
        nonce=nonce_1,
        checked_at_utc=checked_iso,
    )
    assert status["crypto_suite"] == SUITE_HYBRID_PQ_V1

    seen_nonces: set[str] = set()
    assert verify_pq_revocation_status(
        status,
        ed25519_pub_hex=service_kp.ed25519_public_key_hex,
        slh_dsa_pub_hex=service_kp.slh_dsa_public_key_hex,
        expected_mandate_id="m-pq-1",
        expected_nonce=nonce_1,
        expected_enforcer_id=service_kp.party_id,
        expected_tenant_id="booked-delegation-v1",
        max_response_age_seconds=30,
        now_utc=now_dt,
        seen_nonces=seen_nonces,
    )
    assert nonce_1 in seen_nonces

    # Replay with same nonce must be rejected when seen_nonces tracks nonces
    assert not verify_pq_revocation_status(
        status,
        ed25519_pub_hex=service_kp.ed25519_public_key_hex,
        slh_dsa_pub_hex=service_kp.slh_dsa_public_key_hex,
        expected_mandate_id="m-pq-1",
        expected_nonce=nonce_1,
        now_utc=now_dt,
        seen_nonces=seen_nonces,
    )

    # Replay against a fresh expected_nonce must be rejected
    assert not verify_pq_revocation_status(
        status,
        ed25519_pub_hex=service_kp.ed25519_public_key_hex,
        slh_dsa_pub_hex=service_kp.slh_dsa_public_key_hex,
        expected_mandate_id="m-pq-1",
        expected_nonce="nonce-fresh-002",
        now_utc=now_dt,
    )

    # Stale timestamp, wrong mandate, wrong signer, tampered payload, downgrade, bitflip
    assert not verify_pq_revocation_status(
        status,
        ed25519_pub_hex=service_kp.ed25519_public_key_hex,
        slh_dsa_pub_hex=service_kp.slh_dsa_public_key_hex,
        expected_mandate_id="m-pq-1",
        expected_nonce=nonce_1,
        max_response_age_seconds=30,
        now_utc=now_dt + timedelta(minutes=2),
    )
    assert not verify_pq_revocation_status(
        status,
        ed25519_pub_hex=service_kp.ed25519_public_key_hex,
        slh_dsa_pub_hex=service_kp.slh_dsa_public_key_hex,
        expected_mandate_id="m-other",
        expected_nonce=nonce_1,
        now_utc=now_dt,
    )
    assert not verify_pq_revocation_status(
        status,
        ed25519_pub_hex=rogue_kp.ed25519_public_key_hex,
        slh_dsa_pub_hex=rogue_kp.slh_dsa_public_key_hex,
        expected_mandate_id="m-pq-1",
        expected_nonce=nonce_1,
        now_utc=now_dt,
    )

    tampered_revoked = {**status, "revoked": True}
    assert not verify_pq_revocation_status(
        tampered_revoked,
        ed25519_pub_hex=service_kp.ed25519_public_key_hex,
        slh_dsa_pub_hex=service_kp.slh_dsa_public_key_hex,
        expected_mandate_id="m-pq-1",
        expected_nonce=nonce_1,
        now_utc=now_dt,
    )

    downgraded_status = {
        **status,
        "crypto_suite": SUITE_CLASSICAL_ED25519,
        "signature_bundle": {
            **status["signature_bundle"],
            "crypto_suite": SUITE_CLASSICAL_ED25519,
        },
    }
    assert not verify_pq_revocation_status(
        downgraded_status,
        ed25519_pub_hex=service_kp.ed25519_public_key_hex,
        slh_dsa_pub_hex=service_kp.slh_dsa_public_key_hex,
        expected_mandate_id="m-pq-1",
        expected_nonce=nonce_1,
        now_utc=now_dt,
    )

    pq_bitflip_status = {
        **status,
        "signature_bundle": {
            **status["signature_bundle"],
            "slh_dsa_sig_hex": _flip_hex_byte(status["signature_bundle"]["slh_dsa_sig_hex"], 512),
        },
    }
    assert not verify_pq_revocation_status(
        pq_bitflip_status,
        ed25519_pub_hex=service_kp.ed25519_public_key_hex,
        slh_dsa_pub_hex=service_kp.slh_dsa_public_key_hex,
        expected_mandate_id="m-pq-1",
        expected_nonce=nonce_1,
        now_utc=now_dt,
    )
    assert len(DELEGATION_REVOCATION_STATUS_DOMAIN) <= 255


def test_code_unfucker_audit_clean_for_pq_custody_and_tests() -> None:
    if audit_source is None:
        pytest.skip("optional sibling repo locus_solum/code_unfucker not present")
    custody_path = _BOOK_DIR / "infra" / "services" / "pq_custody.py"
    test_path = Path(__file__).resolve()
    for target in (custody_path, test_path):
        diags = audit_source(target.read_text(encoding="utf-8"), label=target.name)
        assert diags
        assert all(not d.has_k4_minor for d in diags), f"K4 minor detected in {target.name}"
        assert all(d.trapping_sccs == 0 for d in diags), f"OMEGA trap detected in {target.name}"
        assert all(not d.ludics_class.startswith("OMEGA") for d in diags), f"OMEGA class in {target.name}"
