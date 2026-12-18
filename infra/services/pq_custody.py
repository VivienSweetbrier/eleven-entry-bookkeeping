"""Persistent Scrypt-AES256-GCM hybrid post-quantum key custody and signed revocation oracle."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import os
from pathlib import Path
import sys
from typing import Any, Dict, Mapping, MutableSet, Optional, Tuple, Union

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from booked_delegation import (  # noqa: E402
    AuthorityViolationError,
    _format_utc_iso,
    sign_domain_digest,
    verify_domain_digest,
)
from cathedral_11e_adapter import _parse_iso_utc, _validate_sha256_hex  # noqa: E402
from infra.services.enforcer_service import DELEGATION_REVOCATION_STATUS_DOMAIN  # noqa: E402
from ledger_v2 import (  # noqa: E402
    Rejected,
    _canonical_json_dumps,
    _require_non_empty_str,
    _sha256_hex,
)
from pq_ledger_v2 import (  # noqa: E402
    HybridPartyKeypair,
    SUITE_CLASSICAL_ED25519,
    SUITE_HYBRID_PQ_V1,
)
import pq_slh_dsa_fips205 as slh  # noqa: E402

_REVOCATION_PAYLOAD_KEYS: Tuple[str, ...] = (
    "enforcer_id",
    "tenant_id",
    "mandate_id",
    "revoked",
    "nonce",
    "checked_at_utc",
)


def provision_pq_service_keyfile(
    party_id: str,
    out_path: Union[str, Path],
    passphrase: str,
) -> HybridPartyKeypair:
    """Provision a new encrypted Ed25519 + SLH-DSA-SHA2-128f keyfile; refuses silent overwrite."""
    dest = Path(out_path)
    if dest.exists():
        raise FileExistsError(f"Refusing to overwrite existing PQ service keyfile '{dest}'")
    kp = HybridPartyKeypair.generate(party_id)
    kp.export_encrypted_pq_backup(passphrase, dest)
    return kp


def _read_passphrase_from_file(pf: Path) -> str:
    if not pf.is_file():
        raise AuthorityViolationError(f"Missing PQ service key passphrase file '{pf}'")
    return pf.read_text(encoding="utf-8").rstrip("\r\n")


def _read_passphrase(
    passphrase_file: Optional[Union[str, Path]],
    passphrase_env: Optional[str],
) -> str:
    if passphrase_file is not None:
        raw = _read_passphrase_from_file(Path(passphrase_file))
    elif passphrase_env is not None:
        raw = os.environ.get(passphrase_env, "").rstrip("\r\n")
    else:
        raise AuthorityViolationError("PQ service key passphrase source is required")
    if not raw.strip():
        raise AuthorityViolationError("PQ service key passphrase is empty")
    return raw


def _verify_hex_pin(label: str, actual: str, expected: Optional[str], party_id: str) -> None:
    if expected is not None and actual.lower() != str(expected).strip().lower():
        raise AuthorityViolationError(
            f"PQ service keyfile {label} mismatch for '{party_id}'"
        )


def _verify_pq_pins(
    kp: HybridPartyKeypair,
    expected_party_id: Optional[str],
    expected_ed25519_public_key_hex: Optional[str],
    expected_slh_dsa_public_key_hex: Optional[str],
) -> None:
    if expected_party_id is not None and kp.party_id != expected_party_id:
        raise AuthorityViolationError(
            f"PQ service keyfile party_id mismatch: expected '{expected_party_id}', got '{kp.party_id}'"
        )
    _verify_hex_pin("ed25519_public_key_hex", kp.ed25519_public_key_hex, expected_ed25519_public_key_hex, kp.party_id)
    _verify_hex_pin("slh_dsa_public_key_hex", kp.slh_dsa_public_key_hex, expected_slh_dsa_public_key_hex, kp.party_id)


def load_pq_service_keypair(
    *,
    keyfile_path: Union[str, Path],
    passphrase_file: Optional[Union[str, Path]] = None,
    passphrase_env: Optional[str] = None,
    expected_party_id: Optional[str] = None,
    expected_ed25519_public_key_hex: Optional[str] = None,
    expected_slh_dsa_public_key_hex: Optional[str] = None,
) -> HybridPartyKeypair:
    """Load and pin an encrypted hybrid Ed25519 + SLH-DSA-SHA2-128f keypair, failing closed."""
    kf = Path(keyfile_path)
    if not kf.is_file():
        raise AuthorityViolationError(f"Missing encrypted PQ service keyfile '{kf}'")
    passphrase = _read_passphrase(passphrase_file, passphrase_env)
    try:
        kp = HybridPartyKeypair.restore_encrypted_pq_backup(kf, passphrase)
    except Exception as exc:
        raise AuthorityViolationError(f"Failed to decrypt PQ service keyfile '{kf}': {exc}") from exc
    _verify_pq_pins(
        kp,
        expected_party_id,
        expected_ed25519_public_key_hex,
        expected_slh_dsa_public_key_hex,
    )
    return kp


@dataclass(frozen=True, slots=True)
class HybridSignatureBundle:
    """Detached hybrid Ed25519 + NIST FIPS 205 SLH-DSA-SHA2-128f signature bundle."""

    crypto_suite: str
    ed25519_sig_hex: str
    slh_dsa_sig_hex: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "crypto_suite": self.crypto_suite,
            "ed25519_sig_hex": self.ed25519_sig_hex,
            "slh_dsa_sig_hex": self.slh_dsa_sig_hex,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "HybridSignatureBundle":
        if not isinstance(data, Mapping):
            raise ValueError("HybridSignatureBundle payload must be a mapping")
        suite = data.get("crypto_suite")
        ed_sig = data.get("ed25519_sig_hex")
        pq_sig = data.get("slh_dsa_sig_hex")
        valid_types = isinstance(suite, str) and isinstance(ed_sig, str) and isinstance(pq_sig, str)
        if not valid_types:
            raise ValueError(
                "HybridSignatureBundle requires string crypto_suite, ed25519_sig_hex, and slh_dsa_sig_hex"
            )
        return cls(
            crypto_suite=suite,
            ed25519_sig_hex=ed_sig,
            slh_dsa_sig_hex=pq_sig,
        )


def _validate_fips205_domain(domain: bytes) -> bytes:
    if not isinstance(domain, bytes) or not (0 < len(domain) <= 255):
        raise ValueError("domain must be non-empty bytes with length <= 255 for FIPS 205 ctx_bytes")
    return domain


def sign_hybrid_domain_digest(
    kp: HybridPartyKeypair,
    domain: bytes,
    digest_hex: str,
) -> HybridSignatureBundle:
    """Sign a 64-char SHA-256 hex digest with both Ed25519 and SLH-DSA-SHA2-128f."""
    if not isinstance(kp, HybridPartyKeypair):
        raise TypeError("kp must be a HybridPartyKeypair")
    ctx = _validate_fips205_domain(domain)
    digest = _validate_sha256_hex(digest_hex, "digest_hex")
    ed_sig = sign_domain_digest(kp.classical, ctx, digest)
    pq_sig = kp.pq_keypair.sign(digest.encode("ascii"), ctx_bytes=ctx, deterministic=True).hex()
    return HybridSignatureBundle(
        crypto_suite=SUITE_HYBRID_PQ_V1,
        ed25519_sig_hex=ed_sig,
        slh_dsa_sig_hex=pq_sig,
    )


def _safe_normalize_digest(digest_hex: Any) -> Optional[str]:
    res: Optional[str] = None
    try:
        res = _validate_sha256_hex(digest_hex, "digest_hex")
    except Rejected:
        res = None
    return res


def _verify_slh_dsa_bytes(
    slh_dsa_pub_hex: str,
    domain: bytes,
    digest: str,
    slh_dsa_sig_hex: str,
) -> bool:
    ok = False
    try:
        pk_bytes = bytes.fromhex(slh_dsa_pub_hex)
        sig_bytes = bytes.fromhex(slh_dsa_sig_hex)
        if len(pk_bytes) == slh.PK_BYTES and len(sig_bytes) == slh.SIG_BYTES:
            ok = slh.slh_verify(digest.encode("ascii"), sig_bytes, pk_bytes, ctx_bytes=domain)
    except (TypeError, ValueError):
        ok = False
    return ok


def verify_hybrid_domain_digest(
    ed25519_pub_hex: str,
    slh_dsa_pub_hex: str,
    domain: bytes,
    digest_hex: str,
    bundle: HybridSignatureBundle,
) -> bool:
    """Verify both Ed25519 and SLH-DSA-SHA2-128f signatures, refusing classical-only downgrade."""
    ok = False
    valid_inputs = (
        isinstance(bundle, HybridSignatureBundle)
        and bundle.crypto_suite == SUITE_HYBRID_PQ_V1
        and isinstance(domain, bytes)
        and 0 < len(domain) <= 255
        and isinstance(ed25519_pub_hex, str)
        and isinstance(slh_dsa_pub_hex, str)
    )
    digest = _safe_normalize_digest(digest_hex) if valid_inputs else None
    if digest is not None:
        ed_ok = verify_domain_digest(ed25519_pub_hex, domain, digest, bundle.ed25519_sig_hex)
        if ed_ok:
            ok = _verify_slh_dsa_bytes(slh_dsa_pub_hex, domain, digest, bundle.slh_dsa_sig_hex)
    return ok


def _normalize_utc_timestamp(checked_at_utc: Optional[str]) -> str:
    if checked_at_utc is None:
        return _format_utc_iso(datetime.now(timezone.utc))
    raw = _require_non_empty_str(checked_at_utc, "checked_at_utc")
    dt = _parse_iso_utc(raw)
    if dt.tzinfo is None:
        raise ValueError("checked_at_utc must be timezone-aware ISO-8601 UTC")
    return _format_utc_iso(dt)


def sign_pq_revocation_status(
    signer: HybridPartyKeypair,
    *,
    enforcer_id: str,
    tenant_id: str,
    mandate_id: str,
    revoked: bool,
    nonce: str,
    checked_at_utc: Optional[str] = None,
) -> Dict[str, Any]:
    """Produce a nonce-bound hybrid-signed revocation status response over DELEGATION_REVOCATION_STATUS_DOMAIN."""
    if type(revoked) is not bool:
        raise ValueError("revoked must be a strict bool")
    clean_nonce = _require_non_empty_str(nonce, "nonce")
    if len(clean_nonce) > 128:
        raise ValueError("nonce must be <= 128 characters")
    payload: Dict[str, Any] = {
        "enforcer_id": _require_non_empty_str(enforcer_id, "enforcer_id"),
        "tenant_id": _require_non_empty_str(tenant_id, "tenant_id"),
        "mandate_id": _require_non_empty_str(mandate_id, "mandate_id"),
        "revoked": revoked,
        "nonce": clean_nonce,
        "checked_at_utc": _normalize_utc_timestamp(checked_at_utc),
    }
    digest = _sha256_hex(_canonical_json_dumps(payload))
    bundle = sign_hybrid_domain_digest(signer, DELEGATION_REVOCATION_STATUS_DOMAIN, digest)
    return {
        **payload,
        "crypto_suite": bundle.crypto_suite,
        "signature_bundle": bundle.to_dict(),
    }


def _is_fresh_timestamp(checked_at: Any, now_utc: datetime, max_age_seconds: int) -> bool:
    fresh = False
    if isinstance(checked_at, str) and checked_at.strip() and max_age_seconds >= 0:
        try:
            ts_dt = _parse_iso_utc(checked_at)
            if ts_dt.tzinfo is not None:
                fresh = abs((now_utc - ts_dt.astimezone(timezone.utc)).total_seconds()) <= float(max_age_seconds)
        except Exception:
            fresh = False
    return fresh


def _extract_bundle(body: Mapping[str, Any]) -> Optional[HybridSignatureBundle]:
    bundle: Optional[HybridSignatureBundle] = None
    raw = body.get("signature_bundle")
    if isinstance(raw, HybridSignatureBundle):
        bundle = raw
    elif isinstance(raw, Mapping):
        try:
            bundle = HybridSignatureBundle.from_dict(raw)
        except ValueError:
            bundle = None
    return bundle


def _canonical_revocation_digest(body: Mapping[str, Any]) -> Optional[str]:
    digest: Optional[str] = None
    if not any(k not in body for k in _REVOCATION_PAYLOAD_KEYS):
        payload = {k: body[k] for k in _REVOCATION_PAYLOAD_KEYS}
        try:
            digest = _sha256_hex(_canonical_json_dumps(payload))
        except Exception:
            digest = None
    return digest


def _resolve_now_utc(now_utc: Optional[datetime]) -> datetime:
    dt = now_utc if now_utc is not None else datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _check_revocation_pins_and_freshness(
    body: Mapping[str, Any],
    *,
    expected_mandate_id: str,
    expected_nonce: str,
    expected_enforcer_id: Optional[str],
    expected_tenant_id: Optional[str],
    max_response_age_seconds: int,
    ref_now: datetime,
    seen_nonces: Optional[MutableSet[str]],
) -> bool:
    nonce_val = body.get("nonce")
    valid = (
        type(body.get("revoked")) is bool
        and body.get("mandate_id") == expected_mandate_id
        and isinstance(nonce_val, str)
        and bool(nonce_val.strip())
        and len(nonce_val) <= 128
        and nonce_val == expected_nonce
        and _is_fresh_timestamp(body.get("checked_at_utc"), ref_now, max_response_age_seconds)
    )
    if valid and seen_nonces is not None:
        valid = nonce_val not in seen_nonces
    if valid and expected_enforcer_id is not None:
        valid = body.get("enforcer_id") == expected_enforcer_id
    if valid and expected_tenant_id is not None:
        valid = body.get("tenant_id") == expected_tenant_id
    if valid and "crypto_suite" in body:
        valid = body.get("crypto_suite") == SUITE_HYBRID_PQ_V1
    return valid


def verify_pq_revocation_status(
    body: Mapping[str, Any],
    *,
    ed25519_pub_hex: str,
    slh_dsa_pub_hex: str,
    expected_mandate_id: str,
    expected_nonce: str,
    expected_enforcer_id: Optional[str] = None,
    expected_tenant_id: Optional[str] = None,
    max_response_age_seconds: int = 30,
    now_utc: Optional[datetime] = None,
    seen_nonces: Optional[MutableSet[str]] = None,
) -> bool:
    """Fail-closed verification of a hybrid-signed, nonce-bound PQ revocation status response."""
    ok = False
    if isinstance(body, Mapping) and _check_revocation_pins_and_freshness(
        body,
        expected_mandate_id=expected_mandate_id,
        expected_nonce=expected_nonce,
        expected_enforcer_id=expected_enforcer_id,
        expected_tenant_id=expected_tenant_id,
        max_response_age_seconds=max_response_age_seconds,
        ref_now=_resolve_now_utc(now_utc),
        seen_nonces=seen_nonces,
    ):
        bundle = _extract_bundle(body)
        digest = _canonical_revocation_digest(body)
        if bundle is not None and digest is not None:
            ok = verify_hybrid_domain_digest(
                ed25519_pub_hex,
                slh_dsa_pub_hex,
                DELEGATION_REVOCATION_STATUS_DOMAIN,
                digest,
                bundle,
            )
            if ok and seen_nonces is not None:
                seen_nonces.add(str(body["nonce"]))
    return ok


__all__ = [
    "DELEGATION_REVOCATION_STATUS_DOMAIN",
    "HybridPartyKeypair",
    "HybridSignatureBundle",
    "SUITE_CLASSICAL_ED25519",
    "SUITE_HYBRID_PQ_V1",
    "load_pq_service_keypair",
    "provision_pq_service_keyfile",
    "sign_hybrid_domain_digest",
    "sign_pq_revocation_status",
    "verify_hybrid_domain_digest",
    "verify_pq_revocation_status",
]
