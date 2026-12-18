"""Persistent Scrypt-AES256-GCM encrypted key custody for 11D service containers."""
from __future__ import annotations

import os
from pathlib import Path
import sys
from typing import Optional, Union

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from booked_delegation import AuthorityViolationError  # noqa: E402
from ledger_v2 import PartyKeypair  # noqa: E402


def provision_service_keyfile(
    party_id: str,
    out_path: Union[str, Path],
    passphrase: str,
) -> PartyKeypair:
    """Provision a new encrypted Ed25519 keyfile; refuses silent overwrite of existing keyfiles."""
    dest = Path(out_path)
    if dest.exists():
        raise FileExistsError(f"Refusing to overwrite existing service keyfile '{dest}'")
    kp = PartyKeypair.generate(party_id)
    kp.export_encrypted_backup(passphrase, dest)
    return kp


def _read_passphrase_from_file(pf: Path) -> str:
    if not pf.is_file():
        raise AuthorityViolationError(f"Missing service key passphrase file '{pf}'")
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
        raise AuthorityViolationError("Service key passphrase source is required")
    if not raw.strip():
        raise AuthorityViolationError("Service key passphrase is empty")
    return raw


def _verify_party_id(kp: PartyKeypair, expected_party_id: Optional[str]) -> None:
    if expected_party_id is not None and kp.party_id != expected_party_id:
        raise AuthorityViolationError(
            f"Service keyfile party_id mismatch: expected '{expected_party_id}', got '{kp.party_id}'"
        )


def _verify_pubkey_hex(kp: PartyKeypair, expected_public_key_hex: Optional[str]) -> None:
    if expected_public_key_hex is not None and kp.public_key_hex.lower() != expected_public_key_hex.strip().lower():
        raise AuthorityViolationError(
            f"Service keyfile public_key_hex mismatch for '{kp.party_id}'"
        )


def _verify_expected_identity(
    kp: PartyKeypair,
    expected_party_id: Optional[str],
    expected_public_key_hex: Optional[str],
) -> None:
    _verify_party_id(kp, expected_party_id)
    _verify_pubkey_hex(kp, expected_public_key_hex)


def load_service_keypair(
    *,
    keyfile_path: Union[str, Path],
    passphrase_file: Optional[Union[str, Path]] = None,
    passphrase_env: Optional[str] = None,
    expected_party_id: Optional[str] = None,
    expected_public_key_hex: Optional[str] = None,
) -> PartyKeypair:
    """Load and pin an encrypted service Ed25519 keypair, failing closed on any mismatch."""
    kf = Path(keyfile_path)
    if not kf.is_file():
        raise AuthorityViolationError(f"Missing encrypted service keyfile '{kf}'")
    passphrase = _read_passphrase(passphrase_file, passphrase_env)
    try:
        kp = PartyKeypair.restore_encrypted_backup(kf, passphrase)
    except Exception as exc:
        raise AuthorityViolationError(f"Failed to decrypt service keyfile '{kf}': {exc}") from exc
    _verify_expected_identity(kp, expected_party_id, expected_public_key_hex)
    return kp
