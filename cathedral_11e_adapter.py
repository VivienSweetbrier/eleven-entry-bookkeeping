#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Christopher Vivian Duguay (Sweetbrier / uh-oh! TECHNIQUE)
"""
Cathedral v0.2 & CGA-001 Governance-Coupled Eleven-Entry Adapter (`cathedral_11e_adapter.py`).

Attestation: probabilistic_structural (Box Verified under Sweetbrier Master DAG)
Dependencies: Python 3.10+ stdlib + `cryptography` (identical footprint to Cathedral v0.2).

Bridges Cathedral's (`cathedralgov.com`) three-phase execution pipeline
(`Admissibility -> Accountability -> Replayability`) and CGA-001 Governance Debt Register
with Sweetbrier Eleven-Entry Bookkeeping v2 (`ledger_v2.py` + `nf11_francotrope.py`):

  1. Seam 1 — Pre-Execution Admissibility (`ActionOpProposal` -> `Axis 11 = "owed"`):
       - Verifies full proposal-to-draft equality across all 11 axes + delegation chains (H1).
       - Executes nonce uniqueness, spend quota, server-clock skew, tool scope, entry append,
         and nonce burn inside ONE single atomic SQLite `BEGIN IMMEDIATE` transaction (H1, H4).
       - Encodes Axis 7 (`reason`) as canonical JSON carrying `premise_evidence_sha256` or an
         explicit `"UNVERIFIED_FREE_TEXT"` quarantine tag (H5).
       - Books Cathedral's pre-execution Decision Receipt as an immutable, bilaterally signed
         Ed25519 `EntryV2` (`forgiveness = "owed"`) while storing ZERO private keys.

  2. Seam 2 — Protected Outcome Settlement / Authorized Abort (`"settled"` | `"forgiven"`):
       - Supports both exact-trajectory (`expected_settlement_minor` set) and upper-bounded
         variable-cost reservations (`expected_settlement_minor=None` -> `momentum_minor=None`),
         preserving exact quota conservation `remaining_open + settled_tranches` even when
         unused partial-settlement slack is forgiven (H2).
       - Enforces monotonic outcome timestamps (`completed_at_utc >= decision.posted_at`),
         optional `tool_idempotency_key` / `execution_receipt_sha256`, crash-limbo
         `record_execution_unknown()` markers, and the CCQ art. 2138 Express Forgiveness Guard.

  3. Seam 3 — External Anti-Rollback Checkpoint Verifier (`ExternalCheckpointVerifier`):
       - Persistent SQLite-backed external verifier (`BEFORE UPDATE`/`BEFORE DELETE` triggers),
         fail-closed on missing `entry_chain_proof` for forward steps, with optional mandatory
         Gate Ed25519 signature authentication over `CheckpointAnchor` and entry signature checks (H3).

  4. Seam 4 — CGA-001 Governance Debt Register (`generate_cga001_debt_register`):
       - Deterministically audits full `GENESIS` replay, unclosed `'owed'` reservations (including
         `EXECUTION_UNKNOWN` crash-limbo state), symmetric Axis-9 policy drift, AND 1:1
         `cathedral_nonces` table parity into a SHA-256-sealed `CGA001DebtReport` (H4).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ed25519_strict import (
    validate_ed25519_public_key_bytes,
    verify_ed25519_strict,
)

from ledger_v2 import (
    GENESIS_CHAIN_HASH,
    EntryV2,
    PartyKeypair,
    Rejected,
    _canonical_json_dumps,
    _now_utc_iso,
    _require_non_empty_str,
    _require_pos_int_minor,
    _sha256_hex,
    _validate_iso8601_aware,
    verify_ed25519_receipt_signature,
)
from nf11_francotrope import (
    DelegationMandate,
    FrancotropeBook,
    FrancotropeEntry,
)

CHECKPOINT_SIGNING_DOMAIN = b"CATHEDRAL_CHECKPOINT_V1|"
TOOL_SCOPE_SIGNING_DOMAIN = b"CATHEDRAL_TOOL_SCOPE_V1|"
QUOTA_SIGNING_DOMAIN = b"CATHEDRAL_QUOTA_V1|"
VALID_PREMISE_ATTESTATIONS = ("ARTIFACT_HASHED", "UNVERIFIED_FREE_TEXT")


def _parse_iso_utc(ts: str) -> datetime:
    norm = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    return datetime.fromisoformat(norm)


def _validate_sha256_hex(val: Any, field_name: str) -> str:
    s = _require_non_empty_str(val, field_name).lower()
    if len(s) != 64:
        raise Rejected(f"{field_name} must be a 64-character lowercase hex SHA-256 digest")
    try:
        bytes.fromhex(s)
    except ValueError as exc:
        raise Rejected(f"{field_name} contains non-hex characters") from exc
    return s


def _sign_domain_digest_hex(keypair: PartyKeypair, domain: bytes, digest_sha256: str) -> str:
    digest = _validate_sha256_hex(digest_sha256, "digest_sha256")
    priv = Ed25519PrivateKey.from_private_bytes(keypair._seed_bytes)
    return priv.sign(domain + digest.encode("ascii")).hex()


def sign_quota_update(
    keypair: PartyKeypair,
    *,
    tenant_id: str,
    account_id: str,
    unit: str,
    max_cumulative_minor: int,
    set_at_utc: str,
) -> str:
    """Sign a Cathedral account spend-quota update out-of-process (Principal or Gate keypair)."""
    u_norm = _require_non_empty_str(unit, "unit").upper()
    cap = _require_pos_int_minor(max_cumulative_minor, "max_cumulative_minor")
    ts = _validate_iso8601_aware(set_at_utc, "set_at_utc")
    q_digest = _sha256_hex(
        _canonical_json_dumps(
            {
                "tenant_id": _require_non_empty_str(tenant_id, "tenant_id"),
                "account_id": _require_non_empty_str(account_id, "account_id"),
                "unit": u_norm,
                "max_cumulative_minor": cap,
                "set_at_utc": ts,
            }
        )
    )
    return _sign_domain_digest_hex(keypair, QUOTA_SIGNING_DOMAIN, q_digest)


def _verify_domain_signature(
    public_key_hex: str, domain: bytes, digest_sha256: str, signature_hex: str
) -> bool:
    try:
        pub_bytes = bytes.fromhex(public_key_hex)
        sig_bytes = bytes.fromhex(signature_hex)
        if len(pub_bytes) != 32 or len(sig_bytes) != 64:
            return False
        digest = _validate_sha256_hex(digest_sha256, "digest_sha256")
        return verify_ed25519_strict(pub_bytes, sig_bytes, domain + digest.encode("ascii"))
    except (ValueError, TypeError, InvalidSignature, Rejected):
        return False


def format_action_op_reason(proposal: "ActionOpProposal") -> str:
    """Serialize Axis-7 action metadata as canonical JSON (zero delimiter-injection ambiguity)."""
    payload: Dict[str, Any] = {
        "schema": "cathedral.action_op.v2",
        "action_id": proposal.action_id,
        "nonce": proposal.nonce,
        "tool_name": proposal.tool_name,
        "premise_attestation": proposal.resolved_premise_attestation,
        "reason": proposal.reason,
    }
    if proposal.premise_evidence_sha256 is not None:
        payload["premise_evidence_sha256"] = proposal.premise_evidence_sha256
    return _canonical_json_dumps(payload)


def format_outcome_reason(
    outcome_status: str,
    outcome_reason: str,
    *,
    tool_idempotency_key: Optional[str] = None,
    execution_receipt_sha256: Optional[str] = None,
) -> str:
    """Serialize Axis-7 outcome metadata as canonical JSON."""
    payload: Dict[str, Any] = {
        "schema": "cathedral.outcome.v2",
        "outcome_status": outcome_status,
        "reason": _require_non_empty_str(outcome_reason, "outcome_reason"),
    }
    if tool_idempotency_key is not None:
        payload["tool_idempotency_key"] = _require_non_empty_str(
            tool_idempotency_key, "tool_idempotency_key"
        )
    if execution_receipt_sha256 is not None:
        payload["execution_receipt_sha256"] = _validate_sha256_hex(
            execution_receipt_sha256, "execution_receipt_sha256"
        )
    return _canonical_json_dumps(payload)


@dataclass(frozen=True, slots=True)
class ActionOpProposal:
    """Typed pre-execution proposal arriving at Cathedral's Gate (`adapters.py` -> `gate_core.py`)."""

    action_id: str
    nonce: str
    tool_name: str
    principal_party_id: str
    principal_account_id: str
    budget_minor: int
    unit: str
    reason: str
    policy_definition_version: str
    proposed_at_utc: str
    proposer_party_id: Optional[str] = None
    delegation_mandate_ids: Tuple[str, ...] = ()
    expected_settlement_minor: Optional[int] = None
    premise_evidence_sha256: Optional[str] = None
    premise_attestation: Optional[str] = None

    def _validate_premise_attestation(self) -> None:
        if self.premise_attestation is None:
            return
        if self.premise_attestation not in VALID_PREMISE_ATTESTATIONS:
            raise Rejected(
                f"premise_attestation must be one of {VALID_PREMISE_ATTESTATIONS}, "
                f"got {self.premise_attestation!r}"
            )
        if self.premise_attestation == "ARTIFACT_HASHED" and self.premise_evidence_sha256 is None:
            raise Rejected(
                "premise_attestation='ARTIFACT_HASHED' requires a 64-hex premise_evidence_sha256"
            )
        if self.premise_attestation == "UNVERIFIED_FREE_TEXT" and self.premise_evidence_sha256 is not None:
            raise Rejected(
                "premise_attestation='UNVERIFIED_FREE_TEXT' conflicts with supplied premise_evidence_sha256"
            )

    def __post_init__(self) -> None:
        _require_non_empty_str(self.action_id, "action_id")
        _require_non_empty_str(self.nonce, "nonce")
        _require_non_empty_str(self.tool_name, "tool_name")
        _require_non_empty_str(self.principal_party_id, "principal_party_id")
        _require_non_empty_str(self.principal_account_id, "principal_account_id")
        _require_pos_int_minor(self.budget_minor, "budget_minor")
        _require_non_empty_str(self.unit, "unit")
        _require_non_empty_str(self.reason, "reason")
        _require_non_empty_str(self.policy_definition_version, "policy_definition_version")
        _validate_iso8601_aware(self.proposed_at_utc, "proposed_at_utc")
        if self.expected_settlement_minor is not None:
            _require_pos_int_minor(self.expected_settlement_minor, "expected_settlement_minor")
            if self.expected_settlement_minor > self.budget_minor:
                raise Rejected(
                    f"expected_settlement_minor ({self.expected_settlement_minor}) cannot exceed "
                    f"budget_minor ({self.budget_minor})"
                )
        if self.premise_evidence_sha256 is not None:
            norm_hash = _validate_sha256_hex(
                self.premise_evidence_sha256, "premise_evidence_sha256"
            )
            object.__setattr__(self, "premise_evidence_sha256", norm_hash)
        self._validate_premise_attestation()

    @property
    def resolved_premise_attestation(self) -> str:
        if self.premise_attestation is not None:
            return self.premise_attestation
        return "ARTIFACT_HASHED" if self.premise_evidence_sha256 is not None else "UNVERIFIED_FREE_TEXT"


@dataclass(frozen=True, slots=True)
class CheckpointAnchor:
    """Immutable checkpoint pushed to Cathedral's external `checkpoint_verifier_server.py`."""

    tenant_id: str
    seq_no: int
    tip_entry_id: str
    tip_receipt_sha256: str
    tip_chain_hash: str
    open_obligations_count: int
    open_obligations_minor: int
    gate_pubkey_sha256: str
    anchored_at_utc: str
    gate_signature_hex: str = ""

    def payload_dict(self) -> Dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "seq_no": self.seq_no,
            "tip_entry_id": self.tip_entry_id,
            "tip_receipt_sha256": self.tip_receipt_sha256,
            "tip_chain_hash": self.tip_chain_hash,
            "open_obligations_count": self.open_obligations_count,
            "open_obligations_minor": self.open_obligations_minor,
            "gate_pubkey_sha256": self.gate_pubkey_sha256,
            "anchored_at_utc": self.anchored_at_utc,
        }

    def anchor_sha256(self) -> str:
        return _sha256_hex(_canonical_json_dumps(self.payload_dict()))

    def with_gate_signature(self, gate_keypair: PartyKeypair) -> "CheckpointAnchor":
        """Out-of-process helper signing this checkpoint anchor with the Gate's Ed25519 key."""
        pub_fp = hashlib.sha256(bytes.fromhex(gate_keypair.public_key_hex)).hexdigest()
        if pub_fp != self.gate_pubkey_sha256.lower():
            raise Rejected("Gate keypair public fingerprint does not match CheckpointAnchor")
        sig = _sign_domain_digest_hex(gate_keypair, CHECKPOINT_SIGNING_DOMAIN, self.anchor_sha256())
        return replace(self, gate_signature_hex=sig)

    def verify_gate_signature(self, gate_public_key_hex: str) -> bool:
        """Verify detached Gate Ed25519 signature over `CHECKPOINT_SIGNING_DOMAIN + anchor_sha256()`."""
        try:
            pub_fp = hashlib.sha256(bytes.fromhex(gate_public_key_hex)).hexdigest()
        except ValueError:
            return False
        if pub_fp != self.gate_pubkey_sha256.lower():
            return False
        return _verify_domain_signature(
            gate_public_key_hex,
            CHECKPOINT_SIGNING_DOMAIN,
            self.anchor_sha256(),
            self.gate_signature_hex,
        )


@dataclass(frozen=True, slots=True)
class CGA001DebtReport:
    """Standardized CGA-001 Governance Debt Register output."""

    tenant_id: str
    active_policy_version: str
    replay_verified: bool
    total_entries: int
    tip_chain_hash: str
    unsettled_decisions: Tuple[Dict[str, Any], ...]
    policy_drift_findings: Tuple[Dict[str, Any], ...]
    integrity_errors: Tuple[str, ...]
    total_governance_debt_items: int
    debt_free: bool
    report_sha256: str


class ExternalCheckpointVerifier:
    """
    Reference external append-only checkpoint verifier (`checkpoint_verifier_server.py` counterpart).

    Operates strictly outside both the AI agent process and the Cathedral Gate: holds zero private
    keys, persists historical `(seq_no, tip_chain_hash)` checkpoints in append-only SQLite
    (`BEFORE UPDATE`/`BEFORE DELETE` abort triggers), fails closed on missing forward chain
    proofs, and optionally enforces Gate Ed25519 authentication over every `CheckpointAnchor`
    plus independent Ed25519 signature replay over proof slices.
    """

    @staticmethod
    def _validate_pinned_gate_pub(
        pinned_gate_public_key_hex: Optional[str], pinned_gate_pubkey_sha256: str
    ) -> Optional[str]:
        if pinned_gate_public_key_hex is None:
            return None
        pub_hex = _require_non_empty_str(
            pinned_gate_public_key_hex, "pinned_gate_public_key_hex"
        ).lower()
        try:
            pub_bytes = bytes.fromhex(pub_hex)
            validate_ed25519_public_key_bytes(pub_bytes)
        except Exception as exc:
            raise Rejected("ExternalVerifier: invalid pinned_gate_public_key_hex") from exc
        if hashlib.sha256(pub_bytes).hexdigest() != pinned_gate_pubkey_sha256:
            raise Rejected(
                "ExternalVerifier: pinned_gate_public_key_hex does not match pinned_gate_pubkey_sha256"
            )
        return pub_hex

    @staticmethod
    def _resolve_require_gate_sig(
        require_gate_signature: Optional[bool], pinned_pub: Optional[str]
    ) -> bool:
        if require_gate_signature is None:
            return pinned_pub is not None
        if require_gate_signature and pinned_pub is None:
            raise Rejected(
                "ExternalVerifier: require_gate_signature=True requires pinned_gate_public_key_hex"
            )
        return bool(require_gate_signature)

    def __init__(
        self,
        pinned_gate_pubkey_sha256: str,
        *,
        pinned_gate_public_key_hex: Optional[str] = None,
        require_gate_signature: Optional[bool] = None,
        require_chain_proof: bool = True,
        db_path: Union[str, Path] = ":memory:",
        party_public_keys: Optional[Mapping[str, str]] = None,
        require_entry_signatures: bool = False,
    ) -> None:
        self.pinned_gate_pubkey_sha256 = _validate_sha256_hex(
            pinned_gate_pubkey_sha256, "pinned_gate_pubkey_sha256"
        )
        self.pinned_gate_public_key_hex = self._validate_pinned_gate_pub(
            pinned_gate_public_key_hex, self.pinned_gate_pubkey_sha256
        )
        self.require_gate_signature = self._resolve_require_gate_sig(
            require_gate_signature, self.pinned_gate_public_key_hex
        )
        self.require_chain_proof = bool(require_chain_proof)
        self.party_public_keys: Dict[str, str] = {
            k: v.lower() for k, v in (party_public_keys or {}).items()
        }
        self.require_entry_signatures = bool(require_entry_signatures)
        self._lock = threading.RLock()
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            self.db_path, check_same_thread=False, isolation_level=None, timeout=10.0
        )
        self._conn.row_factory = sqlite3.Row
        self._init_db()
        self._history: List[CheckpointAnchor] = []
        self._history_by_tenant: Dict[str, List[CheckpointAnchor]] = {}
        self._chain_hashes_by_seq: Dict[int, str] = {0: GENESIS_CHAIN_HASH}
        self._chain_hashes_by_tenant: Dict[str, Dict[int, str]] = {}
        self._load_persisted_state()

    def _init_db(self) -> None:
        cur = self._conn.cursor()
        cur.execute("PRAGMA busy_timeout=5000;")
        if self.db_path != ":memory:":
            cur.execute("PRAGMA journal_mode=WAL;")
        cur.execute("PRAGMA synchronous=FULL;")
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS checkpoint_anchors (
                tenant_id TEXT NOT NULL,
                seq_no INTEGER NOT NULL CHECK (seq_no > 0),
                tip_entry_id TEXT NOT NULL,
                tip_receipt_sha256 TEXT NOT NULL,
                tip_chain_hash TEXT NOT NULL,
                open_obligations_count INTEGER NOT NULL,
                open_obligations_minor INTEGER NOT NULL,
                gate_pubkey_sha256 TEXT NOT NULL,
                anchored_at_utc TEXT NOT NULL,
                gate_signature_hex TEXT NOT NULL,
                anchor_sha256 TEXT NOT NULL,
                PRIMARY KEY (tenant_id, seq_no)
            );

            CREATE TABLE IF NOT EXISTS verified_chain_hashes (
                tenant_id TEXT NOT NULL,
                seq_no INTEGER NOT NULL,
                chain_hash TEXT NOT NULL,
                PRIMARY KEY (tenant_id, seq_no)
            );

            CREATE TRIGGER IF NOT EXISTS checkpoint_anchors_no_update
            BEFORE UPDATE ON checkpoint_anchors
            BEGIN
                SELECT RAISE(ABORT, 'append-only checkpoints: UPDATE forbidden');
            END;

            CREATE TRIGGER IF NOT EXISTS checkpoint_anchors_no_delete
            BEFORE DELETE ON checkpoint_anchors
            BEGIN
                SELECT RAISE(ABORT, 'append-only checkpoints: DELETE forbidden');
            END;

            CREATE TRIGGER IF NOT EXISTS verified_chain_hashes_no_update
            BEFORE UPDATE ON verified_chain_hashes
            BEGIN
                SELECT RAISE(ABORT, 'append-only chain hashes: UPDATE forbidden');
            END;

            CREATE TRIGGER IF NOT EXISTS verified_chain_hashes_no_delete
            BEFORE DELETE ON verified_chain_hashes
            BEGIN
                SELECT RAISE(ABORT, 'append-only chain hashes: DELETE forbidden');
            END;
            """
        )

    def _load_persisted_state(self) -> None:
        cur = self._conn.cursor()
        for row in cur.execute(
            "SELECT tenant_id, seq_no, chain_hash FROM verified_chain_hashes ORDER BY tenant_id ASC, seq_no ASC"
        ):
            tid = str(row["tenant_id"])
            seq_val = int(row["seq_no"])
            self._chain_hashes_by_tenant.setdefault(tid, {0: GENESIS_CHAIN_HASH})[seq_val] = row["chain_hash"]
            self._chain_hashes_by_seq[seq_val] = row["chain_hash"]
        for row in cur.execute(
            """
            SELECT tenant_id, seq_no, tip_entry_id, tip_receipt_sha256, tip_chain_hash,
                   open_obligations_count, open_obligations_minor, gate_pubkey_sha256,
                   anchored_at_utc, gate_signature_hex
            FROM checkpoint_anchors ORDER BY rowid ASC
            """
        ):
            anc = CheckpointAnchor(
                tenant_id=row["tenant_id"],
                seq_no=int(row["seq_no"]),
                tip_entry_id=row["tip_entry_id"],
                tip_receipt_sha256=row["tip_receipt_sha256"],
                tip_chain_hash=row["tip_chain_hash"],
                open_obligations_count=int(row["open_obligations_count"]),
                open_obligations_minor=int(row["open_obligations_minor"]),
                gate_pubkey_sha256=row["gate_pubkey_sha256"],
                anchored_at_utc=row["anchored_at_utc"],
                gate_signature_hex=row["gate_signature_hex"],
            )
            self._history.append(anc)
            self._history_by_tenant.setdefault(anc.tenant_id, []).append(anc)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @property
    def latest(self) -> Optional[CheckpointAnchor]:
        with self._lock:
            return self._history[-1] if self._history else None

    def latest_for_tenant(self, tenant_id: str) -> Optional[CheckpointAnchor]:
        with self._lock:
            hist = self._history_by_tenant.get(tenant_id)
            return hist[-1] if hist else None

    def submit_checkpoint(
        self,
        anchor: CheckpointAnchor,
        entry_chain_proof: Optional[Sequence[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """
        Verify and durably append a new checkpoint anchor.

        Fails closed when `require_chain_proof=True` (default) and `anchor.seq_no > prev_seq`
        without a complete forward `entry_chain_proof` slice reaching `anchor.tip_chain_hash`.
        """
        with self._lock:
            return self._submit_checkpoint_locked(anchor, entry_chain_proof)

    def _verify_single_proof_sig(
        self, signer_id: str, sig_hex: str, receipt_sha256: str, running_seq: int
    ) -> None:
        pub_hex = self.party_public_keys.get(signer_id)
        if pub_hex is None:
            raise Rejected(f"ExternalVerifier: Unknown signer '{signer_id}' at seq_no={running_seq}")
        if not verify_ed25519_receipt_signature(pub_hex, receipt_sha256, sig_hex):
            raise Rejected(
                f"ExternalVerifier: Invalid Ed25519 entry signature for '{signer_id}' at seq_no={running_seq}"
            )

    def _verify_proof_entry_signatures(self, row: Mapping[str, Any], running_seq: int) -> None:
        if not self.require_entry_signatures:
            return
        sigs = json.loads(row["signatures_json"])
        if not isinstance(sigs, dict) or not sigs:
            raise Rejected(f"ExternalVerifier: Empty signatures_json at seq_no={running_seq}")
        for signer_id, sig_hex in sigs.items():
            self._verify_single_proof_sig(signer_id, sig_hex, row["receipt_sha256"], running_seq)

    def _verify_single_proof_row(
        self, row: Mapping[str, Any], running_seq: int, running_prev: str
    ) -> str:
        if int(row["seq_no"]) != running_seq:
            raise Rejected(
                f"ExternalVerifier: Proof sequence gap (expected {running_seq}, got {row['seq_no']})"
            )
        if row["prev_chain_hash"] != running_prev:
            raise Rejected(
                f"ExternalVerifier: Proof broken at seq_no={running_seq} (history rewrite/rollback)"
            )
        recomputed = FrancotropeBook._compute_chain_hash(
            row["prev_chain_hash"], running_seq, row["receipt_sha256"], row["signatures_json"]
        )
        if recomputed != row["chain_hash"]:
            raise Rejected(f"ExternalVerifier: Tampered chain_hash at seq_no={running_seq}")
        self._verify_proof_entry_signatures(row, running_seq)
        return recomputed

    def _verify_forward_proof(
        self,
        anchor: CheckpointAnchor,
        entry_chain_proof: Optional[Sequence[Dict[str, Any]]],
        prev_seq: int,
        prev_hash: str,
    ) -> List[Tuple[int, str]]:
        if entry_chain_proof is None:
            if self.require_chain_proof:
                raise Rejected(
                    "ExternalVerifier: entry_chain_proof required for forward checkpoint advancement (fail-closed)"
                )
            return [(anchor.seq_no, anchor.tip_chain_hash)]
        running_seq = prev_seq
        running_prev = prev_hash
        new_hashes: List[Tuple[int, str]] = []
        for row in entry_chain_proof:
            running_seq += 1
            running_prev = self._verify_single_proof_row(row, running_seq, running_prev)
            new_hashes.append((running_seq, running_prev))
        if running_seq != anchor.seq_no or running_prev != anchor.tip_chain_hash:
            raise Rejected("ExternalVerifier: Proof slice does not reach claimed anchor tip")
        return new_hashes

    def _persist_checkpoint_locked(
        self, anchor: CheckpointAnchor, new_hashes: Sequence[Tuple[int, str]]
    ) -> None:
        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            cur = self._conn.cursor()
            cur.execute(
                "INSERT OR IGNORE INTO verified_chain_hashes(tenant_id, seq_no, chain_hash) VALUES (?, 0, ?)",
                (anchor.tenant_id, GENESIS_CHAIN_HASH),
            )
            for seq_val, h_val in new_hashes:
                cur.execute(
                    "INSERT INTO verified_chain_hashes(tenant_id, seq_no, chain_hash) VALUES (?, ?, ?)",
                    (anchor.tenant_id, seq_val, h_val),
                )
            cur.execute(
                """
                INSERT INTO checkpoint_anchors(
                    tenant_id, seq_no, tip_entry_id, tip_receipt_sha256, tip_chain_hash,
                    open_obligations_count, open_obligations_minor, gate_pubkey_sha256,
                    anchored_at_utc, gate_signature_hex, anchor_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    anchor.tenant_id,
                    anchor.seq_no,
                    anchor.tip_entry_id,
                    anchor.tip_receipt_sha256,
                    anchor.tip_chain_hash,
                    anchor.open_obligations_count,
                    anchor.open_obligations_minor,
                    anchor.gate_pubkey_sha256,
                    anchor.anchored_at_utc,
                    anchor.gate_signature_hex,
                    anchor.anchor_sha256(),
                ),
            )
            self._conn.execute("COMMIT;")
        except Exception:
            try:
                self._conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise

    def _verify_anchor_gate_auth(self, anchor: CheckpointAnchor) -> None:
        if anchor.gate_pubkey_sha256.lower() != self.pinned_gate_pubkey_sha256:
            raise Rejected("ExternalVerifier: Gate public-key fingerprint mismatch")
        if self.require_gate_signature and not anchor.verify_gate_signature(str(self.pinned_gate_public_key_hex or "")):
            raise Rejected("ExternalVerifier: Missing or invalid Gate Ed25519 signature on CheckpointAnchor")

    def _submit_checkpoint_locked(
        self,
        anchor: CheckpointAnchor,
        entry_chain_proof: Optional[Sequence[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        self._verify_anchor_gate_auth(anchor)
        tenant_hist = self._history_by_tenant.get(anchor.tenant_id, [])
        tenant_hashes = self._chain_hashes_by_tenant.get(anchor.tenant_id, {0: GENESIS_CHAIN_HASH})
        prev_seq = tenant_hist[-1].seq_no if tenant_hist else 0
        prev_hash = tenant_hashes[prev_seq]
        if anchor.seq_no < prev_seq:
            raise Rejected(
                f"ExternalVerifier: Rollback detected (anchor seq_no={anchor.seq_no} < {prev_seq})"
            )
        if anchor.seq_no == prev_seq:
            if anchor.tip_chain_hash != prev_hash:
                raise Rejected(
                    f"ExternalVerifier: Equivocation/fork at seq_no={anchor.seq_no} "
                    f"({anchor.tip_chain_hash} != {prev_hash})"
                )
            return {"accepted": True, "idempotent": True, "anchor_sha256": anchor.anchor_sha256()}

        new_hashes = self._verify_forward_proof(anchor, entry_chain_proof, prev_seq, prev_hash)
        self._persist_checkpoint_locked(anchor, new_hashes)
        self._chain_hashes_by_tenant.setdefault(anchor.tenant_id, {0: GENESIS_CHAIN_HASH}).update(new_hashes)
        self._chain_hashes_by_seq.update(new_hashes)
        self._history_by_tenant.setdefault(anchor.tenant_id, []).append(anchor)
        self._history.append(anchor)
        return {
            "accepted": True,
            "seq_no": anchor.seq_no,
            "tip_chain_hash": anchor.tip_chain_hash,
            "anchor_sha256": anchor.anchor_sha256(),
        }


class CathedralElevenEntryLedger:
    """
    Governance-Coupled Eleven-Entry Ledger sidecar for Cathedral `gate_core.py`.

    Holds ZERO private keys: callers supply detached Ed25519 signatures (or sign unsigned drafts
    out-of-process in `gate_client.py` and `gate_server.py`).
    """

    def __init__(
        self,
        gate_party_id: str,
        gate_public_key_hex: str,
        *,
        gate_escrow_account_id: str = "acct.cathedral.execution_escrow",
        db_path: Union[str, Path] = ":memory:",
        tenant_id: str = "cathedral-v02",
        enforce_policy_tool_keys: bool = False,
        require_premise_evidence: bool = False,
        freeze_quotas_after_genesis: bool = False,
        max_clock_skew_seconds: Optional[int] = None,
        allow_historical_replay: bool = False,
    ) -> None:
        self.book = FrancotropeBook(db_path=db_path, tenant_id=tenant_id)
        self.gate_party_id = _require_non_empty_str(gate_party_id, "gate_party_id")
        self.gate_public_key_hex = _require_non_empty_str(
            gate_public_key_hex, "gate_public_key_hex"
        ).lower()
        self.gate_pubkey_sha256 = hashlib.sha256(
            bytes.fromhex(self.gate_public_key_hex)
        ).hexdigest()
        self.gate_escrow_account_id = _require_non_empty_str(
            gate_escrow_account_id, "gate_escrow_account_id"
        )
        self.enforce_policy_tool_keys = bool(enforce_policy_tool_keys)
        self.require_premise_evidence = bool(require_premise_evidence)
        self.freeze_quotas_after_genesis = bool(freeze_quotas_after_genesis)
        self.max_clock_skew_seconds = max_clock_skew_seconds
        self.allow_historical_replay = bool(allow_historical_replay)

        self.book.register_party(self.gate_party_id, self.gate_public_key_hex)
        self.book.register_account(self.gate_escrow_account_id, self.gate_party_id)
        self._init_cathedral_tables()

    def _init_cathedral_tables(self) -> None:
        with self.book._lock:
            cur = self.book._conn.cursor()
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS cathedral_nonces (
                    tenant_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    decision_entry_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    reserved_at_utc TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, nonce),
                    UNIQUE (tenant_id, action_id),
                    UNIQUE (tenant_id, decision_entry_id)
                );

                CREATE TABLE IF NOT EXISTS cathedral_account_quotas (
                    tenant_id TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    unit TEXT NOT NULL,
                    max_cumulative_minor INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, account_id, unit)
                );

                CREATE TABLE IF NOT EXISTS cathedral_quota_history (
                    quota_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    unit TEXT NOT NULL,
                    max_cumulative_minor INTEGER NOT NULL,
                    set_at_utc TEXT NOT NULL,
                    signed_by_party_id TEXT NOT NULL,
                    signature_hex TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS cathedral_mandate_tool_scopes (
                    tenant_id TEXT NOT NULL,
                    mandate_id TEXT NOT NULL,
                    allowed_tools_json TEXT NOT NULL,
                    signed_by_party_id TEXT NOT NULL,
                    signature_hex TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, mandate_id)
                );

                CREATE TABLE IF NOT EXISTS cathedral_reconciliation_events (
                    event_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    decision_entry_id TEXT NOT NULL,
                    state TEXT NOT NULL CHECK (state IN ('EXECUTION_UNKNOWN')),
                    tool_idempotency_key TEXT NOT NULL,
                    observed_at_utc TEXT NOT NULL,
                    note TEXT NOT NULL
                );

                CREATE TRIGGER IF NOT EXISTS cathedral_nonces_no_update
                BEFORE UPDATE ON cathedral_nonces
                BEGIN
                    SELECT RAISE(ABORT, 'append-only nonces: UPDATE forbidden');
                END;

                CREATE TRIGGER IF NOT EXISTS cathedral_nonces_no_delete
                BEFORE DELETE ON cathedral_nonces
                BEGIN
                    SELECT RAISE(ABORT, 'append-only nonces: DELETE forbidden');
                END;

                CREATE TRIGGER IF NOT EXISTS cathedral_quota_history_no_update
                BEFORE UPDATE ON cathedral_quota_history
                BEGIN
                    SELECT RAISE(ABORT, 'append-only quota history: UPDATE forbidden');
                END;

                CREATE TRIGGER IF NOT EXISTS cathedral_quota_history_no_delete
                BEFORE DELETE ON cathedral_quota_history
                BEGIN
                    SELECT RAISE(ABORT, 'append-only quota history: DELETE forbidden');
                END;

                CREATE TRIGGER IF NOT EXISTS cathedral_mandate_tool_scopes_no_update
                BEFORE UPDATE ON cathedral_mandate_tool_scopes
                BEGIN
                    SELECT RAISE(ABORT, 'append-only tool scopes: UPDATE forbidden');
                END;

                CREATE TRIGGER IF NOT EXISTS cathedral_mandate_tool_scopes_no_delete
                BEFORE DELETE ON cathedral_mandate_tool_scopes
                BEGIN
                    SELECT RAISE(ABORT, 'append-only tool scopes: DELETE forbidden');
                END;

                CREATE TRIGGER IF NOT EXISTS cathedral_reconciliation_events_no_update
                BEFORE UPDATE ON cathedral_reconciliation_events
                BEGIN
                    SELECT RAISE(ABORT, 'append-only reconciliation events: UPDATE forbidden');
                END;

                CREATE TRIGGER IF NOT EXISTS cathedral_reconciliation_events_no_delete
                BEFORE DELETE ON cathedral_reconciliation_events
                BEGIN
                    SELECT RAISE(ABORT, 'append-only reconciliation events: DELETE forbidden');
                END;
                """
            )

    def close(self) -> None:
        self.book.close()

    def set_account_spend_quota(
        self,
        account_id: str,
        unit: str,
        max_cumulative_minor: int,
        *,
        signed_by_party_id: Optional[str] = None,
        quota_signature_hex: str = "",
        set_at_utc: Optional[str] = None,
    ) -> None:
        """
        Configure a cumulative policy spend ceiling enforced prior to Decision Receipt issuance.

        Every update is appended to `cathedral_quota_history`. When `freeze_quotas_after_genesis=True`,
        silent post-genesis quota mutations are refused so `w_quota^T M <= Q_max` stays replay-invariant.
        """
        aid = _require_non_empty_str(account_id, "account_id")
        u = _require_non_empty_str(unit, "unit").upper()
        cap = _require_pos_int_minor(max_cumulative_minor, "max_cumulative_minor")
        ts = _validate_iso8601_aware(set_at_utc, "set_at_utc") if set_at_utc else _now_utc_iso()

        with self.book._lock:
            cur = self.book._conn.cursor()
            if self.freeze_quotas_after_genesis:
                has_entries = cur.execute(
                    "SELECT 1 FROM entries WHERE tenant_id=? LIMIT 1", (self.book.tenant_id,)
                ).fetchone()
                if has_entries is not None:
                    raise Rejected(
                        "Policy spend quota is frozen after GENESIS (freeze_quotas_after_genesis=True)"
                    )

            acct_row = cur.execute(
                "SELECT owner_party_id FROM accounts WHERE tenant_id=? AND account_id=?",
                (self.book.tenant_id, aid),
            ).fetchone()
            if acct_row is None:
                raise Rejected(f"Cannot set spend quota on unregistered account '{aid}'")
            allowed_quota_signers = {str(acct_row["owner_party_id"]), self.gate_party_id}
            if not signed_by_party_id or not quota_signature_hex:
                raise Rejected(
                    f"Quota update on '{aid}' requires Ed25519 signature by account owner or Gate ({sorted(allowed_quota_signers)})"
                )
            signer = _require_non_empty_str(signed_by_party_id, "signed_by_party_id")
            if signer not in allowed_quota_signers:
                raise Rejected(
                    f"Unauthorized quota signer '{signer}' for account '{aid}'; must be account owner or Gate"
                )
            p_row = cur.execute(
                "SELECT public_key_hex FROM parties WHERE tenant_id=? AND party_id=?",
                (self.book.tenant_id, signer),
            ).fetchone()
            if p_row is None:
                raise Rejected(f"Unknown quota signer '{signer}'")
            q_digest = _sha256_hex(
                _canonical_json_dumps(
                    {
                        "tenant_id": self.book.tenant_id,
                        "account_id": aid,
                        "unit": u,
                        "max_cumulative_minor": cap,
                        "set_at_utc": ts,
                    }
                )
            )
            if not _verify_domain_signature(
                p_row["public_key_hex"], QUOTA_SIGNING_DOMAIN, q_digest, quota_signature_hex
            ):
                raise Rejected("Invalid Ed25519 signature on quota update")

            self.book._begin_immediate()
            try:
                cur.execute(
                    """
                    INSERT INTO cathedral_account_quotas(tenant_id, account_id, unit, max_cumulative_minor)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(tenant_id, account_id, unit)
                    DO UPDATE SET max_cumulative_minor=excluded.max_cumulative_minor
                    """,
                    (self.book.tenant_id, aid, u, cap),
                )
                cur.execute(
                    """
                    INSERT INTO cathedral_quota_history(
                        tenant_id, account_id, unit, max_cumulative_minor,
                        set_at_utc, signed_by_party_id, signature_hex
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (self.book.tenant_id, aid, u, cap, ts, signer, quota_signature_hex),
                )
                self.book._conn.execute("COMMIT;")
            except Exception:
                self.book._rollback_quietly()
                raise

    def register_mandate_tool_scope(
        self,
        mandate_id: str,
        allowed_tools: Sequence[str],
        mandant_keypair: PartyKeypair,
    ) -> Dict[str, Any]:
        """
        Bind an Ed25519-signed `allowed_tools` allowlist to a registered `DelegationMandate` (H4).

        Enforces monotonic attenuation: if the mandate has a `parent_mandate_id` with a registered
        tool scope, the child scope MUST be a subset of the parent scope.
        """
        mid = _require_non_empty_str(mandate_id, "mandate_id")
        tools = tuple(sorted({_require_non_empty_str(t, "allowed_tools[]") for t in allowed_tools}))
        if not tools:
            raise Rejected("allowed_tools must be non-empty")
        tools_json = _canonical_json_dumps(list(tools))
        digest = _sha256_hex(
            _canonical_json_dumps(
                {"tenant_id": self.book.tenant_id, "mandate_id": mid, "allowed_tools": list(tools)}
            )
        )
        sig_hex = _sign_domain_digest_hex(mandant_keypair, TOOL_SCOPE_SIGNING_DOMAIN, digest)

        with self.book._lock:
            self.book._begin_immediate()
            try:
                cur = self.book._conn.cursor()
                mandate = self.book._load_mandate_in_tx(cur, mid)
                if mandate is None:
                    raise Rejected(f"Unknown mandate '{mid}' for tool scope registration")
                if mandant_keypair.party_id != mandate.mandant_party_id:
                    raise Rejected(
                        f"Tool scope for '{mid}' must be signed by mandant '{mandate.mandant_party_id}'"
                    )
                if mandate.parent_mandate_id is not None:
                    parent_row = cur.execute(
                        "SELECT allowed_tools_json FROM cathedral_mandate_tool_scopes WHERE tenant_id=? AND mandate_id=?",
                        (self.book.tenant_id, mandate.parent_mandate_id),
                    ).fetchone()
                    if parent_row is not None:
                        parent_tools = set(json.loads(parent_row["allowed_tools_json"]))
                        if not set(tools).issubset(parent_tools):
                            raise Rejected(
                                f"Tool scope escalation on '{mid}': {sorted(set(tools) - parent_tools)} "
                                f"not allowed by parent '{mandate.parent_mandate_id}'"
                            )

                cur.execute(
                    """
                    INSERT INTO cathedral_mandate_tool_scopes(
                        tenant_id, mandate_id, allowed_tools_json, signed_by_party_id, signature_hex
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (self.book.tenant_id, mid, tools_json, mandant_keypair.party_id, sig_hex),
                )
                self.book._conn.execute("COMMIT;")
                return {"mandate_id": mid, "allowed_tools": tools, "digest_sha256": digest}
            except Exception:
                self.book._rollback_quietly()
                raise

    def record_execution_unknown(
        self,
        decision_entry_id: str,
        *,
        tool_idempotency_key: str,
        observed_at_utc: str,
        note: str,
    ) -> Dict[str, Any]:
        """
        Append a non-destructive `EXECUTION_UNKNOWN` crash-limbo marker for an open Decision Receipt (H3).

        Keeps the `'owed'` obligation open (preserving spend quota and CGA-001 Governance Debt visibility)
        until external reality is confirmed and closed via `EXECUTED` or Principal-signed `ABORTED_FORGIVEN`.
        """
        did = _require_non_empty_str(decision_entry_id, "decision_entry_id")
        idem = _require_non_empty_str(tool_idempotency_key, "tool_idempotency_key")
        obs = _validate_iso8601_aware(observed_at_utc, "observed_at_utc")
        n = _require_non_empty_str(note, "note")

        ob = self.book.get_obligation(did)
        if ob["remaining_minor"] <= 0 or ob["status"] in ("SETTLED", "FORGIVEN"):
            raise Rejected(f"Cannot mark closed decision '{did}' ({ob['status']}) as EXECUTION_UNKNOWN")

        with self.book._lock:
            self.book._begin_immediate()
            try:
                self.book._conn.execute(
                    """
                    INSERT INTO cathedral_reconciliation_events(
                        tenant_id, decision_entry_id, state, tool_idempotency_key, observed_at_utc, note
                    ) VALUES (?, ?, 'EXECUTION_UNKNOWN', ?, ?, ?)
                    """,
                    (self.book.tenant_id, did, idem, obs, n),
                )
                self.book._conn.execute("COMMIT;")
                return {
                    "decision_entry_id": did,
                    "state": "EXECUTION_UNKNOWN",
                    "tool_idempotency_key": idem,
                    "observed_at_utc": obs,
                }
            except Exception:
                self.book._rollback_quietly()
                raise

    @staticmethod
    def _compute_committed_minor_in_tx(
        cur: sqlite3.Cursor, tenant_id: str, account_id: str, unit: str
    ) -> int:
        """
        Exact VASS quota conservation sum (H2):
            committed = sum(remaining_open + settled_tranches)
        Never drops already-settled tranches when remaining slack on a PARTIAL obligation is forgiven!
        """
        u_norm = _require_non_empty_str(unit, "unit").upper()
        rows = cur.execute(
            """
            SELECT principal_minor, discharged_minor, discharge_history_json
            FROM obligations
            WHERE tenant_id=? AND creditor_account=? AND UPPER(unit)=?
            """,
            (tenant_id, account_id, u_norm),
        ).fetchall()
        total = 0
        for r in rows:
            remaining_open = int(r["principal_minor"]) - int(r["discharged_minor"])
            hist = json.loads(r["discharge_history_json"])
            settled_tranches = sum(
                int(item["amount_minor"]) for item in hist if item.get("type") == "settled"
            )
            total += remaining_open + settled_tranches
        return total

    def get_account_committed_minor(self, account_id: str, unit: str) -> int:
        """Return exact conserved spend (`open escrow + cumulative settled`, excluding forgiven slack)."""
        with self.book._lock:
            cur = self.book._conn.cursor()
            return self._compute_committed_minor_in_tx(cur, self.book.tenant_id, account_id, unit)

    def _check_single_mandate_clock_and_revocation_in_tx(
        self,
        cur: sqlite3.Cursor,
        mid: str,
        prop_dt: datetime,
        srv_dt: Optional[datetime],
        live_now_dt: datetime,
        rev_check_dt: datetime,
        eff_clock_str: Optional[str],
        proposed_at_utc: str,
    ) -> None:
        rev_row = cur.execute(
            "SELECT revoked_at_utc FROM mandat_revocations WHERE tenant_id=? AND mandate_id=?",
            (self.book.tenant_id, mid),
        ).fetchone()
        if rev_row is not None and rev_check_dt >= _parse_iso_utc(rev_row["revoked_at_utc"]):
            raise Rejected(
                f"Mandate '{mid}' revoked at {rev_row['revoked_at_utc']} prior to clock {eff_clock_str or _now_utc_iso()}"
            )
        mandate = self.book._load_mandate_in_tx(cur, mid)
        if mandate is None:
            return
        iss_dt = _parse_iso_utc(mandate.issued_at)
        exp_dt = _parse_iso_utc(mandate.expires_at)
        if prop_dt < iss_dt or prop_dt >= exp_dt:
            raise Rejected(
                f"Proposal timestamp {proposed_at_utc} outside mandate '{mid}' validity window"
            )
        if srv_dt is not None and (srv_dt < iss_dt or srv_dt >= exp_dt):
            raise Rejected(
                f"Server clock {eff_clock_str} outside mandate '{mid}' validity window "
                f"[{mandate.issued_at}, {mandate.expires_at})"
            )
        if not self.allow_historical_replay and (live_now_dt < iss_dt or live_now_dt >= exp_dt):
            raise Rejected(
                f"Live clock {eff_clock_str or _now_utc_iso()} outside mandate '{mid}' validity window "
                f"[{mandate.issued_at}, {mandate.expires_at}) (expired/future mandate backdating/pre-spending refused)"
            )

    def _check_clock_and_revocations_in_tx(
        self, cur: sqlite3.Cursor, proposal: ActionOpProposal, server_clock_utc: Optional[str]
    ) -> None:
        prop_dt = _parse_iso_utc(proposal.proposed_at_utc)
        eff_clock_str = server_clock_utc
        if eff_clock_str is None and self.max_clock_skew_seconds is not None:
            eff_clock_str = _now_utc_iso()
        srv_dt: Optional[datetime] = None
        if eff_clock_str is not None:
            srv_dt = _parse_iso_utc(_validate_iso8601_aware(eff_clock_str, "server_clock_utc"))
            skew = abs((srv_dt - prop_dt).total_seconds())
            limit = self.max_clock_skew_seconds if self.max_clock_skew_seconds is not None else 30
            if skew > limit:
                raise Rejected(
                    f"Server clock skew exceeded: |server {eff_clock_str} - proposed {proposal.proposed_at_utc}| "
                    f"= {skew:.1f}s > {limit}s (backdating/time-travel refused)"
                )
        live_now_dt = srv_dt if srv_dt is not None else _parse_iso_utc(_now_utc_iso())
        rev_check_dt = max(prop_dt, live_now_dt)
        for mid in proposal.delegation_mandate_ids:
            self._check_single_mandate_clock_and_revocation_in_tx(
                cur, mid, prop_dt, srv_dt, live_now_dt, rev_check_dt, eff_clock_str, proposal.proposed_at_utc
            )

    def _check_policy_tool_allowlist_in_tx(self, cur: sqlite3.Cursor, proposal: ActionOpProposal) -> None:
        if not self.enforce_policy_tool_keys:
            return
        def_row = cur.execute(
            "SELECT terms_json FROM definitions WHERE tenant_id=? AND version_id=?",
            (self.book.tenant_id, proposal.policy_definition_version),
        ).fetchone()
        if def_row is None:
            raise Rejected(
                f"Axis 9 unregistered policy_definition_version '{proposal.policy_definition_version}'"
            )
        terms = json.loads(def_row["terms_json"])
        if proposal.tool_name not in terms:
            raise Rejected(
                f"Tool '{proposal.tool_name}' is not allowlisted in policy '{proposal.policy_definition_version}'"
            )

    def _check_single_mandate_tool_scope_in_tx(
        self, cur: sqlite3.Cursor, mid: str, tool_name: str
    ) -> None:
        scope_row = cur.execute(
            """
            SELECT allowed_tools_json, signed_by_party_id, signature_hex
            FROM cathedral_mandate_tool_scopes
            WHERE tenant_id=? AND mandate_id=?
            """,
            (self.book.tenant_id, mid),
        ).fetchone()
        if scope_row is None:
            return
        tools = json.loads(scope_row["allowed_tools_json"])
        p_row = cur.execute(
            "SELECT public_key_hex FROM parties WHERE tenant_id=? AND party_id=?",
            (self.book.tenant_id, scope_row["signed_by_party_id"]),
        ).fetchone()
        digest = _sha256_hex(
            _canonical_json_dumps(
                {"tenant_id": self.book.tenant_id, "mandate_id": mid, "allowed_tools": tools}
            )
        )
        if p_row is None or not _verify_domain_signature(
            p_row["public_key_hex"], TOOL_SCOPE_SIGNING_DOMAIN, digest, scope_row["signature_hex"]
        ):
            raise Rejected(f"Corrupted Ed25519 tool scope signature on mandate '{mid}'")
        if tool_name not in tools:
            raise Rejected(f"Mandate '{mid}' tool scope forbids tool '{tool_name}' (allowed: {tools})")

    def _check_mandate_tool_scopes_in_tx(self, cur: sqlite3.Cursor, proposal: ActionOpProposal) -> None:
        for mid in proposal.delegation_mandate_ids:
            self._check_single_mandate_tool_scope_in_tx(cur, mid, proposal.tool_name)

    def _validate_policy_and_clock_in_tx(
        self,
        cur: sqlite3.Cursor,
        proposal: ActionOpProposal,
        *,
        server_clock_utc: Optional[str] = None,
    ) -> None:
        if self.require_premise_evidence and proposal.premise_evidence_sha256 is None:
            raise Rejected(
                "Premise evidence required: supply 64-hex premise_evidence_sha256 "
                "(require_premise_evidence=True)"
            )
        self._check_clock_and_revocations_in_tx(cur, proposal, server_clock_utc)
        self._check_policy_tool_allowlist_in_tx(cur, proposal)
        self._check_mandate_tool_scopes_in_tx(cur, proposal)

    def _build_canonical_decision_draft(
        self, proposal: ActionOpProposal, *, provenance: str = "GENESIS"
    ) -> FrancotropeEntry:
        author_id = proposal.proposer_party_id or proposal.principal_party_id
        delegations: Tuple[Tuple[str, Tuple[str, ...]], ...] = ()
        if proposal.delegation_mandate_ids:
            delegations = ((proposal.principal_party_id, tuple(proposal.delegation_mandate_ids)),)

        # H2: Preserve exact Axis-10 trajectory when expected_settlement_minor is specified;
        # leave momentum_minor=None for upper-bounded variable-cost budget caps.
        momentum = proposal.expected_settlement_minor

        entry = EntryV2(
            entry_id=f"dec-{proposal.action_id}",
            debit_account=proposal.principal_account_id,
            credit_account=self.gate_escrow_account_id,
            amount_minor=proposal.budget_minor,
            unit=proposal.unit,
            posted_at=proposal.proposed_at_utc,
            provenance=provenance,
            author=author_id,
            reason=format_action_op_reason(proposal),
            consent=(proposal.principal_party_id, self.gate_party_id),
            definition_version=proposal.policy_definition_version,
            momentum_minor=momentum,
            forgiveness="owed",
        )
        return FrancotropeEntry(
            entry=entry,
            crosswalk_code="mandat_delegation" if proposal.delegation_mandate_ids else "creance_client_export",
            delegation_chains=delegations,
        )

    def validate_proposal_binding(
        self, proposal: ActionOpProposal, signed_draft: FrancotropeEntry
    ) -> None:
        """H1: Assert byte-exact equality of all unsigned fields between `proposal` and `signed_draft`."""
        expected = self._build_canonical_decision_draft(
            proposal, provenance=signed_draft.entry.provenance
        )
        if signed_draft.entry.canonical_json() != expected.entry.canonical_json():
            raise Rejected(
                "Proposal-vs-draft mismatch: signed_draft.entry fields do not match ActionOpProposal"
            )
        if signed_draft.delegation_chains != expected.delegation_chains:
            raise Rejected(
                "Proposal-vs-draft mismatch: signed_draft.delegation_chains do not match ActionOpProposal"
            )
        if signed_draft.crosswalk_code != expected.crosswalk_code:
            raise Rejected(
                "Proposal-vs-draft mismatch: signed_draft.crosswalk_code does not match ActionOpProposal"
            )

    # ------------------------------------------------------------------ Seam 1: Admissibility

    def prepare_decision_draft(
        self,
        proposal: ActionOpProposal,
        *,
        provenance: str = "GENESIS",
        server_clock_utc: Optional[str] = None,
    ) -> FrancotropeEntry:
        """
        Evaluate nonce uniqueness, cumulative account policy quota, clock/tool/premise guards,
        and return an UNSIGNED `FrancotropeEntry` (`Axis 11 = "owed"`) ready for split-process
        Proposer + Gate Ed25519 signing.
        """
        with self.book._lock:
            cur = self.book._conn.cursor()
            dup_nonce = cur.execute(
                "SELECT decision_entry_id FROM cathedral_nonces WHERE tenant_id=? AND (nonce=? OR action_id=?)",
                (self.book.tenant_id, proposal.nonce, proposal.action_id),
            ).fetchone()
            if dup_nonce is not None:
                raise Rejected(
                    f"Cathedral nonce '{proposal.nonce}' or action '{proposal.action_id}' already used by "
                    f"'{dup_nonce['decision_entry_id']}' (authorization replay refused)"
                )

            self._validate_policy_and_clock_in_tx(cur, proposal, server_clock_utc=server_clock_utc)
            self._check_account_quota_in_tx(
                cur, proposal.principal_account_id, proposal.unit, proposal.budget_minor
            )

        return self._build_canonical_decision_draft(proposal, provenance=provenance)

    def _check_account_quota_in_tx(
        self, cur: sqlite3.Cursor, account_id: str, unit: str, requested_minor: int
    ) -> None:
        u_norm = _require_non_empty_str(unit, "unit").upper()
        quota_row = cur.execute(
            """
            SELECT max_cumulative_minor FROM cathedral_account_quotas
            WHERE tenant_id=? AND account_id=? AND UPPER(unit)=?
            """,
            (self.book.tenant_id, account_id, u_norm),
        ).fetchone()
        if quota_row is None:
            other_rows = cur.execute(
                """
                SELECT unit FROM cathedral_account_quotas
                WHERE tenant_id=? AND account_id=?
                """,
                (self.book.tenant_id, account_id),
            ).fetchall()
            if other_rows:
                allowed_units = sorted({str(r["unit"]) for r in other_rows})
                raise Rejected(
                    f"Policy quota unit mismatch on '{account_id}': unit '{unit}' is not authorized "
                    f"(configured quota units: {allowed_units})"
                )
            return
        committed = self._compute_committed_minor_in_tx(cur, self.book.tenant_id, account_id, u_norm)
        if committed + requested_minor > int(quota_row["max_cumulative_minor"]):
            raise Rejected(
                f"Policy quota exceeded on '{account_id}': "
                f"committed {committed} + requested {requested_minor} > "
                f"quota {quota_row['max_cumulative_minor']} {u_norm}"
            )

    def commit_signed_decision(
        self,
        proposal: ActionOpProposal,
        signed_draft: FrancotropeEntry,
        *,
        server_clock_utc: Optional[str] = None,
        _fault_before_nonce_insert: Optional[Callable[[], None]] = None,
    ) -> Dict[str, Any]:
        """
        Verify full proposal-to-draft binding (H1), bilateral Ed25519 signatures, DelegationMandate
        chain, clock/tool/premise rules, quota conservation, and burn the SQLite nonce inside ONE
        single atomic `BEGIN IMMEDIATE ... COMMIT` transaction.
        """
        self.validate_proposal_binding(proposal, signed_draft)

        def _pre_validate(cur: sqlite3.Cursor) -> None:
            dup = cur.execute(
                "SELECT 1 FROM cathedral_nonces WHERE tenant_id=? AND (nonce=? OR action_id=?)",
                (self.book.tenant_id, proposal.nonce, proposal.action_id),
            ).fetchone()
            if dup is not None:
                raise Rejected(
                    f"Replay refused: nonce '{proposal.nonce}' or action '{proposal.action_id}' exists"
                )
            self._validate_policy_and_clock_in_tx(cur, proposal, server_clock_utc=server_clock_utc)
            self._check_account_quota_in_tx(
                cur, proposal.principal_account_id, proposal.unit, signed_draft.entry.amount_minor
            )

        def _burn_nonce(cur: sqlite3.Cursor, _receipt_info: Dict[str, Any]) -> None:
            if _fault_before_nonce_insert is not None:
                _fault_before_nonce_insert()
            cur.execute(
                """
                INSERT INTO cathedral_nonces(
                    tenant_id, nonce, action_id, decision_entry_id, tool_name, reserved_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    self.book.tenant_id,
                    proposal.nonce,
                    proposal.action_id,
                    signed_draft.entry.entry_id,
                    proposal.tool_name,
                    signed_draft.entry.posted_at,
                ),
            )

        return self.book.post_francotrope(
            signed_draft,
            pre_validate_in_tx=_pre_validate,
            on_before_commit=_burn_nonce,
        )

    # ------------------------------------------------------------------ Seam 2: Accountability / Outcome

    def prepare_outcome_draft(
        self,
        decision_entry_id: str,
        *,
        outcome_status: str,
        completed_at_utc: str,
        outcome_reason: str,
        author_party_id: str,
        settled_amount_minor: Optional[int] = None,
        delegation_mandate_ids: Tuple[str, ...] = (),
        outcome_entry_id: Optional[str] = None,
        tool_idempotency_key: Optional[str] = None,
        execution_receipt_sha256: Optional[str] = None,
    ) -> FrancotropeEntry:
        """
        Build an UNSIGNED post-execution outcome draft (`"settled"` on `EXECUTED` or
        `"forgiven"` on `ABORTED_FORGIVEN`) discharging `decision_entry_id` once-only
        (or partially settling actual spend prior to Principal-signed slack release).
        """
        if outcome_status not in ("EXECUTED", "ABORTED_FORGIVEN"):
            raise Rejected(
                f"Unknown outcome_status {outcome_status!r}; expected 'EXECUTED' or 'ABORTED_FORGIVEN'"
            )

        comp_ts = _validate_iso8601_aware(completed_at_utc, "completed_at_utc")
        ob = self.book.get_obligation(decision_entry_id)
        if ob["remaining_minor"] <= 0 or ob["status"] in ("SETTLED", "FORGIVEN"):
            raise Rejected(
                f"Authorization reuse / double-outcome refused: '{decision_entry_id}' is already {ob['status']}"
            )
        dec_entry = self.book.get_entry(decision_entry_id)
        if _parse_iso_utc(comp_ts) < _parse_iso_utc(dec_entry.posted_at):
            raise Rejected(
                f"Outcome completed_at_utc ({comp_ts}) precedes decision posted_at ({dec_entry.posted_at})"
            )

        with self.book._lock:
            cred_owner = self.book._conn.execute(
                "SELECT owner_party_id FROM accounts WHERE tenant_id=? AND account_id=?",
                (self.book.tenant_id, ob["creditor_account"]),
            ).fetchone()["owner_party_id"]

        delegations: Tuple[Tuple[str, Tuple[str, ...]], ...] = ()
        if delegation_mandate_ids:
            delegations = ((cred_owner, tuple(delegation_mandate_ids)),)

        reason_json = format_outcome_reason(
            outcome_status,
            outcome_reason,
            tool_idempotency_key=tool_idempotency_key,
            execution_receipt_sha256=execution_receipt_sha256,
        )

        if outcome_status == "ABORTED_FORGIVEN":
            e_forg = self.book.prepare_forgiveness_draft(
                obligation_id=decision_entry_id,
                author=author_party_id,
                reason=reason_json,
                posted_at=comp_ts,
                definition_version=dec_entry.definition_version,
                entry_id=outcome_entry_id or f"{decision_entry_id}-forgiven",
            )
            return FrancotropeEntry(
                entry=e_forg,
                crosswalk_code="remise_de_dette_commerciale",
                delegation_chains=delegations,
            )

        amt = settled_amount_minor if settled_amount_minor is not None else ob["remaining_minor"]
        e_set = EntryV2(
            entry_id=outcome_entry_id or f"{decision_entry_id}-outcome",
            debit_account=ob["debtor_account"],
            credit_account=ob["creditor_account"],
            amount_minor=amt,
            unit=ob["unit"],
            posted_at=comp_ts,
            provenance=decision_entry_id,
            author=author_party_id,
            reason=reason_json,
            consent=tuple(sorted({cred_owner, self.gate_party_id})),
            definition_version=dec_entry.definition_version,
            momentum_minor=None,
            forgiveness="settled",
            discharges=decision_entry_id,
        )
        return FrancotropeEntry(
            entry=e_set,
            crosswalk_code="reglement_tresorerie",
            delegation_chains=delegations,
        )

    def commit_signed_outcome(self, signed_outcome: FrancotropeEntry) -> Dict[str, Any]:
        """Post a bilaterally signed Outcome (`settled` or `forgiven`) into the append-only book."""
        if signed_outcome.entry.forgiveness not in ("settled", "forgiven"):
            raise Rejected("Outcome receipt must have Axis 11 forgiveness in {'settled', 'forgiven'}")
        if signed_outcome.entry.discharges is None:
            raise Rejected("Outcome receipt must cite target decision_entry_id in discharges")

        target_id = signed_outcome.entry.discharges

        def _check_monotonic(cur: sqlite3.Cursor) -> None:
            row = cur.execute(
                "SELECT canonical_json FROM entries WHERE tenant_id=? AND entry_id=?",
                (self.book.tenant_id, target_id),
            ).fetchone()
            if row is not None:
                dec_obj = json.loads(row["canonical_json"])
                if _parse_iso_utc(signed_outcome.entry.posted_at) < _parse_iso_utc(
                    dec_obj["posted_at"]
                ):
                    raise Rejected(
                        f"Outcome posted_at ({signed_outcome.entry.posted_at}) precedes "
                        f"decision posted_at ({dec_obj['posted_at']})"
                    )

        return self.book.post_francotrope(signed_outcome, pre_validate_in_tx=_check_monotonic)

    # ------------------------------------------------------------------ Seam 3: Replayability / Checkpoints

    def export_checkpoint_anchor(
        self, since_seq_no: int = 0
    ) -> Tuple[CheckpointAnchor, List[Dict[str, Any]]]:
        """
        Export an immutable unsigned `CheckpointAnchor` plus the raw hash-chain proof slice
        `(since_seq_no, tip_seq_no]` for Cathedral's external `checkpoint_verifier_server.py`.
        Call `anchor.with_gate_signature(gate_kp)` out-of-process in the Gate signer before submission.
        """
        with self.book._lock:
            cur = self.book._conn.cursor()
            tail = cur.execute(
                """
                SELECT seq_no, entry_id, receipt_sha256, chain_hash
                FROM entries WHERE tenant_id=? ORDER BY seq_no DESC LIMIT 1
                """,
                (self.book.tenant_id,),
            ).fetchone()

            open_rows = cur.execute(
                """
                SELECT principal_minor, discharged_minor FROM obligations
                WHERE tenant_id=? AND status IN ('OPEN', 'PARTIAL')
                """,
                (self.book.tenant_id,),
            ).fetchall()
            open_cnt = len(open_rows)
            open_minor = sum(
                int(r["principal_minor"]) - int(r["discharged_minor"]) for r in open_rows
            )

            proof_rows = [
                dict(r)
                for r in cur.execute(
                    """
                    SELECT seq_no, entry_id, receipt_sha256, signatures_json, prev_chain_hash, chain_hash
                    FROM entries WHERE tenant_id=? AND seq_no > ? ORDER BY seq_no ASC
                    """,
                    (self.book.tenant_id, since_seq_no),
                ).fetchall()
            ]

            if tail is None:
                anchor = CheckpointAnchor(
                    tenant_id=self.book.tenant_id,
                    seq_no=0,
                    tip_entry_id="GENESIS",
                    tip_receipt_sha256=GENESIS_CHAIN_HASH,
                    tip_chain_hash=GENESIS_CHAIN_HASH,
                    open_obligations_count=0,
                    open_obligations_minor=0,
                    gate_pubkey_sha256=self.gate_pubkey_sha256,
                    anchored_at_utc=_now_utc_iso(),
                )
            else:
                anchor = CheckpointAnchor(
                    tenant_id=self.book.tenant_id,
                    seq_no=int(tail["seq_no"]),
                    tip_entry_id=tail["entry_id"],
                    tip_receipt_sha256=tail["receipt_sha256"],
                    tip_chain_hash=tail["chain_hash"],
                    open_obligations_count=open_cnt,
                    open_obligations_minor=open_minor,
                    gate_pubkey_sha256=self.gate_pubkey_sha256,
                    anchored_at_utc=_now_utc_iso(),
                )
            return anchor, proof_rows

    # ------------------------------------------------------------------ Seam 4: CGA-001 Governance Debt

    def generate_cga001_debt_register(self, active_policy_version: str) -> CGA001DebtReport:
        """
        Generate Cathedral's `CGA-001` Governance Debt Register across four deterministic lenses:
          1. Full `GENESIS` cryptographic & 11-axis replay (`verify_francotrope_book`).
          2. 1:1 `cathedral_nonces` table parity against all `'owed'` decision entries (H4).
          3. Orphaned / unclosed pre-execution Decision Receipts still standing `'owed'`
             (enriched with any `EXECUTION_UNKNOWN` crash-limbo markers).
          4. Symmetric Axis-9 policy definition drift against `active_policy_version`.
        """
        v_rep = self.book.verify_francotrope_book()
        unsettled: List[Dict[str, Any]] = []
        drifted: List[Dict[str, Any]] = []
        integrity_errors: List[str] = list(v_rep.errors)

        with self.book._lock:
            cur = self.book._conn.cursor()

            unknown_map: Dict[str, List[Dict[str, Any]]] = {}
            for ev in cur.execute(
                """
                SELECT decision_entry_id, state, tool_idempotency_key, observed_at_utc, note
                FROM cathedral_reconciliation_events
                WHERE tenant_id=? ORDER BY event_seq ASC
                """,
                (self.book.tenant_id,),
            ).fetchall():
                unknown_map.setdefault(ev["decision_entry_id"], []).append(dict(ev))

            ob_rows = cur.execute(
                """
                SELECT obligation_entry_id, creditor_account, debtor_account,
                       unit, principal_minor, discharged_minor, status
                FROM obligations
                WHERE tenant_id=? AND status IN ('OPEN', 'PARTIAL')
                ORDER BY obligation_entry_id ASC
                """,
                (self.book.tenant_id,),
            ).fetchall()
            for r in ob_rows:
                rem = int(r["principal_minor"]) - int(r["discharged_minor"])
                if rem > 0:
                    item: Dict[str, Any] = {
                        "debt_type": "UNSETTLED_DECISION_RECEIPT",
                        "decision_entry_id": r["obligation_entry_id"],
                        "principal_account": r["creditor_account"],
                        "remaining_minor": rem,
                        "unit": r["unit"],
                        "status": r["status"],
                    }
                    if r["obligation_entry_id"] in unknown_map:
                        item["reconciliation_state"] = "EXECUTION_UNKNOWN"
                        item["reconciliation_events"] = unknown_map[r["obligation_entry_id"]]
                    unsettled.append(item)

            entry_rows = cur.execute(
                "SELECT entry_id, canonical_json FROM entries WHERE tenant_id=? ORDER BY seq_no ASC",
                (self.book.tenant_id,),
            ).fetchall()
            entry_ids = [r["entry_id"] for r in entry_rows]

            # H4: Cross-check cathedral_nonces 1:1 parity against all 'owed' entries
            owed_entries: Dict[str, Dict[str, Any]] = {}
            for r in entry_rows:
                obj = json.loads(r["canonical_json"])
                if obj.get("forgiveness") == "owed":
                    owed_entries[r["entry_id"]] = obj

            nonce_rows = cur.execute(
                """
                SELECT nonce, action_id, decision_entry_id, tool_name, reserved_at_utc
                FROM cathedral_nonces WHERE tenant_id=?
                """,
                (self.book.tenant_id,),
            ).fetchall()
            nonce_by_dec = {r["decision_entry_id"]: dict(r) for r in nonce_rows}

            for dec_id, obj in sorted(owed_entries.items()):
                nrow = nonce_by_dec.get(dec_id)
                if nrow is None:
                    integrity_errors.append(
                        f"Nonce parity failure: owed decision '{dec_id}' missing from cathedral_nonces"
                    )
                    continue
                try:
                    meta = json.loads(obj["reason"])
                except (ValueError, TypeError):
                    meta = None
                if isinstance(meta, dict) and meta.get("schema") == "cathedral.action_op.v2":
                    if (
                        meta.get("nonce") != nrow["nonce"]
                        or meta.get("action_id") != nrow["action_id"]
                        or meta.get("tool_name") != nrow["tool_name"]
                    ):
                        integrity_errors.append(
                            f"Nonce parity mismatch on '{dec_id}': cathedral_nonces != canonical entry metadata"
                        )
            for dec_id in sorted(set(nonce_by_dec) - set(owed_entries)):
                integrity_errors.append(
                    f"Orphan nonce row: cathedral_nonces references missing owed entry '{dec_id}'"
                )

        for eid in entry_ids:
            diff = self.book.read(eid, active_policy_version)
            if not diff["clean"]:
                drifted.append(
                    {
                        "debt_type": "AXIS9_POLICY_DEFINITION_DRIFT",
                        "entry_id": eid,
                        "posted_version": diff["posted_version"],
                        "active_policy_version": active_policy_version,
                        "added_terms": diff["added_terms"],
                        "removed_terms": diff["removed_terms"],
                        "redefined_terms": diff["redefined_terms"],
                    }
                )

        replay_ok = v_rep.ok and len(integrity_errors) == 0
        total_debt = len(unsettled) + len(drifted) + len(integrity_errors)
        report_payload = {
            "schema": "cathedral.cga001.11e.v1",
            "tenant_id": self.book.tenant_id,
            "active_policy_version": active_policy_version,
            "replay_verified": replay_ok,
            "total_entries": v_rep.entry_count,
            "tip_chain_hash": v_rep.head_chain_hash,
            "unsettled_decisions": unsettled,
            "policy_drift_findings": drifted,
            "integrity_errors": integrity_errors,
            "total_governance_debt_items": total_debt,
            "debt_free": total_debt == 0 and replay_ok,
        }
        digest = _sha256_hex(_canonical_json_dumps(report_payload))

        return CGA001DebtReport(
            tenant_id=self.book.tenant_id,
            active_policy_version=active_policy_version,
            replay_verified=replay_ok,
            total_entries=v_rep.entry_count,
            tip_chain_hash=v_rep.head_chain_hash,
            unsettled_decisions=tuple(unsettled),
            policy_drift_findings=tuple(drifted),
            integrity_errors=tuple(integrity_errors),
            total_governance_debt_items=total_debt,
            debt_free=(total_debt == 0 and replay_ok),
            report_sha256=digest,
        )


def sign_francotrope_draft(draft: FrancotropeEntry, *keypairs: PartyKeypair) -> FrancotropeEntry:
    """
    Out-of-process helper attaching one or more detached Ed25519 signatures to an unsigned draft.

    Operational discipline (VASS Section 6 / Cathedral key separation): in production deployments,
    invoke `sign_francotrope_draft(draft, agent_kp)` in the client/executor process and
    `sign_francotrope_draft(draft_with_agent_sig, gate_kp)` in the separate Gate signer process—
    never collocate Agent and Gate private keys in the same runtime memory space.
    """
    signed_entry = draft.entry
    for kp in keypairs:
        signed_entry = signed_entry.with_signature(kp)
    return FrancotropeEntry(
        entry=signed_entry,
        crosswalk_code=draft.crosswalk_code,
        delegation_chains=draft.delegation_chains,
        jurisdiction_debit=draft.jurisdiction_debit,
        jurisdiction_credit=draft.jurisdiction_credit,
    )
