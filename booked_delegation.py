#!/usr/bin/env python3
"""
BOOKED DELEGATION ENFORCEMENT RUNTIME (`booked_delegation.py`)
==============================================================
Working runtime enforcement engine implementing the Booked Delegation Addendum
(`11d-delegation.md`, §1–§9) directly over Eleven-Entry Bookkeeping (`BookV2`)
with Zero-Ambient-Authority capability tokens (`CapabilityProtectedTool`) and
out-of-process anti-rollback checkpoints (`ExternalCheckpointVerifier`).

Architecture & Invariants (`Node 0` / `Node 1` / `Node 2` · `probabilistic_structural`):
  - Zero private keys stored in SQLite or `BookV2`. Callers sign out-of-process with
    `PartyKeypair`; the enforcer verifies detached domain-separated Ed25519 signatures.
  - All 5 Authority Seats (§2): Decision, Execution, Release, Accountability (strictly
    non-LLM/non-tool/non-custodian/non-unnamed — Rule 12), and Record Custody.
  - All 8 Lifecycle Stages (§4): Proposed -> Issued -> Bound & Activated -> Action Proposed
    -> Executed (with tool-signed ExternalExecutionReceipt) -> Returned & Reviewed ->
    Suspended/Revoked/Expired (with explicit in-flight policy) -> Discharged.
  - All 12 Checker Rules (§6) enforced atomically inside SQLite WAL `BEGIN IMMEDIATE`
    transactions with a server-authoritative monotonic clock, cumulative budget / count /
    sliding-window rate limits across ancestor chains, and semantic duplicate detection
    even under fresh `action_id`s (Rule 8).
  - Mandatory Enforcement Point (§9.1): `CapabilityProtectedTool` refuses any invocation
    without a fresh, single-use, short-TTL, enforcer-signed `ExecutionCapabilityToken`
    bound to exact `(tool_name, parameters_hash, artifact_hash, max_cost_minor)`.
    Honest boundary: prevents off-the-books calls for every capability-gated tool;
    out-of-band leaked admin credentials remain an organizational boundary.
  - 4-Valued Belnap-Carroll Standing: `RED` (authorized/settled), `EMPTY` (open/owed),
    `GREY` (revoked/expired/vetoed/rejected), `CONFLICT` (tampered/breach/unleased).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import sys
import threading
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from cathedral_11e_adapter import (  # noqa: E402
    CheckpointAnchor,
    ExternalCheckpointVerifier,
    _parse_iso_utc,
    _sign_domain_digest_hex,
    _validate_sha256_hex,
    _verify_domain_signature,
)
from ledger_v2 import (  # noqa: E402
    BookV2,
    EntryV2,
    GENESIS_CHAIN_HASH,
    PartyKeypair,
    Rejected,
    _canonical_json_dumps,
    _require_non_empty_str,
    _sha256_hex,
    _validate_iso8601_aware,
)

# ------------------------------------------------------------------ exceptions


class OffBooksBypassError(Rejected):
    """Raised when a capability-protected tool rejects an unleased, forged, replayed, expired, or tampered call."""


class AuthorityViolationError(Rejected):
    """Raised when a mandate, activation, release approval, review, or accountability seat violates policy."""


class DuplicateActionError(Rejected):
    """Raised when an action duplicates an earlier execution under the same or fresh action_id (Rule 8)."""


class LimitExceededError(Rejected):
    """Raised when cumulative budget, action count, or sliding-window rate limits are exceeded (Rules 2 & 5)."""


class TimingViolationError(Rejected):
    """Raised on clock regression, pre-valid_from execution, expiry, or post-revocation execution (Rules 2 & 6)."""


# ----------------------------------------------------------- signing domains & enums

DELEGATION_MANDATE_DOMAIN = b"11E_BOOKED_DELEGATION_MANDATE_V1|"
DELEGATION_ACTIVATION_DOMAIN = b"11E_BOOKED_DELEGATION_ACTIVATION_V1|"
DELEGATION_APPROVAL_DOMAIN = b"11E_BOOKED_DELEGATION_APPROVAL_V1|"
DELEGATION_CAP_TOKEN_DOMAIN = b"11E_BOOKED_DELEGATION_CAP_TOKEN_V1|"
DELEGATION_TOOL_RECEIPT_DOMAIN = b"11E_BOOKED_DELEGATION_TOOL_RECEIPT_V1|"
DELEGATION_REVIEW_DOMAIN = b"11E_BOOKED_DELEGATION_REVIEW_V1|"
DELEGATION_REVOCATION_DOMAIN = b"11E_BOOKED_DELEGATION_REVOCATION_V1|"
DELEGATION_RESUMPTION_DOMAIN = b"11E_BOOKED_DELEGATION_RESUMPTION_V1|"
DELEGATION_DISCHARGE_DOMAIN = b"11E_BOOKED_DELEGATION_DISCHARGE_V1|"

MAX_INT64 = (1 << 63) - 1
EMPTY_BYTES_SHA256 = hashlib.sha256(b"").hexdigest()

VALID_PARTY_KINDS = frozenset({"human", "office", "llm", "agent_system", "tool", "custodian", "enforcer"})
ACCOUNTABLE_PARTY_KINDS = frozenset({"human", "office"})
VALID_DELEGATE_TYPES = frozenset({"human", "llm", "agent_system", "tool"})
LLM_OR_AGENT_TYPES = frozenset({"llm", "agent_system"})
BANNED_ACCOUNTABLE_LABELS = frozenset({"unnamed", "team", "unnamed_team", "default", "custodian", "llm", "tool", "none", "unknown"})
VALID_GATE_DECISIONS = frozenset({"proceed", "pause", "veto", "escalate"})
VALID_REVIEW_OUTCOMES = frozenset({"accepted", "accepted_with_remediation", "rejected", "incident_opened", "unable_to_verify"})
VALID_IN_FLIGHT_POLICIES = frozenset({"complete", "halt", "escalate"})
IN_FLIGHT_STRICTNESS: Dict[str, int] = {"complete": 0, "escalate": 1, "halt": 2}
VALID_DISCHARGE_MODES = frozenset({"settled", "satisfactory_completion", "compensated", "adjudicated", "forgiven"})
SETTLEMENT_DISCHARGE_MODES = frozenset({"settled", "satisfactory_completion"})
VALID_REVOCATION_KINDS = frozenset({"revoked", "suspended"})
BUILTIN_ARTIFACT_EVIDENCE_KINDS = frozenset({"artifact_hash", "sha256_draft"})
BUILTIN_RECEIPT_EVIDENCE_KINDS = frozenset({"tool_receipt", "external_receipt", "smtp_receipt", "smtp_delivery_receipt"})
BUILTIN_INSPECTION_EVIDENCE_KINDS = frozenset({"inspection_evidence"})
SENSITIVE_DATA_CLASS_TOKENS = ("pii", "restricted", "secret", "confidential", "phi", "pci")

DEFAULT_DELEGATION_TERMS: Dict[str, str] = {
    "authority": "Explicitly allocated across decision, execution, release, accountability, and record custody seats.",
    "delegation": "Bounded execution authority conferred by a signed mandate before execution; never transfers accountability to an LLM or tool.",
    "discharge": "Once-only closure of an obligation via settled, compensated, adjudicated, or forgiven standing without erasing breach history.",
}


# ----------------------------------------------------------- pure helpers


def _require_non_neg_int(val: Any, field_name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise Rejected(f"{field_name} must be a non-negative integer, got {val!r}")
    if val > MAX_INT64:
        raise Rejected(f"{field_name} exceeds signed 64-bit integer maximum ({MAX_INT64}), got {val!r}")
    return val


def _require_pos_int(val: Any, field_name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
        raise Rejected(f"{field_name} must be a positive integer, got {val!r}")
    if val > MAX_INT64:
        raise Rejected(f"{field_name} exceeds signed 64-bit integer maximum ({MAX_INT64}), got {val!r}")
    return val


def _coerce_utc_datetime(dt: datetime) -> datetime:
    if dt.tzinfo is None or dt.utcoffset() is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_accountable_label(label: str) -> str:
    return re.sub(r"[\s\-]+", "_", label.strip().lower())


def _normalize_json_semantic(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {str(k): _normalize_json_semantic(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_normalize_json_semantic(v) for v in obj]
    if isinstance(obj, float) and math.isfinite(obj) and obj.is_integer():
        return int(obj)
    return obj


def _try_canonical_json_bytes(stripped: str) -> Optional[bytes]:
    if not stripped.startswith(("{", "[")):
        return None
    try:
        parsed = json.loads(stripped)
        norm = _normalize_json_semantic(parsed)
        return json.dumps(norm, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except Exception:
        return None


def canonical_artifact_bytes(raw: bytes) -> bytes:
    """Canonicalize JSON/text artifacts for semantic duplicate detection (Rule 8)."""
    if not raw:
        return b""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw
    json_bytes = _try_canonical_json_bytes(text.strip())
    if json_bytes is not None:
        return json_bytes
    norm_lines = "\n".join(line.rstrip() for line in text.replace("\r\n", "\n").strip().splitlines())
    return norm_lines.encode("utf-8")


def canonical_artifact_hash(raw: bytes) -> str:
    """SHA-256 hex digest of semantically canonicalized artifact bytes."""
    return hashlib.sha256(canonical_artifact_bytes(raw)).hexdigest()


def _normalize_evidence_hashes(
    items: Sequence[Tuple[str, str]],
) -> Tuple[Tuple[str, str], ...]:
    out: Dict[str, str] = {}
    for k, v in items:
        ek = _require_non_empty_str(k, "evidence_kind")
        ev = _validate_sha256_hex(v, f"evidence_hashes[{ek}]")
        out[ek] = ev
    return tuple(sorted(out.items()))


def _clean_sorted_tuple(items: Iterable[str], field_name: str, *, allow_empty: bool = False) -> Tuple[str, ...]:
    vals = sorted({_require_non_empty_str(x, field_name) for x in items})
    if not allow_empty and not vals:
        raise Rejected(f"{field_name} must be non-empty")
    return tuple(vals)


def _format_utc_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        raise TimingViolationError("Server clock must return timezone-aware UTC datetime")
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sign_domain_digest(keypair: PartyKeypair, domain: bytes, digest_sha256: str) -> str:
    """Sign a 64-char SHA-256 hex digest with explicit domain separation."""
    return _sign_domain_digest_hex(keypair, domain, digest_sha256)


def verify_domain_digest(public_key_hex: str, domain: bytes, digest_sha256: str, signature_hex: str) -> bool:
    """Verify a detached domain-separated Ed25519 signature."""
    return _verify_domain_signature(public_key_hex, domain, digest_sha256, signature_hex)


def canonical_mail_payload(recipient: str, subject: str, body: str, attachments: bytes = b"") -> bytes:
    """Deterministic byte serialization for email artifacts bound by SHA-256 hash (§8)."""
    norm_body = "\n".join(line.rstrip() for line in str(body).replace("\r\n", "\n").strip().splitlines())
    header = _canonical_json_dumps(
        {
            "recipient": _require_non_empty_str(recipient, "recipient"),
            "subject": _require_non_empty_str(subject, "subject"),
            "body": norm_body,
            "attachments_sha256": hashlib.sha256(attachments).hexdigest(),
        }
    )
    return header.encode("utf-8")


# ----------------------------------------------------------- dataclasses (§2–§5)


@dataclass(frozen=True, slots=True)
class RateCountLimits:
    """Total invocation count and sliding-window rate bounds on a mandate."""

    max_total_actions: int
    max_actions_per_window: int
    window_seconds: int

    def __post_init__(self) -> None:
        _require_pos_int(self.max_total_actions, "max_total_actions")
        _require_pos_int(self.max_actions_per_window, "max_actions_per_window")
        _require_pos_int(self.window_seconds, "window_seconds")

    def to_dict(self) -> Dict[str, int]:
        return {
            "max_total_actions": self.max_total_actions,
            "max_actions_per_window": self.max_actions_per_window,
            "window_seconds": self.window_seconds,
        }


@dataclass(frozen=True, slots=True)
class BookedMandate:
    """Signed pre-execution authority grant (§3) with explicit 5-seat allocation (§2)."""

    mandate_id: str
    parent_mandate_id: Optional[str]
    principal_id: str
    delegator_id: str
    delegate_id: str
    delegate_type: str
    model_id: Optional[str]
    model_version: Optional[str]
    configuration_hash: Optional[str]
    custodian_id: str
    accountable_party_id: str
    reviewer_id: str
    objective: str
    instructions_hash: str
    instructions_location: str
    instructions_disclosure_rule: str
    allowed_actions: Tuple[str, ...]
    forbidden_actions: Tuple[str, ...]
    allowed_tools: Tuple[str, ...]
    allowed_data_classes: Tuple[str, ...]
    allowed_counterparties: Tuple[str, ...]
    jurisdiction: str
    budget_cap_minor: int
    unit: str
    limits: RateCountLimits
    valid_from: str
    valid_until: str
    review_gates: Tuple[str, ...]
    require_inspection_evidence: bool
    require_external_receipt: bool
    allow_subdelegation: bool
    max_subdelegation_depth: int
    in_flight_policy: str
    revocation_conditions: str
    escalation_contact: str
    required_evidence: Tuple[str, ...]
    definition_version: str
    signatures: Tuple[Tuple[str, str], ...] = ()
    instructions_version: str = "1.0"
    instructions_custodian: Optional[str] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "mandate_id", _require_non_empty_str(self.mandate_id, "mandate_id"))
        if self.parent_mandate_id is not None:
            object.__setattr__(self, "parent_mandate_id", _require_non_empty_str(self.parent_mandate_id, "parent_mandate_id"))
        self._normalize_identity_and_sets()
        self._validate_runtime_and_window()

    def _normalize_identity_and_sets(self) -> None:
        for fname in (
            "principal_id",
            "delegator_id",
            "delegate_id",
            "custodian_id",
            "accountable_party_id",
            "reviewer_id",
            "objective",
            "instructions_location",
            "instructions_disclosure_rule",
            "jurisdiction",
            "unit",
            "revocation_conditions",
            "escalation_contact",
            "definition_version",
        ):
            object.__setattr__(self, fname, _require_non_empty_str(getattr(self, fname), fname))
        object.__setattr__(self, "instructions_hash", _validate_sha256_hex(self.instructions_hash, "instructions_hash"))
        object.__setattr__(self, "allowed_actions", _clean_sorted_tuple(self.allowed_actions, "allowed_actions"))
        object.__setattr__(self, "forbidden_actions", _clean_sorted_tuple(self.forbidden_actions, "forbidden_actions", allow_empty=True))
        object.__setattr__(self, "allowed_tools", _clean_sorted_tuple(self.allowed_tools, "allowed_tools"))
        object.__setattr__(self, "allowed_data_classes", _clean_sorted_tuple(self.allowed_data_classes, "allowed_data_classes"))
        object.__setattr__(self, "allowed_counterparties", _clean_sorted_tuple(self.allowed_counterparties, "allowed_counterparties"))
        object.__setattr__(self, "review_gates", _clean_sorted_tuple(self.review_gates, "review_gates", allow_empty=True))
        object.__setattr__(self, "required_evidence", _clean_sorted_tuple(self.required_evidence, "required_evidence", allow_empty=True))
        object.__setattr__(self, "signatures", tuple(sorted((str(k), str(v).lower()) for k, v in self.signatures)))
        object.__setattr__(self, "instructions_version", _require_non_empty_str(self.instructions_version, "instructions_version"))
        if self.instructions_custodian is not None:
            object.__setattr__(self, "instructions_custodian", _require_non_empty_str(self.instructions_custodian, "instructions_custodian"))

    def _validate_runtime_and_window(self) -> None:
        if self.delegate_type not in VALID_DELEGATE_TYPES:
            raise AuthorityViolationError(f"Invalid delegate_type: {self.delegate_type!r}")
        if self.delegate_type in LLM_OR_AGENT_TYPES and (
            not str(self.model_id or "").strip()
            or not str(self.model_version or "").strip()
            or not str(self.configuration_hash or "").strip()
        ):
            raise AuthorityViolationError("Rule 3: LLM/agent mandates require model_id, model_version, and configuration_hash")
        if self.configuration_hash is not None:
            object.__setattr__(self, "configuration_hash", _validate_sha256_hex(self.configuration_hash, "configuration_hash"))
        _require_non_neg_int(self.budget_cap_minor, "budget_cap_minor")
        _require_non_neg_int(self.max_subdelegation_depth, "max_subdelegation_depth")
        if not isinstance(self.limits, RateCountLimits):
            raise Rejected("limits must be a RateCountLimits instance")
        vf = _validate_iso8601_aware(self.valid_from, "valid_from")
        vu = _validate_iso8601_aware(self.valid_until, "valid_until")
        if _parse_iso_utc(vf) >= _parse_iso_utc(vu):
            raise TimingViolationError("Mandate valid_from must be strictly earlier than valid_until")
        if self.in_flight_policy not in VALID_IN_FLIGHT_POLICIES:
            raise Rejected(f"Invalid in_flight_policy: {self.in_flight_policy!r}")

    def payload_dict(self) -> Dict[str, Any]:
        return {
            "mandate_id": self.mandate_id,
            "parent_mandate_id": self.parent_mandate_id,
            "principal_id": self.principal_id,
            "delegator_id": self.delegator_id,
            "delegate_id": self.delegate_id,
            "delegate_type": self.delegate_type,
            "model_id": self.model_id,
            "model_version": self.model_version,
            "configuration_hash": self.configuration_hash,
            "custodian_id": self.custodian_id,
            "accountable_party_id": self.accountable_party_id,
            "reviewer_id": self.reviewer_id,
            "objective": self.objective,
            "instructions_hash": self.instructions_hash,
            "instructions_version": self.instructions_version,
            "instructions_custodian": self.instructions_custodian or self.custodian_id,
            "instructions_location": self.instructions_location,
            "instructions_disclosure_rule": self.instructions_disclosure_rule,
            "allowed_actions": list(self.allowed_actions),
            "forbidden_actions": list(self.forbidden_actions),
            "allowed_tools": list(self.allowed_tools),
            "allowed_data_classes": list(self.allowed_data_classes),
            "allowed_counterparties": list(self.allowed_counterparties),
            "jurisdiction": self.jurisdiction,
            "budget_cap_minor": self.budget_cap_minor,
            "unit": self.unit,
            "limits": self.limits.to_dict(),
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "review_gates": list(self.review_gates),
            "require_inspection_evidence": bool(self.require_inspection_evidence),
            "require_external_receipt": bool(self.require_external_receipt),
            "allow_subdelegation": bool(self.allow_subdelegation),
            "max_subdelegation_depth": self.max_subdelegation_depth,
            "in_flight_policy": self.in_flight_policy,
            "revocation_conditions": self.revocation_conditions,
            "escalation_contact": self.escalation_contact,
            "required_evidence": list(self.required_evidence),
            "definition_version": self.definition_version,
        }

    def digest_sha256(self) -> str:
        return _sha256_hex(_canonical_json_dumps(self.payload_dict()))

    def signatures_dict(self) -> Dict[str, str]:
        return dict(self.signatures)

    def with_signature(self, keypair: PartyKeypair) -> "BookedMandate":
        sigs = self.signatures_dict()
        sigs[keypair.party_id] = sign_domain_digest(keypair, DELEGATION_MANDATE_DOMAIN, self.digest_sha256())
        return replace(self, signatures=tuple(sorted(sigs.items())))


@dataclass(frozen=True, slots=True)
class ActivationReceipt:
    """Stage 4.3 binding: human signed acceptance OR non-consent LLM runtime binding."""

    mandate_id: str
    delegate_id: str
    delegate_type: str
    acceptance_mode: str
    model_id: Optional[str]
    model_version: Optional[str]
    configuration_hash: Optional[str]
    bound_tools: Tuple[str, ...]
    credential_set_hash: str
    enforcer_id: str
    activated_at: str
    signer_id: str
    signature_hex: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "mandate_id", _require_non_empty_str(self.mandate_id, "mandate_id"))
        object.__setattr__(self, "delegate_id", _require_non_empty_str(self.delegate_id, "delegate_id"))
        object.__setattr__(self, "enforcer_id", _require_non_empty_str(self.enforcer_id, "enforcer_id"))
        object.__setattr__(self, "signer_id", _require_non_empty_str(self.signer_id, "signer_id"))
        object.__setattr__(self, "credential_set_hash", _validate_sha256_hex(self.credential_set_hash, "credential_set_hash"))
        object.__setattr__(self, "bound_tools", _clean_sorted_tuple(self.bound_tools, "bound_tools"))
        _validate_iso8601_aware(self.activated_at, "activated_at")
        if self.configuration_hash is not None:
            object.__setattr__(self, "configuration_hash", _validate_sha256_hex(self.configuration_hash, "configuration_hash"))
        if self.acceptance_mode not in ("human_signed_acceptance", "runtime_binding_non_consent"):
            raise AuthorityViolationError(f"Invalid acceptance_mode: {self.acceptance_mode!r}")

    def payload_dict(self) -> Dict[str, Any]:
        return {
            "mandate_id": self.mandate_id,
            "delegate_id": self.delegate_id,
            "delegate_type": self.delegate_type,
            "acceptance_mode": self.acceptance_mode,
            "model_id": self.model_id,
            "model_version": self.model_version,
            "configuration_hash": self.configuration_hash,
            "bound_tools": list(self.bound_tools),
            "credential_set_hash": self.credential_set_hash,
            "enforcer_id": self.enforcer_id,
            "activated_at": self.activated_at,
            "signer_id": self.signer_id,
        }

    def digest_sha256(self) -> str:
        return _sha256_hex(_canonical_json_dumps(self.payload_dict()))

    def with_signature(self, keypair: PartyKeypair) -> "ActivationReceipt":
        if keypair.party_id != self.signer_id:
            raise AuthorityViolationError(f"ActivationReceipt signer mismatch: expected {self.signer_id}, got {keypair.party_id}")
        sig = sign_domain_digest(keypair, DELEGATION_ACTIVATION_DOMAIN, self.digest_sha256())
        return replace(self, signature_hex=sig)


@dataclass(frozen=True, slots=True)
class ActionProposal:
    """Stage 4.4 consequential action proposal with Rule 8 semantic fingerprint."""

    action_id: str
    mandate_id: str
    actor_id: str
    proposed_action: str
    tool_name: str
    data_class: str
    counterparty: str
    jurisdiction: str
    parameters_hash: str
    artifact_hash: str
    expected_external_effect: str
    estimated_cost_minor: int
    idempotency_key: Optional[str] = None
    runtime_model_id: Optional[str] = None
    runtime_model_version: Optional[str] = None
    runtime_configuration_hash: Optional[str] = None
    runtime_credential_set_hash: Optional[str] = None

    def __post_init__(self) -> None:
        for fname in (
            "action_id",
            "mandate_id",
            "actor_id",
            "proposed_action",
            "tool_name",
            "data_class",
            "counterparty",
            "jurisdiction",
            "expected_external_effect",
        ):
            object.__setattr__(self, fname, _require_non_empty_str(getattr(self, fname), fname))
        object.__setattr__(self, "parameters_hash", _validate_sha256_hex(self.parameters_hash, "parameters_hash"))
        object.__setattr__(self, "artifact_hash", _validate_sha256_hex(self.artifact_hash, "artifact_hash"))
        _require_non_neg_int(self.estimated_cost_minor, "estimated_cost_minor")
        if self.idempotency_key is not None:
            object.__setattr__(self, "idempotency_key", _require_non_empty_str(self.idempotency_key, "idempotency_key"))
        if self.runtime_configuration_hash is not None:
            object.__setattr__(self, "runtime_configuration_hash", _validate_sha256_hex(self.runtime_configuration_hash, "runtime_configuration_hash"))
        if self.runtime_credential_set_hash is not None:
            object.__setattr__(self, "runtime_credential_set_hash", _validate_sha256_hex(self.runtime_credential_set_hash, "runtime_credential_set_hash"))

    def semantic_fingerprint(
        self,
        *,
        canonical_art_hash: Optional[str] = None,
        canonical_params_hash: Optional[str] = None,
    ) -> str:
        """Content-addressed fingerprint blocking Rule 8 duplicates across fresh IDs, keys, or parameter salts."""
        art = canonical_art_hash or self.artifact_hash
        body: Dict[str, Any] = {
            "mandate_id": self.mandate_id,
            "tool_name": self.tool_name,
            "proposed_action": self.proposed_action,
            "artifact_hash": art,
            "counterparty": self.counterparty,
        }
        if art == EMPTY_BYTES_SHA256:
            body["parameters_hash"] = canonical_params_hash or self.parameters_hash
        return _sha256_hex(_canonical_json_dumps(body))

    def lineage_fingerprint(
        self,
        root_mandate_id: str,
        *,
        canonical_art_hash: Optional[str] = None,
        canonical_params_hash: Optional[str] = None,
    ) -> str:
        """Lineage-scoped Rule 8 fingerprint blocking duplicates across parent/child mandates and parameter salts."""
        art = canonical_art_hash or self.artifact_hash
        body: Dict[str, Any] = {
            "root_mandate_id": _require_non_empty_str(root_mandate_id, "root_mandate_id"),
            "tool_name": self.tool_name,
            "proposed_action": self.proposed_action,
            "artifact_hash": art,
            "counterparty": self.counterparty,
        }
        if art == EMPTY_BYTES_SHA256:
            body["parameters_hash"] = canonical_params_hash or self.parameters_hash
        return _sha256_hex(_canonical_json_dumps(body))


@dataclass(frozen=True, slots=True)
class ReleaseApproval:
    """Signed pre-execution release decision bound bit-for-bit to action & artifact hashes (Rule 4)."""

    action_id: str
    mandate_id: str
    reviewer_id: str
    proposed_action: str
    tool_name: str
    counterparty: str
    parameters_hash: str
    artifact_hash: str
    estimated_cost_minor: int
    gate_decision: str
    approved_at: str
    signature_hex: str = ""
    data_class: Optional[str] = None
    expected_external_effect: Optional[str] = None

    def __post_init__(self) -> None:
        for fname in ("action_id", "mandate_id", "reviewer_id", "proposed_action", "tool_name", "counterparty"):
            object.__setattr__(self, fname, _require_non_empty_str(getattr(self, fname), fname))
        object.__setattr__(self, "parameters_hash", _validate_sha256_hex(self.parameters_hash, "parameters_hash"))
        object.__setattr__(self, "artifact_hash", _validate_sha256_hex(self.artifact_hash, "artifact_hash"))
        _require_non_neg_int(self.estimated_cost_minor, "estimated_cost_minor")
        if self.gate_decision not in VALID_GATE_DECISIONS:
            raise AuthorityViolationError(f"Invalid gate_decision: {self.gate_decision!r}")
        _validate_iso8601_aware(self.approved_at, "approved_at")
        if self.data_class is not None:
            object.__setattr__(self, "data_class", _require_non_empty_str(self.data_class, "data_class"))
        if self.expected_external_effect is not None:
            object.__setattr__(
                self,
                "expected_external_effect",
                _require_non_empty_str(self.expected_external_effect, "expected_external_effect"),
            )

    def payload_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "action_id": self.action_id,
            "mandate_id": self.mandate_id,
            "reviewer_id": self.reviewer_id,
            "proposed_action": self.proposed_action,
            "tool_name": self.tool_name,
            "counterparty": self.counterparty,
            "parameters_hash": self.parameters_hash,
            "artifact_hash": self.artifact_hash,
            "estimated_cost_minor": self.estimated_cost_minor,
            "gate_decision": self.gate_decision,
            "approved_at": self.approved_at,
        }
        if self.data_class is not None:
            out["data_class"] = self.data_class
        if self.expected_external_effect is not None:
            out["expected_external_effect"] = self.expected_external_effect
        return out

    def digest_sha256(self) -> str:
        return _sha256_hex(_canonical_json_dumps(self.payload_dict()))

    def with_signature(self, keypair: PartyKeypair) -> "ReleaseApproval":
        if keypair.party_id != self.reviewer_id:
            raise AuthorityViolationError(f"ReleaseApproval signer mismatch: expected {self.reviewer_id}, got {keypair.party_id}")
        sig = sign_domain_digest(keypair, DELEGATION_APPROVAL_DOMAIN, self.digest_sha256())
        return replace(self, signature_hex=sig)


@dataclass(frozen=True, slots=True)
class ExecutionCapabilityToken:
    """Single-use, short-TTL Ed25519 capability token minted solely by BookedDelegationEnforcer (§9.1)."""

    lease_id: str
    action_id: str
    mandate_id: str
    actor_id: str
    tool_name: str
    proposed_action: str
    counterparty: str
    parameters_hash: str
    artifact_hash: str
    max_cost_minor: int
    issued_at: str
    expires_at: str
    ledger_seq_no: int
    enforcer_id: str
    signature_hex: str = ""
    root_mandate_id: Optional[str] = None

    def payload_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "lease_id": self.lease_id,
            "action_id": self.action_id,
            "mandate_id": self.mandate_id,
            "actor_id": self.actor_id,
            "tool_name": self.tool_name,
            "proposed_action": self.proposed_action,
            "counterparty": self.counterparty,
            "parameters_hash": self.parameters_hash,
            "artifact_hash": self.artifact_hash,
            "max_cost_minor": self.max_cost_minor,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "ledger_seq_no": self.ledger_seq_no,
            "enforcer_id": self.enforcer_id,
        }
        if self.root_mandate_id is not None and self.root_mandate_id != self.mandate_id:
            out["root_mandate_id"] = self.root_mandate_id
        return out

    def digest_sha256(self) -> str:
        return _sha256_hex(_canonical_json_dumps(self.payload_dict()))


@dataclass(frozen=True, slots=True)
class ExternalExecutionReceipt:
    """Tool-signed external execution receipt proving what actually ran (§4.5 & Rule 11)."""

    lease_id: str
    action_id: str
    mandate_id: str
    tool_name: str
    tool_party_id: str
    tool_tx_id: str
    parameters_hash: str
    artifact_hash: str
    counterparty: str
    actual_cost_minor: int
    result_hash: str
    executed_at: str
    signature_hex: str = ""

    def __post_init__(self) -> None:
        for fname in ("lease_id", "action_id", "mandate_id", "tool_name", "tool_party_id", "tool_tx_id", "counterparty"):
            object.__setattr__(self, fname, _require_non_empty_str(getattr(self, fname), fname))
        object.__setattr__(self, "parameters_hash", _validate_sha256_hex(self.parameters_hash, "parameters_hash"))
        object.__setattr__(self, "artifact_hash", _validate_sha256_hex(self.artifact_hash, "artifact_hash"))
        object.__setattr__(self, "result_hash", _validate_sha256_hex(self.result_hash, "result_hash"))
        _require_non_neg_int(self.actual_cost_minor, "actual_cost_minor")
        _validate_iso8601_aware(self.executed_at, "executed_at")

    def payload_dict(self) -> Dict[str, Any]:
        return {
            "lease_id": self.lease_id,
            "action_id": self.action_id,
            "mandate_id": self.mandate_id,
            "tool_name": self.tool_name,
            "tool_party_id": self.tool_party_id,
            "tool_tx_id": self.tool_tx_id,
            "parameters_hash": self.parameters_hash,
            "artifact_hash": self.artifact_hash,
            "counterparty": self.counterparty,
            "actual_cost_minor": self.actual_cost_minor,
            "result_hash": self.result_hash,
            "executed_at": self.executed_at,
        }

    def digest_sha256(self) -> str:
        return _sha256_hex(_canonical_json_dumps(self.payload_dict()))

    def with_signature(self, tool_keypair: PartyKeypair) -> "ExternalExecutionReceipt":
        if tool_keypair.party_id != self.tool_party_id:
            raise OffBooksBypassError("Tool keypair party_id mismatch on ExternalExecutionReceipt")
        sig = sign_domain_digest(tool_keypair, DELEGATION_TOOL_RECEIPT_DOMAIN, self.digest_sha256())
        return replace(self, signature_hex=sig)


@dataclass(frozen=True, slots=True)
class ReviewRecord:
    """Stage 4.6 post-execution review with Rule 7 inspection evidence enforcement."""

    review_id: str
    action_id: str
    mandate_id: str
    reviewer_id: str
    outcome: str
    inspection_performed: bool
    inspection_evidence_hash: Optional[str]
    notes: str
    reviewed_at: str
    signature_hex: str = ""
    evidence_hashes: Tuple[Tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        for fname in ("review_id", "action_id", "mandate_id", "reviewer_id", "notes"):
            object.__setattr__(self, fname, _require_non_empty_str(getattr(self, fname), fname))
        if self.outcome not in VALID_REVIEW_OUTCOMES:
            raise AuthorityViolationError(f"Invalid review outcome: {self.outcome!r}")
        if self.inspection_evidence_hash is not None:
            object.__setattr__(self, "inspection_evidence_hash", _validate_sha256_hex(self.inspection_evidence_hash, "inspection_evidence_hash"))
        _validate_iso8601_aware(self.reviewed_at, "reviewed_at")
        object.__setattr__(self, "evidence_hashes", _normalize_evidence_hashes(self.evidence_hashes))

    def payload_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "review_id": self.review_id,
            "action_id": self.action_id,
            "mandate_id": self.mandate_id,
            "reviewer_id": self.reviewer_id,
            "outcome": self.outcome,
            "inspection_performed": bool(self.inspection_performed),
            "inspection_evidence_hash": self.inspection_evidence_hash,
            "notes": self.notes,
            "reviewed_at": self.reviewed_at,
        }
        if self.evidence_hashes:
            out["evidence_hashes"] = dict(self.evidence_hashes)
        return out

    def digest_sha256(self) -> str:
        return _sha256_hex(_canonical_json_dumps(self.payload_dict()))

    def with_signature(self, keypair: PartyKeypair) -> "ReviewRecord":
        if keypair.party_id != self.reviewer_id:
            raise AuthorityViolationError(f"ReviewRecord signer mismatch: expected {self.reviewer_id}, got {keypair.party_id}")
        sig = sign_domain_digest(keypair, DELEGATION_REVIEW_DOMAIN, self.digest_sha256())
        return replace(self, signature_hex=sig)


@dataclass(frozen=True, slots=True)
class RevocationNotice:
    """Stage 4.7 prospective revocation or suspension notice."""

    revocation_id: str
    mandate_id: str
    revoker_id: str
    kind: str
    reason: str
    effective_at: str
    signature_hex: str = ""

    def __post_init__(self) -> None:
        for fname in ("revocation_id", "mandate_id", "revoker_id", "reason"):
            object.__setattr__(self, fname, _require_non_empty_str(getattr(self, fname), fname))
        if self.kind not in VALID_REVOCATION_KINDS:
            raise AuthorityViolationError(f"Invalid revocation kind: {self.kind!r}")
        _validate_iso8601_aware(self.effective_at, "effective_at")

    def payload_dict(self) -> Dict[str, Any]:
        return {
            "revocation_id": self.revocation_id,
            "mandate_id": self.mandate_id,
            "revoker_id": self.revoker_id,
            "kind": self.kind,
            "reason": self.reason,
            "effective_at": self.effective_at,
        }

    def digest_sha256(self) -> str:
        return _sha256_hex(_canonical_json_dumps(self.payload_dict()))

    def with_signature(self, keypair: PartyKeypair) -> "RevocationNotice":
        if keypair.party_id != self.revoker_id:
            raise AuthorityViolationError(f"RevocationNotice signer mismatch: expected {self.revoker_id}, got {keypair.party_id}")
        sig = sign_domain_digest(keypair, DELEGATION_REVOCATION_DOMAIN, self.digest_sha256())
        return replace(self, signature_hex=sig)


@dataclass(frozen=True, slots=True)
class ResumptionNotice:
    """Stage 4.7 prospective resumption notice lifting a temporary suspension (NEVER a revocation)."""

    resumption_id: str
    mandate_id: str
    resumer_id: str
    reason: str
    effective_at: str
    signature_hex: str = ""

    def __post_init__(self) -> None:
        for fname in ("resumption_id", "mandate_id", "resumer_id", "reason"):
            object.__setattr__(self, fname, _require_non_empty_str(getattr(self, fname), fname))
        _validate_iso8601_aware(self.effective_at, "effective_at")

    def payload_dict(self) -> Dict[str, Any]:
        return {
            "resumption_id": self.resumption_id,
            "mandate_id": self.mandate_id,
            "resumer_id": self.resumer_id,
            "reason": self.reason,
            "effective_at": self.effective_at,
        }

    def digest_sha256(self) -> str:
        return _sha256_hex(_canonical_json_dumps(self.payload_dict()))

    def with_signature(self, keypair: PartyKeypair) -> "ResumptionNotice":
        if keypair.party_id != self.resumer_id:
            raise AuthorityViolationError(f"ResumptionNotice signer mismatch: expected {self.resumer_id}, got {keypair.party_id}")
        sig = sign_domain_digest(keypair, DELEGATION_RESUMPTION_DOMAIN, self.digest_sha256())
        return replace(self, signature_hex=sig)


@dataclass(frozen=True, slots=True)
class DischargeRecord:
    """Stage 4.8 once-only discharge record (Rules 9 & 10)."""

    discharge_id: str
    action_id: str
    mandate_id: str
    discharger_id: str
    mode: str
    reason: str
    discharged_at: str
    signature_hex: str = ""
    evidence_hashes: Tuple[Tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        for fname in ("discharge_id", "action_id", "mandate_id", "discharger_id", "reason"):
            object.__setattr__(self, fname, _require_non_empty_str(getattr(self, fname), fname))
        if self.mode not in VALID_DISCHARGE_MODES:
            raise AuthorityViolationError(f"Invalid discharge mode: {self.mode!r}")
        _validate_iso8601_aware(self.discharged_at, "discharged_at")
        object.__setattr__(self, "evidence_hashes", _normalize_evidence_hashes(self.evidence_hashes))

    def payload_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "discharge_id": self.discharge_id,
            "action_id": self.action_id,
            "mandate_id": self.mandate_id,
            "discharger_id": self.discharger_id,
            "mode": self.mode,
            "reason": self.reason,
            "discharged_at": self.discharged_at,
        }
        if self.evidence_hashes:
            out["evidence_hashes"] = dict(self.evidence_hashes)
        return out

    def digest_sha256(self) -> str:
        return _sha256_hex(_canonical_json_dumps(self.payload_dict()))

    def with_signature(self, keypair: PartyKeypair) -> "DischargeRecord":
        if keypair.party_id != self.discharger_id:
            raise AuthorityViolationError(f"DischargeRecord signer mismatch: expected {self.discharger_id}, got {keypair.party_id}")
        sig = sign_domain_digest(keypair, DELEGATION_DISCHARGE_DOMAIN, self.digest_sha256())
        return replace(self, signature_hex=sig)


@dataclass(frozen=True, slots=True)
class AuthoritySnapshot:
    """Point-in-time allocation of all 5 Authority Seats (§2 Before / During / After)."""

    mandate_id: str
    query_time: str
    phase: str
    decision_authority: str
    execution_authority: str
    release_authority: str
    accountable_party: str
    record_custodian: str
    carroll_standing: str
    active_chain: Tuple[str, ...]


# ----------------------------------------------------------- §9.1 Capability-Protected Tools


class CapabilityProtectedTool:
    """
    Zero-Ambient-Authority downstream tool boundary (§9.1) with append-only SQLite WAL persistence.

    The delegate/LLM never holds raw tool credentials. Every side effect requires
    a valid, single-use, unexpired, enforcer-signed `ExecutionCapabilityToken`
    matching the exact SHA-256 hash of `payload` and cost ceiling. Consumed leases
    and the tool-side execution log are persisted to append-only SQLite WAL so
    replay protection and §9.1 off-the-books cross-checks survive restarts.
    """

    def __init__(
        self,
        tool_name: str,
        tool_keypair: PartyKeypair,
        trusted_enforcer_public_key_hex: str,
        *,
        clock: Optional[Callable[[], datetime]] = None,
        db_path: Union[str, Path] = ":memory:",
        min_cost_minor: int = 0,
        revocation_checker: Optional[Callable[[str], bool]] = None,
        require_parameters_bytes: bool = True,
        policy_gate: Optional[Any] = None,
    ) -> None:
        self.tool_name = _require_non_empty_str(tool_name, "tool_name")
        self._tool_keypair = tool_keypair
        self.tool_party_id = tool_keypair.party_id
        self.trusted_enforcer_public_key_hex = _require_non_empty_str(
            trusted_enforcer_public_key_hex, "trusted_enforcer_public_key_hex"
        ).lower()
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.min_cost_minor = _require_non_neg_int(min_cost_minor, "min_cost_minor")
        self.revocation_checker = revocation_checker
        self.policy_gate = policy_gate
        self.require_parameters_bytes = bool(require_parameters_bytes) or (policy_gate is not None)
        self._lock = threading.RLock()
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            self.db_path, check_same_thread=False, isolation_level=None, timeout=10.0
        )
        self._conn.row_factory = sqlite3.Row
        self._init_tool_db()

    def _init_tool_db(self) -> None:
        cur = self._conn.cursor()
        cur.execute("PRAGMA busy_timeout=5000;")
        if self.db_path != ":memory:":
            cur.execute("PRAGMA journal_mode=WAL;")
        cur.execute("PRAGMA synchronous=FULL;")
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS tool_meta (
                meta_key TEXT PRIMARY KEY,
                meta_val TEXT NOT NULL
            );

            CREATE TRIGGER IF NOT EXISTS tool_meta_no_delete
            BEFORE DELETE ON tool_meta
            BEGIN
                SELECT RAISE(ABORT, 'append-only tool_meta: DELETE forbidden');
            END;

            CREATE TABLE IF NOT EXISTS tool_consumed_leases (
                lease_id TEXT PRIMARY KEY,
                action_id TEXT NOT NULL,
                mandate_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                consumed_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tool_executions (
                exec_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                lease_id TEXT NOT NULL UNIQUE,
                action_id TEXT NOT NULL,
                mandate_id TEXT NOT NULL,
                root_mandate_id TEXT NOT NULL DEFAULT '',
                tool_name TEXT NOT NULL,
                tool_tx_id TEXT NOT NULL UNIQUE,
                artifact_hash TEXT NOT NULL,
                canonical_artifact_hash TEXT NOT NULL DEFAULT '',
                result_hash TEXT NOT NULL,
                actual_cost_minor INTEGER NOT NULL,
                executed_at TEXT NOT NULL
            );

            CREATE TRIGGER IF NOT EXISTS tool_consumed_leases_no_update
            BEFORE UPDATE ON tool_consumed_leases
            BEGIN
                SELECT RAISE(ABORT, 'append-only tool_consumed_leases: UPDATE forbidden');
            END;

            CREATE TRIGGER IF NOT EXISTS tool_consumed_leases_no_delete
            BEFORE DELETE ON tool_consumed_leases
            BEGIN
                SELECT RAISE(ABORT, 'append-only tool_consumed_leases: DELETE forbidden');
            END;

            CREATE TRIGGER IF NOT EXISTS tool_executions_no_update
            BEFORE UPDATE ON tool_executions
            BEGIN
                SELECT RAISE(ABORT, 'append-only tool_executions: UPDATE forbidden');
            END;

            CREATE TRIGGER IF NOT EXISTS tool_executions_no_delete
            BEFORE DELETE ON tool_executions
            BEGIN
                SELECT RAISE(ABORT, 'append-only tool_executions: DELETE forbidden');
            END;

            CREATE TABLE IF NOT EXISTS tool_policy_attestations (
                att_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                lease_id TEXT NOT NULL UNIQUE,
                action_id TEXT NOT NULL,
                mandate_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                module_name TEXT NOT NULL,
                gate_code INTEGER NOT NULL,
                gate_name TEXT NOT NULL,
                margin_q16 INTEGER NOT NULL,
                wasm_sha256 TEXT NOT NULL,
                bundle_sha256 TEXT NOT NULL,
                rea_evidence_id TEXT NOT NULL,
                graphify_source TEXT NOT NULL,
                decision_sha256 TEXT NOT NULL,
                attested_at TEXT NOT NULL
            );

            CREATE TRIGGER IF NOT EXISTS tool_policy_attestations_no_update
            BEFORE UPDATE ON tool_policy_attestations
            BEGIN
                SELECT RAISE(ABORT, 'append-only tool_policy_attestations: UPDATE forbidden');
            END;

            CREATE TRIGGER IF NOT EXISTS tool_policy_attestations_no_delete
            BEFORE DELETE ON tool_policy_attestations
            BEGIN
                SELECT RAISE(ABORT, 'append-only tool_policy_attestations: DELETE forbidden');
            END;
            """
        )
        cols = {str(r["name"]) for r in cur.execute("PRAGMA table_info(tool_executions)").fetchall()}
        if "canonical_artifact_hash" not in cols:
            cur.execute("ALTER TABLE tool_executions ADD COLUMN canonical_artifact_hash TEXT NOT NULL DEFAULT ''")
        if "root_mandate_id" not in cols:
            cur.execute("ALTER TABLE tool_executions ADD COLUMN root_mandate_id TEXT NOT NULL DEFAULT ''")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @property
    def execution_log(self) -> Tuple[Dict[str, Any], ...]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT lease_id, action_id, mandate_id, tool_name, tool_tx_id,
                       artifact_hash, result_hash, actual_cost_minor, executed_at
                FROM tool_executions WHERE tool_name=? ORDER BY exec_seq ASC
                """,
                (self.tool_name,),
            ).fetchall()
            return tuple(dict(r) for r in rows)

    @property
    def consumed_leases(self) -> Tuple[Dict[str, Any], ...]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT lease_id, action_id, mandate_id, tool_name, consumed_at
                FROM tool_consumed_leases WHERE tool_name=? ORDER BY rowid ASC
                """,
                (self.tool_name,),
            ).fetchall()
            return tuple(dict(r) for r in rows)

    @property
    def policy_attestations(self) -> Tuple[Dict[str, Any], ...]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT lease_id, action_id, mandate_id, tool_name, module_name,
                       gate_code, gate_name, margin_q16, wasm_sha256, bundle_sha256,
                       rea_evidence_id, graphify_source, decision_sha256, attested_at
                FROM tool_policy_attestations WHERE tool_name=? ORDER BY att_seq ASC
                """,
                (self.tool_name,),
            ).fetchall()
            return tuple(dict(r) for r in rows)

    def _enforce_tool_monotonic_clock(self, cur: sqlite3.Cursor, now_dt: datetime) -> Tuple[datetime, str]:
        now_utc = _coerce_utc_datetime(now_dt)
        now_iso = _format_utc_iso(now_utc)
        row = cur.execute("SELECT meta_val FROM tool_meta WHERE meta_key='last_tool_clock'").fetchone()
        if row is not None and now_utc < _parse_iso_utc(row["meta_val"]):
            raise OffBooksBypassError(
                f"Tool monotonic clock rollback rejected ({now_iso} < {row['meta_val']})"
            )
        cur.execute(
            "INSERT INTO tool_meta(meta_key, meta_val) VALUES('last_tool_clock', ?) ON CONFLICT(meta_key) DO UPDATE SET meta_val=excluded.meta_val",
            (now_iso,),
        )
        return now_utc, now_iso

    def _enforce_tool_policy_gate(self, parameters_bytes: Optional[bytes]) -> Optional[Any]:
        if self.policy_gate is None:
            return None
        if parameters_bytes is None:
            raise OffBooksBypassError("Tool with compiled policy_gate requires canonical parameters_bytes")
        return self.policy_gate.require_admitted(parameters_bytes)

    @staticmethod
    def _compute_tool_semantic_key(
        token: ExecutionCapabilityToken,
        payload: bytes,
        parameters_bytes: Optional[bytes],
    ) -> str:
        if payload:
            return _sha256_hex(
                _canonical_json_dumps(
                    {
                        "proposed_action": token.proposed_action,
                        "counterparty": token.counterparty,
                        "canonical_artifact_hash": canonical_artifact_hash(payload),
                    }
                )
            )
        canon_params = canonical_artifact_hash(parameters_bytes) if parameters_bytes is not None else token.parameters_hash
        return _sha256_hex(
            _canonical_json_dumps(
                {
                    "empty_artifact_rpc": True,
                    "proposed_action": token.proposed_action,
                    "counterparty": token.counterparty,
                    "canonical_params_hash": canon_params,
                }
            )
        )

    def _check_semantic_duplicate_payload_in_tx(
        self,
        cur: sqlite3.Cursor,
        token: ExecutionCapabilityToken,
        payload: bytes,
        parameters_bytes: Optional[bytes] = None,
    ) -> str:
        eff_root = token.root_mandate_id or token.mandate_id
        canon_key = self._compute_tool_semantic_key(token, payload, parameters_bytes)
        dup = cur.execute(
            """
            SELECT lease_id FROM tool_executions
            WHERE COALESCE(NULLIF(root_mandate_id, ''), mandate_id)=?
              AND tool_name=?
              AND canonical_artifact_hash=?
            """,
            (eff_root, self.tool_name, canon_key),
        ).fetchone()
        if dup is not None:
            raise DuplicateActionError(
                f"Rule 8: Semantic duplicate payload refused on '{self.tool_name}' across lineage '{eff_root}' (key={canon_key[:12]})"
            )
        return canon_key

    def _verify_token_time_and_revocation(
        self, cur: sqlite3.Cursor, token: ExecutionCapabilityToken
    ) -> str:
        now_utc, executed_at = self._enforce_tool_monotonic_clock(cur, self._clock())
        if now_utc < _parse_iso_utc(token.issued_at):
            raise OffBooksBypassError(f"Capability token lease '{token.lease_id}' not yet valid until {token.issued_at}")
        if now_utc >= _parse_iso_utc(token.expires_at):
            raise OffBooksBypassError(f"Capability token lease '{token.lease_id}' expired at {token.expires_at}")
        if self.revocation_checker is not None and self.revocation_checker(token.mandate_id):
            raise OffBooksBypassError(f"Capability token mandate '{token.mandate_id}' revoked or suspended")
        return executed_at

    def _verify_token_and_payload(
        self,
        cur: sqlite3.Cursor,
        token: Optional[ExecutionCapabilityToken],
        payload: bytes,
        actual_cost_minor: int,
        parameters_bytes: Optional[bytes] = None,
    ) -> Tuple[str, Optional[Any], str]:
        if not isinstance(token, ExecutionCapabilityToken):
            raise OffBooksBypassError(f"Tool '{self.tool_name}' refused off-the-books invocation without ExecutionCapabilityToken")
        if token.tool_name != self.tool_name:
            raise OffBooksBypassError(f"Capability token bound to '{token.tool_name}', cannot invoke '{self.tool_name}'")
        if not verify_domain_digest(
            self.trusted_enforcer_public_key_hex,
            DELEGATION_CAP_TOKEN_DOMAIN,
            token.digest_sha256(),
            token.signature_hex,
        ):
            raise OffBooksBypassError("Tool rejected forged or untrusted ExecutionCapabilityToken signature")
        if cur.execute("SELECT 1 FROM tool_consumed_leases WHERE lease_id=?", (token.lease_id,)).fetchone():
            raise OffBooksBypassError(f"Capability token lease '{token.lease_id}' already consumed (replay refused)")
        executed_at = self._verify_token_time_and_revocation(cur, token)
        actual_hash = hashlib.sha256(payload).hexdigest()
        if actual_hash != token.artifact_hash:
            raise OffBooksBypassError(
                f"Payload SHA-256 mismatch ({actual_hash[:12]} != approved {token.artifact_hash[:12]}); tampered artifact refused"
            )
        if self.require_parameters_bytes and parameters_bytes is None:
            raise OffBooksBypassError("Tool requires canonical parameters_bytes matching token.parameters_hash")
        if parameters_bytes is not None and hashlib.sha256(parameters_bytes).hexdigest() != token.parameters_hash:
            raise OffBooksBypassError("Parameters SHA-256 mismatch; tampered parameters refused")
        canon_art = self._check_semantic_duplicate_payload_in_tx(cur, token, payload, parameters_bytes=parameters_bytes)
        _require_non_neg_int(actual_cost_minor, "actual_cost_minor")
        if actual_cost_minor < self.min_cost_minor:
            raise OffBooksBypassError(
                f"Actual cost {actual_cost_minor} below tool metered minimum {self.min_cost_minor}"
            )
        if actual_cost_minor > token.max_cost_minor:
            raise OffBooksBypassError(
                f"Actual cost {actual_cost_minor} exceeds capability ceiling {token.max_cost_minor}"
            )
        return executed_at, self._enforce_tool_policy_gate(parameters_bytes), canon_art

    def _perform_effect(self, token: ExecutionCapabilityToken, payload: bytes, executed_at: str) -> bytes:
        return payload

    def _burn_lease_before_effect(
        self,
        token: Optional[ExecutionCapabilityToken],
        payload: bytes,
        actual_cost_minor: int,
        parameters_bytes: Optional[bytes],
    ) -> Tuple[str, Optional[Any], str]:
        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            cur = self._conn.cursor()
            executed_at, policy_decision, canon_art = self._verify_token_and_payload(
                cur, token, payload, actual_cost_minor, parameters_bytes=parameters_bytes
            )
            assert token is not None
            cur.execute(
                "INSERT INTO tool_consumed_leases(lease_id, action_id, mandate_id, tool_name, consumed_at) VALUES (?, ?, ?, ?, ?)",
                (token.lease_id, token.action_id, token.mandate_id, self.tool_name, executed_at),
            )
            self._conn.execute("COMMIT;")
            return executed_at, policy_decision, canon_art
        except Exception:
            self._conn.execute("ROLLBACK;")
            raise

    def invoke(
        self,
        token: Optional[ExecutionCapabilityToken],
        payload: bytes,
        *,
        actual_cost_minor: Optional[int] = None,
        parameters_bytes: Optional[bytes] = None,
    ) -> ExternalExecutionReceipt:
        resolved_cost = (
            token.max_cost_minor
            if (actual_cost_minor is None and isinstance(token, ExecutionCapabilityToken))
            else (0 if actual_cost_minor is None else actual_cost_minor)
        )
        with self._lock:
            executed_at, policy_decision, canon_art = self._burn_lease_before_effect(
                token, payload, resolved_cost, parameters_bytes
            )
            assert token is not None
            effect_bytes = self._perform_effect(token, payload, executed_at)
            if policy_decision is not None:
                result_hash = hashlib.sha256(
                    effect_bytes + b"|POLICY_GATE|" + str(policy_decision.decision_sha256).encode("ascii")
                ).hexdigest()
            else:
                result_hash = hashlib.sha256(effect_bytes).hexdigest()
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = self._conn.cursor()
                count_row = cur.execute(
                    "SELECT COUNT(*) AS c FROM tool_executions WHERE tool_name=?", (self.tool_name,)
                ).fetchone()
                next_idx = int(count_row["c"]) + 1
                tool_tx_id = f"{self.tool_name}-tx-{next_idx:04d}-{token.lease_id[:8]}"
                cur.execute(
                    """
                    INSERT INTO tool_executions(
                        lease_id, action_id, mandate_id, root_mandate_id, tool_name, tool_tx_id,
                        artifact_hash, canonical_artifact_hash, result_hash, actual_cost_minor, executed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        token.lease_id,
                        token.action_id,
                        token.mandate_id,
                        token.root_mandate_id or token.mandate_id,
                        self.tool_name,
                        tool_tx_id,
                        token.artifact_hash,
                        canon_art,
                        result_hash,
                        resolved_cost,
                        executed_at,
                    ),
                )
                if policy_decision is not None:
                    cur.execute(
                        """
                        INSERT INTO tool_policy_attestations(
                            lease_id, action_id, mandate_id, tool_name, module_name,
                            gate_code, gate_name, margin_q16, wasm_sha256, bundle_sha256,
                            rea_evidence_id, graphify_source, decision_sha256, attested_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            token.lease_id,
                            token.action_id,
                            token.mandate_id,
                            self.tool_name,
                            policy_decision.module_name,
                            int(policy_decision.gate_code),
                            str(policy_decision.gate_name),
                            int(policy_decision.margin_q16),
                            str(policy_decision.wasm_sha256),
                            str(policy_decision.bundle_sha256),
                            str(policy_decision.rea_obj_symbols_evidence_id),
                            f"{policy_decision.graphify_source_file}:{policy_decision.graphify_source_location}",
                            str(policy_decision.decision_sha256),
                            executed_at,
                        ),
                    )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise
            return ExternalExecutionReceipt(
                lease_id=token.lease_id,
                action_id=token.action_id,
                mandate_id=token.mandate_id,
                tool_name=self.tool_name,
                tool_party_id=self.tool_party_id,
                tool_tx_id=tool_tx_id,
                parameters_hash=token.parameters_hash,
                artifact_hash=token.artifact_hash,
                counterparty=token.counterparty,
                actual_cost_minor=resolved_cost,
                result_hash=result_hash,
                executed_at=executed_at,
            ).with_signature(self._tool_keypair)


class CapabilityProtectedMailSink(CapabilityProtectedTool):
    """Concrete §8 Worked Example mail sink refusing any unleased or tampered send."""

    def __init__(
        self,
        tool_keypair: PartyKeypair,
        trusted_enforcer_public_key_hex: str,
        *,
        tool_name: str = "mail.send",
        clock: Optional[Callable[[], datetime]] = None,
        db_path: Union[str, Path] = ":memory:",
        min_cost_minor: int = 0,
        revocation_checker: Optional[Callable[[str], bool]] = None,
        require_parameters_bytes: bool = True,
        policy_gate: Optional[Any] = None,
    ) -> None:
        super().__init__(
            tool_name,
            tool_keypair,
            trusted_enforcer_public_key_hex,
            clock=clock,
            db_path=db_path,
            min_cost_minor=min_cost_minor,
            revocation_checker=revocation_checker,
            require_parameters_bytes=require_parameters_bytes,
            policy_gate=policy_gate,
        )
        self.sent_messages: List[Dict[str, Any]] = []

    def send_mail(
        self,
        token: Optional[ExecutionCapabilityToken],
        *,
        recipient: str,
        subject: str,
        body: str,
        attachments: bytes = b"",
        actual_cost_minor: Optional[int] = None,
        parameters_bytes: Optional[bytes] = None,
    ) -> ExternalExecutionReceipt:
        payload = canonical_mail_payload(recipient, subject, body, attachments)
        if isinstance(token, ExecutionCapabilityToken) and recipient != token.counterparty:
            raise OffBooksBypassError(
                f"Mail recipient '{recipient}' does not match token counterparty '{token.counterparty}'"
            )
        receipt = self.invoke(
            token, payload, actual_cost_minor=actual_cost_minor, parameters_bytes=parameters_bytes
        )
        with self._lock:
            self.sent_messages.append(
                {
                    "tool_tx_id": receipt.tool_tx_id,
                    "lease_id": receipt.lease_id,
                    "recipient": recipient,
                    "subject": subject,
                    "artifact_hash": receipt.artifact_hash,
                    "executed_at": receipt.executed_at,
                }
            )
        return receipt


# ----------------------------------------------------------- Enforcer Engine


class BookedDelegationEnforcer:
    """
    Atomic Booked Delegation Enforcement Runtime backed by `BookV2` SQLite WAL.

    Holds ZERO private keys in SQLite. Enforces all 12 Checker Rules (§6) inside
    single-TX `BEGIN IMMEDIATE` blocks with monotonic server time and optional
    `ExternalCheckpointVerifier` anti-rollback anchoring.
    """

    def __init__(
        self,
        enforcer_id: str,
        enforcer_public_key_hex: str,
        *,
        db_path: Union[str, Path] = ":memory:",
        tenant_id: str = "booked-delegation-v1",
        clock: Optional[Callable[[], datetime]] = None,
        checkpoint_verifier: Optional[ExternalCheckpointVerifier] = None,
        default_lease_ttl_seconds: int = 30,
        cap_lease_ttl_to_window: bool = True,
        max_submandates_per_parent: int = 128,
        policy_gate: Optional[Any] = None,
        require_bound_tools: bool = True,
        revocation_clock_skew_grace_seconds: float = 2.0,
    ) -> None:
        self.enforcer_id = _require_non_empty_str(enforcer_id, "enforcer_id")
        self.enforcer_public_key_hex = _require_non_empty_str(enforcer_public_key_hex, "enforcer_public_key_hex").lower()
        self.enforcer_pubkey_sha256 = hashlib.sha256(bytes.fromhex(self.enforcer_public_key_hex)).hexdigest()
        self.tenant_id = _require_non_empty_str(tenant_id, "tenant_id")
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.checkpoint_verifier = checkpoint_verifier
        if checkpoint_verifier is not None and hasattr(checkpoint_verifier, "bind_tenant"):
            checkpoint_verifier.bind_tenant(self.tenant_id)
        self.default_lease_ttl_seconds = _require_pos_int(default_lease_ttl_seconds, "default_lease_ttl_seconds")
        self.cap_lease_ttl_to_window = bool(cap_lease_ttl_to_window)
        self.max_submandates_per_parent = _require_pos_int(max_submandates_per_parent, "max_submandates_per_parent")
        self.policy_gate = policy_gate
        self.require_bound_tools = bool(require_bound_tools)
        self.revocation_clock_skew_grace_seconds = max(0.0, float(revocation_clock_skew_grace_seconds))
        self._defer_checkpoint = False
        self.book = BookV2(db_path=db_path, tenant_id=self.tenant_id)
        self.acct_authority = "acct.bd.authority"
        self.acct_escrow = "acct.bd.escrow"
        self.acct_incident = "acct.bd.incident"
        self._init_delegation_schema()
        self.register_party(self.enforcer_id, self.enforcer_public_key_hex, "enforcer")
        for acct in (self.acct_authority, self.acct_escrow, self.acct_incident):
            self.book.register_account(acct, self.enforcer_id)
        self.book.register_definition("bd-v1", DEFAULT_DELEGATION_TERMS)

    def close(self) -> None:
        self.book.close()

    def is_mandate_revoked(self, mandate_id: str) -> bool:
        """Fail-closed revocation/suspension status check across entire mandate ancestry."""
        with self.book._lock:
            cur = self.book._conn.cursor()
            chain = self._get_chain_mandates_in_tx(cur, mandate_id)
            now_utc = _coerce_utc_datetime(self._clock())
            return bool(self._active_chain_revocations_in_tx(cur, chain, now_utc))

    def _init_delegation_schema(self) -> None:
        with self.book._lock:
            cur = self.book._conn.cursor()
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS bd_meta (
                    tenant_id TEXT NOT NULL,
                    meta_key TEXT NOT NULL,
                    meta_val TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, meta_key)
                );

                CREATE TABLE IF NOT EXISTS bd_parties (
                    tenant_id TEXT NOT NULL,
                    party_id TEXT NOT NULL,
                    party_kind TEXT NOT NULL,
                    public_key_hex TEXT NOT NULL,
                    registered_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, party_id)
                );

                CREATE TABLE IF NOT EXISTS bd_proposed_mandates (
                    tenant_id TEXT NOT NULL,
                    mandate_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    digest_sha256 TEXT NOT NULL,
                    proposed_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, mandate_id)
                );

                CREATE TABLE IF NOT EXISTS bd_mandates (
                    tenant_id TEXT NOT NULL,
                    mandate_id TEXT NOT NULL,
                    parent_mandate_id TEXT,
                    depth INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    signatures_json TEXT NOT NULL,
                    digest_sha256 TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    book_entry_id TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, mandate_id)
                );

                CREATE TABLE IF NOT EXISTS bd_activations (
                    tenant_id TEXT NOT NULL,
                    mandate_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    signature_hex TEXT NOT NULL,
                    activated_at TEXT NOT NULL,
                    book_entry_id TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, mandate_id)
                );

                CREATE TABLE IF NOT EXISTS bd_revocations (
                    tenant_id TEXT NOT NULL,
                    revocation_id TEXT NOT NULL,
                    mandate_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    signature_hex TEXT NOT NULL,
                    effective_at TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    book_entry_id TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, revocation_id)
                );

                CREATE TABLE IF NOT EXISTS bd_actions (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    mandate_id TEXT NOT NULL,
                    semantic_fingerprint TEXT NOT NULL,
                    idempotency_key TEXT,
                    lease_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    proposed_action TEXT NOT NULL,
                    counterparty TEXT NOT NULL,
                    parameters_hash TEXT NOT NULL,
                    artifact_hash TEXT NOT NULL,
                    estimated_cost_minor INTEGER NOT NULL,
                    actual_cost_minor INTEGER,
                    unit TEXT NOT NULL,
                    leased_at TEXT NOT NULL,
                    lease_expires_at TEXT NOT NULL,
                    owed_entry_id TEXT NOT NULL,
                    owed_amount_minor INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    token_json TEXT NOT NULL,
                    approval_json TEXT,
                    PRIMARY KEY (tenant_id, action_id),
                    UNIQUE (tenant_id, semantic_fingerprint),
                    UNIQUE (tenant_id, mandate_id, idempotency_key),
                    UNIQUE (tenant_id, lease_id)
                );

                CREATE TABLE IF NOT EXISTS bd_gate_decisions (
                    tenant_id TEXT NOT NULL,
                    decision_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    mandate_id TEXT NOT NULL,
                    reviewer_id TEXT NOT NULL,
                    gate_decision TEXT NOT NULL,
                    authority_check_result TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    signature_hex TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    book_entry_id TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, decision_id)
                );

                CREATE TABLE IF NOT EXISTS bd_receipts (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    lease_id TEXT NOT NULL,
                    mandate_id TEXT NOT NULL,
                    tool_tx_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    signature_hex TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    book_entry_id TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, action_id),
                    UNIQUE (tenant_id, lease_id)
                );

                CREATE TABLE IF NOT EXISTS bd_reviews (
                    tenant_id TEXT NOT NULL,
                    review_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    mandate_id TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    approval_without_inspection INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    signature_hex TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    book_entry_id TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, review_id)
                );

                CREATE TABLE IF NOT EXISTS bd_discharges (
                    tenant_id TEXT NOT NULL,
                    discharge_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    mandate_id TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    breach_preserved INTEGER NOT NULL,
                    retroactive_authority_granted INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    signature_hex TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    book_entry_id TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, discharge_id),
                    UNIQUE (tenant_id, action_id)
                );

                CREATE TABLE IF NOT EXISTS bd_incidents (
                    tenant_id TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    mandate_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    owed_entry_id TEXT NOT NULL,
                    owed_amount_minor INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, incident_id)
                );

                CREATE TABLE IF NOT EXISTS bd_tool_bindings (
                    tenant_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    tool_party_id TEXT NOT NULL,
                    bound_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, tool_name)
                );

                CREATE TRIGGER IF NOT EXISTS bd_parties_no_update BEFORE UPDATE ON bd_parties
                BEGIN SELECT RAISE(ABORT, 'append-only bd_parties: UPDATE forbidden'); END;
                CREATE TRIGGER IF NOT EXISTS bd_parties_no_delete BEFORE DELETE ON bd_parties
                BEGIN SELECT RAISE(ABORT, 'append-only bd_parties: DELETE forbidden'); END;

                CREATE TRIGGER IF NOT EXISTS bd_tool_bindings_no_update BEFORE UPDATE ON bd_tool_bindings
                BEGIN SELECT RAISE(ABORT, 'append-only bd_tool_bindings: UPDATE forbidden'); END;
                CREATE TRIGGER IF NOT EXISTS bd_tool_bindings_no_delete BEFORE DELETE ON bd_tool_bindings
                BEGIN SELECT RAISE(ABORT, 'append-only bd_tool_bindings: DELETE forbidden'); END;

                CREATE TRIGGER IF NOT EXISTS bd_proposed_mandates_no_update BEFORE UPDATE ON bd_proposed_mandates
                BEGIN SELECT RAISE(ABORT, 'append-only bd_proposed_mandates: UPDATE forbidden'); END;
                CREATE TRIGGER IF NOT EXISTS bd_proposed_mandates_no_delete BEFORE DELETE ON bd_proposed_mandates
                BEGIN SELECT RAISE(ABORT, 'append-only bd_proposed_mandates: DELETE forbidden'); END;

                CREATE TRIGGER IF NOT EXISTS bd_meta_guard_update BEFORE UPDATE ON bd_meta
                WHEN OLD.meta_key = 'last_server_ts' AND (
                    LENGTH(NEW.meta_val) != 27
                    OR NEW.meta_val NOT GLOB '????-??-??T??:??:??.??????Z'
                    OR NEW.meta_val < OLD.meta_val
                )
                BEGIN SELECT RAISE(ABORT, 'monotonic bd_meta last_server_ts rollback forbidden'); END;
                CREATE TRIGGER IF NOT EXISTS bd_meta_no_delete BEFORE DELETE ON bd_meta
                BEGIN SELECT RAISE(ABORT, 'append-only bd_meta: DELETE forbidden'); END;

                CREATE TRIGGER IF NOT EXISTS bd_actions_guard_update BEFORE UPDATE ON bd_actions
                WHEN OLD.status IN ('DISCHARGED', 'DISCHARGED_BREACH')
                    OR NEW.status NOT IN ('LEASED', 'EXECUTED', 'HALTED', 'REVIEWED_ACCEPTED', 'REVIEWED_FLAGGED', 'DISCHARGED', 'DISCHARGED_BREACH')
                    OR (OLD.status != 'LEASED' AND NEW.status = 'LEASED')
                    OR (OLD.status IN ('REVIEWED_ACCEPTED', 'REVIEWED_FLAGGED', 'HALTED') AND NEW.status = 'EXECUTED')
                    OR (OLD.status = 'REVIEWED_FLAGGED' AND NEW.status NOT IN ('REVIEWED_FLAGGED', 'DISCHARGED', 'DISCHARGED_BREACH'))
                    OR (OLD.status = 'HALTED' AND NEW.status NOT IN ('HALTED', 'DISCHARGED_BREACH'))
                    OR NEW.mandate_id != OLD.mandate_id
                    OR NEW.semantic_fingerprint != OLD.semantic_fingerprint
                    OR NEW.idempotency_key IS NOT OLD.idempotency_key
                    OR NEW.lease_id != OLD.lease_id
                    OR NEW.tool_name != OLD.tool_name
                    OR NEW.proposed_action != OLD.proposed_action
                    OR NEW.counterparty != OLD.counterparty
                    OR NEW.parameters_hash != OLD.parameters_hash
                    OR NEW.artifact_hash != OLD.artifact_hash
                    OR NEW.estimated_cost_minor != OLD.estimated_cost_minor
                    OR NEW.unit != OLD.unit
                    OR NEW.leased_at != OLD.leased_at
                    OR NEW.lease_expires_at != OLD.lease_expires_at
                    OR NEW.owed_entry_id != OLD.owed_entry_id
                    OR NEW.owed_amount_minor != OLD.owed_amount_minor
                    OR NEW.token_json != OLD.token_json
                    OR (OLD.approval_json IS NOT NULL AND NEW.approval_json IS NOT OLD.approval_json)
                    OR (OLD.actual_cost_minor IS NOT NULL AND NEW.actual_cost_minor IS NOT OLD.actual_cost_minor)
                BEGIN SELECT RAISE(ABORT, 'immutable bd_actions column or invalid status transition UPDATE forbidden'); END;
                CREATE TRIGGER IF NOT EXISTS bd_actions_no_delete BEFORE DELETE ON bd_actions
                BEGIN SELECT RAISE(ABORT, 'append-only bd_actions: DELETE forbidden'); END;

                CREATE TRIGGER IF NOT EXISTS bd_gate_decisions_no_update BEFORE UPDATE ON bd_gate_decisions
                BEGIN SELECT RAISE(ABORT, 'append-only bd_gate_decisions: UPDATE forbidden'); END;
                CREATE TRIGGER IF NOT EXISTS bd_gate_decisions_no_delete BEFORE DELETE ON bd_gate_decisions
                BEGIN SELECT RAISE(ABORT, 'append-only bd_gate_decisions: DELETE forbidden'); END;

                CREATE TRIGGER IF NOT EXISTS bd_mandates_no_update BEFORE UPDATE ON bd_mandates
                BEGIN SELECT RAISE(ABORT, 'append-only bd_mandates: UPDATE forbidden'); END;
                CREATE TRIGGER IF NOT EXISTS bd_mandates_no_delete BEFORE DELETE ON bd_mandates
                BEGIN SELECT RAISE(ABORT, 'append-only bd_mandates: DELETE forbidden'); END;

                CREATE TRIGGER IF NOT EXISTS bd_activations_no_update BEFORE UPDATE ON bd_activations
                BEGIN SELECT RAISE(ABORT, 'append-only bd_activations: UPDATE forbidden'); END;
                CREATE TRIGGER IF NOT EXISTS bd_activations_no_delete BEFORE DELETE ON bd_activations
                BEGIN SELECT RAISE(ABORT, 'append-only bd_activations: DELETE forbidden'); END;

                CREATE TRIGGER IF NOT EXISTS bd_revocations_no_update BEFORE UPDATE ON bd_revocations
                BEGIN SELECT RAISE(ABORT, 'append-only bd_revocations: UPDATE forbidden'); END;
                CREATE TRIGGER IF NOT EXISTS bd_revocations_no_delete BEFORE DELETE ON bd_revocations
                BEGIN SELECT RAISE(ABORT, 'append-only bd_revocations: DELETE forbidden'); END;

                CREATE TRIGGER IF NOT EXISTS bd_receipts_no_update BEFORE UPDATE ON bd_receipts
                BEGIN SELECT RAISE(ABORT, 'append-only bd_receipts: UPDATE forbidden'); END;
                CREATE TRIGGER IF NOT EXISTS bd_receipts_no_delete BEFORE DELETE ON bd_receipts
                BEGIN SELECT RAISE(ABORT, 'append-only bd_receipts: DELETE forbidden'); END;

                CREATE TRIGGER IF NOT EXISTS bd_reviews_no_update BEFORE UPDATE ON bd_reviews
                BEGIN SELECT RAISE(ABORT, 'append-only bd_reviews: UPDATE forbidden'); END;
                CREATE TRIGGER IF NOT EXISTS bd_reviews_no_delete BEFORE DELETE ON bd_reviews
                BEGIN SELECT RAISE(ABORT, 'append-only bd_reviews: DELETE forbidden'); END;

                CREATE TRIGGER IF NOT EXISTS bd_discharges_no_update BEFORE UPDATE ON bd_discharges
                BEGIN SELECT RAISE(ABORT, 'append-only bd_discharges: UPDATE forbidden'); END;
                CREATE TRIGGER IF NOT EXISTS bd_discharges_no_delete BEFORE DELETE ON bd_discharges
                BEGIN SELECT RAISE(ABORT, 'append-only bd_discharges: DELETE forbidden'); END;

                CREATE TRIGGER IF NOT EXISTS bd_incidents_no_update BEFORE UPDATE ON bd_incidents
                BEGIN SELECT RAISE(ABORT, 'append-only bd_incidents: UPDATE forbidden'); END;
                CREATE TRIGGER IF NOT EXISTS bd_incidents_no_delete BEFORE DELETE ON bd_incidents
                BEGIN SELECT RAISE(ABORT, 'append-only bd_incidents: DELETE forbidden'); END;

                CREATE INDEX IF NOT EXISTS idx_bd_mandates_parent ON bd_mandates(tenant_id, parent_mandate_id);
                CREATE INDEX IF NOT EXISTS idx_bd_actions_mandate_leased ON bd_actions(tenant_id, mandate_id, leased_at);
                """
            )
            self.book._conn.commit()

    # ----------------------------------------------------------- registries

    def register_party(self, party_id: str, public_key_hex: str, party_kind: str) -> Dict[str, Any]:
        pid = _require_non_empty_str(party_id, "party_id")
        if party_kind not in VALID_PARTY_KINDS:
            raise AuthorityViolationError(f"Invalid party_kind: {party_kind!r}")
        jwk = self.book.register_party(pid, public_key_hex)
        pub_hex = public_key_hex.strip().lower()
        with self.book._lock:
            self.book._begin_immediate()
            try:
                cur = self.book._conn.cursor()
                row = cur.execute(
                    "SELECT party_kind, public_key_hex FROM bd_parties WHERE tenant_id=? AND party_id=?",
                    (self.tenant_id, pid),
                ).fetchone()
                if row is not None:
                    if row["party_kind"] != party_kind or row["public_key_hex"] != pub_hex:
                        raise AuthorityViolationError(f"Party '{pid}' already registered with incompatible metadata")
                else:
                    cur.execute(
                        "INSERT INTO bd_parties(tenant_id, party_id, party_kind, public_key_hex, registered_at) VALUES (?, ?, ?, ?, ?)",
                        (self.tenant_id, pid, party_kind, pub_hex, _format_utc_iso(self._clock())),
                    )
                self.book._conn.execute("COMMIT;")
                return jwk
            except Exception:
                self.book._rollback_quietly()
                raise

    def register_party_public(
        self, keypair: PartyKeypair, party_kind: str, *, bound_tool_name: Optional[str] = None
    ) -> Dict[str, Any]:
        jwk = self.register_party(keypair.party_id, keypair.public_key_hex, party_kind)
        if bound_tool_name is not None:
            self.bind_tool_party(bound_tool_name, keypair.party_id)
        return jwk

    def bind_tool_party(self, tool_name: str, tool_party_id: str) -> None:
        """Pin a specific tool_name to its registered Ed25519 tool_party_id (prevents cross-tool receipt spoofing)."""
        tname = _require_non_empty_str(tool_name, "tool_name")
        tpid = _require_non_empty_str(tool_party_id, "tool_party_id")
        with self.book._lock:
            self.book._begin_immediate()
            try:
                cur = self.book._conn.cursor()
                p_row = self._get_party_in_tx(cur, tpid)
                if p_row["party_kind"] != "tool":
                    raise AuthorityViolationError(f"Tool binding party '{tpid}' must have party_kind='tool'")
                existing = cur.execute(
                    "SELECT tool_party_id FROM bd_tool_bindings WHERE tenant_id=? AND tool_name=?",
                    (self.tenant_id, tname),
                ).fetchone()
                if existing is not None:
                    if existing["tool_party_id"] != tpid:
                        raise AuthorityViolationError(f"Tool '{tname}' already bound to '{existing['tool_party_id']}'")
                else:
                    cur.execute(
                        "INSERT INTO bd_tool_bindings(tenant_id, tool_name, tool_party_id, bound_at) VALUES (?, ?, ?, ?)",
                        (self.tenant_id, tname, tpid, _format_utc_iso(self._clock())),
                    )
                self.book._conn.execute("COMMIT;")
            except Exception:
                self.book._rollback_quietly()
                raise

    def register_definition(self, version_id: str, terms: Mapping[str, str]) -> str:
        return self.book.register_definition(version_id, terms)

    # ----------------------------------------------------------- internal TX helpers

    def _server_now_in_tx(self, cur: sqlite3.Cursor) -> Tuple[datetime, str]:
        now_iso = _format_utc_iso(self._clock())
        now_utc = _parse_iso_utc(now_iso)
        row = cur.execute(
            "SELECT meta_val FROM bd_meta WHERE tenant_id=? AND meta_key='last_server_ts'",
            (self.tenant_id,),
        ).fetchone()
        if row is not None and now_utc < _parse_iso_utc(row["meta_val"]):
            raise TimingViolationError(
                f"Server clock regression refused ({now_iso} < {row['meta_val']})"
            )
        cur.execute(
            "INSERT INTO bd_meta(tenant_id, meta_key, meta_val) VALUES (?, 'last_server_ts', ?) "
            "ON CONFLICT(tenant_id, meta_key) DO UPDATE SET meta_val=excluded.meta_val",
            (self.tenant_id, now_iso),
        )
        return now_utc, now_iso

    def _get_party_in_tx(self, cur: sqlite3.Cursor, party_id: str) -> sqlite3.Row:
        row = cur.execute(
            "SELECT party_id, party_kind, public_key_hex FROM bd_parties WHERE tenant_id=? AND party_id=?",
            (self.tenant_id, party_id),
        ).fetchone()
        if row is None:
            raise AuthorityViolationError(f"Unregistered party '{party_id}'")
        return row

    def _load_mandate_in_tx(self, cur: sqlite3.Cursor, mandate_id: str) -> Tuple[BookedMandate, sqlite3.Row]:
        row = cur.execute(
            "SELECT * FROM bd_mandates WHERE tenant_id=? AND mandate_id=?",
            (self.tenant_id, mandate_id),
        ).fetchone()
        if row is None:
            raise AuthorityViolationError(f"Rule 1: Mandate '{mandate_id}' is not issued")
        d = json.loads(row["payload_json"])
        sigs = tuple(sorted(json.loads(row["signatures_json"]).items()))
        mandate = BookedMandate(
            mandate_id=d["mandate_id"],
            parent_mandate_id=d["parent_mandate_id"],
            principal_id=d["principal_id"],
            delegator_id=d["delegator_id"],
            delegate_id=d["delegate_id"],
            delegate_type=d["delegate_type"],
            model_id=d["model_id"],
            model_version=d["model_version"],
            configuration_hash=d["configuration_hash"],
            custodian_id=d["custodian_id"],
            accountable_party_id=d["accountable_party_id"],
            reviewer_id=d["reviewer_id"],
            objective=d["objective"],
            instructions_hash=d["instructions_hash"],
            instructions_location=d["instructions_location"],
            instructions_disclosure_rule=d["instructions_disclosure_rule"],
            allowed_actions=tuple(d["allowed_actions"]),
            forbidden_actions=tuple(d["forbidden_actions"]),
            allowed_tools=tuple(d["allowed_tools"]),
            allowed_data_classes=tuple(d["allowed_data_classes"]),
            allowed_counterparties=tuple(d["allowed_counterparties"]),
            jurisdiction=d["jurisdiction"],
            budget_cap_minor=int(d["budget_cap_minor"]),
            unit=d["unit"],
            limits=RateCountLimits(**d["limits"]),
            valid_from=d["valid_from"],
            valid_until=d["valid_until"],
            review_gates=tuple(d["review_gates"]),
            require_inspection_evidence=bool(d["require_inspection_evidence"]),
            require_external_receipt=bool(d["require_external_receipt"]),
            allow_subdelegation=bool(d["allow_subdelegation"]),
            max_subdelegation_depth=int(d["max_subdelegation_depth"]),
            in_flight_policy=d["in_flight_policy"],
            revocation_conditions=d["revocation_conditions"],
            escalation_contact=d["escalation_contact"],
            required_evidence=tuple(d["required_evidence"]),
            definition_version=d["definition_version"],
            signatures=sigs,
            instructions_version=str(d.get("instructions_version", "1.0")),
            instructions_custodian=d.get("instructions_custodian"),
        )
        return mandate, row

    def _get_chain_mandates_in_tx(self, cur: sqlite3.Cursor, mandate_id: str) -> List[BookedMandate]:
        chain: List[BookedMandate] = []
        seen: Set[str] = set()
        curr: Optional[str] = mandate_id
        while curr is not None:
            if curr in seen:
                raise AuthorityViolationError(f"Cyclic mandate chain detected at '{curr}'")
            seen.add(curr)
            m, _ = self._load_mandate_in_tx(cur, curr)
            chain.append(m)
            curr = m.parent_mandate_id
        return chain

    def _descendant_mandate_ids_in_tx(self, cur: sqlite3.Cursor, root_id: str) -> Set[str]:
        rows = cur.execute(
            "SELECT mandate_id, parent_mandate_id FROM bd_mandates WHERE tenant_id=?",
            (self.tenant_id,),
        ).fetchall()
        children: Dict[str, List[str]] = {}
        for r in rows:
            pid = r["parent_mandate_id"]
            if pid is not None:
                children.setdefault(pid, []).append(r["mandate_id"])
        result: Set[str] = {root_id}
        stack = [root_id]
        while stack:
            nid = stack.pop()
            for ch in children.get(nid, ()):
                if ch not in result:
                    result.add(ch)
                    stack.append(ch)
        return result

    def _append_book_entry_in_tx(
        self,
        cur: sqlite3.Cursor,
        *,
        entry_id: str,
        debit_account: str,
        credit_account: str,
        amount_minor: int,
        unit: str,
        posted_at: str,
        provenance: str,
        reason_obj: Dict[str, Any],
        definition_version: str,
        forgiveness: str,
        ledger_signer: PartyKeypair,
        extra_signers: Sequence[PartyKeypair] = (),
        discharges: Optional[str] = None,
    ) -> Tuple[int, str, str]:
        if ledger_signer.party_id != self.enforcer_id:
            raise AuthorityViolationError(f"Ledger signer must be enforcer '{self.enforcer_id}'")
        consent_ids = sorted({self.enforcer_id} | {kp.party_id for kp in extra_signers})
        entry = EntryV2(
            entry_id=entry_id,
            debit_account=debit_account,
            credit_account=credit_account,
            amount_minor=max(1, int(amount_minor)),
            unit=unit,
            posted_at=posted_at,
            provenance=provenance,
            author=self.enforcer_id,
            reason=_canonical_json_dumps(reason_obj),
            consent=tuple(consent_ids),
            definition_version=definition_version,
            momentum_minor=None,
            forgiveness=forgiveness,
            discharges=discharges,
        ).with_signature(ledger_signer)
        for kp in extra_signers:
            if kp.party_id != ledger_signer.party_id:
                entry = entry.with_signature(kp)

        ob_update = self.book._validate_in_tx(cur, entry)
        tail = cur.execute(
            "SELECT seq_no, chain_hash FROM entries WHERE tenant_id=? ORDER BY seq_no DESC LIMIT 1",
            (self.tenant_id,),
        ).fetchone()
        seq_no = 1 if tail is None else int(tail["seq_no"]) + 1
        prev_chain = GENESIS_CHAIN_HASH if tail is None else tail["chain_hash"]
        can_json = entry.canonical_json()
        receipt_hex = entry.receipt()
        sigs_json = _canonical_json_dumps(entry.signatures_dict())
        chain_hash = BookV2._compute_chain_hash(prev_chain, seq_no, receipt_hex, sigs_json)

        cur.execute(
            """
            INSERT INTO entries(
                tenant_id, seq_no, entry_id, canonical_json,
                receipt_sha256, signatures_json, prev_chain_hash,
                chain_hash, posted_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (self.tenant_id, seq_no, entry.entry_id, can_json, receipt_hex, sigs_json, prev_chain, chain_hash, posted_at),
        )
        if ob_update is not None:
            if ob_update["mode"] == "INSERT":
                cur.execute(
                    """
                    INSERT INTO obligations(
                        tenant_id, obligation_entry_id, creditor_account,
                        debtor_account, unit, principal_minor,
                        discharged_minor, status, discharge_history_json
                    ) VALUES (?, ?, ?, ?, ?, ?, 0, 'OPEN', '[]')
                    """,
                    (
                        self.tenant_id,
                        ob_update["obligation_entry_id"],
                        ob_update["creditor_account"],
                        ob_update["debtor_account"],
                        ob_update["unit"],
                        ob_update["principal_minor"],
                    ),
                )
            else:
                cur.execute(
                    """
                    UPDATE obligations
                    SET discharged_minor=?, status=?, discharge_history_json=?
                    WHERE tenant_id=? AND obligation_entry_id=?
                    """,
                    (
                        ob_update["discharged_minor"],
                        ob_update["status"],
                        _canonical_json_dumps(ob_update["history"]),
                        self.tenant_id,
                        ob_update["obligation_entry_id"],
                    ),
                )
        return seq_no, receipt_hex, chain_hash

    def _verify_local_tip_against_checkpoint_in_tx(
        self, cur: sqlite3.Cursor, latest: Optional[CheckpointAnchor]
    ) -> None:
        if latest is None:
            return
        max_row = cur.execute(
            "SELECT MAX(seq_no) AS m FROM entries WHERE tenant_id=?",
            (self.tenant_id,),
        ).fetchone()
        local_max = int(max_row["m"]) if (max_row is not None and max_row["m"] is not None) else 0
        if local_max < latest.seq_no:
            raise TimingViolationError(
                f"Ledger rollback detected: local tip seq_no={local_max} precedes anchored checkpoint seq_no={latest.seq_no}"
            )
        anchor_row = cur.execute(
            "SELECT entry_id, receipt_sha256, chain_hash FROM entries WHERE tenant_id=? AND seq_no=?",
            (self.tenant_id, latest.seq_no),
        ).fetchone()
        if (
            anchor_row is None
            or str(anchor_row["chain_hash"]) != latest.tip_chain_hash
            or str(anchor_row["entry_id"]) != latest.tip_entry_id
            or str(anchor_row["receipt_sha256"]) != latest.tip_receipt_sha256
        ):
            raise Rejected(
                f"Checkpoint fork or tamper detected at anchored seq_no={latest.seq_no}"
            )

    def _get_checkpoint_latest(self) -> Optional[CheckpointAnchor]:
        if self.checkpoint_verifier is None:
            return None
        if hasattr(self.checkpoint_verifier, "latest_for_tenant"):
            return self.checkpoint_verifier.latest_for_tenant(self.tenant_id)
        return self.checkpoint_verifier.latest

    def _anchor_checkpoint_from_cur(
        self, cur: sqlite3.Cursor, ledger_signer: PartyKeypair, anchored_at: str
    ) -> Optional[Dict[str, Any]]:
        if self.checkpoint_verifier is None:
            return None
        latest = self._get_checkpoint_latest()
        self._verify_local_tip_against_checkpoint_in_tx(cur, latest)
        prev_seq = latest.seq_no if latest is not None else 0
        rows = cur.execute(
            """
            SELECT seq_no, entry_id, receipt_sha256, signatures_json, prev_chain_hash, chain_hash
            FROM entries WHERE tenant_id=? AND seq_no > ? ORDER BY seq_no ASC
            """,
            (self.tenant_id, prev_seq),
        ).fetchall()
        if not rows:
            return None
        tip = rows[-1]
        obs = cur.execute(
            "SELECT principal_minor, discharged_minor FROM obligations WHERE tenant_id=? AND status IN ('OPEN', 'PARTIAL')",
            (self.tenant_id,),
        ).fetchall()
        open_cnt = len(obs)
        open_minor = sum(int(r["principal_minor"]) - int(r["discharged_minor"]) for r in obs)
        anchor = CheckpointAnchor(
            tenant_id=self.tenant_id,
            seq_no=int(tip["seq_no"]),
            tip_entry_id=str(tip["entry_id"]),
            tip_receipt_sha256=str(tip["receipt_sha256"]),
            tip_chain_hash=str(tip["chain_hash"]),
            open_obligations_count=open_cnt,
            open_obligations_minor=open_minor,
            gate_pubkey_sha256=self.enforcer_pubkey_sha256,
            anchored_at_utc=anchored_at,
        ).with_gate_signature(ledger_signer)
        proof = [dict(r) for r in rows]
        return self.checkpoint_verifier.submit_checkpoint(anchor, entry_chain_proof=proof)

    def _commit_with_checkpoint_in_tx(
        self, cur: sqlite3.Cursor, ledger_signer: PartyKeypair, anchored_at: str
    ) -> None:
        if self.checkpoint_verifier is not None and not self._defer_checkpoint:
            self._anchor_checkpoint_from_cur(cur, ledger_signer, anchored_at)
        self.book._conn.execute("COMMIT;")

    def _anchor_checkpoint_after_commit(self, ledger_signer: PartyKeypair, anchored_at: str) -> Optional[Dict[str, Any]]:
        if self.checkpoint_verifier is None:
            return None
        result: Optional[Dict[str, Any]] = None
        with self.book._lock:
            result = self._anchor_checkpoint_from_cur(self.book._conn.cursor(), ledger_signer, anchored_at)
        return result

    def reconcile_checkpoints(self, *, ledger_signer: PartyKeypair) -> Optional[Dict[str, Any]]:
        """Verify ledger & sidecar integrity, detect rollback/tamper, and idempotently push unanchored slice."""
        book_report = self.book.verify_book()
        if not book_report.ok:
            raise Rejected(f"Checkpoint reconciliation refused: BookV2 integrity failure ({book_report.errors[:3]})")
        with self.book._lock:
            cur = self.book._conn.cursor()
            sidecar_errors = self._verify_sidecar_parity_in_tx(cur)
            if sidecar_errors:
                raise Rejected(f"Checkpoint reconciliation refused: sidecar tamper detected ({sidecar_errors[:3]})")
            now_iso = _format_utc_iso(_coerce_utc_datetime(self._clock()))
            return self._anchor_checkpoint_from_cur(cur, ledger_signer, now_iso)

    # ----------------------------------------------------------- Stage 4.1 & 4.2

    def propose_mandate(self, mandate: BookedMandate) -> Dict[str, Any]:
        """Stage 4.1 Proposed: drafts a mandate conferring ZERO execution authority."""
        with self.book._lock:
            self.book._begin_immediate()
            try:
                cur = self.book._conn.cursor()
                _, now_iso = self._server_now_in_tx(cur)
                cur.execute(
                    "INSERT INTO bd_proposed_mandates(tenant_id, mandate_id, payload_json, digest_sha256, proposed_at) VALUES (?, ?, ?, ?, ?)",
                    (self.tenant_id, mandate.mandate_id, _canonical_json_dumps(mandate.payload_dict()), mandate.digest_sha256(), now_iso),
                )
                self.book._conn.execute("COMMIT;")
                return {"mandate_id": mandate.mandate_id, "stage": "PROPOSED", "authority_conferred": False}
            except Exception:
                self.book._rollback_quietly()
                raise

    def _validate_accountability_rule12(self, cur: sqlite3.Cursor, mandate: BookedMandate) -> None:
        acc_low = _normalize_accountable_label(mandate.accountable_party_id)
        if acc_low in BANNED_ACCOUNTABLE_LABELS or acc_low.startswith("unnamed"):
            raise AuthorityViolationError(f"Rule 12: Accountable seat cannot be unnamed/generic placeholder '{mandate.accountable_party_id}'")
        if mandate.accountable_party_id == mandate.custodian_id:
            raise AuthorityViolationError("Rule 12: Record custodian cannot be assigned the accountable seat")
        if mandate.delegate_id == mandate.delegator_id:
            raise AuthorityViolationError("Rule 1/12: Delegator cannot self-delegate authority to themselves")
        acc_row = self._get_party_in_tx(cur, mandate.accountable_party_id)
        if acc_row["party_kind"] not in ACCOUNTABLE_PARTY_KINDS:
            raise AuthorityViolationError(
                f"Rule 12: Accountable party '{mandate.accountable_party_id}' has kind '{acc_row['party_kind']}'; must be human or office"
            )
        if mandate.delegate_id == mandate.principal_id:
            raise AuthorityViolationError("Rule 1/4/12: Principal cannot be assigned as delegate (circular self-review/discharge forbidden)")
        if mandate.delegate_id == mandate.accountable_party_id:
            raise AuthorityViolationError("Rule 1/12: Accountable party cannot be assigned as delegate (self-discharge forbidden)")
        prin_row = self._get_party_in_tx(cur, mandate.principal_id)
        if prin_row["party_kind"] not in ACCOUNTABLE_PARTY_KINDS:
            raise AuthorityViolationError(
                f"Rule 12: Principal '{mandate.principal_id}' has kind '{prin_row['party_kind']}'; must be human or office"
            )
        rev_row = self._get_party_in_tx(cur, mandate.reviewer_id)
        if rev_row["party_kind"] not in ACCOUNTABLE_PARTY_KINDS:
            raise AuthorityViolationError(
                f"Rule 4/12: Release authority reviewer '{mandate.reviewer_id}' has kind '{rev_row['party_kind']}'; must be human or office"
            )
        if mandate.delegate_id == mandate.reviewer_id:
            raise AuthorityViolationError("Rule 4/12: Delegate cannot be assigned as its own release/review authority (self-review forbidden)")
        del_row = self._get_party_in_tx(cur, mandate.delegate_id)
        if del_row["party_kind"] != mandate.delegate_type:
            raise AuthorityViolationError(
                f"Rule 3: Mandate delegate_type '{mandate.delegate_type}' disagrees with registered party_kind '{del_row['party_kind']}' for '{mandate.delegate_id}'"
            )
        cust_row = self._get_party_in_tx(cur, mandate.custodian_id)
        if cust_row["party_kind"] not in ("custodian", "office", "human", "enforcer"):
            raise AuthorityViolationError(f"Invalid custodian kind '{cust_row['party_kind']}'")

    def _validate_subdelegation_rule5(
        self, cur: sqlite3.Cursor, mandate: BookedMandate, now_utc: datetime
    ) -> Tuple[int, str]:
        if mandate.parent_mandate_id is None:
            if mandate.delegator_id != mandate.principal_id:
                raise AuthorityViolationError("Root mandate delegator_id must equal principal_id")
            return 0, "GENESIS"
        parent, parent_row = self._load_mandate_in_tx(cur, mandate.parent_mandate_id)
        if not parent.allow_subdelegation:
            raise AuthorityViolationError(f"Rule 5: Parent mandate '{parent.mandate_id}' forbids subdelegation")
        if mandate.delegator_id != parent.delegate_id:
            raise AuthorityViolationError("Rule 5: Submandate delegator must be parent mandate's delegate")
        if mandate.principal_id != parent.principal_id or mandate.accountable_party_id != parent.accountable_party_id:
            raise AuthorityViolationError("Rule 5: Submandate cannot alter principal or transfer accountability")
        if mandate.custodian_id != parent.custodian_id:
            raise AuthorityViolationError("Rule 5: Submandate must preserve parent custodian_id")
        if mandate.unit != parent.unit or mandate.jurisdiction != parent.jurisdiction or mandate.definition_version != parent.definition_version:
            raise AuthorityViolationError("Rule 5: Submandate must preserve parent unit, jurisdiction, and definition_version")
        self._assert_submandate_narrowing(mandate, parent)
        parent_act_row = cur.execute(
            "SELECT payload_json FROM bd_activations WHERE tenant_id=? AND mandate_id=?",
            (self.tenant_id, parent.mandate_id),
        ).fetchone()
        if parent_act_row is None:
            raise AuthorityViolationError(
                f"Rule 1/5: Parent mandate '{parent.mandate_id}' has not been bound and activated prior to subdelegation"
            )
        parent_act = json.loads(parent_act_row["payload_json"])
        if not set(mandate.allowed_tools).issubset(set(parent_act["bound_tools"])):
            raise AuthorityViolationError("Rule 5: Submandate allowed_tools exceed parent ActivationReceipt.bound_tools")
        parent_chain = self._get_chain_mandates_in_tx(cur, parent.mandate_id)
        self._assert_no_circular_delegation(mandate, parent_chain)
        if self._active_chain_revocations_in_tx(cur, parent_chain, now_utc):
            raise AuthorityViolationError(f"Rule 5/6: Cannot subdelegate under revoked or suspended parent chain '{parent.mandate_id}'")
        if any(now_utc >= _parse_iso_utc(m.valid_until) for m in parent_chain):
            raise TimingViolationError(f"Rule 5: Cannot subdelegate under expired parent mandate chain '{parent.mandate_id}'")
        sib_cnt = int(
            cur.execute(
                "SELECT COUNT(*) AS c FROM bd_mandates WHERE tenant_id=? AND parent_mandate_id=?",
                (self.tenant_id, parent.mandate_id),
            ).fetchone()["c"]
        )
        if sib_cnt >= self.max_submandates_per_parent:
            raise LimitExceededError(
                f"Rule 5: Parent '{parent.mandate_id}' sibling submandate fan-out cap ({self.max_submandates_per_parent}) reached"
            )
        depth = int(parent_row["depth"]) + 1
        root_mandate = parent_chain[-1]
        if parent.max_subdelegation_depth < 1 or depth > root_mandate.max_subdelegation_depth:
            raise AuthorityViolationError(
                f"Rule 5: Subdelegation depth {depth} exceeds parent remaining cap {parent.max_subdelegation_depth}"
            )
        return depth, str(parent_row["book_entry_id"])

    @staticmethod
    def _assert_no_circular_delegation(mandate: BookedMandate, parent_chain: Sequence[BookedMandate]) -> None:
        ancestor_seats: Set[str] = set()
        for anc in parent_chain:
            ancestor_seats.update(
                (anc.principal_id, anc.delegator_id, anc.delegate_id, anc.reviewer_id, anc.accountable_party_id)
            )
        if mandate.delegate_id in ancestor_seats:
            raise AuthorityViolationError(
                f"Rule 4/5/12: Circular delegation forbidden; delegate '{mandate.delegate_id}' already holds a seat in ancestor chain"
            )

    def _assert_submandate_narrowing(self, child: BookedMandate, parent: BookedMandate) -> None:
        parent_eff_actions = set(parent.allowed_actions) - set(parent.forbidden_actions)
        child_eff_actions = set(child.allowed_actions) - set(child.forbidden_actions)
        if not child_eff_actions.issubset(parent_eff_actions):
            raise AuthorityViolationError("Rule 5: Submandate actions exceed parent allowed actions")
        if not set(parent.forbidden_actions).issubset(set(child.forbidden_actions)):
            raise AuthorityViolationError("Rule 5: Submandate cannot un-forbid parent forbidden_actions")
        if not set(child.allowed_tools).issubset(set(parent.allowed_tools)):
            raise AuthorityViolationError("Rule 5: Submandate tools exceed parent allowed_tools")
        if not set(child.allowed_data_classes).issubset(set(parent.allowed_data_classes)):
            raise AuthorityViolationError("Rule 5: Submandate data classes exceed parent scope")
        if not set(child.allowed_counterparties).issubset(set(parent.allowed_counterparties)):
            raise AuthorityViolationError("Rule 5: Submandate counterparties exceed parent scope")
        if child.budget_cap_minor > parent.budget_cap_minor:
            raise LimitExceededError("Rule 5: Submandate budget_cap_minor exceeds parent cap")
        if (
            child.limits.max_total_actions > parent.limits.max_total_actions
            or child.limits.max_actions_per_window > parent.limits.max_actions_per_window
            or child.limits.window_seconds < parent.limits.window_seconds
        ):
            raise LimitExceededError("Rule 5: Submandate rate/count limits exceed parent bounds")
        if _parse_iso_utc(child.valid_from) < _parse_iso_utc(parent.valid_from) or _parse_iso_utc(child.valid_until) > _parse_iso_utc(parent.valid_until):
            raise TimingViolationError("Rule 5: Submandate validity window extends beyond parent window")
        if not set(parent.review_gates).issubset(set(child.review_gates)):
            raise AuthorityViolationError("Rule 5: Submandate cannot weaken parent review_gates")
        if parent.require_inspection_evidence and not child.require_inspection_evidence:
            raise AuthorityViolationError("Rule 5: Submandate cannot weaken require_inspection_evidence")
        if parent.require_external_receipt and not child.require_external_receipt:
            raise AuthorityViolationError("Rule 5: Submandate cannot weaken require_external_receipt")
        if IN_FLIGHT_STRICTNESS[child.in_flight_policy] < IN_FLIGHT_STRICTNESS[parent.in_flight_policy]:
            raise AuthorityViolationError("Rule 5: Submandate cannot weaken parent in_flight_policy")
        if child.max_subdelegation_depth > max(0, parent.max_subdelegation_depth - 1):
            raise AuthorityViolationError("Rule 5: Submandate max_subdelegation_depth cannot exceed parent remaining depth")
        if child.allow_subdelegation and parent.max_subdelegation_depth <= 1:
            raise AuthorityViolationError("Rule 5: Submandate at max parent depth cannot enable further subdelegation")
        if child.reviewer_id not in (parent.reviewer_id, parent.principal_id):
            raise AuthorityViolationError("Rule 5: Submandate cannot reassign release authority outside parent reviewer/principal")
        if not set(parent.required_evidence).issubset(set(child.required_evidence)):
            raise AuthorityViolationError("Rule 5: Submandate cannot strip parent required_evidence")

    def issue_mandate(self, mandate: BookedMandate, *, ledger_signer: PartyKeypair) -> Dict[str, Any]:
        """Stage 4.2 Issued: verifies Rules 5 & 12, signatures, and posts immutable mandate to BookV2."""
        with self.book._lock:
            self.book._begin_immediate()
            try:
                cur = self.book._conn.cursor()
                now_utc, now_iso = self._server_now_in_tx(cur)
                if cur.execute(
                    "SELECT 1 FROM bd_mandates WHERE tenant_id=? AND mandate_id=?",
                    (self.tenant_id, mandate.mandate_id),
                ).fetchone():
                    raise AuthorityViolationError(f"Mandate '{mandate.mandate_id}' already issued")
                self._validate_accountability_rule12(cur, mandate)
                for pid in (mandate.principal_id, mandate.delegator_id, mandate.delegate_id, mandate.reviewer_id):
                    self._get_party_in_tx(cur, pid)
                depth, parent_book_entry = self._validate_subdelegation_rule5(cur, mandate, now_utc)

                digest = mandate.digest_sha256()
                sigs = mandate.signatures_dict()
                required = {mandate.delegator_id, mandate.accountable_party_id}
                if mandate.parent_mandate_id is None:
                    required.add(mandate.principal_id)
                for req_pid in sorted(required):
                    p_row = self._get_party_in_tx(cur, req_pid)
                    sig_hex = sigs.get(req_pid, "")
                    if not verify_domain_digest(p_row["public_key_hex"], DELEGATION_MANDATE_DOMAIN, digest, sig_hex):
                        raise AuthorityViolationError(f"Missing or invalid Ed25519 mandate signature from '{req_pid}'")

                entry_id = f"bd-issue-{mandate.mandate_id}"
                seq_no, receipt_hex, chain_hash = self._append_book_entry_in_tx(
                    cur,
                    entry_id=entry_id,
                    debit_account=self.acct_authority,
                    credit_account=self.acct_escrow,
                    amount_minor=max(1, mandate.budget_cap_minor),
                    unit=mandate.unit,
                    posted_at=now_iso,
                    provenance=parent_book_entry,
                    reason_obj={
                        "stage": "ISSUED",
                        "mandate_id": mandate.mandate_id,
                        "digest_sha256": digest,
                        "principal_id": mandate.principal_id,
                        "delegate_id": mandate.delegate_id,
                        "accountable_party_id": mandate.accountable_party_id,
                        "reviewer_id": mandate.reviewer_id,
                        "custodian_id": mandate.custodian_id,
                    },
                    definition_version=mandate.definition_version,
                    forgiveness="settled",
                    ledger_signer=ledger_signer,
                )
                cur.execute(
                    """
                    INSERT INTO bd_mandates(
                        tenant_id, mandate_id, parent_mandate_id, depth,
                        payload_json, signatures_json, digest_sha256, issued_at, book_entry_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        self.tenant_id,
                        mandate.mandate_id,
                        mandate.parent_mandate_id,
                        depth,
                        _canonical_json_dumps(mandate.payload_dict()),
                        _canonical_json_dumps(sigs),
                        digest,
                        now_iso,
                        entry_id,
                    ),
                )
                self._commit_with_checkpoint_in_tx(cur, ledger_signer, now_iso)
            except Exception:
                self.book._rollback_quietly()
                raise
        return {"mandate_id": mandate.mandate_id, "stage": "ISSUED", "seq_no": seq_no, "receipt_sha256": receipt_hex, "chain_hash": chain_hash}

    # ----------------------------------------------------------- Stage 4.3 Activation

    def activate_mandate(self, receipt: ActivationReceipt, *, ledger_signer: PartyKeypair) -> Dict[str, Any]:
        """Stage 4.3 Bound & Activated: human signed acceptance vs. LLM runtime non-consent binding."""
        with self.book._lock:
            self.book._begin_immediate()
            try:
                cur = self.book._conn.cursor()
                _, now_iso = self._server_now_in_tx(cur)
                mandate, m_row = self._load_mandate_in_tx(cur, receipt.mandate_id)
                if cur.execute(
                    "SELECT 1 FROM bd_activations WHERE tenant_id=? AND mandate_id=?",
                    (self.tenant_id, mandate.mandate_id),
                ).fetchone():
                    raise AuthorityViolationError(f"Mandate '{mandate.mandate_id}' already activated")
                if receipt.delegate_id != mandate.delegate_id or receipt.delegate_type != mandate.delegate_type:
                    raise AuthorityViolationError("ActivationReceipt delegate mismatch")
                if receipt.enforcer_id != self.enforcer_id:
                    raise AuthorityViolationError("ActivationReceipt enforcer_id mismatch")
                if mandate.delegate_type == "human":
                    if receipt.acceptance_mode != "human_signed_acceptance" or receipt.signer_id != mandate.delegate_id:
                        raise AuthorityViolationError("Human delegate activation requires human_signed_acceptance signed by delegate")
                else:
                    if receipt.acceptance_mode != "runtime_binding_non_consent" or receipt.signer_id != self.enforcer_id:
                        raise AuthorityViolationError(
                            "Rule 3 / §4.3: Non-human delegate activation MUST use runtime_binding_non_consent signed by enforcer (never fake LLM consent)"
                        )
                    if (
                        receipt.model_id != mandate.model_id
                        or receipt.model_version != mandate.model_version
                        or receipt.configuration_hash != mandate.configuration_hash
                    ):
                        raise AuthorityViolationError("Rule 3: Activation model/version/configuration_hash disagrees with mandate")
                if not set(receipt.bound_tools).issubset(set(mandate.allowed_tools)):
                    raise AuthorityViolationError("Rule 3: Activation bound_tools exceed mandate allowed_tools")
                if mandate.parent_mandate_id is not None:
                    for anc in self._get_chain_mandates_in_tx(cur, mandate.parent_mandate_id):
                        anc_row = cur.execute(
                            "SELECT payload_json FROM bd_activations WHERE tenant_id=? AND mandate_id=?",
                            (self.tenant_id, anc.mandate_id),
                        ).fetchone()
                        if anc_row is None:
                            raise AuthorityViolationError(
                                f"Rule 1/5: Ancestor mandate '{anc.mandate_id}' has not been bound and activated"
                            )
                        anc_tools = set(json.loads(anc_row["payload_json"])["bound_tools"])
                        if not set(receipt.bound_tools).issubset(anc_tools):
                            raise AuthorityViolationError(
                                f"Rule 3/5: Activation bound_tools exceed ancestor '{anc.mandate_id}' bound_tools"
                            )
                signer_row = self._get_party_in_tx(cur, receipt.signer_id)
                if not verify_domain_digest(
                    signer_row["public_key_hex"], DELEGATION_ACTIVATION_DOMAIN, receipt.digest_sha256(), receipt.signature_hex
                ):
                    raise AuthorityViolationError("Invalid Ed25519 signature on ActivationReceipt")

                entry_id = f"bd-activate-{mandate.mandate_id}"
                seq_no, receipt_hex, chain_hash = self._append_book_entry_in_tx(
                    cur,
                    entry_id=entry_id,
                    debit_account=self.acct_authority,
                    credit_account=self.acct_escrow,
                    amount_minor=1,
                    unit=mandate.unit,
                    posted_at=now_iso,
                    provenance=str(m_row["book_entry_id"]),
                    reason_obj={"stage": "ACTIVATED", "mandate_id": mandate.mandate_id, "activation_digest": receipt.digest_sha256(), "acceptance_mode": receipt.acceptance_mode},
                    definition_version=mandate.definition_version,
                    forgiveness="settled",
                    ledger_signer=ledger_signer,
                )
                cur.execute(
                    """
                    INSERT INTO bd_activations(
                        tenant_id, mandate_id, payload_json, signature_hex, activated_at, book_entry_id
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (self.tenant_id, mandate.mandate_id, _canonical_json_dumps(receipt.payload_dict()), receipt.signature_hex, now_iso, entry_id),
                )
                self._commit_with_checkpoint_in_tx(cur, ledger_signer, now_iso)
            except Exception:
                self.book._rollback_quietly()
                raise
        return {"mandate_id": mandate.mandate_id, "stage": "ACTIVATED", "seq_no": seq_no, "receipt_sha256": receipt_hex, "chain_hash": chain_hash}

    # ----------------------------------------------------------- Stage 4.4 Proposal & Capability Lease

    def _check_chain_timing_node_in_tx(self, cur: sqlite3.Cursor, m: BookedMandate, now_utc: datetime) -> None:
        active_rev = self._active_chain_revocations_in_tx(cur, [m], now_utc)
        if active_rev:
            rev = active_rev[0][1]
            raise TimingViolationError(f"Rule 6: Mandate '{m.mandate_id}' is {rev['kind']} effective {rev['effective_at']}")
        if now_utc < _parse_iso_utc(m.valid_from):
            raise TimingViolationError(f"Rule 2: Mandate '{m.mandate_id}' not yet valid until {m.valid_from}")
        if now_utc >= _parse_iso_utc(m.valid_until):
            raise TimingViolationError(f"Rule 6: Mandate '{m.mandate_id}' expired at {m.valid_until}")

    def _check_proposal_scope_and_runtime(self, mandate: BookedMandate, activation: Dict[str, Any], proposal: ActionProposal) -> None:
        if proposal.proposed_action in mandate.forbidden_actions or proposal.proposed_action not in mandate.allowed_actions:
            raise AuthorityViolationError(f"Rule 2: Action '{proposal.proposed_action}' outside mandate scope")
        if proposal.tool_name not in mandate.allowed_tools or proposal.tool_name not in activation["bound_tools"]:
            raise AuthorityViolationError(f"Rule 2/3: Tool '{proposal.tool_name}' outside bound mandate tools")
        if proposal.data_class not in mandate.allowed_data_classes:
            raise AuthorityViolationError(f"Rule 2: Data class '{proposal.data_class}' outside mandate scope")
        if proposal.counterparty not in mandate.allowed_counterparties:
            raise AuthorityViolationError(f"Rule 2: Counterparty '{proposal.counterparty}' outside mandate scope")
        if proposal.jurisdiction != mandate.jurisdiction:
            raise AuthorityViolationError(f"Rule 2: Jurisdiction '{proposal.jurisdiction}' outside mandate scope")
        if mandate.delegate_type != "human" and (
            proposal.runtime_model_id != activation["model_id"]
            or proposal.runtime_model_version != activation["model_version"]
            or proposal.runtime_configuration_hash != activation["configuration_hash"]
            or proposal.runtime_credential_set_hash != activation["credential_set_hash"]
        ):
            raise AuthorityViolationError("Rule 3: Runtime model/version/configuration/credential drift detected")

    def _check_chain_node_activation_in_tx(
        self, cur: sqlite3.Cursor, m: BookedMandate, tool_name: str, now_utc: datetime
    ) -> Dict[str, Any]:
        act_row = cur.execute(
            "SELECT payload_json FROM bd_activations WHERE tenant_id=? AND mandate_id=?",
            (self.tenant_id, m.mandate_id),
        ).fetchone()
        if act_row is None:
            raise AuthorityViolationError(f"Rule 1: Mandate '{m.mandate_id}' has not been bound and activated")
        act_doc = json.loads(act_row["payload_json"])
        if tool_name not in act_doc["bound_tools"]:
            raise AuthorityViolationError(
                f"Rule 2/3/5: Tool '{tool_name}' not bound in activation of mandate '{m.mandate_id}'"
            )
        self._check_chain_timing_node_in_tx(cur, m, now_utc)
        return act_doc

    def _require_bound_tool_in_tx(self, cur: sqlite3.Cursor, tool_name: str) -> None:
        if not self.require_bound_tools:
            return
        bound_row = cur.execute(
            "SELECT tool_party_id FROM bd_tool_bindings WHERE tenant_id=? AND tool_name=?",
            (self.tenant_id, tool_name),
        ).fetchone()
        if bound_row is None:
            raise OffBooksBypassError(
                f"Rule 11/§9.1: Tool '{tool_name}' has no bound tool_party_id in bd_tool_bindings; fail-closed"
            )

    def _check_chain_active_and_scope_in_tx(
        self,
        cur: sqlite3.Cursor,
        mandate: BookedMandate,
        chain: List[BookedMandate],
        proposal: ActionProposal,
        now_utc: datetime,
    ) -> Dict[str, Any]:
        leaf_activation: Optional[Dict[str, Any]] = None
        for m in chain:
            act_doc = self._check_chain_node_activation_in_tx(cur, m, proposal.tool_name, now_utc)
            if m.mandate_id == mandate.mandate_id:
                leaf_activation = act_doc
        assert leaf_activation is not None
        self._require_bound_tool_in_tx(cur, proposal.tool_name)
        if proposal.actor_id != mandate.delegate_id:
            raise AuthorityViolationError(f"Rule 1: Actor '{proposal.actor_id}' is not mandate delegate '{mandate.delegate_id}'")
        self._check_proposal_scope_and_runtime(mandate, leaf_activation, proposal)
        return leaf_activation

    def _check_single_mandate_limits_in_tx(
        self, cur: sqlite3.Cursor, m: BookedMandate, proposal: ActionProposal, now_utc: datetime
    ) -> None:
        rows = cur.execute(
            """
            WITH RECURSIVE desc_m(mid) AS (
                SELECT ?
                UNION ALL
                SELECT bm.mandate_id
                FROM bd_mandates bm
                JOIN desc_m d ON bm.parent_mandate_id = d.mid
                WHERE bm.tenant_id = ?
            )
            SELECT a.estimated_cost_minor, a.actual_cost_minor, a.leased_at
            FROM bd_actions a
            JOIN desc_m d ON a.mandate_id = d.mid
            WHERE a.tenant_id = ?
            """,
            (m.mandate_id, self.tenant_id, self.tenant_id),
        ).fetchall()
        spent = sum(
            max(int(r["estimated_cost_minor"]), int(r["actual_cost_minor"] or 0))
            for r in rows
        )
        if spent + proposal.estimated_cost_minor > m.budget_cap_minor:
            raise LimitExceededError(
                f"Rule 2/5: Cumulative budget {spent + proposal.estimated_cost_minor} exceeds cap {m.budget_cap_minor} on '{m.mandate_id}'"
            )
        if len(rows) + 1 > m.limits.max_total_actions:
            raise LimitExceededError(
                f"Rule 2/5: Total action count {len(rows) + 1} exceeds cap {m.limits.max_total_actions} on '{m.mandate_id}'"
            )
        win_start = now_utc - timedelta(seconds=m.limits.window_seconds)
        recent = sum(1 for r in rows if _parse_iso_utc(r["leased_at"]) > win_start)
        if recent + 1 > m.limits.max_actions_per_window:
            raise LimitExceededError(
                f"Rule 2/5: Sliding-window rate {recent + 1}/{m.limits.window_seconds}s exceeds cap {m.limits.max_actions_per_window} on '{m.mandate_id}'"
            )

    def _check_limits_along_chain_in_tx(
        self, cur: sqlite3.Cursor, chain: List[BookedMandate], proposal: ActionProposal, now_utc: datetime
    ) -> None:
        for m in chain:
            self._check_single_mandate_limits_in_tx(cur, m, proposal, now_utc)

    @staticmethod
    def _approval_matches_proposal(approval: ReleaseApproval, proposal: ActionProposal) -> bool:
        base_ok = (
            approval.action_id == proposal.action_id
            and approval.mandate_id == proposal.mandate_id
            and approval.proposed_action == proposal.proposed_action
            and approval.tool_name == proposal.tool_name
            and approval.counterparty == proposal.counterparty
            and approval.parameters_hash == proposal.parameters_hash
            and approval.artifact_hash == proposal.artifact_hash
            and approval.estimated_cost_minor == proposal.estimated_cost_minor
        )
        if not base_ok:
            return False
        if approval.data_class is not None and approval.data_class != proposal.data_class:
            return False
        if approval.expected_external_effect is not None and approval.expected_external_effect != proposal.expected_external_effect:
            return False
        return True

    def _check_release_approval_rule4_in_tx(
        self,
        cur: sqlite3.Cursor,
        mandate: BookedMandate,
        m_issued_at: str,
        proposal: ActionProposal,
        approval: Optional[ReleaseApproval],
        now_utc: datetime,
    ) -> bool:
        needs_gate = proposal.proposed_action in mandate.review_gates
        if not needs_gate and approval is None:
            return False
        if approval is None:
            raise AuthorityViolationError(f"Rule 4: Action '{proposal.proposed_action}' requires signed ReleaseApproval from '{mandate.reviewer_id}'")
        if approval.reviewer_id == mandate.delegate_id:
            raise AuthorityViolationError("Rule 4/12: Delegate cannot sign its own ReleaseApproval")
        if approval.reviewer_id not in (mandate.reviewer_id, mandate.principal_id):
            raise AuthorityViolationError(f"Rule 4: Approver '{approval.reviewer_id}' lacks release authority")
        approved_dt = _parse_iso_utc(approval.approved_at)
        issued_dt = _parse_iso_utc(m_issued_at)
        if approved_dt < issued_dt - timedelta(seconds=60) or approved_dt > now_utc + timedelta(seconds=60):
            raise TimingViolationError(
                f"Rule 4: ReleaseApproval approved_at ({approval.approved_at}) outside valid [mandate_issued, server_now] window"
            )
        if not self._approval_matches_proposal(approval, proposal):
            raise AuthorityViolationError("Rule 4: ReleaseApproval hash/parameter/artifact/counterparty mismatch (tamper detected)")
        if proposal.data_class.lower() != "public" and approval.data_class != proposal.data_class:
            raise AuthorityViolationError(
                f"Rule 4: Non-public data_class '{proposal.data_class}' requires explicit data_class binding in ReleaseApproval"
            )
        if approval.expected_external_effect != proposal.expected_external_effect:
            raise AuthorityViolationError(
                "Rule 4: ReleaseApproval must explicitly bind expected_external_effect matching ActionProposal"
            )
        rev_row = self._get_party_in_tx(cur, approval.reviewer_id)
        if not verify_domain_digest(
            rev_row["public_key_hex"], DELEGATION_APPROVAL_DOMAIN, approval.digest_sha256(), approval.signature_hex
        ):
            raise AuthorityViolationError("Rule 4: Invalid Ed25519 signature on ReleaseApproval")
        return approval.gate_decision != "proceed"

    def _record_non_proceed_gate_decision_in_tx(
        self,
        cur: sqlite3.Cursor,
        mandate: BookedMandate,
        proposal: ActionProposal,
        approval: ReleaseApproval,
        act_book_entry_id: str,
        now_iso: str,
        enforcer_signer: PartyKeypair,
    ) -> str:
        decision_id = f"gate-{proposal.action_id}-{uuid.uuid4().hex[:8]}"
        entry_id = f"bd-gate-{decision_id}"
        self._append_book_entry_in_tx(
            cur,
            entry_id=entry_id,
            debit_account=self.acct_authority,
            credit_account=self.acct_escrow,
            amount_minor=1,
            unit=mandate.unit,
            posted_at=now_iso,
            provenance=act_book_entry_id,
            reason_obj={
                "stage": "GATE_DECISION",
                "decision_id": decision_id,
                "action_id": proposal.action_id,
                "mandate_id": mandate.mandate_id,
                "authority_check_result": "BLOCKED_BY_GATE",
                "gate_decision": approval.gate_decision,
                "gate_decider_id": approval.reviewer_id,
                "release_approval_digest": approval.digest_sha256(),
            },
            definition_version=mandate.definition_version,
            forgiveness="settled",
            ledger_signer=enforcer_signer,
        )
        cur.execute(
            """
            INSERT INTO bd_gate_decisions(
                tenant_id, decision_id, action_id, mandate_id, reviewer_id, gate_decision,
                authority_check_result, payload_json, signature_hex, recorded_at, book_entry_id
            ) VALUES (?, ?, ?, ?, ?, ?, 'BLOCKED_BY_GATE', ?, ?, ?, ?)
            """,
            (
                self.tenant_id,
                decision_id,
                proposal.action_id,
                mandate.mandate_id,
                approval.reviewer_id,
                approval.gate_decision,
                _canonical_json_dumps(approval.payload_dict()),
                approval.signature_hex,
                now_iso,
                entry_id,
            ),
        )
        return decision_id

    def _check_duplicate_action_rule8_in_tx(
        self, cur: sqlite3.Cursor, proposal: ActionProposal, fp: str
    ) -> None:
        if cur.execute(
            "SELECT action_id FROM bd_actions WHERE tenant_id=? AND (action_id=? OR semantic_fingerprint=?)",
            (self.tenant_id, proposal.action_id, fp),
        ).fetchone():
            raise DuplicateActionError(
                f"Rule 8: Duplicate action refused (action_id={proposal.action_id!r}, fingerprint={fp[:12]})"
            )
        if proposal.idempotency_key is not None and cur.execute(
            "SELECT action_id FROM bd_actions WHERE tenant_id=? AND mandate_id=? AND idempotency_key=?",
            (self.tenant_id, proposal.mandate_id, proposal.idempotency_key),
        ).fetchone():
            raise DuplicateActionError(
                f"Rule 8: Duplicate idempotency_key refused (idempotency_key={proposal.idempotency_key!r})"
            )

    def _enforce_enforcer_policy_gate(
        self,
        proposal: ActionProposal,
        parameters_bytes: Optional[bytes],
    ) -> Optional[Any]:
        if self.policy_gate is None:
            return None
        if parameters_bytes is None:
            raise OffBooksBypassError(
                "Enforcer with compiled policy_gate requires canonical parameters_bytes matching proposal.parameters_hash"
            )
        if hashlib.sha256(parameters_bytes).hexdigest() != proposal.parameters_hash:
            raise OffBooksBypassError(
                "Enforcer parameters_bytes SHA-256 mismatch against proposal.parameters_hash; tampered parameters refused"
            )
        return self.policy_gate.require_admitted(parameters_bytes)

    @staticmethod
    def _attach_policy_decision(reason_obj: Dict[str, Any], policy_decision: Optional[Any]) -> None:
        if policy_decision is not None:
            reason_obj["compiled_policy_gate"] = policy_decision.to_ledger_dict()

    @staticmethod
    def _canonicalize_optional_bytes(
        raw: Optional[bytes], expected_hash: str, label: str
    ) -> Optional[str]:
        if raw is None:
            return None
        if hashlib.sha256(raw).hexdigest() != expected_hash:
            raise OffBooksBypassError(f"{label} SHA-256 mismatch against proposal.{label.replace('_bytes', '_hash')}")
        return canonical_artifact_hash(raw)

    def _canonicalize_proposal_inputs(
        self,
        proposal: ActionProposal,
        artifact_bytes: Optional[bytes],
        parameters_bytes: Optional[bytes],
    ) -> Tuple[Optional[str], Optional[str]]:
        canon_art = self._canonicalize_optional_bytes(artifact_bytes, proposal.artifact_hash, "artifact_bytes")
        canon_params = self._canonicalize_optional_bytes(parameters_bytes, proposal.parameters_hash, "parameters_bytes")
        return canon_art, canon_params

    def propose_and_mint_lease(
        self,
        proposal: ActionProposal,
        *,
        approval: Optional[ReleaseApproval] = None,
        enforcer_signer: PartyKeypair,
        lease_ttl_seconds: Optional[int] = None,
        parameters_bytes: Optional[bytes] = None,
        artifact_bytes: Optional[bytes] = None,
    ) -> ExecutionCapabilityToken:
        """Stage 4.4 atomic gate: enforces Rules 1–6 & 8 (+ optional compiled policy_gate), books 'owed' entry, and mints single-use capability token."""
        ttl = self.default_lease_ttl_seconds if lease_ttl_seconds is None else _require_pos_int(lease_ttl_seconds, "lease_ttl_seconds")
        canon_art, canon_params = self._canonicalize_proposal_inputs(proposal, artifact_bytes, parameters_bytes)
        policy_decision = self._enforce_enforcer_policy_gate(proposal, parameters_bytes)
        gate_blocked_msg: Optional[str] = None
        with self.book._lock:
            self.book._begin_immediate()
            try:
                cur = self.book._conn.cursor()
                now_utc, now_iso = self._server_now_in_tx(cur)
                chain = self._get_chain_mandates_in_tx(cur, proposal.mandate_id)
                mandate = chain[0]
                _, m_row = self._load_mandate_in_tx(cur, mandate.mandate_id)
                self._check_chain_active_and_scope_in_tx(cur, mandate, chain, proposal, now_utc)
                act_book = cur.execute(
                    "SELECT book_entry_id FROM bd_activations WHERE tenant_id=? AND mandate_id=?",
                    (self.tenant_id, mandate.mandate_id),
                ).fetchone()
                gate_blocked = self._check_release_approval_rule4_in_tx(
                    cur, mandate, str(m_row["issued_at"]), proposal, approval, now_utc
                )
                if gate_blocked and approval is not None:
                    self._record_non_proceed_gate_decision_in_tx(
                        cur, mandate, proposal, approval, str(act_book["book_entry_id"]), now_iso, enforcer_signer
                    )
                    self._commit_with_checkpoint_in_tx(cur, enforcer_signer, now_iso)
                    gate_blocked_msg = f"Rule 4: Gate decision is '{approval.gate_decision}', execution blocked (recorded on-book)"
                else:
                    fp = proposal.lineage_fingerprint(
                        chain[-1].mandate_id,
                        canonical_art_hash=canon_art,
                        canonical_params_hash=canon_params,
                    )
                    self._check_duplicate_action_rule8_in_tx(cur, proposal, fp)
                    self._check_limits_along_chain_in_tx(cur, chain, proposal, now_utc)

                    effective_ttl = min(ttl, mandate.limits.window_seconds) if self.cap_lease_ttl_to_window else ttl
                    exp_dt = min(now_utc + timedelta(seconds=effective_ttl), _parse_iso_utc(mandate.valid_until))
                    if exp_dt <= now_utc:
                        raise TimingViolationError(f"Rule 6: Mandate '{mandate.mandate_id}' expired at {mandate.valid_until}")
                    exp_iso = _format_utc_iso(exp_dt)

                    lease_id = f"lease-{uuid.uuid4().hex[:16]}"
                    owed_entry_id = f"bd-owed-{proposal.action_id}"
                    owed_amount = max(1, proposal.estimated_cost_minor)
                    reason_obj: Dict[str, Any] = {
                        "stage": "ACTION_LEASED",
                        "action_id": proposal.action_id,
                        "lease_id": lease_id,
                        "mandate_id": proposal.mandate_id,
                        "tool_name": proposal.tool_name,
                        "proposed_action": proposal.proposed_action,
                        "counterparty": proposal.counterparty,
                        "parameters_hash": proposal.parameters_hash,
                        "artifact_hash": proposal.artifact_hash,
                        "semantic_fingerprint": fp,
                        "estimated_cost_minor": proposal.estimated_cost_minor,
                        "owed_amount_minor": owed_amount,
                        "unit": mandate.unit,
                        "leased_at": now_iso,
                        "lease_expires_at": exp_iso,
                        "authority_check_result": "ADMITTED",
                        "gate_decision": approval.gate_decision if approval is not None else "proceed",
                        "gate_decider_id": approval.reviewer_id if approval is not None else self.enforcer_id,
                    }
                    self._attach_policy_decision(reason_obj, policy_decision)
                    approval_envelope: Optional[str] = None
                    if approval is not None:
                        reason_obj["release_approval_digest"] = approval.digest_sha256()
                        reason_obj["release_reviewer_id"] = approval.reviewer_id
                        approval_envelope = _canonical_json_dumps(
                            {
                                "payload": approval.payload_dict(),
                                "digest_sha256": approval.digest_sha256(),
                                "signature_hex": approval.signature_hex,
                            }
                        )
                    seq_no, _, _ = self._append_book_entry_in_tx(
                        cur,
                        entry_id=owed_entry_id,
                        debit_account=self.acct_authority,
                        credit_account=self.acct_escrow,
                        amount_minor=owed_amount,
                        unit=mandate.unit,
                        posted_at=now_iso,
                        provenance=str(act_book["book_entry_id"]),
                        reason_obj=reason_obj,
                        definition_version=mandate.definition_version,
                        forgiveness="owed",
                        ledger_signer=enforcer_signer,
                    )
                    unsigned_tok = ExecutionCapabilityToken(
                        lease_id=lease_id,
                        action_id=proposal.action_id,
                        mandate_id=proposal.mandate_id,
                        actor_id=proposal.actor_id,
                        tool_name=proposal.tool_name,
                        proposed_action=proposal.proposed_action,
                        counterparty=proposal.counterparty,
                        parameters_hash=proposal.parameters_hash,
                        artifact_hash=proposal.artifact_hash,
                        max_cost_minor=proposal.estimated_cost_minor,
                        issued_at=now_iso,
                        expires_at=exp_iso,
                        ledger_seq_no=seq_no,
                        enforcer_id=self.enforcer_id,
                        root_mandate_id=chain[-1].mandate_id,
                    )
                    tok_sig = sign_domain_digest(enforcer_signer, DELEGATION_CAP_TOKEN_DOMAIN, unsigned_tok.digest_sha256())
                    token = replace(unsigned_tok, signature_hex=tok_sig)
                    cur.execute(
                        """
                        INSERT INTO bd_actions(
                            tenant_id, action_id, mandate_id, semantic_fingerprint, idempotency_key, lease_id,
                            tool_name, proposed_action, counterparty, parameters_hash, artifact_hash,
                            estimated_cost_minor, actual_cost_minor, unit, leased_at, lease_expires_at,
                            owed_entry_id, owed_amount_minor, status, token_json, approval_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, 'LEASED', ?, ?)
                        """,
                        (
                            self.tenant_id,
                            proposal.action_id,
                            proposal.mandate_id,
                            fp,
                            proposal.idempotency_key,
                            lease_id,
                            proposal.tool_name,
                            proposal.proposed_action,
                            proposal.counterparty,
                            proposal.parameters_hash,
                            proposal.artifact_hash,
                            proposal.estimated_cost_minor,
                            mandate.unit,
                            now_iso,
                            exp_iso,
                            owed_entry_id,
                            owed_amount,
                            _canonical_json_dumps(token.payload_dict()),
                            approval_envelope,
                        ),
                    )
                    self._commit_with_checkpoint_in_tx(cur, enforcer_signer, now_iso)
            except Exception:
                self.book._rollback_quietly()
                raise
        if gate_blocked_msg is not None:
            raise AuthorityViolationError(gate_blocked_msg)
        return token

    # ----------------------------------------------------------- Stage 4.5 Execution Receipt

    def _quarantine_unleased_breach_in_tx(
        self, cur: sqlite3.Cursor, receipt: ExternalExecutionReceipt, now_iso: str, ledger_signer: PartyKeypair
    ) -> str:
        inc_id = f"inc-{receipt.action_id}-{uuid.uuid4().hex[:8]}"
        mandate, m_row = self._load_mandate_in_tx(cur, receipt.mandate_id)
        owed_id = f"bd-inc-owed-{inc_id}"
        owed_amt = max(1, receipt.actual_cost_minor)
        self._append_book_entry_in_tx(
            cur,
            entry_id=owed_id,
            debit_account=self.acct_authority,
            credit_account=self.acct_incident,
            amount_minor=owed_amt,
            unit=mandate.unit,
            posted_at=now_iso,
            provenance=str(m_row["book_entry_id"]),
            reason_obj={"stage": "BREACH_INCIDENT", "incident_id": inc_id, "action_id": receipt.action_id, "reason": "Rule 9 unleased external execution"},
            definition_version=mandate.definition_version,
            forgiveness="owed",
            ledger_signer=ledger_signer,
        )
        cur.execute(
            """
            INSERT INTO bd_incidents(
                tenant_id, incident_id, action_id, mandate_id, reason, payload_json, recorded_at, owed_entry_id, owed_amount_minor
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (self.tenant_id, inc_id, receipt.action_id, receipt.mandate_id, "Rule 9: unleased external execution", _canonical_json_dumps(receipt.payload_dict()), now_iso, owed_id, owed_amt),
        )
        return inc_id

    def _active_chain_revocations_in_tx(
        self, cur: sqlite3.Cursor, chain: Sequence[BookedMandate], ref_dt: datetime
    ) -> List[Tuple[BookedMandate, sqlite3.Row]]:
        hits: List[Tuple[BookedMandate, sqlite3.Row]] = []
        for m in chain:
            rows = cur.execute(
                "SELECT kind, effective_at, rowid FROM bd_revocations WHERE tenant_id=? AND mandate_id=? ORDER BY effective_at ASC, rowid ASC",
                (self.tenant_id, m.mandate_id),
            ).fetchall()
            eff = [r for r in rows if ref_dt >= _parse_iso_utc(r["effective_at"])]
            if not eff:
                continue
            eff.sort(key=lambda r: (_parse_iso_utc(r["effective_at"]), int(r["rowid"])))
            rev_row = next((r for r in eff if r["kind"] == "revoked"), None)
            if rev_row is not None:
                hits.append((m, rev_row))
            elif eff[-1]["kind"] == "suspended":
                hits.append((m, eff[-1]))
        return hits

    @staticmethod
    def _escalation_fields_match(escalation_approval: ReleaseApproval, action_row: sqlite3.Row) -> bool:
        return (
            escalation_approval.action_id == action_row["action_id"]
            and escalation_approval.mandate_id == action_row["mandate_id"]
            and escalation_approval.proposed_action == action_row["proposed_action"]
            and escalation_approval.tool_name == action_row["tool_name"]
            and escalation_approval.counterparty == action_row["counterparty"]
            and escalation_approval.parameters_hash == action_row["parameters_hash"]
            and escalation_approval.artifact_hash == action_row["artifact_hash"]
            and escalation_approval.estimated_cost_minor == int(action_row["estimated_cost_minor"])
        )

    def _verify_escalation_approval_in_tx(
        self,
        cur: sqlite3.Cursor,
        chain: Sequence[BookedMandate],
        action_row: sqlite3.Row,
        escalation_approval: Optional[ReleaseApproval],
        latest_rev_dt: datetime,
        now_utc: datetime,
    ) -> None:
        if escalation_approval is None or escalation_approval.gate_decision != "proceed":
            raise AuthorityViolationError(
                f"Rule 6: Mandate '{action_row['mandate_id']}' revoked with in_flight_policy='escalate'; human release approval required"
            )
        prior_digest = json.loads(action_row["approval_json"]).get("digest_sha256") if action_row["approval_json"] else None
        approved_dt = _parse_iso_utc(escalation_approval.approved_at)
        if approved_dt < latest_rev_dt or prior_digest == escalation_approval.digest_sha256():
            raise AuthorityViolationError(
                "Rule 6: Pre-revocation ReleaseApproval cannot be replayed as post-revocation escalation approval"
            )
        if approved_dt > now_utc + timedelta(seconds=60):
            raise TimingViolationError(
                f"Rule 6: Escalation ReleaseApproval approved_at ({escalation_approval.approved_at}) exceeds server clock; pre-signed future approval refused"
            )
        chain_delegates = {m.delegate_id for m in chain}
        if escalation_approval.reviewer_id in chain_delegates:
            raise AuthorityViolationError("Rule 6/12: Delegate cannot sign its own escalation approval")
        allowed_reviewers = {m.reviewer_id for m in chain} | {m.principal_id for m in chain}
        if escalation_approval.reviewer_id not in allowed_reviewers or not self._escalation_fields_match(escalation_approval, action_row):
            raise AuthorityViolationError("Rule 6: Escalation approval reviewer or action fields do not match in-flight action")
        rev_party = self._get_party_in_tx(cur, escalation_approval.reviewer_id)
        if rev_party["party_kind"] not in ACCOUNTABLE_PARTY_KINDS or not verify_domain_digest(
            rev_party["public_key_hex"], DELEGATION_APPROVAL_DOMAIN, escalation_approval.digest_sha256(), escalation_approval.signature_hex
        ):
            raise AuthorityViolationError("Rule 6: Invalid human/office Ed25519 signature on escalation approval")

    def _record_halted_breach_incident_in_tx(
        self,
        cur: sqlite3.Cursor,
        action_row: sqlite3.Row,
        mandate: BookedMandate,
        receipt: Optional[ExternalExecutionReceipt],
        now_iso: str,
        ledger_signer: PartyKeypair,
    ) -> str:
        inc_id = f"inc-halt-{action_row['action_id']}-{uuid.uuid4().hex[:8]}"
        owed_id = f"bd-inc-owed-{inc_id}"
        owed_amt = max(1, receipt.actual_cost_minor if receipt is not None else int(action_row["estimated_cost_minor"]))
        payload_data = (
            receipt.payload_dict()
            if receipt is not None
            else {"action_id": action_row["action_id"], "mandate_id": mandate.mandate_id, "status": "HALTED"}
        )
        self._append_book_entry_in_tx(
            cur,
            entry_id=owed_id,
            debit_account=self.acct_authority,
            credit_account=self.acct_incident,
            amount_minor=owed_amt,
            unit=str(action_row["unit"]),
            posted_at=now_iso,
            provenance=str(action_row["owed_entry_id"]),
            reason_obj={
                "stage": "BREACH_INCIDENT",
                "incident_id": inc_id,
                "action_id": str(action_row["action_id"]),
                "mandate_id": mandate.mandate_id,
                "reason": "Rule 6: execution attempted after mandate revocation halt",
            },
            definition_version=mandate.definition_version,
            forgiveness="owed",
            ledger_signer=ledger_signer,
        )
        cur.execute(
            """
            INSERT INTO bd_incidents(
                tenant_id, incident_id, action_id, mandate_id, reason, payload_json, recorded_at, owed_entry_id, owed_amount_minor
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                self.tenant_id,
                inc_id,
                str(action_row["action_id"]),
                mandate.mandate_id,
                "Rule 6: execution attempted after mandate revocation halt",
                _canonical_json_dumps(payload_data),
                now_iso,
                owed_id,
                owed_amt,
            ),
        )
        return inc_id

    def _check_in_flight_policy_in_tx(
        self,
        cur: sqlite3.Cursor,
        mandate: BookedMandate,
        action_row: sqlite3.Row,
        escalation_approval: Optional[ReleaseApproval],
        eval_dt: datetime,
        now_utc: datetime,
        *,
        ledger_signer: Optional[PartyKeypair] = None,
        receipt: Optional[ExternalExecutionReceipt] = None,
        now_iso: Optional[str] = None,
    ) -> Tuple[bool, bool]:
        chain = self._get_chain_mandates_in_tx(cur, mandate.mandate_id)
        active_revs = self._active_chain_revocations_in_tx(cur, chain, eval_dt)
        if not active_revs:
            return False, False
        strictest = max(
            (m.in_flight_policy for m in chain),
            key=lambda p: IN_FLIGHT_STRICTNESS[p],
        )
        if strictest == "complete":
            return False, False
        if strictest == "halt":
            cur.execute(
                "UPDATE bd_actions SET status='HALTED' WHERE tenant_id=? AND action_id=?",
                (self.tenant_id, action_row["action_id"]),
            )
            if ledger_signer is not None and now_iso is not None:
                self._record_halted_breach_incident_in_tx(cur, action_row, mandate, receipt, now_iso, ledger_signer)
            return False, True
        latest_rev_dt = max(_parse_iso_utc(r["effective_at"]) for _, r in active_revs)
        self._verify_escalation_approval_in_tx(cur, chain, action_row, escalation_approval, latest_rev_dt, now_utc)
        return True, False

    def _validate_receipt_timing_in_tx(
        self,
        receipt: ExternalExecutionReceipt,
        act_row: sqlite3.Row,
        mandate: BookedMandate,
        now_utc: datetime,
    ) -> datetime:
        executed_dt = _parse_iso_utc(receipt.executed_at)
        leased_dt = _parse_iso_utc(str(act_row["leased_at"]))
        lease_exp_dt = _parse_iso_utc(str(act_row["lease_expires_at"]))
        mandate_exp_dt = _parse_iso_utc(mandate.valid_until)
        if executed_dt < leased_dt - timedelta(seconds=2):
            raise TimingViolationError(
                f"Rule 6: Receipt executed_at ({receipt.executed_at}) precedes lease issued_at ({act_row['leased_at']})"
            )
        if executed_dt >= lease_exp_dt or executed_dt >= mandate_exp_dt:
            raise TimingViolationError(
                f"Rule 6: Receipt executed_at ({receipt.executed_at}) is at or after lease/mandate expiry"
            )
        if executed_dt > now_utc + timedelta(seconds=2):
            raise TimingViolationError(
                f"Rule 6: Receipt executed_at ({receipt.executed_at}) is in the future relative to server clock"
            )
        return executed_dt

    def _finalize_leased_receipt_in_tx(
        self,
        cur: sqlite3.Cursor,
        receipt: ExternalExecutionReceipt,
        act_row: sqlite3.Row,
        escalation_approval: Optional[ReleaseApproval],
        now_utc: datetime,
        now_iso: str,
        ledger_signer: PartyKeypair,
    ) -> Tuple[int, str, str, bool]:
        if receipt.mandate_id != act_row["mandate_id"]:
            raise OffBooksBypassError("Execution receipt mandate_id does not match leased action mandate_id")
        mandate, _ = self._load_mandate_in_tx(cur, receipt.mandate_id)
        if cur.execute(
            "SELECT 1 FROM bd_receipts WHERE tenant_id=? AND action_id=?",
            (self.tenant_id, receipt.action_id),
        ).fetchone():
            raise DuplicateActionError(f"Execution receipt already recorded for action '{receipt.action_id}'")
        if act_row["status"] != "LEASED":
            raise AuthorityViolationError(
                f"Rule 9: Cannot record execution receipt for action '{receipt.action_id}' in status '{act_row['status']}'"
            )
        if (
            receipt.tool_name != act_row["tool_name"]
            or receipt.parameters_hash != act_row["parameters_hash"]
            or receipt.artifact_hash != act_row["artifact_hash"]
            or receipt.counterparty != act_row["counterparty"]
        ):
            raise OffBooksBypassError("Execution receipt parameters/artifact/counterparty do not match leased action")
        if receipt.actual_cost_minor > int(act_row["estimated_cost_minor"]):
            raise LimitExceededError("Actual execution cost exceeds leased cost ceiling")

        executed_dt = self._validate_receipt_timing_in_tx(receipt, act_row, mandate, now_utc)
        used_escalation, halted = self._check_in_flight_policy_in_tx(
            cur,
            mandate,
            act_row,
            escalation_approval,
            executed_dt,
            now_utc,
            ledger_signer=ledger_signer,
            receipt=receipt,
            now_iso=now_iso,
        )
        if halted:
            return 0, "", "", True
        exec_reason: Dict[str, Any] = {
            "stage": "EXECUTED",
            "action_id": receipt.action_id,
            "lease_id": receipt.lease_id,
            "tool_tx_id": receipt.tool_tx_id,
            "result_hash": receipt.result_hash,
            "actual_cost_minor": receipt.actual_cost_minor,
            "executed_at": receipt.executed_at,
        }
        if used_escalation and escalation_approval is not None:
            exec_reason["escalation_approval_digest"] = escalation_approval.digest_sha256()
            exec_reason["escalation_reviewer_id"] = escalation_approval.reviewer_id
        entry_id = f"bd-exec-{receipt.action_id}"
        seq_no, rec_hex, chain_hash = self._append_book_entry_in_tx(
            cur,
            entry_id=entry_id,
            debit_account=self.acct_authority,
            credit_account=self.acct_escrow,
            amount_minor=max(1, receipt.actual_cost_minor),
            unit=str(act_row["unit"]),
            posted_at=now_iso,
            provenance=str(act_row["owed_entry_id"]),
            reason_obj=exec_reason,
            definition_version=mandate.definition_version,
            forgiveness="settled",
            ledger_signer=ledger_signer,
        )
        cur.execute(
            """
            INSERT INTO bd_receipts(
                tenant_id, action_id, lease_id, mandate_id, tool_tx_id,
                payload_json, signature_hex, recorded_at, book_entry_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                self.tenant_id,
                receipt.action_id,
                receipt.lease_id,
                receipt.mandate_id,
                receipt.tool_tx_id,
                _canonical_json_dumps(receipt.payload_dict()),
                receipt.signature_hex,
                now_iso,
                entry_id,
            ),
        )
        cur.execute(
            "UPDATE bd_actions SET actual_cost_minor=?, status='EXECUTED' WHERE tenant_id=? AND action_id=?",
            (receipt.actual_cost_minor, self.tenant_id, receipt.action_id),
        )
        return seq_no, rec_hex, chain_hash, False

    def record_execution_receipt(
        self,
        receipt: ExternalExecutionReceipt,
        *,
        escalation_approval: Optional[ReleaseApproval] = None,
        ledger_signer: PartyKeypair,
    ) -> Dict[str, Any]:
        """Stage 4.5 Executed: verifies tool Ed25519 signature (Rule 11), blocks laundering (Rule 9), enforces in-flight policy (Rule 6)."""
        quarantined_incident: Optional[str] = None
        halted_action = False
        seq_no, rec_hex, chain_hash = 0, "", ""
        with self.book._lock:
            self.book._begin_immediate()
            try:
                cur = self.book._conn.cursor()
                now_utc, now_iso = self._server_now_in_tx(cur)
                tool_row = self._get_party_in_tx(cur, receipt.tool_party_id)
                if tool_row["party_kind"] != "tool":
                    raise AuthorityViolationError(f"Rule 11: Receipt signer '{receipt.tool_party_id}' is not a registered tool party")
                bound_tool = cur.execute(
                    "SELECT tool_party_id FROM bd_tool_bindings WHERE tenant_id=? AND tool_name=?",
                    (self.tenant_id, receipt.tool_name),
                ).fetchone()
                if self.require_bound_tools and bound_tool is None:
                    raise OffBooksBypassError(
                        f"Rule 11: Tool '{receipt.tool_name}' has no bound tool_party_id in bd_tool_bindings; fail-closed"
                    )
                if bound_tool is not None and bound_tool["tool_party_id"] != receipt.tool_party_id:
                    raise OffBooksBypassError(
                        f"Rule 11: Tool '{receipt.tool_name}' is bound to '{bound_tool['tool_party_id']}', refused receipt from '{receipt.tool_party_id}'"
                    )
                if not verify_domain_digest(
                    tool_row["public_key_hex"], DELEGATION_TOOL_RECEIPT_DOMAIN, receipt.digest_sha256(), receipt.signature_hex
                ):
                    raise OffBooksBypassError("Rule 11: Invalid tool Ed25519 signature on ExternalExecutionReceipt")

                act_row = cur.execute(
                    "SELECT * FROM bd_actions WHERE tenant_id=? AND action_id=? AND lease_id=?",
                    (self.tenant_id, receipt.action_id, receipt.lease_id),
                ).fetchone()
                if act_row is None:
                    quarantined_incident = self._quarantine_unleased_breach_in_tx(cur, receipt, now_iso, ledger_signer)
                else:
                    seq_no, rec_hex, chain_hash, halted_action = self._finalize_leased_receipt_in_tx(
                        cur, receipt, act_row, escalation_approval, now_utc, now_iso, ledger_signer
                    )
                self._commit_with_checkpoint_in_tx(cur, ledger_signer, now_iso)
            except Exception:
                self.book._rollback_quietly()
                raise
        if halted_action:
            raise TimingViolationError(f"Rule 6: In-flight action '{receipt.action_id}' halted by mandate revocation")
        if quarantined_incident is not None:
            raise AuthorityViolationError(
                f"Rule 9: Cannot launder unleased execution '{receipt.action_id}'; quarantined as CONFLICT incident '{quarantined_incident}'"
            )
        return {"action_id": receipt.action_id, "stage": "EXECUTED", "tool_tx_id": receipt.tool_tx_id, "seq_no": seq_no, "receipt_sha256": rec_hex, "chain_hash": chain_hash}

    # ----------------------------------------------------------- Stage 4.6 Review

    def _check_required_evidence_in_tx(
        self,
        cur: sqlite3.Cursor,
        mandate: BookedMandate,
        action_id: str,
        *,
        supplied_hashes: Sequence[Tuple[str, str]] = (),
        has_inspection_now: bool = False,
    ) -> None:
        if not mandate.required_evidence:
            return
        satisfied: Set[str] = {k for k, _ in supplied_hashes}
        act_row = cur.execute(
            "SELECT artifact_hash FROM bd_actions WHERE tenant_id=? AND action_id=?",
            (self.tenant_id, action_id),
        ).fetchone()
        if act_row is not None and act_row["artifact_hash"]:
            satisfied.update(BUILTIN_ARTIFACT_EVIDENCE_KINDS)
        if cur.execute(
            "SELECT 1 FROM bd_receipts WHERE tenant_id=? AND action_id=?",
            (self.tenant_id, action_id),
        ).fetchone():
            satisfied.update(BUILTIN_RECEIPT_EVIDENCE_KINDS)
        if has_inspection_now:
            satisfied.update(BUILTIN_INSPECTION_EVIDENCE_KINDS)
        for rv in cur.execute(
            "SELECT payload_json FROM bd_reviews WHERE tenant_id=? AND action_id=?",
            (self.tenant_id, action_id),
        ).fetchall():
            rv_doc = json.loads(rv["payload_json"])
            if rv_doc.get("inspection_performed") and rv_doc.get("inspection_evidence_hash"):
                satisfied.update(BUILTIN_INSPECTION_EVIDENCE_KINDS)
            for ek in rv_doc.get("evidence_hashes", {}):
                satisfied.add(str(ek))
        missing = [e for e in mandate.required_evidence if e not in satisfied]
        if missing:
            raise AuthorityViolationError(
                f"Rule 7/§3: Missing required_evidence {missing} for action '{action_id}'"
            )

    def record_review(self, review: ReviewRecord, *, ledger_signer: PartyKeypair) -> Dict[str, Any]:
        """Stage 4.6 Returned & Reviewed: enforces Rule 7 inspection evidence requirement."""
        with self.book._lock:
            self.book._begin_immediate()
            try:
                cur = self.book._conn.cursor()
                _, now_iso = self._server_now_in_tx(cur)
                mandate, _ = self._load_mandate_in_tx(cur, review.mandate_id)
                act_row = cur.execute(
                    "SELECT * FROM bd_actions WHERE tenant_id=? AND action_id=? AND mandate_id=?",
                    (self.tenant_id, review.action_id, review.mandate_id),
                ).fetchone()
                if act_row is None:
                    raise AuthorityViolationError(f"Cannot review unknown action '{review.action_id}'")
                if act_row["status"] in ("DISCHARGED", "DISCHARGED_BREACH", "HALTED", "REVIEWED_FLAGGED"):
                    raise AuthorityViolationError(
                        f"Rule 9/10: Cannot overwrite terminal/flagged action status '{act_row['status']}' via new review"
                    )
                if mandate.require_external_receipt and act_row["status"] != "EXECUTED":
                    raise AuthorityViolationError(
                        f"Rule 11: Action '{review.action_id}' lacks verified ExternalExecutionReceipt; delegate self-report refused"
                    )
                if review.reviewer_id == mandate.delegate_id:
                    raise AuthorityViolationError("Rule 7/12: Delegate cannot review its own action")
                if review.reviewer_id not in (mandate.reviewer_id, mandate.principal_id):
                    raise AuthorityViolationError(f"Reviewer '{review.reviewer_id}' lacks review authority")
                rev_party = self._get_party_in_tx(cur, review.reviewer_id)
                if not verify_domain_digest(
                    rev_party["public_key_hex"], DELEGATION_REVIEW_DOMAIN, review.digest_sha256(), review.signature_hex
                ):
                    raise AuthorityViolationError("Invalid Ed25519 signature on ReviewRecord")

                is_accept = review.outcome in ("accepted", "accepted_with_remediation")
                has_evidence = bool(review.inspection_performed and review.inspection_evidence_hash)
                if is_accept and mandate.require_inspection_evidence and not has_evidence:
                    raise AuthorityViolationError(
                        "Rule 7: Mandate requires inspection evidence; approval without inspection refused"
                    )
                if is_accept:
                    self._check_required_evidence_in_tx(
                        cur,
                        mandate,
                        review.action_id,
                        supplied_hashes=review.evidence_hashes,
                        has_inspection_now=has_evidence,
                    )
                approval_without_inspection = 1 if (is_accept and not has_evidence) else 0

                rec_row = cur.execute(
                    "SELECT book_entry_id FROM bd_receipts WHERE tenant_id=? AND action_id=?",
                    (self.tenant_id, review.action_id),
                ).fetchone()
                prov = str(rec_row["book_entry_id"]) if rec_row else str(act_row["owed_entry_id"])
                entry_id = f"bd-review-{review.review_id}"
                seq_no, rec_hex, chain_hash = self._append_book_entry_in_tx(
                    cur,
                    entry_id=entry_id,
                    debit_account=self.acct_authority,
                    credit_account=self.acct_escrow,
                    amount_minor=1,
                    unit=mandate.unit,
                    posted_at=now_iso,
                    provenance=prov,
                    reason_obj={
                        "stage": "REVIEWED",
                        "review_id": review.review_id,
                        "action_id": review.action_id,
                        "outcome": review.outcome,
                        "inspection_performed": review.inspection_performed,
                        "inspection_evidence_hash": review.inspection_evidence_hash,
                        "approval_without_inspection": bool(approval_without_inspection),
                    },
                    definition_version=mandate.definition_version,
                    forgiveness="settled",
                    ledger_signer=ledger_signer,
                )
                cur.execute(
                    """
                    INSERT INTO bd_reviews(
                        tenant_id, review_id, action_id, mandate_id, outcome,
                        approval_without_inspection, payload_json, signature_hex, recorded_at, book_entry_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        self.tenant_id,
                        review.review_id,
                        review.action_id,
                        review.mandate_id,
                        review.outcome,
                        approval_without_inspection,
                        _canonical_json_dumps(review.payload_dict()),
                        review.signature_hex,
                        now_iso,
                        entry_id,
                    ),
                )
                new_status = "REVIEWED_ACCEPTED" if is_accept else "REVIEWED_FLAGGED"
                cur.execute(
                    "UPDATE bd_actions SET status=? WHERE tenant_id=? AND action_id=?",
                    (new_status, self.tenant_id, review.action_id),
                )
                if review.outcome in ("rejected", "incident_opened"):
                    inc_id = f"inc-rev-{review.review_id}"
                    cur.execute(
                        """
                        INSERT INTO bd_incidents(
                            tenant_id, incident_id, action_id, mandate_id, reason, payload_json, recorded_at, owed_entry_id, owed_amount_minor
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            self.tenant_id,
                            inc_id,
                            review.action_id,
                            review.mandate_id,
                            f"Review {review.outcome}: {review.notes}",
                            _canonical_json_dumps(review.payload_dict()),
                            now_iso,
                            str(act_row["owed_entry_id"]),
                            int(act_row["owed_amount_minor"]),
                        ),
                    )
                self._commit_with_checkpoint_in_tx(cur, ledger_signer, now_iso)
            except Exception:
                self.book._rollback_quietly()
                raise
        return {
            "review_id": review.review_id,
            "action_id": review.action_id,
            "outcome": review.outcome,
            "approval_without_inspection": bool(approval_without_inspection),
            "seq_no": seq_no,
            "receipt_sha256": rec_hex,
            "chain_hash": chain_hash,
        }

    # ----------------------------------------------------------- Stage 4.7 Revocation / Suspension / Resumption

    def _resolve_prospective_effective_dt(self, raw_effective_at: str, now_utc: datetime, now_iso: str) -> Tuple[datetime, str]:
        eff_dt = _parse_iso_utc(raw_effective_at)
        if eff_dt < now_utc:
            lag_s = (now_utc - eff_dt).total_seconds()
            if lag_s > self.revocation_clock_skew_grace_seconds:
                raise TimingViolationError(
                    f"Rule 6 / §4.7: Revocation effective_at ({raw_effective_at}) precedes server clock ({now_iso}); "
                    "revocations are strictly prospective and cannot rewrite earlier authority"
                )
            eff_dt = now_utc
        return eff_dt, _format_utc_iso(eff_dt)

    def revoke_or_suspend(self, notice: RevocationNotice, *, ledger_signer: PartyKeypair) -> Dict[str, Any]:
        """Stage 4.7 Suspended/Revoked: prospective signed notice preserving earlier valid authority."""
        with self.book._lock:
            self.book._begin_immediate()
            try:
                cur = self.book._conn.cursor()
                now_utc, now_iso = self._server_now_in_tx(cur)
                eff_dt, eff_utc_iso = self._resolve_prospective_effective_dt(notice.effective_at, now_utc, now_iso)
                mandate, m_row = self._load_mandate_in_tx(cur, notice.mandate_id)
                existing_revs = cur.execute(
                    "SELECT effective_at FROM bd_revocations WHERE tenant_id=? AND mandate_id=? AND kind='revoked'",
                    (self.tenant_id, notice.mandate_id),
                ).fetchall()
                if existing_revs:
                    earliest_rev_dt = min(_parse_iso_utc(r["effective_at"]) for r in existing_revs)
                    can_supersede_future = (
                        notice.kind == "revoked"
                        and earliest_rev_dt > now_utc
                        and eff_dt < earliest_rev_dt
                    )
                    if not can_supersede_future:
                        raise TimingViolationError(f"Rule 6: Mandate '{notice.mandate_id}' is already permanently revoked")
                chain = self._get_chain_mandates_in_tx(cur, notice.mandate_id)
                allowed_revokers = {
                    pid
                    for m in chain
                    for pid in (m.principal_id, m.delegator_id, m.reviewer_id, m.accountable_party_id)
                }
                if notice.revoker_id not in allowed_revokers:
                    raise AuthorityViolationError(f"Party '{notice.revoker_id}' cannot revoke mandate '{mandate.mandate_id}'")
                rev_party = self._get_party_in_tx(cur, notice.revoker_id)
                if rev_party["party_kind"] not in ACCOUNTABLE_PARTY_KINDS:
                    raise AuthorityViolationError("Rule 6/12: Non-human/LLM party cannot issue revocation or suspension notices")
                if not verify_domain_digest(
                    rev_party["public_key_hex"], DELEGATION_REVOCATION_DOMAIN, notice.digest_sha256(), notice.signature_hex
                ):
                    raise AuthorityViolationError("Invalid Ed25519 signature on RevocationNotice")

                entry_id = f"bd-revoke-{notice.revocation_id}"
                seq_no, rec_hex, chain_hash = self._append_book_entry_in_tx(
                    cur,
                    entry_id=entry_id,
                    debit_account=self.acct_authority,
                    credit_account=self.acct_escrow,
                    amount_minor=1,
                    unit=mandate.unit,
                    posted_at=now_iso,
                    provenance=str(m_row["book_entry_id"]),
                    reason_obj={"stage": notice.kind.upper(), "mandate_id": notice.mandate_id, "revoker_id": notice.revoker_id, "effective_at": eff_utc_iso, "reason": notice.reason},
                    definition_version=mandate.definition_version,
                    forgiveness="settled",
                    ledger_signer=ledger_signer,
                )
                cur.execute(
                    """
                    INSERT INTO bd_revocations(
                        tenant_id, revocation_id, mandate_id, kind, payload_json,
                        signature_hex, effective_at, recorded_at, book_entry_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        self.tenant_id,
                        notice.revocation_id,
                        notice.mandate_id,
                        notice.kind,
                        _canonical_json_dumps(notice.payload_dict()),
                        notice.signature_hex,
                        eff_utc_iso,
                        now_iso,
                        entry_id,
                    ),
                )
                self._commit_with_checkpoint_in_tx(cur, ledger_signer, now_iso)
            except Exception:
                self.book._rollback_quietly()
                raise
        return {"revocation_id": notice.revocation_id, "mandate_id": notice.mandate_id, "kind": notice.kind, "effective_at": eff_utc_iso, "seq_no": seq_no, "receipt_sha256": rec_hex, "chain_hash": chain_hash}

    def resume_mandate(self, notice: ResumptionNotice, *, ledger_signer: PartyKeypair) -> Dict[str, Any]:
        """Stage 4.7 Resumed: lifts a temporary suspension prospectively (NEVER allowed for permanently revoked mandates)."""
        with self.book._lock:
            self.book._begin_immediate()
            try:
                cur = self.book._conn.cursor()
                now_utc, now_iso = self._server_now_in_tx(cur)
                eff_dt, eff_utc_iso = self._resolve_prospective_effective_dt(notice.effective_at, now_utc, now_iso)
                mandate, m_row = self._load_mandate_in_tx(cur, notice.mandate_id)
                chain = self._get_chain_mandates_in_tx(cur, notice.mandate_id)
                for m in chain:
                    if cur.execute(
                        "SELECT 1 FROM bd_revocations WHERE tenant_id=? AND mandate_id=? AND kind='revoked'",
                        (self.tenant_id, m.mandate_id),
                    ).fetchone():
                        raise TimingViolationError(
                            f"Rule 6: Mandate '{mandate.mandate_id}' (or ancestor '{m.mandate_id}') is permanently revoked and can never be resumed"
                        )
                active_self = self._active_chain_revocations_in_tx(cur, [mandate], eff_dt)
                if not active_self or active_self[0][1]["kind"] != "suspended":
                    raise AuthorityViolationError(f"Rule 6: Mandate '{mandate.mandate_id}' is not suspended and cannot be resumed")
                if notice.resumer_id not in (mandate.principal_id, mandate.accountable_party_id):
                    raise AuthorityViolationError(f"Party '{notice.resumer_id}' lacks authority to resume mandate '{mandate.mandate_id}'")
                res_party = self._get_party_in_tx(cur, notice.resumer_id)
                if res_party["party_kind"] not in ACCOUNTABLE_PARTY_KINDS:
                    raise AuthorityViolationError("Rule 6/12: Non-human/LLM party cannot resume a suspended mandate")
                if not verify_domain_digest(
                    res_party["public_key_hex"], DELEGATION_RESUMPTION_DOMAIN, notice.digest_sha256(), notice.signature_hex
                ):
                    raise AuthorityViolationError("Invalid Ed25519 signature on ResumptionNotice")

                entry_id = f"bd-resume-{notice.resumption_id}"
                seq_no, rec_hex, chain_hash = self._append_book_entry_in_tx(
                    cur,
                    entry_id=entry_id,
                    debit_account=self.acct_authority,
                    credit_account=self.acct_escrow,
                    amount_minor=1,
                    unit=mandate.unit,
                    posted_at=now_iso,
                    provenance=str(m_row["book_entry_id"]),
                    reason_obj={"stage": "RESUMED", "mandate_id": notice.mandate_id, "resumer_id": notice.resumer_id, "effective_at": eff_utc_iso, "reason": notice.reason},
                    definition_version=mandate.definition_version,
                    forgiveness="settled",
                    ledger_signer=ledger_signer,
                )
                cur.execute(
                    """
                    INSERT INTO bd_revocations(
                        tenant_id, revocation_id, mandate_id, kind, payload_json,
                        signature_hex, effective_at, recorded_at, book_entry_id
                    ) VALUES (?, ?, ?, 'resumed', ?, ?, ?, ?, ?)
                    """,
                    (
                        self.tenant_id,
                        notice.resumption_id,
                        notice.mandate_id,
                        _canonical_json_dumps(notice.payload_dict()),
                        notice.signature_hex,
                        eff_utc_iso,
                        now_iso,
                        entry_id,
                    ),
                )
                self._commit_with_checkpoint_in_tx(cur, ledger_signer, now_iso)
            except Exception:
                self.book._rollback_quietly()
                raise
        return {"resumption_id": notice.resumption_id, "mandate_id": notice.mandate_id, "kind": "resumed", "effective_at": eff_utc_iso, "seq_no": seq_no, "receipt_sha256": rec_hex, "chain_hash": chain_hash}

    # ----------------------------------------------------------- Stage 4.8 Discharge

    def _resolve_action_discharge_target_in_tx(
        self, cur: sqlite3.Cursor, act_row: sqlite3.Row, discharge: DischargeRecord, mandate: BookedMandate
    ) -> Tuple[str, int, str, bool]:
        is_settlement = discharge.mode in SETTLEMENT_DISCHARGE_MODES
        if is_settlement and act_row["status"] != "REVIEWED_ACCEPTED":
            raise AuthorityViolationError(
                f"Rule 9: Cannot mark action '{discharge.action_id}' {discharge.mode} from status '{act_row['status']}'"
            )
        has_rec = (
            cur.execute(
                "SELECT 1 FROM bd_receipts WHERE tenant_id=? AND action_id=?",
                (self.tenant_id, discharge.action_id),
            ).fetchone()
            if is_settlement
            else None
        )
        if is_settlement and mandate.require_external_receipt and not has_rec:
            raise AuthorityViolationError("Rule 11: Missing external execution receipt")
        if is_settlement:
            self._check_required_evidence_in_tx(
                cur, mandate, discharge.action_id, supplied_hashes=discharge.evidence_hashes
            )
        has_inc = cur.execute(
            "SELECT 1 FROM bd_incidents WHERE tenant_id=? AND action_id=?",
            (self.tenant_id, discharge.action_id),
        ).fetchone()
        is_breach = bool(has_inc is not None or act_row["status"] in ("REVIEWED_FLAGGED", "HALTED"))
        return str(act_row["owed_entry_id"]), int(act_row["owed_amount_minor"]), self.acct_escrow, is_breach

    def _resolve_discharge_target_in_tx(
        self, cur: sqlite3.Cursor, discharge: DischargeRecord, mandate: BookedMandate
    ) -> Tuple[str, int, str, bool]:
        act_row = cur.execute(
            "SELECT * FROM bd_actions WHERE tenant_id=? AND action_id=? AND mandate_id=?",
            (self.tenant_id, discharge.action_id, discharge.mandate_id),
        ).fetchone()
        if act_row is not None:
            return self._resolve_action_discharge_target_in_tx(cur, act_row, discharge, mandate)
        inc_row = cur.execute(
            "SELECT * FROM bd_incidents WHERE tenant_id=? AND action_id=? AND mandate_id=?",
            (self.tenant_id, discharge.action_id, discharge.mandate_id),
        ).fetchone()
        if inc_row is None:
            raise AuthorityViolationError(f"Rule 9: No leased action or incident exists for '{discharge.action_id}'")
        if discharge.mode in SETTLEMENT_DISCHARGE_MODES:
            raise AuthorityViolationError(
                f"Rule 9: Cannot settle unauthorized breach incident for '{discharge.action_id}'; use forgiven/adjudicated/compensated"
            )
        return str(inc_row["owed_entry_id"]), int(inc_row["owed_amount_minor"]), self.acct_incident, True

    def _close_extra_incident_obligations_in_tx(
        self,
        cur: sqlite3.Cursor,
        discharge: DischargeRecord,
        mandate: BookedMandate,
        primary_owed_entry_id: str,
        book_forgiveness: str,
        now_iso: str,
        ledger_signer: PartyKeypair,
        extra: Sequence[PartyKeypair],
    ) -> None:
        inc_rows = cur.execute(
            "SELECT incident_id, owed_entry_id, owed_amount_minor FROM bd_incidents WHERE tenant_id=? AND action_id=?",
            (self.tenant_id, discharge.action_id),
        ).fetchall()
        for inc in inc_rows:
            inc_owed = str(inc["owed_entry_id"])
            if inc_owed == primary_owed_entry_id:
                continue
            ob = cur.execute(
                "SELECT status FROM obligations WHERE tenant_id=? AND obligation_entry_id=?",
                (self.tenant_id, inc_owed),
            ).fetchone()
            if ob is None or ob["status"] not in ("OPEN", "PARTIAL"):
                continue
            self._append_book_entry_in_tx(
                cur,
                entry_id=f"bd-discharge-inc-{discharge.discharge_id}-{inc['incident_id']}",
                debit_account=self.acct_incident,
                credit_account=self.acct_authority,
                amount_minor=int(inc["owed_amount_minor"]),
                unit=mandate.unit,
                posted_at=now_iso,
                provenance=inc_owed,
                reason_obj={
                    "stage": "INCIDENT_DISCHARGED",
                    "discharge_id": discharge.discharge_id,
                    "incident_id": str(inc["incident_id"]),
                    "action_id": discharge.action_id,
                    "mode": discharge.mode,
                    "breach_preserved": True,
                    "retroactive_authority_granted": False,
                },
                definition_version=mandate.definition_version,
                forgiveness=book_forgiveness,
                ledger_signer=ledger_signer,
                extra_signers=extra,
                discharges=None if book_forgiveness == "forgiven" else inc_owed,
            )

    def discharge_action(
        self,
        discharge: DischargeRecord,
        *,
        ledger_signer: PartyKeypair,
        counterparty_signer: Optional[PartyKeypair] = None,
    ) -> Dict[str, Any]:
        """Stage 4.8 Discharged: once-only closure; blocks LLM self-forgiveness and breach erasure (Rules 9 & 10)."""
        with self.book._lock:
            self.book._begin_immediate()
            try:
                cur = self.book._conn.cursor()
                _, now_iso = self._server_now_in_tx(cur)
                mandate, _ = self._load_mandate_in_tx(cur, discharge.mandate_id)
                if cur.execute(
                    "SELECT 1 FROM bd_discharges WHERE tenant_id=? AND action_id=?",
                    (self.tenant_id, discharge.action_id),
                ).fetchone():
                    raise DuplicateActionError(f"Action '{discharge.action_id}' is already discharged (once-only rule)")

                if discharge.discharger_id not in (mandate.principal_id, mandate.accountable_party_id):
                    raise AuthorityViolationError(
                        f"Rule 10: Only principal or accountable party may discharge '{discharge.action_id}'; '{discharge.discharger_id}' refused"
                    )
                if discharge.discharger_id == mandate.delegate_id:
                    raise AuthorityViolationError("Rule 10/12: Delegate cannot discharge its own obligation")
                dis_party = self._get_party_in_tx(cur, discharge.discharger_id)
                if dis_party["party_kind"] not in ACCOUNTABLE_PARTY_KINDS:
                    raise AuthorityViolationError("Rule 10/12: Non-human/LLM party cannot discharge or self-forgive obligations")
                if not verify_domain_digest(
                    dis_party["public_key_hex"], DELEGATION_DISCHARGE_DOMAIN, discharge.digest_sha256(), discharge.signature_hex
                ):
                    raise AuthorityViolationError("Invalid Ed25519 signature on DischargeRecord")

                owed_entry_id, owed_amount, debtor_acct, is_incident = self._resolve_discharge_target_in_tx(cur, discharge, mandate)
                book_forgiveness = "forgiven" if discharge.mode == "forgiven" else "settled"
                extra = (counterparty_signer,) if counterparty_signer is not None else ()
                entry_id = f"bd-discharge-{discharge.discharge_id}"
                seq_no, rec_hex, chain_hash = self._append_book_entry_in_tx(
                    cur,
                    entry_id=entry_id,
                    debit_account=debtor_acct,
                    credit_account=self.acct_authority,
                    amount_minor=owed_amount,
                    unit=mandate.unit,
                    posted_at=now_iso,
                    provenance=owed_entry_id,
                    reason_obj={
                        "stage": "DISCHARGED",
                        "discharge_id": discharge.discharge_id,
                        "action_id": discharge.action_id,
                        "mode": discharge.mode,
                        "discharger_id": discharge.discharger_id,
                        "breach_preserved": bool(is_incident),
                        "retroactive_authority_granted": False,
                    },
                    definition_version=mandate.definition_version,
                    forgiveness=book_forgiveness,
                    ledger_signer=ledger_signer,
                    extra_signers=extra,
                    discharges=None if book_forgiveness == "forgiven" else owed_entry_id,
                )
                if is_incident:
                    self._close_extra_incident_obligations_in_tx(
                        cur, discharge, mandate, owed_entry_id, book_forgiveness, now_iso, ledger_signer, extra
                    )
                cur.execute(
                    """
                    INSERT INTO bd_discharges(
                        tenant_id, discharge_id, action_id, mandate_id, mode,
                        breach_preserved, retroactive_authority_granted,
                        payload_json, signature_hex, recorded_at, book_entry_id
                    ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
                    """,
                    (
                        self.tenant_id,
                        discharge.discharge_id,
                        discharge.action_id,
                        discharge.mandate_id,
                        discharge.mode,
                        1 if is_incident else 0,
                        _canonical_json_dumps(discharge.payload_dict()),
                        discharge.signature_hex,
                        now_iso,
                        entry_id,
                    ),
                )
                if not is_incident:
                    cur.execute(
                        "UPDATE bd_actions SET status='DISCHARGED' WHERE tenant_id=? AND action_id=?",
                        (self.tenant_id, discharge.action_id),
                    )
                else:
                    cur.execute(
                        "UPDATE bd_actions SET status='DISCHARGED_BREACH' WHERE tenant_id=? AND action_id=?",
                        (self.tenant_id, discharge.action_id),
                    )
                self._commit_with_checkpoint_in_tx(cur, ledger_signer, now_iso)
            except Exception:
                self.book._rollback_quietly()
                raise
        return {
            "discharge_id": discharge.discharge_id,
            "action_id": discharge.action_id,
            "mode": discharge.mode,
            "breach_preserved": is_incident,
            "retroactive_authority_granted": False,
            "seq_no": seq_no,
            "receipt_sha256": rec_hex,
            "chain_hash": chain_hash,
        }

    # ----------------------------------------------------------- §2 Before / During / After Query & Audit

    def _historical_counts_as_of_in_tx(
        self, cur: sqlite3.Cursor, mandate_id: str, query_dt: datetime
    ) -> Tuple[int, int, int]:
        desc_ids = self._descendant_mandate_ids_in_tx(cur, mandate_id)
        inc_rows = cur.execute(
            "SELECT action_id, mandate_id, recorded_at FROM bd_incidents WHERE tenant_id=?",
            (self.tenant_id,),
        ).fetchall()
        inc_as_of = [
            r for r in inc_rows if r["mandate_id"] in desc_ids and _parse_iso_utc(r["recorded_at"]) <= query_dt
        ]
        dis_rows = cur.execute(
            "SELECT action_id, mandate_id, recorded_at FROM bd_discharges WHERE tenant_id=?",
            (self.tenant_id,),
        ).fetchall()
        dis_as_of = [
            r for r in dis_rows if r["mandate_id"] in desc_ids and _parse_iso_utc(r["recorded_at"]) <= query_dt
        ]
        discharged_ids = {str(r["action_id"]) for r in dis_as_of}
        act_rows = cur.execute(
            "SELECT action_id, mandate_id, leased_at FROM bd_actions WHERE tenant_id=?",
            (self.tenant_id,),
        ).fetchall()
        open_cnt = sum(
            1
            for r in act_rows
            if r["mandate_id"] in desc_ids
            and _parse_iso_utc(r["leased_at"]) <= query_dt
            and str(r["action_id"]) not in discharged_ids
        )
        return len(inc_as_of), open_cnt, len(dis_as_of)

    def authority_at(self, mandate_id: str, at_iso: Optional[str] = None) -> AuthoritySnapshot:
        """Return exact 5-seat authority allocation Before, During, or After a mandate (§2)."""
        with self.book._lock:
            cur = self.book._conn.cursor()
            mandate, _ = self._load_mandate_in_tx(cur, mandate_id)
            chain = self._get_chain_mandates_in_tx(cur, mandate_id)
            query_dt = _parse_iso_utc(at_iso) if at_iso is not None else _coerce_utc_datetime(self._clock())
            query_iso = _format_utc_iso(query_dt)

            act_rows = [
                cur.execute(
                    "SELECT activated_at FROM bd_activations WHERE tenant_id=? AND mandate_id=?",
                    (self.tenant_id, m.mandate_id),
                ).fetchone()
                for m in chain
            ]
            active_revs = self._active_chain_revocations_in_tx(cur, chain, query_dt)
            rev_kind = (
                "revoked"
                if any(r["kind"] == "revoked" for _, r in active_revs)
                else ("suspended" if active_revs else None)
            )
            inc_cnt, open_actions, discharged_cnt = self._historical_counts_as_of_in_tx(cur, mandate_id, query_dt)

            before_window = any(query_dt < _parse_iso_utc(m.valid_from) for m in chain)
            not_activated = any(r is None or query_dt < _parse_iso_utc(r["activated_at"]) for r in act_rows)
            is_revoked = rev_kind is not None
            is_expired = any(query_dt >= _parse_iso_utc(m.valid_until) for m in chain)
            is_completed = discharged_cnt >= mandate.limits.max_total_actions and open_actions == 0

            if before_window or not_activated:
                phase = "BEFORE"
                exec_seat = mandate.principal_id
                standing = "EMPTY"
            elif is_revoked:
                phase = "AFTER_REVOKED" if rev_kind == "revoked" else "AFTER_SUSPENDED"
                exec_seat = f"RETURNED_TO:{mandate.principal_id}"
                standing = "CONFLICT" if inc_cnt > 0 else "GREY"
            elif is_expired:
                phase = "AFTER_EXPIRED"
                exec_seat = f"EXTINGUISHED:{mandate.principal_id}"
                standing = "CONFLICT" if inc_cnt > 0 else ("EMPTY" if open_actions > 0 else "GREY")
            elif is_completed:
                phase = "AFTER_DISCHARGED"
                exec_seat = f"EXTINGUISHED:{mandate.principal_id}"
                standing = "CONFLICT" if inc_cnt > 0 else "RED"
            else:
                phase = "DURING"
                exec_seat = f"BOUNDED_DELEGATE:{mandate.delegate_id}"
                standing = "CONFLICT" if inc_cnt > 0 else ("EMPTY" if open_actions > 0 else "RED")

            return AuthoritySnapshot(
                mandate_id=mandate_id,
                query_time=query_iso,
                phase=phase,
                decision_authority=mandate.principal_id,
                execution_authority=exec_seat,
                release_authority=mandate.reviewer_id,
                accountable_party=mandate.accountable_party_id,
                record_custodian=mandate.custodian_id,
                carroll_standing=standing,
                active_chain=tuple(m.mandate_id for m in reversed(chain)),
            )

    def _verify_book_to_sidecar_counts_in_tx(
        self, cur: sqlite3.Cursor, entry_reasons: Dict[str, Dict[str, Any]]
    ) -> List[str]:
        """Reverse parity check (entries -> sidecar): deleting sidecar rows cannot hide history."""
        errors: List[str] = []
        stage_to_table = (
            ("ISSUED", "bd_mandates", "book_entry_id"),
            ("ACTIVATED", "bd_activations", "book_entry_id"),
            ("ACTION_LEASED", "bd_actions", "owed_entry_id"),
            ("GATE_DECISION", "bd_gate_decisions", "book_entry_id"),
            ("EXECUTED", "bd_receipts", "book_entry_id"),
            ("REVIEWED", "bd_reviews", "book_entry_id"),
            ("REVOKED", "bd_revocations", "book_entry_id"),
            ("SUSPENDED", "bd_revocations", "book_entry_id"),
            ("RESUMED", "bd_revocations", "book_entry_id"),
            ("DISCHARGED", "bd_discharges", "book_entry_id"),
            ("BREACH_INCIDENT", "bd_incidents", "owed_entry_id"),
        )
        for stage, table, col in stage_to_table:
            book_ids = {eid for eid, r in entry_reasons.items() if r.get("stage") == stage}
            sidecar_ids = {
                str(r[col])
                for r in cur.execute(f"SELECT {col} FROM {table} WHERE tenant_id=?", (self.tenant_id,)).fetchall()
            }
            missing = sorted(book_ids - sidecar_ids)
            if missing:
                errors.append(f"Reverse parity failure: BookV2 {stage} entries missing from {table}: {missing}")
        return errors

    def _verify_single_mandate_signers(
        self, r: sqlite3.Row, pubs: Dict[str, str], kinds: Dict[str, str]
    ) -> List[str]:
        mid = str(r["mandate_id"])
        digest = _sha256_hex(r["payload_json"])
        payload = json.loads(r["payload_json"])
        sigs = json.loads(r["signatures_json"])
        if not isinstance(payload, dict) or not isinstance(sigs, dict):
            return [f"Malformed mandate payload/signatures on bd_mandates['{mid}']"]
        delegator_id = payload.get("delegator_id")
        acc_id = payload.get("accountable_party_id")
        if not delegator_id or not acc_id:
            return [f"Tampered mandate payload missing required fields on bd_mandates['{mid}']"]
        errors: List[str] = []
        required = {str(delegator_id), str(acc_id)}
        if payload.get("parent_mandate_id") is None and payload.get("principal_id"):
            required.add(str(payload["principal_id"]))
        if not sigs:
            errors.append(f"Unsigned mandate '{mid}'")
        for req_pid in sorted(required):
            if req_pid not in sigs:
                errors.append(f"Missing required signer '{req_pid}' on bd_mandates['{mid}']")
        if kinds.get(str(acc_id)) not in ACCOUNTABLE_PARTY_KINDS:
            errors.append(f"Invalid accountable party kind on bd_mandates['{mid}']")
        for pid, sig_hex in sigs.items():
            if not verify_domain_digest(pubs.get(pid, ""), DELEGATION_MANDATE_DOMAIN, digest, sig_hex):
                errors.append(f"Invalid mandate signature by '{pid}' on '{mid}'")
        return errors

    def _verify_mandate_required_signers_in_tx(
        self, cur: sqlite3.Cursor, pubs: Dict[str, str], kinds: Dict[str, str]
    ) -> List[str]:
        errors: List[str] = []
        for r in cur.execute("SELECT mandate_id, payload_json, signatures_json FROM bd_mandates WHERE tenant_id=?", (self.tenant_id,)):
            errors.extend(self._verify_single_mandate_signers(r, pubs, kinds))
        return errors

    def _verify_delegation_signatures_in_tx(self, cur: sqlite3.Cursor) -> List[str]:
        """Re-verify detached Ed25519 signatures and required signers on all delegation-layer records."""
        party_rows = cur.execute(
            "SELECT party_id, party_kind, public_key_hex FROM bd_parties WHERE tenant_id=?",
            (self.tenant_id,),
        ).fetchall()
        pubs = {str(r["party_id"]): str(r["public_key_hex"]) for r in party_rows}
        kinds = {str(r["party_id"]): str(r["party_kind"]) for r in party_rows}
        errors = self._verify_mandate_required_signers_in_tx(cur, pubs, kinds)

        signed_tables = (
            ("bd_activations", "mandate_id", "signer_id", DELEGATION_ACTIVATION_DOMAIN),
            ("bd_receipts", "action_id", "tool_party_id", DELEGATION_TOOL_RECEIPT_DOMAIN),
            ("bd_reviews", "review_id", "reviewer_id", DELEGATION_REVIEW_DOMAIN),
            ("bd_discharges", "discharge_id", "discharger_id", DELEGATION_DISCHARGE_DOMAIN),
            ("bd_gate_decisions", "decision_id", "reviewer_id", DELEGATION_APPROVAL_DOMAIN),
        )
        for table, id_col, signer_key, domain in signed_tables:
            for r in cur.execute(f"SELECT {id_col}, payload_json, signature_hex FROM {table} WHERE tenant_id=?", (self.tenant_id,)):
                payload = json.loads(r["payload_json"])
                signer = str(payload.get(signer_key, ""))
                if not verify_domain_digest(pubs.get(signer, ""), domain, _sha256_hex(r["payload_json"]), r["signature_hex"]):
                    errors.append(f"Invalid Ed25519 signature on {table}['{r[id_col]}']")

        for r in cur.execute("SELECT revocation_id, kind, payload_json, signature_hex FROM bd_revocations WHERE tenant_id=?", (self.tenant_id,)):
            payload = json.loads(r["payload_json"])
            is_resume = str(r["kind"]) == "resumed"
            signer = str(payload.get("resumer_id" if is_resume else "revoker_id", ""))
            dom = DELEGATION_RESUMPTION_DOMAIN if is_resume else DELEGATION_REVOCATION_DOMAIN
            if not verify_domain_digest(pubs.get(signer, ""), dom, _sha256_hex(r["payload_json"]), r["signature_hex"]):
                errors.append(f"Invalid Ed25519 signature on bd_revocations['{r['revocation_id']}']")

        for r in cur.execute("SELECT action_id, approval_json FROM bd_actions WHERE tenant_id=? AND approval_json IS NOT NULL", (self.tenant_id,)):
            env = json.loads(r["approval_json"])
            payload = env.get("payload", {})
            signer = str(payload.get("reviewer_id", ""))
            digest = _sha256_hex(_canonical_json_dumps(payload))
            if not verify_domain_digest(pubs.get(signer, ""), DELEGATION_APPROVAL_DOMAIN, digest, str(env.get("signature_hex", ""))):
                errors.append(f"Invalid ReleaseApproval Ed25519 signature on bd_actions['{r['action_id']}']")
        return errors

    @staticmethod
    def _verify_approval_envelope_parity(aid: str, row: sqlite3.Row, reason: Dict[str, Any]) -> Optional[str]:
        exp_digest = reason.get("release_approval_digest")
        raw_app = row["approval_json"]
        if not exp_digest:
            if raw_app:
                return f"Sidecar tamper: bd_actions['{aid}'].approval_json injected without BookV2 release_approval_digest"
            return None
        if not raw_app:
            return f"Sidecar tamper: bd_actions['{aid}'].approval_json erased despite BookV2 release_approval_digest"
        env = json.loads(raw_app)
        actual_digest = _sha256_hex(_canonical_json_dumps(env.get("payload", {})))
        if actual_digest != exp_digest or str(env.get("digest_sha256", "")) != exp_digest:
            return f"Sidecar tamper: bd_actions['{aid}'].approval_json digest disagrees with BookV2 release_approval_digest"
        return None

    def _verify_action_cost_and_approval_parity(
        self,
        aid: str,
        row: sqlite3.Row,
        reason: Dict[str, Any],
        entry_posted: Dict[str, str],
        receipt_costs: Dict[str, int],
    ) -> Optional[str]:
        exp_est = reason.get("estimated_cost_minor")
        if exp_est is not None and int(row["estimated_cost_minor"]) != int(exp_est):
            return f"Sidecar tamper: bd_actions['{aid}'].estimated_cost_minor disagrees with BookV2"
        if str(row["leased_at"]) != entry_posted.get(str(row["owed_entry_id"]), ""):
            return f"Sidecar tamper: bd_actions['{aid}'].leased_at disagrees with BookV2 posted_at"
        app_err = self._verify_approval_envelope_parity(aid, row, reason)
        if app_err is not None:
            return app_err
        expected_actual = receipt_costs.get(aid)
        actual_val = None if row["actual_cost_minor"] is None else int(row["actual_cost_minor"])
        if actual_val != expected_actual:
            return f"Sidecar tamper: bd_actions['{aid}'].actual_cost_minor disagrees with bd_receipts"
        return None

    @staticmethod
    def _expected_action_status(
        aid: str,
        receipt_costs: Dict[str, int],
        review_statuses: Dict[str, str],
        discharge_breach: Dict[str, int],
        incident_actions: Set[str],
    ) -> str:
        if aid in discharge_breach:
            return "DISCHARGED_BREACH" if discharge_breach[aid] == 1 else "DISCHARGED"
        if aid in incident_actions:
            return "HALTED"
        if aid in review_statuses:
            return review_statuses[aid]
        if aid in receipt_costs:
            return "EXECUTED"
        return "LEASED"

    def _verify_action_status_parity(
        self,
        aid: str,
        st: str,
        receipt_costs: Dict[str, int],
        review_statuses: Dict[str, str],
        discharge_breach: Dict[str, int],
        incident_actions: Set[str],
    ) -> Optional[str]:
        expected = self._expected_action_status(aid, receipt_costs, review_statuses, discharge_breach, incident_actions)
        if st != expected:
            return f"Sidecar tamper: bd_actions['{aid}'].status='{st}' disagrees with expected '{expected}'"
        return None

    def _verify_single_action_parity(
        self,
        row: sqlite3.Row,
        entry_reasons: Dict[str, Dict[str, Any]],
        entry_posted: Dict[str, str],
        receipt_costs: Dict[str, int],
        review_statuses: Dict[str, str],
        discharge_breach: Dict[str, int],
        incident_actions: Set[str],
    ) -> Optional[str]:
        aid = str(row["action_id"])
        reason = entry_reasons.get(str(row["owed_entry_id"]))
        if reason is None or reason.get("semantic_fingerprint") != row["semantic_fingerprint"] or reason.get("lease_id") != row["lease_id"]:
            return f"Sidecar parity mismatch on bd_actions['{aid}']"
        cost_err = self._verify_action_cost_and_approval_parity(aid, row, reason, entry_posted, receipt_costs)
        if cost_err is not None:
            return cost_err
        return self._verify_action_status_parity(
            aid, str(row["status"]), receipt_costs, review_statuses, discharge_breach, incident_actions
        )

    def _verify_actions_and_meta_parity_in_tx(
        self,
        cur: sqlite3.Cursor,
        entry_reasons: Dict[str, Dict[str, Any]],
        entry_posted: Dict[str, str],
    ) -> List[str]:
        errors: List[str] = []
        receipt_costs = {
            str(r["action_id"]): int(json.loads(r["payload_json"])["actual_cost_minor"])
            for r in cur.execute("SELECT action_id, payload_json FROM bd_receipts WHERE tenant_id=?", (self.tenant_id,))
        }
        review_statuses: Dict[str, str] = {}
        for r in cur.execute("SELECT action_id, outcome FROM bd_reviews WHERE tenant_id=? ORDER BY recorded_at ASC", (self.tenant_id,)):
            aid_r = str(r["action_id"])
            if review_statuses.get(aid_r) == "REVIEWED_FLAGGED":
                continue
            review_statuses[aid_r] = (
                "REVIEWED_ACCEPTED" if r["outcome"] in ("accepted", "accepted_with_remediation") else "REVIEWED_FLAGGED"
            )
        discharge_breach = {
            str(r["action_id"]): int(r["breach_preserved"])
            for r in cur.execute("SELECT action_id, breach_preserved FROM bd_discharges WHERE tenant_id=?", (self.tenant_id,))
        }
        incident_actions = {
            str(r["action_id"])
            for r in cur.execute("SELECT action_id FROM bd_incidents WHERE tenant_id=?", (self.tenant_id,))
        }
        for row in cur.execute("SELECT * FROM bd_actions WHERE tenant_id=?", (self.tenant_id,)):
            err = self._verify_single_action_parity(
                row, entry_reasons, entry_posted, receipt_costs, review_statuses, discharge_breach, incident_actions
            )
            if err:
                errors.append(err)
        if entry_posted:
            max_entry_dt = max(_parse_iso_utc(ts) for ts in entry_posted.values())
            meta_row = cur.execute(
                "SELECT meta_val FROM bd_meta WHERE tenant_id=? AND meta_key='last_server_ts'",
                (self.tenant_id,),
            ).fetchone()
            if meta_row is None or _parse_iso_utc(str(meta_row["meta_val"])) < max_entry_dt:
                errors.append("Sidecar tamper: bd_meta.last_server_ts rolled back below latest BookV2 entry timestamp")
        return errors

    def _verify_sidecar_parity_in_tx(self, cur: sqlite3.Cursor) -> List[str]:
        """Bidirectional parity + Ed25519 signature verification across BookV2 and all delegation sidecar tables."""
        errors: List[str] = []
        entry_reasons: Dict[str, Dict[str, Any]] = {}
        entry_posted: Dict[str, str] = {}
        for row in cur.execute("SELECT entry_id, canonical_json FROM entries WHERE tenant_id=?", (self.tenant_id,)):
            payload = json.loads(row["canonical_json"])
            eid = str(row["entry_id"])
            entry_reasons[eid] = json.loads(payload["reason"])
            entry_posted[eid] = str(payload["posted_at"])

        for row in cur.execute("SELECT mandate_id, payload_json, digest_sha256, book_entry_id FROM bd_mandates WHERE tenant_id=?", (self.tenant_id,)):
            recomp = _sha256_hex(row["payload_json"])
            reason = entry_reasons.get(row["book_entry_id"])
            if recomp != row["digest_sha256"] or reason is None or reason.get("digest_sha256") != row["digest_sha256"]:
                errors.append(f"Sidecar parity mismatch on bd_mandates['{row['mandate_id']}']")

        for row in cur.execute("SELECT action_id, lease_id, tool_tx_id, book_entry_id FROM bd_receipts WHERE tenant_id=?", (self.tenant_id,)):
            reason = entry_reasons.get(row["book_entry_id"])
            if reason is None or reason.get("lease_id") != row["lease_id"] or reason.get("tool_tx_id") != row["tool_tx_id"]:
                errors.append(f"Sidecar parity mismatch on bd_receipts['{row['action_id']}']")

        for table, id_col, link_col in (
            ("bd_activations", "mandate_id", "book_entry_id"),
            ("bd_revocations", "revocation_id", "book_entry_id"),
            ("bd_reviews", "review_id", "book_entry_id"),
            ("bd_discharges", "discharge_id", "book_entry_id"),
            ("bd_incidents", "incident_id", "owed_entry_id"),
            ("bd_gate_decisions", "decision_id", "book_entry_id"),
        ):
            for row in cur.execute(f"SELECT {id_col}, {link_col} FROM {table} WHERE tenant_id=?", (self.tenant_id,)):
                if row[link_col] not in entry_reasons:
                    errors.append(f"Missing BookV2 link on {table}['{row[id_col]}']")

        errors.extend(self._verify_actions_and_meta_parity_in_tx(cur, entry_reasons, entry_posted))
        errors.extend(self._verify_book_to_sidecar_counts_in_tx(cur, entry_reasons))
        errors.extend(self._verify_delegation_signatures_in_tx(cur))
        return errors

    @staticmethod
    def _collect_unreceipted_tool_calls(
        protected_tools: Sequence[CapabilityProtectedTool], recorded_leases: Set[str]
    ) -> List[Dict[str, Any]]:
        return [
            item
            for tool in protected_tools
            for item in tool.execution_log
            if item["lease_id"] not in recorded_leases
        ]

    @staticmethod
    def _collect_crash_limbo_leases(
        protected_tools: Sequence[CapabilityProtectedTool],
    ) -> List[Dict[str, Any]]:
        return [
            dict(row)
            for tool in protected_tools
            for exec_leases in ({item["lease_id"] for item in tool.execution_log},)
            for row in tool.consumed_leases
            if row["lease_id"] not in exec_leases
        ]

    @staticmethod
    def _check_single_tool_policy_attestations(
        tool: CapabilityProtectedTool,
        book_cpg_by_lease: Dict[str, Dict[str, Any]],
    ) -> List[str]:
        mismatches: List[str] = []
        attested_leases: Set[str] = set()
        for att in tool.policy_attestations:
            lid = str(att["lease_id"])
            attested_leases.add(lid)
            if int(att["gate_code"]) != 0:
                mismatches.append(f"Non-admitted tool policy attestation on lease '{lid}': {att['gate_name']}")
            if lid in book_cpg_by_lease:
                bc = book_cpg_by_lease[lid]
                if str(att["decision_sha256"]) != str(bc.get("decision_sha256")) or str(att["wasm_sha256"]) != str(bc.get("wasm_sha256")):
                    mismatches.append(f"Tool policy attestation mismatch vs BookV2 on lease '{lid}'")
        for ex in tool.execution_log:
            lid = str(ex["lease_id"])
            if lid in book_cpg_by_lease and lid not in attested_leases:
                mismatches.append(
                    f"Missing tool-side policy attestation for gated lease '{lid}' on tool '{tool.tool_name}'"
                )
        return mismatches

    def _collect_policy_attestation_mismatches_in_tx(
        self, cur: sqlite3.Cursor, protected_tools: Sequence[CapabilityProtectedTool]
    ) -> List[str]:
        if not protected_tools:
            return []
        book_cpg_by_lease: Dict[str, Dict[str, Any]] = {}
        for row in cur.execute("SELECT canonical_json FROM entries WHERE tenant_id=?", (self.tenant_id,)):
            reason = json.loads(json.loads(row["canonical_json"])["reason"])
            if reason.get("stage") == "ACTION_LEASED" and "compiled_policy_gate" in reason:
                book_cpg_by_lease[str(reason["lease_id"])] = reason["compiled_policy_gate"]
        mismatches: List[str] = []
        for tool in protected_tools:
            mismatches.extend(self._check_single_tool_policy_attestations(tool, book_cpg_by_lease))
        return mismatches

    @staticmethod
    def _classify_action_standing(
        st: str,
        aid: str,
        incident_ids: Set[str],
        unable_ids: Set[str],
        forgiven_ids: Set[str],
    ) -> str:
        standing = "EMPTY"
        if aid in incident_ids:
            standing = "CONFLICT"
        elif aid in unable_ids or aid in forgiven_ids:
            standing = "EMPTY"
        elif st == "DISCHARGED":
            standing = "RED"
        elif st in ("HALTED", "REVIEWED_FLAGGED", "DISCHARGED_BREACH"):
            standing = "GREY"
        return standing

    def audit_book(self, protected_tools: Sequence[CapabilityProtectedTool] = ()) -> Dict[str, Any]:
        """Full deterministic replay: BookV2 integrity + bidirectional sidecar & signature parity + fail-closed checkpoint + tool cross-check."""
        book_report = self.book.verify_book()
        with self.book._lock:
            cur = self.book._conn.cursor()
            mandates = cur.execute("SELECT mandate_id FROM bd_mandates WHERE tenant_id=? ORDER BY mandate_id", (self.tenant_id,)).fetchall()
            actions = cur.execute("SELECT action_id, lease_id, status FROM bd_actions WHERE tenant_id=? ORDER BY action_id", (self.tenant_id,)).fetchall()
            receipts = cur.execute("SELECT action_id, lease_id, tool_tx_id FROM bd_receipts WHERE tenant_id=?", (self.tenant_id,)).fetchall()
            reviews = cur.execute("SELECT action_id, outcome FROM bd_reviews WHERE tenant_id=? ORDER BY recorded_at ASC", (self.tenant_id,)).fetchall()
            incidents = cur.execute("SELECT incident_id, action_id, reason FROM bd_incidents WHERE tenant_id=?", (self.tenant_id,)).fetchall()
            discharges = cur.execute(
                "SELECT action_id, mode, breach_preserved, retroactive_authority_granted FROM bd_discharges WHERE tenant_id=?",
                (self.tenant_id,),
            ).fetchall()
            sidecar_errors = self._verify_sidecar_parity_in_tx(cur)
            policy_att_errors = self._collect_policy_attestation_mismatches_in_tx(cur, protected_tools)

        recorded_leases = {r["lease_id"] for r in receipts}
        unreceipted_tool_calls = self._collect_unreceipted_tool_calls(protected_tools, recorded_leases)
        crash_limbo_leases = self._collect_crash_limbo_leases(protected_tools)

        checkpoint_ok = True
        checkpoint_seq = None
        if self.checkpoint_verifier is not None:
            latest = self._get_checkpoint_latest()
            if latest is None:
                checkpoint_ok = (book_report.entry_count == 0)
            else:
                checkpoint_seq = latest.seq_no
                checkpoint_ok = bool(
                    book_report.ok
                    and latest.seq_no == book_report.entry_count
                    and latest.tip_chain_hash == book_report.head_chain_hash
                )

        incident_ids = {str(inc["action_id"]) for inc in incidents}
        unable_ids = {str(rv["action_id"]) for rv in reviews if rv["outcome"] == "unable_to_verify"}
        forgiven_ids = {str(d["action_id"]) for d in discharges if d["mode"] == "forgiven"}
        action_standing: Dict[str, str] = {
            str(a["action_id"]): self._classify_action_standing(
                str(a["status"]), str(a["action_id"]), incident_ids, unable_ids, forgiven_ids
            )
            for a in actions
        }
        for inc in incidents:
            action_standing[str(inc["action_id"])] = "CONFLICT"
        for limbo in crash_limbo_leases:
            action_standing[str(limbo["action_id"])] = "CONFLICT"

        tools_cross_checked = bool(protected_tools)
        ledger_integrity_ok = bool(book_report.ok and checkpoint_ok and not sidecar_errors)
        breach_free = len(incidents) == 0
        off_the_books_clean: Optional[bool] = (
            bool(len(unreceipted_tool_calls) == 0 and len(crash_limbo_leases) == 0 and not policy_att_errors)
            if tools_cross_checked
            else None
        )
        all_ok = bool(
            ledger_integrity_ok
            and breach_free
            and (off_the_books_clean is not False)
        )

        summary = {
            "tenant_id": self.tenant_id,
            "book_v2_ok": book_report.ok,
            "book_v2_entries": book_report.entry_count,
            "book_v2_tip_chain_hash": book_report.head_chain_hash,
            "sidecar_parity_ok": not sidecar_errors,
            "sidecar_errors": sidecar_errors,
            "policy_attestation_errors": policy_att_errors,
            "ledger_integrity_ok": ledger_integrity_ok,
            "checkpoint_ok": checkpoint_ok,
            "checkpoint_seq_no": checkpoint_seq,
            "mandates_count": len(mandates),
            "actions_count": len(actions),
            "receipts_count": len(receipts),
            "incidents_count": len(incidents),
            "breach_free": breach_free,
            "discharges": [dict(d) for d in discharges],
            "unreceipted_tool_calls": unreceipted_tool_calls,
            "crash_limbo_leases": crash_limbo_leases,
            "off_the_books_clean": off_the_books_clean,
            "unable_to_verify_actions": sorted(unable_ids),
            "forgiven_actions": sorted(forgiven_ids),
            "tools_cross_checked": tools_cross_checked,
            "action_carroll_standing": action_standing,
            "all_ok": all_ok,
        }
        summary["audit_sha256"] = _sha256_hex(_canonical_json_dumps(summary))
        return summary
