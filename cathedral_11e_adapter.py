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
       - Verifies multi-hop Ed25519 `DelegationMandate` chains (`principal -> service -> agent`)
         with strict monotonic capability attenuation (ceiling, accounts, expiry, pinned Axis-9
         policy versions, and temporal revocation).
       - Enforces SQLite nonce uniqueness (replay/reuse refusal) and cumulative account spend caps.
       - Books Cathedral's pre-execution Decision Receipt as an immutable, bilaterally signed
         Ed25519 `EntryV2` (`forgiveness = "owed"`) while storing ZERO private keys.

  2. Seam 2 — Protected Outcome Settlement / Authorized Abort (`"settled"` | `"forgiven"`):
       - Discharges the open Decision Receipt reservation once-only upon execution outcome.
       - Blocks authorization reuse, over-settlement, trajectory drift (Axis 10), and unauthorized
         agent self-forgiveness (an autonomous agent cannot forgive its own unexecuted obligation
         unless every mandate hop expressly grants `allow_forgiveness = True` or the Principal
         countersigns directly).

  3. Seam 3 — External Anti-Rollback Checkpoint Verifier (`ExternalCheckpointVerifier`):
       - Mirrors `checkpoint_verifier_server.py`: external append-only checkpoint store that
         verifies forward hash-chain continuity from prior checkpoints and rejects history
         rollback, truncation, or forks.

  4. Seam 4 — CGA-001 Governance Debt Register (`generate_cga001_debt_register`):
       - Operationalizes Cathedral's Governance Debt definition ("decisions that cannot be
         properly verified, reconstructed, or justified") by scanning full GENESIS replay,
         unclosed `'owed'` decision reservations, and symmetric Axis-9 policy definition drift.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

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
)
from nf11_francotrope import (
    DelegationMandate,
    FrancotropeBook,
    FrancotropeEntry,
)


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
    keys, stores historical `(seq_no, tip_chain_hash)` checkpoints, and rejects any rollback,
    history rewrite, sequence regression, or forked chain tip.
    """

    def __init__(self, pinned_gate_pubkey_sha256: str) -> None:
        self.pinned_gate_pubkey_sha256 = _require_non_empty_str(
            pinned_gate_pubkey_sha256, "pinned_gate_pubkey_sha256"
        ).lower()
        self._history: List[CheckpointAnchor] = []
        self._chain_hashes_by_seq: Dict[int, str] = {0: GENESIS_CHAIN_HASH}

    @property
    def latest(self) -> Optional[CheckpointAnchor]:
        return self._history[-1] if self._history else None

    def submit_checkpoint(
        self,
        anchor: CheckpointAnchor,
        entry_chain_proof: Optional[Sequence[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """
        Verify and append a new checkpoint anchor.

        If `entry_chain_proof` is supplied (the slice of entries since the last anchored
        `seq_no`), recomputes every intermediate `chain_hash` link deterministically to
        prove the new tip extends the previously anchored tip with zero rollback or tampering.
        """
        if anchor.gate_pubkey_sha256.lower() != self.pinned_gate_pubkey_sha256:
            raise Rejected("ExternalVerifier: Gate public-key fingerprint mismatch")

        prev_seq = self._history[-1].seq_no if self._history else 0
        prev_hash = self._chain_hashes_by_seq[prev_seq]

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

        if entry_chain_proof is not None:
            running_seq = prev_seq
            running_prev = prev_hash
            for row in entry_chain_proof:
                running_seq += 1
                if int(row["seq_no"]) != running_seq:
                    raise Rejected(
                        f"ExternalVerifier: Proof sequence gap (expected {running_seq}, got {row['seq_no']})"
                    )
                if row["prev_chain_hash"] != running_prev:
                    raise Rejected(
                        f"ExternalVerifier: Proof broken at seq_no={running_seq} (history rewrite/rollback)"
                    )
                recomputed = FrancotropeBook._compute_chain_hash(
                    row["prev_chain_hash"],
                    running_seq,
                    row["receipt_sha256"],
                    row["signatures_json"],
                )
                if recomputed != row["chain_hash"]:
                    raise Rejected(f"ExternalVerifier: Tampered chain_hash at seq_no={running_seq}")
                running_prev = recomputed
                self._chain_hashes_by_seq[running_seq] = recomputed

            if running_seq != anchor.seq_no or running_prev != anchor.tip_chain_hash:
                raise Rejected("ExternalVerifier: Proof slice does not reach claimed anchor tip")
        else:
            self._chain_hashes_by_seq[anchor.seq_no] = anchor.tip_chain_hash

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
                    UNIQUE (tenant_id, action_id)
                );

                CREATE TABLE IF NOT EXISTS cathedral_account_quotas (
                    tenant_id TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    unit TEXT NOT NULL,
                    max_cumulative_minor INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, account_id, unit)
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
                """
            )

    def close(self) -> None:
        self.book.close()

    def set_account_spend_quota(self, account_id: str, unit: str, max_cumulative_minor: int) -> None:
        """Configure a cumulative policy spend ceiling enforced prior to Decision Receipt issuance."""
        aid = _require_non_empty_str(account_id, "account_id")
        u = _require_non_empty_str(unit, "unit")
        cap = _require_pos_int_minor(max_cumulative_minor, "max_cumulative_minor")
        with self.book._lock:
            self.book._conn.execute(
                """
                INSERT INTO cathedral_account_quotas(tenant_id, account_id, unit, max_cumulative_minor)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(tenant_id, account_id, unit)
                DO UPDATE SET max_cumulative_minor=excluded.max_cumulative_minor
                """,
                (self.book.tenant_id, aid, u, cap),
            )

    def get_account_committed_minor(self, account_id: str, unit: str) -> int:
        """Return active committed + settled spend (excluding forgiven obligations) for quota checks."""
        with self.book._lock:
            rows = self.book._conn.execute(
                """
                SELECT principal_minor, status FROM obligations
                WHERE tenant_id=? AND creditor_account=? AND unit=?
                """,
                (self.book.tenant_id, account_id, unit),
            ).fetchall()
            return sum(int(r["principal_minor"]) for r in rows if r["status"] != "FORGIVEN")

    # ------------------------------------------------------------------ Seam 1: Admissibility

    def prepare_decision_draft(
        self,
        proposal: ActionOpProposal,
        *,
        provenance: str = "GENESIS",
    ) -> FrancotropeEntry:
        """
        Evaluate nonce uniqueness and cumulative account policy quota, returning an UNSIGNED
        `FrancotropeEntry` (`Axis 11 = "owed"`) ready for Proposer + Gate Ed25519 signing.
        """
        with self.book._lock:
            cur = self.book._conn.cursor()
            dup_nonce = cur.execute(
                "SELECT decision_entry_id FROM cathedral_nonces WHERE tenant_id=? AND nonce=?",
                (self.book.tenant_id, proposal.nonce),
            ).fetchone()
            if dup_nonce is not None:
                raise Rejected(
                    f"Cathedral nonce '{proposal.nonce}' already used by '{dup_nonce['decision_entry_id']}' "
                    "(authorization replay refused)"
                )

            quota_row = cur.execute(
                """
                SELECT max_cumulative_minor FROM cathedral_account_quotas
                WHERE tenant_id=? AND account_id=? AND unit=?
                """,
                (self.book.tenant_id, proposal.principal_account_id, proposal.unit),
            ).fetchone()
            if quota_row is not None:
                committed = self.get_account_committed_minor(
                    proposal.principal_account_id, proposal.unit
                )
                if committed + proposal.budget_minor > int(quota_row["max_cumulative_minor"]):
                    raise Rejected(
                        f"Policy quota exceeded on '{proposal.principal_account_id}': "
                        f"committed {committed} + requested {proposal.budget_minor} > "
                        f"quota {quota_row['max_cumulative_minor']} {proposal.unit}"
                    )

        author_id = proposal.proposer_party_id or proposal.principal_party_id
        delegations: Tuple[Tuple[str, Tuple[str, ...]], ...] = ()
        if proposal.delegation_mandate_ids:
            delegations = ((proposal.principal_party_id, tuple(proposal.delegation_mandate_ids)),)

        momentum = (
            proposal.expected_settlement_minor
            if proposal.expected_settlement_minor is not None
            else proposal.budget_minor
        )

        entry = EntryV2(
            entry_id=f"dec-{proposal.action_id}",
            debit_account=proposal.principal_account_id,
            credit_account=self.gate_escrow_account_id,
            amount_minor=proposal.budget_minor,
            unit=proposal.unit,
            posted_at=proposal.proposed_at_utc,
            provenance=provenance,
            author=author_id,
            reason=f"[Cathedral:ActionOp={proposal.tool_name}|nonce={proposal.nonce}] {proposal.reason}",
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

    def commit_signed_decision(
        self,
        proposal: ActionOpProposal,
        signed_draft: FrancotropeEntry,
    ) -> Dict[str, Any]:
        """
        Verify bilateral Ed25519 signatures + DelegationMandate chain + all 11 axes,
        book the `owed` reservation, and burn the SQLite nonce atomically.
        """
        expected_id = f"dec-{proposal.action_id}"
        if signed_draft.entry.entry_id != expected_id:
            raise Rejected(f"Decision draft entry_id '{signed_draft.entry.entry_id}' != '{expected_id}'")
        if signed_draft.entry.forgiveness != "owed":
            raise Rejected("Pre-execution Decision Receipt must post with Axis 11 forgiveness='owed'")

        with self.book._lock:
            dup = self.book._conn.execute(
                "SELECT 1 FROM cathedral_nonces WHERE tenant_id=? AND (nonce=? OR action_id=?)",
                (self.book.tenant_id, proposal.nonce, proposal.action_id),
            ).fetchone()
            if dup is not None:
                raise Rejected(f"Replay refused: nonce '{proposal.nonce}' or action '{proposal.action_id}' exists")

            quota_row = self.book._conn.execute(
                """
                SELECT max_cumulative_minor FROM cathedral_account_quotas
                WHERE tenant_id=? AND account_id=? AND unit=?
                """,
                (self.book.tenant_id, proposal.principal_account_id, proposal.unit),
            ).fetchone()
            if quota_row is not None:
                committed = self.get_account_committed_minor(
                    proposal.principal_account_id, proposal.unit
                )
                if committed + signed_draft.entry.amount_minor > int(quota_row["max_cumulative_minor"]):
                    raise Rejected("Policy spend quota exceeded at commit time")

            receipt_info = self.book.post_francotrope(signed_draft)
            self.book._conn.execute(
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
            return receipt_info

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
    ) -> FrancotropeEntry:
        """
        Build an UNSIGNED post-execution outcome draft (`"settled"` on `EXECUTED` or
        `"forgiven"` on `ABORTED_FORGIVEN`) discharging `decision_entry_id` once-only.
        """
        if outcome_status not in ("EXECUTED", "ABORTED_FORGIVEN"):
            raise Rejected(
                f"Unknown outcome_status {outcome_status!r}; expected 'EXECUTED' or 'ABORTED_FORGIVEN'"
            )

        ob = self.book.get_obligation(decision_entry_id)
        if ob["remaining_minor"] <= 0 or ob["status"] in ("SETTLED", "FORGIVEN"):
            raise Rejected(
                f"Authorization reuse / double-outcome refused: '{decision_entry_id}' is already {ob['status']}"
            )
        dec_entry = self.book.get_entry(decision_entry_id)

        with self.book._lock:
            cred_owner = self.book._conn.execute(
                "SELECT owner_party_id FROM accounts WHERE tenant_id=? AND account_id=?",
                (self.book.tenant_id, ob["creditor_account"]),
            ).fetchone()["owner_party_id"]

        delegations: Tuple[Tuple[str, Tuple[str, ...]], ...] = ()
        if delegation_mandate_ids:
            delegations = ((cred_owner, tuple(delegation_mandate_ids)),)

        if outcome_status == "ABORTED_FORGIVEN":
            e_forg = self.book.prepare_forgiveness_draft(
                obligation_id=decision_entry_id,
                author=author_party_id,
                reason=f"[Cathedral:Outcome=ABORTED_FORGIVEN] {outcome_reason}",
                posted_at=completed_at_utc,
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
            posted_at=completed_at_utc,
            provenance=decision_entry_id,
            author=author_party_id,
            reason=f"[Cathedral:Outcome=EXECUTED] {outcome_reason}",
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
        return self.book.post_francotrope(signed_outcome)

    # ------------------------------------------------------------------ Seam 3: Replayability / Checkpoints

    def export_checkpoint_anchor(self, since_seq_no: int = 0) -> Tuple[CheckpointAnchor, List[Dict[str, Any]]]:
        """
        Export an immutable `CheckpointAnchor` plus the raw hash-chain proof slice
        `(since_seq_no, tip_seq_no]` for Cathedral's external `checkpoint_verifier_server.py`.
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
        Generate Cathedral's `CGA-001` Governance Debt Register across three deterministic lenses:
          1. Full `GENESIS` cryptographic & 11-axis replay (`verify_francotrope_book`).
          2. Orphaned / unclosed pre-execution Decision Receipts still standing `'owed'`.
          3. Symmetric Axis-9 policy definition drift against `active_policy_version`.
        """
        v_rep = self.book.verify_francotrope_book()
        unsettled: List[Dict[str, Any]] = []
        drifted: List[Dict[str, Any]] = []

        with self.book._lock:
            cur = self.book._conn.cursor()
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
                    unsettled.append(
                        {
                            "debt_type": "UNSETTLED_DECISION_RECEIPT",
                            "decision_entry_id": r["obligation_entry_id"],
                            "principal_account": r["creditor_account"],
                            "remaining_minor": rem,
                            "unit": r["unit"],
                            "status": r["status"],
                        }
                    )

            entry_ids = [
                r["entry_id"]
                for r in cur.execute(
                    "SELECT entry_id FROM entries WHERE tenant_id=? ORDER BY seq_no ASC",
                    (self.book.tenant_id,),
                ).fetchall()
            ]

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

        total_debt = len(unsettled) + len(drifted) + len(v_rep.errors)
        report_payload = {
            "schema": "cathedral.cga001.11e.v1",
            "tenant_id": self.book.tenant_id,
            "active_policy_version": active_policy_version,
            "replay_verified": v_rep.ok,
            "total_entries": v_rep.entry_count,
            "tip_chain_hash": v_rep.head_chain_hash,
            "unsettled_decisions": unsettled,
            "policy_drift_findings": drifted,
            "integrity_errors": list(v_rep.errors),
            "total_governance_debt_items": total_debt,
            "debt_free": total_debt == 0 and v_rep.ok,
        }
        digest = _sha256_hex(_canonical_json_dumps(report_payload))

        return CGA001DebtReport(
            tenant_id=self.book.tenant_id,
            active_policy_version=active_policy_version,
            replay_verified=v_rep.ok,
            total_entries=v_rep.entry_count,
            tip_chain_hash=v_rep.head_chain_hash,
            unsettled_decisions=tuple(unsettled),
            policy_drift_findings=tuple(drifted),
            integrity_errors=v_rep.errors,
            total_governance_debt_items=total_debt,
            debt_free=(total_debt == 0 and v_rep.ok),
            report_sha256=digest,
        )


def sign_francotrope_draft(draft: FrancotropeEntry, *keypairs: PartyKeypair) -> FrancotropeEntry:
    """Out-of-process helper attaching one or more detached Ed25519 signatures to an unsigned draft."""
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
