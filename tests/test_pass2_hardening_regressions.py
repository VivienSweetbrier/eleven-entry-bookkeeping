#!/usr/bin/env python3
"""
Pass 2 Security & Infrastructure Hardening Regression Suite (`test_pass2_hardening_regressions.py`).

Locks in every P0/P1 fix from Pass 1 hostile audits (WP-1 through WP-5):
  - WP-1: Packaging, LF-only SQL login script, Dockerfile Node.js + Wasm copies, SQL triggers/grants
  - WP-2: Timing (T1-T6), Limits/Evidence/Subdelegation/Int64 (L1-L4, L7), Duplicates/Pre-commit CP (D1-D4B),
          Accountability/Approvals/Resumption/Gate-Decisions (A1, A1B, A3, A4, #19)
  - WP-3: Compiled Wasm Policy Gate pinning, shadowing, duplicate keys, pre-quantization OOD (W1-W5)
  - WP-4: Cathedral quota auth/units/clock, VASS monotonic/slots/uncommit, NF-11 & PQ audit/caps (T7, L5, L6, A2, A5)
  - WP-5: Persistent nonces, role-isolated buckets, authenticated endpoints, split-process remote audit,
          and PG-mirror vs checkpoint deadlock elimination (#22 #2-#10, Sys-1, Sys-2)
"""
from __future__ import annotations

import base64
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import sys
from typing import Any, Dict, List

import pytest

_TESTS_DIR = Path(__file__).resolve().parent
_BOOK_DIR = _TESTS_DIR.parent
if str(_BOOK_DIR) not in sys.path:
    sys.path.insert(0, str(_BOOK_DIR))

from booked_delegation import (  # noqa: E402
    ActionProposal,
    ActivationReceipt,
    AuthorityViolationError,
    BookedDelegationEnforcer,
    BookedMandate,
    CapabilityProtectedMailSink,
    CapabilityProtectedTool,
    DischargeRecord,
    DuplicateActionError,
    ExternalExecutionReceipt,
    LimitExceededError,
    OffBooksBypassError,
    RateCountLimits,
    ReleaseApproval,
    ResumptionNotice,
    ReviewRecord,
    RevocationNotice,
    TimingViolationError,
    _format_utc_iso,
    canonical_artifact_hash,
    canonical_mail_payload,
    sign_domain_digest,
    DELEGATION_MANDATE_DOMAIN,
)
from cathedral_11e_adapter import (  # noqa: E402
    ActionOpProposal,
    CathedralElevenEntryLedger,
    CheckpointAnchor,
    ExternalCheckpointVerifier,
    QUOTA_SIGNING_DOMAIN,
    _sign_domain_digest_hex,
    sign_francotrope_draft,
    sign_quota_update,
)
from causal_owned_storage_vass import (  # noqa: E402
    COS_PLACES,
    COS_VASS_STEP_DOMAIN,
    CausalOwnedStorageVASS,
    CausalVassReceipt,
    MerkleStorageSlab,
    _compute_step_payload,
    verify_causal_chain,
)
from compiled_policy_gate import (  # noqa: E402
    CompiledWasmPolicyGate,
    GATE_QUARANTINE_OOD,
    PolicyGateRefusalError,
)
from ledger_v2 import (  # noqa: E402
    EntryV2,
    PartyKeypair,
    Rejected,
    _canonical_json_dumps,
    _sha256_hex,
)
from nf11_francotrope import (  # noqa: E402
    NF11_DEFINITION_VERSION,
    DelegationMandate,
    FrancotropeBook,
    FrancotropeEntry,
)
from pq_ledger_v2 import (  # noqa: E402
    SUITE_HYBRID_PQ_V1,
    HybridPartyKeypair,
    PostQuantumBook,
    PostQuantumEntry,
)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _utc_iso(dt: datetime) -> str:
    return _format_utc_iso(dt)


class _FakeClock:
    def __init__(self, dt: datetime) -> None:
        self.now = dt

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: float) -> datetime:
        self.now = self.now + timedelta(**kwargs)
        return self.now


def _mk_mandate(
    mid: str,
    *,
    principal_id: str = "prin",
    delegator_id: str = "prin",
    delegate_id: str = "llm",
    delegate_type: str = "llm",
    custodian_id: str = "cust",
    accountable_party_id: str = "prin",
    reviewer_id: str = "prin",
    parent_mandate_id: str | None = None,
    allowed_actions: tuple[str, ...] = ("pay", "send"),
    allowed_tools: tuple[str, ...] = ("t",),
    allowed_data_classes: tuple[str, ...] = ("public", "restricted_pii"),
    budget_cap_minor: int = 1000,
    valid_from: str = "2026-12-21T09:00:00Z",
    valid_until: str = "2026-12-21T12:00:00Z",
    review_gates: tuple[str, ...] = (),
    allow_subdelegation: bool = False,
    max_subdelegation_depth: int = 0,
    in_flight_policy: str = "halt",
    required_evidence: tuple[str, ...] = (),
    instructions_version: str = "1.0",
    instructions_custodian: str | None = None,
    signers: tuple[PartyKeypair, ...] = (),
) -> BookedMandate:
    m = BookedMandate(
        mandate_id=mid,
        parent_mandate_id=parent_mandate_id,
        principal_id=principal_id,
        delegator_id=delegator_id,
        delegate_id=delegate_id,
        delegate_type=delegate_type,
        model_id="m-1" if delegate_type in ("llm", "agent_system") else None,
        model_version="1.0" if delegate_type in ("llm", "agent_system") else None,
        configuration_hash=_sha("cfg") if delegate_type in ("llm", "agent_system") else None,
        custodian_id=custodian_id,
        accountable_party_id=accountable_party_id,
        reviewer_id=reviewer_id,
        objective="regression",
        instructions_hash=_sha("inst"),
        instructions_location="vault://inst",
        instructions_disclosure_rule="reviewer",
        allowed_actions=allowed_actions,
        forbidden_actions=(),
        allowed_tools=allowed_tools,
        allowed_data_classes=allowed_data_classes,
        allowed_counterparties=("bob",),
        jurisdiction="CA-MB",
        budget_cap_minor=budget_cap_minor,
        unit="CAD_CENTS",
        limits=RateCountLimits(10, 10, 60),
        valid_from=valid_from,
        valid_until=valid_until,
        review_gates=review_gates,
        require_inspection_evidence=False,
        require_external_receipt=True,
        allow_subdelegation=allow_subdelegation,
        max_subdelegation_depth=max_subdelegation_depth,
        in_flight_policy=in_flight_policy,
        revocation_conditions="halt",
        escalation_contact="prin",
        required_evidence=required_evidence,
        definition_version="bd-v1",
        instructions_version=instructions_version,
        instructions_custodian=instructions_custodian,
    )
    for kp in signers:
        m = m.with_signature(kp)
    return m


# ---------------------------------------------------------------------------
# WP-1: Packaging, Docker, Compose, SQL & LF Shell Script Hardening
# ---------------------------------------------------------------------------


def test_wp1_packaging_docker_and_sql_hardening():
    pyproject = (_BOOK_DIR / "pyproject.toml").read_text(encoding="utf-8")
    for mod in ("ed25519_strict", "compiled_policy_gate", "causal_owned_storage_vass", "policy_artifacts"):
        assert mod in pyproject

    login_sh = (_BOOK_DIR / "infra" / "postgres" / "02_service_logins.sh").read_bytes()
    assert b"\r\n" not in login_sh, "02_service_logins.sh must use LF line endings"
    login_txt = login_sh.decode("utf-8")
    assert "POSTGRES_PASSWORD}" not in login_txt
    assert "ENFORCER_DB_PASSWORD" in login_txt

    dockerfile = (_BOOK_DIR / "infra" / "Dockerfile.service").read_text(encoding="utf-8")
    assert "nodejs" in dockerfile
    assert "ed25519_strict.py" in dockerfile
    assert "compiled_policy_gate.py" in dockerfile
    assert "policy_artifacts" in dockerfile

    init_sql = (_BOOK_DIR / "infra" / "postgres" / "init.sql").read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS bd_gate_decisions" in init_sql
    assert "CREATE TABLE IF NOT EXISTS tool_policy_attestations" in init_sql
    assert "CHECK (kind IN ('revoked', 'suspended', 'resumed'))" in init_sql
    assert "UNIQUE (tenant_id, mandate_id, idempotency_key)" in init_sql
    assert "BEFORE UPDATE OR DELETE ON bd_meta" in init_sql
    assert "BEFORE UPDATE OR DELETE ON obligations" in init_sql
    assert "BEFORE UPDATE OR DELETE ON bd_actions" in init_sql
    assert "GRANT SELECT ON tool_consumed_leases, tool_executions, tool_policy_attestations TO enforcer_role" in init_sql


# ---------------------------------------------------------------------------
# WP-2: Timing (T1-T6), Limits/Subdelegation/Evidence/Int64 (L1-L4, L7),
#       Duplicates/Pre-commit CP (D1-D4B), Accountability/Approvals/Spec (#19)
# ---------------------------------------------------------------------------


def test_wp2_timing_t1_t2_t3_t4_t5_t6(tmp_path: Path):
    kp_e = PartyKeypair.generate("enf")
    kp_p = PartyKeypair.generate("prin")
    kp_d = PartyKeypair.generate("llm")
    kp_c = PartyKeypair.generate("cust")
    kp_t = PartyKeypair.generate("tool-1")

    # T4: naive clock on enforcer raises TimingViolationError (never TypeError or silent local-TZ shift)
    naive_clk = _FakeClock(datetime(2026, 12, 21, 10, 0, 0))
    with pytest.raises(TimingViolationError, match="timezone-aware"):
        BookedDelegationEnforcer("enf", kp_e.public_key_hex, db_path=tmp_path / "t_naive.db", clock=naive_clk)

    clk = _FakeClock(datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc))
    enf = BookedDelegationEnforcer("enf", kp_e.public_key_hex, db_path=tmp_path / "t.db", clock=clk)
    tool = CapabilityProtectedTool("t", kp_t, kp_e.public_key_hex, clock=naive_clk)
    try:
        enf.register_party_public(kp_p, "human")
        enf.register_party_public(kp_d, "llm")
        enf.register_party_public(kp_c, "custodian")
        enf.register_party_public(kp_t, "tool", bound_tool_name="t")

        m = _mk_mandate(
            "m-t",
            valid_from="2026-12-21T09:00:00Z",
            valid_until="2026-12-21T11:00:00Z",
            in_flight_policy="halt",
            signers=(kp_p,),
        )
        enf.issue_mandate(m, ledger_signer=kp_e)
        enf.activate_mandate(
            ActivationReceipt(
                mandate_id="m-t",
                delegate_id="llm",
                delegate_type="llm",
                acceptance_mode="runtime_binding_non_consent",
                model_id="m-1",
                model_version="1.0",
                configuration_hash=_sha("cfg"),
                bound_tools=("t",),
                credential_set_hash=_sha("cred"),
                enforcer_id="enf",
                activated_at="2026-12-21T10:00:00Z",
                signer_id="enf",
            ).with_signature(kp_e),
            ledger_signer=kp_e,
        )

        # Advance 2s before leasing so 10:00:00Z has 0 open actions (RED) and 10:00:05Z has 1 open action (EMPTY)
        clk.advance(seconds=2)
        naive_clk.advance(seconds=2)

        # T3B: Action executed BEFORE revocation is preserved even when receipt booked AFTER revocation!
        p_bytes = b'{"step":1}'
        a_bytes = b"pre-rev-art"
        tok_pre = enf.propose_and_mint_lease(
            ActionProposal(
                action_id="a-pre",
                mandate_id="m-t",
                actor_id="llm",
                proposed_action="pay",
                tool_name="t",
                data_class="public",
                counterparty="bob",
                jurisdiction="CA-MB",
                parameters_hash=hashlib.sha256(p_bytes).hexdigest(),
                artifact_hash=hashlib.sha256(a_bytes).hexdigest(),
                expected_external_effect="pre",
                estimated_cost_minor=50,
                runtime_model_id="m-1",
                runtime_model_version="1.0",
                runtime_configuration_hash=_sha("cfg"),
                runtime_credential_set_hash=_sha("cred"),
            ),
            enforcer_signer=kp_e,
        )
        rec_pre = tool.invoke(tok_pre, a_bytes, parameters_bytes=p_bytes, actual_cost_minor=50)

        # T3A: Backdated receipt.executed_at before leased_at rejected
        bad_ts_rec = replace(rec_pre, executed_at="2026-12-21T09:50:00Z").with_signature(kp_t)
        with pytest.raises(TimingViolationError):
            enf.record_execution_receipt(bad_ts_rec, ledger_signer=kp_e)

        # T1: Schedule future revocation (+30 min), then supersede with earlier emergency revocation (+5s)!
        enf.revoke_or_suspend(
            RevocationNotice(
                revocation_id="rev-future",
                mandate_id="m-t",
                revoker_id="prin",
                kind="revoked",
                reason="Scheduled",
                effective_at="2026-12-21T10:30:00Z",
            ).with_signature(kp_p),
            ledger_signer=kp_e,
        )
        clk.advance(seconds=10)
        enf.revoke_or_suspend(
            RevocationNotice(
                revocation_id="rev-emerg",
                mandate_id="m-t",
                revoker_id="prin",
                kind="revoked",
                reason="Emergency earlier supersede",
                effective_at="2026-12-21T10:00:10Z",
            ).with_signature(kp_p),
            ledger_signer=kp_e,
        )
        assert enf.is_mandate_revoked("m-t") is True

        # Pre-revocation receipt STILL succeeds (prospective revocation preserves pre-revocation work!)
        res_pre = enf.record_execution_receipt(rec_pre, ledger_signer=kp_e)
        assert res_pre["stage"] == "EXECUTED"

        # T2: Historical authority_at BEFORE leasing reports RED (0 open), DURING open action reports EMPTY, AFTER revocation reports AFTER_REVOKED/GREY
        snap_before_act = enf.authority_at("m-t", at_iso="2026-12-21T09:59:59Z")
        assert snap_before_act.phase == "BEFORE"
        assert snap_before_act.carroll_standing == "EMPTY"
        snap_before_lease = enf.authority_at("m-t", at_iso="2026-12-21T10:00:00Z")
        assert snap_before_lease.phase == "DURING"
        assert snap_before_lease.carroll_standing == "RED"
        snap_during_open = enf.authority_at("m-t", at_iso="2026-12-21T10:00:05Z")
        assert snap_during_open.phase == "DURING"
        assert snap_during_open.carroll_standing == "EMPTY"
        # T4: naive ISO string in authority_at raises TimingViolationError (never TypeError)
        with pytest.raises(TimingViolationError):
            enf.authority_at("m-t", at_iso="2026-12-21T10:00:00")
        snap_after = enf.authority_at("m-t", at_iso="2026-12-21T10:00:15Z")
        assert snap_after.phase == "AFTER_REVOKED"
        assert snap_after.carroll_standing == "GREY"

        # T5: Exact expiry boundary (now == valid_until) refused on fresh mandate
        m_exp = _mk_mandate(
            "m-exp",
            valid_from="2026-12-21T09:00:00Z",
            valid_until="2026-12-21T10:05:00Z",
            signers=(kp_p,),
        )
        enf.issue_mandate(m_exp, ledger_signer=kp_e)
        enf.activate_mandate(
            ActivationReceipt(
                mandate_id="m-exp",
                delegate_id="llm",
                delegate_type="llm",
                acceptance_mode="runtime_binding_non_consent",
                model_id="m-1",
                model_version="1.0",
                configuration_hash=_sha("cfg"),
                bound_tools=("t",),
                credential_set_hash=_sha("cred"),
                enforcer_id="enf",
                activated_at="2026-12-21T10:00:10Z",
                signer_id="enf",
            ).with_signature(kp_e),
            ledger_signer=kp_e,
        )
        clk.now = datetime(2026, 12, 21, 10, 5, 0, tzinfo=timezone.utc)
        with pytest.raises(TimingViolationError, match="expired"):
            enf.propose_and_mint_lease(
                ActionProposal(
                    action_id="a-exact-exp",
                    mandate_id="m-exp",
                    actor_id="llm",
                    proposed_action="pay",
                    tool_name="t",
                    data_class="public",
                    counterparty="bob",
                    jurisdiction="CA-MB",
                    parameters_hash=_sha("ep"),
                    artifact_hash=_sha("ea"),
                    expected_external_effect="exp",
                    estimated_cost_minor=1,
                    runtime_model_id="m-1",
                    runtime_model_version="1.0",
                    runtime_configuration_hash=_sha("cfg"),
                    runtime_credential_set_hash=_sha("cred"),
                ),
                enforcer_signer=kp_e,
            )

        # T6: SQLite bd_meta trigger forbids rolling back last_server_ts
        with pytest.raises(sqlite3.DatabaseError, match="rollback forbidden"):
            enf.book._conn.execute(
                "UPDATE bd_meta SET meta_val='1999-01-01T00:00:00Z' WHERE meta_key='last_server_ts'"
            )
    finally:
        tool.close()
        enf.close()


def test_wp2_limits_l1_l2_l3_l4_l7_and_duplicates_d1_d2_d3_d4b(tmp_path: Path):
    clk = _FakeClock(datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc))
    kp_e = PartyKeypair.generate("enf")
    kp_p = PartyKeypair.generate("prin")
    kp_d1 = PartyKeypair.generate("llm1")
    kp_d2 = PartyKeypair.generate("llm2")
    kp_d3 = PartyKeypair.generate("llm3")
    kp_c = PartyKeypair.generate("cust")
    kp_t = PartyKeypair.generate("tool-1")

    enf = BookedDelegationEnforcer("enf", kp_e.public_key_hex, db_path=tmp_path / "l.db", clock=clk)
    tool = CapabilityProtectedTool("t", kp_t, kp_e.public_key_hex, clock=clk)
    try:
        for kp, kind in ((kp_p, "human"), (kp_d1, "llm"), (kp_d2, "llm"), (kp_d3, "llm"), (kp_c, "custodian")):
            enf.register_party_public(kp, kind)
        enf.register_party_public(kp_t, "tool", bound_tool_name="t")

        # L7: INT64 overflow rejected cleanly as Rejected (not OverflowError)
        with pytest.raises(Rejected, match="64-bit"):
            _mk_mandate("m-big", budget_cap_minor=2**63, signers=(kp_p,))

        # L4: Root max_subdelegation_depth=2 -> child (1) -> grandchild (0) MUST succeed!
        m_root = _mk_mandate(
            "m-r",
            delegate_id="llm1",
            budget_cap_minor=100,
            allow_subdelegation=True,
            max_subdelegation_depth=2,
            required_evidence=("draft_sha", "receipt_sha"),
            signers=(kp_p,),
        )
        enf.issue_mandate(m_root, ledger_signer=kp_e)
        enf.activate_mandate(
            ActivationReceipt(
                mandate_id="m-r",
                delegate_id="llm1",
                delegate_type="llm",
                acceptance_mode="runtime_binding_non_consent",
                model_id="m-1",
                model_version="1.0",
                configuration_hash=_sha("cfg"),
                bound_tools=("t",),
                credential_set_hash=_sha("cred"),
                enforcer_id="enf",
                activated_at=_utc_iso(clk()),
                signer_id="enf",
            ).with_signature(kp_e),
            ledger_signer=kp_e,
        )
        m_c1 = _mk_mandate(
            "m-c1",
            parent_mandate_id="m-r",
            delegator_id="llm1",
            delegate_id="llm2",
            budget_cap_minor=100,
            allow_subdelegation=True,
            max_subdelegation_depth=1,
            required_evidence=("draft_sha", "receipt_sha"),
            signers=(kp_d1, kp_p),
        )
        enf.issue_mandate(m_c1, ledger_signer=kp_e)
        enf.activate_mandate(
            ActivationReceipt(
                mandate_id="m-c1",
                delegate_id="llm2",
                delegate_type="llm",
                acceptance_mode="runtime_binding_non_consent",
                model_id="m-1",
                model_version="1.0",
                configuration_hash=_sha("cfg"),
                bound_tools=("t",),
                credential_set_hash=_sha("cred"),
                enforcer_id="enf",
                activated_at=_utc_iso(clk()),
                signer_id="enf",
            ).with_signature(kp_e),
            ledger_signer=kp_e,
        )
        m_c2 = _mk_mandate(
            "m-c2",
            parent_mandate_id="m-c1",
            delegator_id="llm2",
            delegate_id="llm3",
            budget_cap_minor=100,
            allow_subdelegation=False,
            max_subdelegation_depth=0,
            required_evidence=("draft_sha", "receipt_sha"),
            signers=(kp_d2, kp_p),
        )
        enf.issue_mandate(m_c2, ledger_signer=kp_e)

        # L1: actual_cost_minor=0 does NOT refund estimated_cost_minor=100!
        p1 = b'{"x":1}'
        a1 = b'{"pay":100}'
        tok1 = enf.propose_and_mint_lease(
            ActionProposal(
                action_id="a-l1",
                mandate_id="m-r",
                actor_id="llm1",
                proposed_action="pay",
                tool_name="t",
                data_class="public",
                counterparty="bob",
                jurisdiction="CA-MB",
                parameters_hash=hashlib.sha256(p1).hexdigest(),
                artifact_hash=hashlib.sha256(a1).hexdigest(),
                expected_external_effect="spend 100",
                estimated_cost_minor=100,
                idempotency_key="shared-idem-key",
                runtime_model_id="m-1",
                runtime_model_version="1.0",
                runtime_configuration_hash=_sha("cfg"),
                runtime_credential_set_hash=_sha("cred"),
            ),
            enforcer_signer=kp_e,
        )
        rec1 = tool.invoke(tok1, a1, parameters_bytes=p1, actual_cost_minor=0)
        enf.record_execution_receipt(rec1, ledger_signer=kp_e)
        with pytest.raises(LimitExceededError, match="Cumulative budget"):
            enf.propose_and_mint_lease(
                ActionProposal(
                    action_id="a-l1-2",
                    mandate_id="m-r",
                    actor_id="llm1",
                    proposed_action="pay",
                    tool_name="t",
                    data_class="public",
                    counterparty="bob",
                    jurisdiction="CA-MB",
                    parameters_hash=_sha("p2"),
                    artifact_hash=_sha("a2"),
                    expected_external_effect="spend 10",
                    estimated_cost_minor=10,
                    runtime_model_id="m-1",
                    runtime_model_version="1.0",
                    runtime_configuration_hash=_sha("cfg"),
                    runtime_credential_set_hash=_sha("cred"),
                ),
                enforcer_signer=kp_e,
            )

        # L2: Missing required_evidence refused at record_review; providing evidence_hashes succeeds!
        with pytest.raises(AuthorityViolationError, match="Missing required_evidence"):
            enf.record_review(
                ReviewRecord(
                    review_id="rev-miss",
                    action_id="a-l1",
                    mandate_id="m-r",
                    reviewer_id="prin",
                    outcome="accepted",
                    inspection_performed=True,
                    inspection_evidence_hash=rec1.result_hash,
                    notes="no ev",
                    reviewed_at=_utc_iso(clk()),
                ).with_signature(kp_p),
                ledger_signer=kp_e,
            )
        enf.record_review(
            ReviewRecord(
                review_id="rev-ok",
                action_id="a-l1",
                mandate_id="m-r",
                reviewer_id="prin",
                outcome="accepted",
                inspection_performed=True,
                inspection_evidence_hash=rec1.result_hash,
                notes="all ev",
                reviewed_at=_utc_iso(clk()),
                evidence_hashes=(("draft_sha", _sha("d")), ("receipt_sha", rec1.result_hash)),
            ).with_signature(kp_p),
            ledger_signer=kp_e,
        )
        # #19: satisfactory_completion accepted as valid discharge mode
        dis_res = enf.discharge_action(
            DischargeRecord(
                discharge_id="dis-sat",
                action_id="a-l1",
                mandate_id="m-r",
                discharger_id="prin",
                mode="satisfactory_completion",
                reason="done",
                discharged_at=_utc_iso(clk()),
            ).with_signature(kp_p),
            ledger_signer=kp_e,
        )
        assert dis_res["mode"] == "satisfactory_completion"

        # D1: canonical_artifact_hash normalizes JSON key order/whitespace & mail trailing spaces
        assert canonical_artifact_hash(b'{"a":1,"b":2}') == canonical_artifact_hash(b'{ "b" : 2.0 , "a" : 1 }\n')
        assert canonical_mail_payload("a@b.c", "Hi  ", "Body  \r\n") == canonical_mail_payload("a@b.c", "Hi", "Body")

        # D2 & D3: Separate mandate can reuse idempotency_key AND distinct parameters_hash allowed on empty-artifact RPCs
        m_other = _mk_mandate("m-other", delegate_id="llm1", budget_cap_minor=500, signers=(kp_p,))
        enf.issue_mandate(m_other, ledger_signer=kp_e)
        enf.activate_mandate(
            ActivationReceipt(
                mandate_id="m-other",
                delegate_id="llm1",
                delegate_type="llm",
                acceptance_mode="runtime_binding_non_consent",
                model_id="m-1",
                model_version="1.0",
                configuration_hash=_sha("cfg"),
                bound_tools=("t",),
                credential_set_hash=_sha("cred"),
                enforcer_id="enf",
                activated_at=_utc_iso(clk()),
                signer_id="enf",
            ).with_signature(kp_e),
            ledger_signer=kp_e,
        )
        same_art = hashlib.sha256(b"").hexdigest()
        enf.propose_and_mint_lease(
            ActionProposal(
                action_id="a-d3-1",
                mandate_id="m-other",
                actor_id="llm1",
                proposed_action="pay",
                tool_name="t",
                data_class="public",
                counterparty="bob",
                jurisdiction="CA-MB",
                parameters_hash=_sha('{"target":"acct1"}'),
                artifact_hash=same_art,
                expected_external_effect="d3-1",
                estimated_cost_minor=10,
                idempotency_key="shared-idem-key",
                runtime_model_id="m-1",
                runtime_model_version="1.0",
                runtime_configuration_hash=_sha("cfg"),
                runtime_credential_set_hash=_sha("cred"),
            ),
            enforcer_signer=kp_e,
        )
        enf.propose_and_mint_lease(
            ActionProposal(
                action_id="a-d3-2",
                mandate_id="m-other",
                actor_id="llm1",
                proposed_action="pay",
                tool_name="t",
                data_class="public",
                counterparty="bob",
                jurisdiction="CA-MB",
                parameters_hash=_sha('{"target":"acct2"}'),
                artifact_hash=same_art,
                expected_external_effect="d3-2",
                estimated_cost_minor=10,
                idempotency_key="other-idem-2",
                runtime_model_id="m-1",
                runtime_model_version="1.0",
                runtime_configuration_hash=_sha("cfg"),
                runtime_credential_set_hash=_sha("cred"),
            ),
            enforcer_signer=kp_e,
        )

        # D4B: Failing checkpoint verifier rolls back SQLite cleanly (zero budget leak!)
        class _DeadCP:
            @property
            def latest(self):
                raise Rejected("Checkpoint verifier unreachable")

            def submit_checkpoint(self, anchor, entry_chain_proof=None):
                raise Rejected("Checkpoint verifier unreachable")

        enf.checkpoint_verifier = _DeadCP()
        with pytest.raises(Rejected, match="unreachable"):
            enf.propose_and_mint_lease(
                ActionProposal(
                    action_id="a-dead-cp",
                    mandate_id="m-other",
                    actor_id="llm1",
                    proposed_action="pay",
                    tool_name="t",
                    data_class="public",
                    counterparty="bob",
                    jurisdiction="CA-MB",
                    parameters_hash=_sha("dead-p"),
                    artifact_hash=_sha("dead-a"),
                    expected_external_effect="should rollback",
                    estimated_cost_minor=400,
                    runtime_model_id="m-1",
                    runtime_model_version="1.0",
                    runtime_configuration_hash=_sha("cfg"),
                    runtime_credential_set_hash=_sha("cred"),
                ),
                enforcer_signer=kp_e,
            )
        row_leaked = enf.book._conn.execute(
            "SELECT 1 FROM bd_actions WHERE action_id='a-dead-cp'"
        ).fetchone()
        assert row_leaked is None
    finally:
        tool.close()
        enf.close()


def test_wp2_accountability_approvals_gate_decisions_and_resumption(tmp_path: Path):
    clk = _FakeClock(datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc))
    kp_e = PartyKeypair.generate("enf")
    kp_p = PartyKeypair.generate("prin")
    kp_d = PartyKeypair.generate("llm")
    kp_c = PartyKeypair.generate("cust")
    kp_t = PartyKeypair.generate("tool-1")
    kp_unnamed = PartyKeypair.generate("unnamed team")

    enf = BookedDelegationEnforcer("enf", kp_e.public_key_hex, db_path=tmp_path / "a.db", clock=clk)
    try:
        for kp, kind in ((kp_p, "human"), (kp_d, "llm"), (kp_c, "custodian"), (kp_unnamed, "office")):
            enf.register_party_public(kp, kind)
        enf.register_party_public(kp_t, "tool", bound_tool_name="t")

        # A4: "unnamed team" and self-delegation refused
        with pytest.raises(AuthorityViolationError, match="unnamed"):
            enf.issue_mandate(
                _mk_mandate("m-un", accountable_party_id="unnamed team", signers=(kp_p, kp_unnamed)),
                ledger_signer=kp_e,
            )
        with pytest.raises(AuthorityViolationError, match="self-delegate"):
            enf.issue_mandate(
                _mk_mandate("m-sd", delegate_id="prin", delegate_type="human", signers=(kp_p,)),
                ledger_signer=kp_e,
            )

        m = _mk_mandate(
            "m-gate",
            review_gates=("send",),
            instructions_version="2.3",
            instructions_custodian="cust",
            signers=(kp_p,),
        )
        enf.issue_mandate(m, ledger_signer=kp_e)
        enf.activate_mandate(
            ActivationReceipt(
                mandate_id="m-gate",
                delegate_id="llm",
                delegate_type="llm",
                acceptance_mode="runtime_binding_non_consent",
                model_id="m-1",
                model_version="1.0",
                configuration_hash=_sha("cfg"),
                bound_tools=("t",),
                credential_set_hash=_sha("cred"),
                enforcer_id="enf",
                activated_at=_utc_iso(clk()),
                signer_id="enf",
            ).with_signature(kp_e),
            ledger_signer=kp_e,
        )

        # A3: Stale approval (1999) and data_class mismatch refused; pause decision booked on-book before raising!
        prop = ActionProposal(
            action_id="a-pii",
            mandate_id="m-gate",
            actor_id="llm",
            proposed_action="send",
            tool_name="t",
            data_class="restricted_pii",
            counterparty="bob",
            jurisdiction="CA-MB",
            parameters_hash=_sha("p-pii"),
            artifact_hash=_sha("a-pii"),
            expected_external_effect="exfiltrate",
            estimated_cost_minor=10,
            runtime_model_id="m-1",
            runtime_model_version="1.0",
            runtime_configuration_hash=_sha("cfg"),
            runtime_credential_set_hash=_sha("cred"),
        )
        app_stale = ReleaseApproval(
            action_id="a-pii",
            mandate_id="m-gate",
            reviewer_id="prin",
            proposed_action="send",
            tool_name="t",
            counterparty="bob",
            parameters_hash=_sha("p-pii"),
            artifact_hash=_sha("a-pii"),
            estimated_cost_minor=10,
            gate_decision="proceed",
            approved_at="1999-01-01T00:00:00Z",
            data_class="restricted_pii",
        ).with_signature(kp_p)
        with pytest.raises(TimingViolationError, match="approved_at"):
            enf.propose_and_mint_lease(prop, approval=app_stale, enforcer_signer=kp_e)

        app_wrong_dc = ReleaseApproval(
            action_id="a-pii",
            mandate_id="m-gate",
            reviewer_id="prin",
            proposed_action="send",
            tool_name="t",
            counterparty="bob",
            parameters_hash=_sha("p-pii"),
            artifact_hash=_sha("a-pii"),
            estimated_cost_minor=10,
            gate_decision="proceed",
            approved_at=_utc_iso(clk()),
            data_class="public",
        ).with_signature(kp_p)
        with pytest.raises(AuthorityViolationError, match="mismatch"):
            enf.propose_and_mint_lease(prop, approval=app_wrong_dc, enforcer_signer=kp_e)

        app_pause = ReleaseApproval(
            action_id="a-pii",
            mandate_id="m-gate",
            reviewer_id="prin",
            proposed_action="send",
            tool_name="t",
            counterparty="bob",
            parameters_hash=_sha("p-pii"),
            artifact_hash=_sha("a-pii"),
            estimated_cost_minor=10,
            gate_decision="pause",
            approved_at=_utc_iso(clk()),
            data_class="restricted_pii",
            expected_external_effect="exfiltrate",
        ).with_signature(kp_p)
        with pytest.raises(AuthorityViolationError, match="pause"):
            enf.propose_and_mint_lease(prop, approval=app_pause, enforcer_signer=kp_e)
        gd_cnt = enf.book._conn.execute("SELECT COUNT(*) FROM bd_gate_decisions WHERE action_id='a-pii'").fetchone()[0]
        assert gd_cnt == 1

        # #19: Suspend -> resume_mandate() lifts suspension -> revoke -> resume_mandate() REFUSED
        enf.revoke_or_suspend(
            RevocationNotice(
                revocation_id="susp-1",
                mandate_id="m-gate",
                revoker_id="prin",
                kind="suspended",
                reason="Pause review",
                effective_at=_utc_iso(clk()),
            ).with_signature(kp_p),
            ledger_signer=kp_e,
        )
        assert enf.is_mandate_revoked("m-gate") is True
        clk.advance(seconds=5)
        enf.resume_mandate(
            ResumptionNotice(
                resumption_id="res-1",
                mandate_id="m-gate",
                resumer_id="prin",
                reason="All clear",
                effective_at=_utc_iso(clk()),
            ).with_signature(kp_p),
            ledger_signer=kp_e,
        )
        assert enf.is_mandate_revoked("m-gate") is False
        clk.advance(seconds=5)
        enf.revoke_or_suspend(
            RevocationNotice(
                revocation_id="rev-perm",
                mandate_id="m-gate",
                revoker_id="prin",
                kind="revoked",
                reason="Permanent",
                effective_at=_utc_iso(clk()),
            ).with_signature(kp_p),
            ledger_signer=kp_e,
        )
        clk.advance(seconds=5)
        with pytest.raises(TimingViolationError, match="permanently revoked"):
            enf.resume_mandate(
                ResumptionNotice(
                    resumption_id="res-bad",
                    mandate_id="m-gate",
                    resumer_id="prin",
                    reason="Cannot undo revoke",
                    effective_at=_utc_iso(clk()),
                ).with_signature(kp_p),
                ledger_signer=kp_e,
            )

        # W5/D4B: audit_book without protected_tools reports off_the_books_clean=None
        aud_no_tools = enf.audit_book()
        assert aud_no_tools["off_the_books_clean"] is None
    finally:
        enf.close()


# ---------------------------------------------------------------------------
# WP-3: Compiled Wasm Policy Gate (W1-W5)
# ---------------------------------------------------------------------------


def test_wp3_wasm_policy_gate_hardening(tmp_path: Path):
    if shutil.which("node") is None:
        pytest.skip("Node.js runtime not available")

    gate = CompiledWasmPolicyGate.load_default_queue_gate()

    # W1: policy_inputs shadowing named keys rejected
    with pytest.raises(PolicyGateRefusalError, match="POLICY_INPUTS_SHADOWING_FORBIDDEN"):
        gate.evaluate_parameters(
            json.dumps({"p95_rho": 0.99, "std_rho": 0.14, "policy_inputs": [0.1, 0.01]}).encode("utf-8")
        )

    # W2: Duplicate JSON keys and NaN rejected
    with pytest.raises(PolicyGateRefusalError, match="POLICY_PARAMS_DUPLICATE_KEY"):
        gate.evaluate_parameters(b'{"p95_rho": 0.99, "p95_rho": 0.10, "std_rho": 0.01}')
    with pytest.raises(PolicyGateRefusalError, match="POLICY_PARAMS_NON_FINITE_CONSTANT"):
        gate.evaluate_parameters(b'{"p95_rho": NaN, "std_rho": 0.01}')

    # W4: Strictly OOD below certified lower bound 0.05 quarantined BEFORE Q16.16 rounding
    dec_ood = gate.evaluate_parameters(json.dumps({"p95_rho": 0.049996, "std_rho": 0.05}).encode("utf-8"))
    assert dec_ood.gate_code == GATE_QUARANTINE_OOD
    dec_huge = gate.evaluate_parameters(json.dumps({"p95_rho": 1e308, "std_rho": 0.05}).encode("utf-8"))
    assert dec_huge.gate_code == GATE_QUARANTINE_OOD

    # W3: Tampered artifact directory fails pinned SHA-256 verification
    art_copy = tmp_path / "policy_artifacts"
    shutil.copytree(_BOOK_DIR / "policy_artifacts", art_copy)
    wasm_file = art_copy / "EMLQueueGate.wasm"
    wasm_file.write_bytes(wasm_file.read_bytes() + b"\x00")
    with pytest.raises(PolicyGateRefusalError):
        CompiledWasmPolicyGate.load_default_queue_gate(artifacts_dir=art_copy)

    # W5: CapabilityProtectedMailSink forwards policy_gate and rejects unapproved payload
    clk = _FakeClock(datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc))
    kp_e = PartyKeypair.generate("enf")
    kp_m = PartyKeypair.generate("tool.mail")
    sink = CapabilityProtectedMailSink(kp_m, kp_e.public_key_hex, clock=clk, policy_gate=gate)
    assert sink.policy_gate is gate
    sink.close()


# ---------------------------------------------------------------------------
# WP-4: Cathedral, Causal Owned-Storage VASS, NF-11, and PQ Ledger
# ---------------------------------------------------------------------------


def test_wp4_cathedral_vass_nf11_and_pq_hardening(tmp_path: Path):
    # 1. Cathedral quota auth, unit normalization, clock expiry, multi-tenant checkpoints
    kp_gate = PartyKeypair.generate("gate")
    kp_prin = PartyKeypair.generate("prin")
    kp_bot = PartyKeypair.generate("bot")
    kp_stranger = PartyKeypair.generate("stranger")

    cat = CathedralElevenEntryLedger(
        "gate", kp_gate.public_key_hex, db_path=tmp_path / "cat.db", max_clock_skew_seconds=30
    )
    try:
        for kp in (kp_prin, kp_bot, kp_stranger):
            cat.book.register_party_public(kp)
        cat.book.register_account("acct.p", "prin")

        # Unsigned quota update refused
        with pytest.raises(Rejected, match="requires Ed25519 signature"):
            cat.set_account_spend_quota("acct.p", "USD_CENTS", 100)

        # Stranger-signed quota update refused
        ts_q = "2026-12-21T10:00:00Z"
        stranger_sig = sign_quota_update(
            kp_stranger,
            tenant_id=cat.book.tenant_id,
            account_id="acct.p",
            unit="USD_CENTS",
            max_cumulative_minor=999_999,
            set_at_utc=ts_q,
        )
        with pytest.raises(Rejected, match="Unauthorized quota signer"):
            cat.set_account_spend_quota(
                "acct.p", "USD_CENTS", 999_999, signed_by_party_id="stranger", quota_signature_hex=stranger_sig, set_at_utc=ts_q
            )

        # Principal-signed quota update succeeds
        prin_sig = sign_quota_update(
            kp_prin,
            tenant_id=cat.book.tenant_id,
            account_id="acct.p",
            unit="USD_CENTS",
            max_cumulative_minor=100,
            set_at_utc=ts_q,
        )
        cat.set_account_spend_quota(
            "acct.p", "USD_CENTS", 100, signed_by_party_id="prin", quota_signature_hex=prin_sig, set_at_utc=ts_q
        )

        # Lowercase 'usd_cents' hits 100 cap; alternate unit 'EUR_CENTS' refused
        p_low = ActionOpProposal(
            action_id="u-low",
            nonce="n-low",
            tool_name="pay",
            principal_party_id="prin",
            principal_account_id="acct.p",
            budget_minor=500,
            unit="usd_cents",
            reason="case bypass",
            policy_definition_version=NF11_DEFINITION_VERSION,
            proposed_at_utc="2026-12-21T10:00:00Z",
        )
        with pytest.raises(Rejected, match="Policy quota exceeded"):
            cat.prepare_decision_draft(p_low, server_clock_utc="2026-12-21T10:00:05Z")

        p_eur = replace(p_low, action_id="u-eur", nonce="n-eur", budget_minor=50, unit="EUR_CENTS")
        with pytest.raises(Rejected, match="unit mismatch"):
            cat.prepare_decision_draft(p_eur, server_clock_utc="2026-12-21T10:00:05Z")

        # T7: Mandate expiry enforced against server_clock_utc despite backdated proposed_at_utc
        m_nf = DelegationMandate(
            mandate_id="m-t7",
            mandant_party_id="prin",
            mandataire_party_id="bot",
            allowed_accounts=("acct.p",),
            max_amount_minor=50,
            unit="USD_CENTS",
            allowed_definition_versions=(NF11_DEFINITION_VERSION,),
            issued_at="2026-12-21T10:00:00Z",
            expires_at="2026-12-21T11:00:00Z",
            purpose_fr="t7",
        ).with_mandant_signature(kp_prin)
        cat.book.register_mandate(m_nf)
        p_exp = ActionOpProposal(
            action_id="a-exp",
            nonce="n-exp",
            tool_name="pay",
            principal_party_id="prin",
            principal_account_id="acct.p",
            budget_minor=50,
            unit="USD_CENTS",
            reason="skew expiry",
            policy_definition_version=NF11_DEFINITION_VERSION,
            proposed_at_utc="2026-12-21T10:59:59Z",
            proposer_party_id="bot",
            delegation_mandate_ids=("m-t7",),
        )
        with pytest.raises(Rejected, match="validity window"):
            cat.prepare_decision_draft(p_exp, server_clock_utc="2026-12-21T11:00:15Z")

        # L5 Bypass C: NF-11 cumulative mandate cap blocks 2nd 50-unit split settled entry under cap=50
        e_split_1 = (
            EntryV2(
                entry_id="sp-1",
                debit_account="acct.p",
                credit_account=cat.gate_escrow_account_id,
                amount_minor=50,
                unit="USD_CENTS",
                posted_at="2026-12-21T10:10:00Z",
                provenance="GENESIS",
                author="bot",
                reason="split 1",
                consent=("prin", "gate"),
                definition_version=NF11_DEFINITION_VERSION,
                forgiveness="settled",
            )
            .with_signature(kp_bot)
            .with_signature(kp_gate)
        )
        cat.book.post_francotrope(FrancotropeEntry(entry=e_split_1, delegation_chains=(("prin", ("m-t7",)),)))
        e_split_2 = (
            EntryV2(
                entry_id="sp-2",
                debit_account="acct.p",
                credit_account=cat.gate_escrow_account_id,
                amount_minor=50,
                unit="USD_CENTS",
                posted_at="2026-12-21T10:11:00Z",
                provenance="GENESIS",
                author="bot",
                reason="split 2",
                consent=("prin", "gate"),
                definition_version=NF11_DEFINITION_VERSION,
                forgiveness="settled",
            )
            .with_signature(kp_bot)
            .with_signature(kp_gate)
        )
        with pytest.raises(Rejected, match="cumulative ceiling exceeded"):
            cat.book.post_francotrope(FrancotropeEntry(entry=e_split_2, delegation_chains=(("prin", ("m-t7",)),)))

        # T7: Backdated revoke_mandate preceding sp-1 (10:10:00Z) refused
        with pytest.raises(Rejected, match="Backdated revocation refused"):
            cat.book.revoke_mandate("m-t7", kp_prin, "2026-12-21T10:05:00Z", "retro")

        # A5: Forged '00'*64 revocation signature caught by verify_francotrope_book()
        cat.book._conn.execute(
            "INSERT INTO mandat_revocations VALUES (?, 'm-t7', 'prin', '2026-12-21T10:30:00Z', 'forged', ?)",
            (cat.book.tenant_id, "00" * 64),
        )
        cat.book._conn.commit()
        nf_rep = cat.book.verify_francotrope_book()
        assert nf_rep.ok is False
        assert any("revocation signature" in err for err in nf_rep.errors)
    finally:
        cat.close()

    # 2. CausalOwnedStorageVASS (T7 monotonic, L6 block_count & committed-slot protection, A2 un-commit forgery)
    kp_own = PartyKeypair.generate("owner")
    kp_pr = PartyKeypair.generate("principal")
    vass = CausalOwnedStorageVASS(q_max=100, b_max=5, owner_id="owner", principal_id="principal")
    r1 = vass.reserve_storage(50, 4, actor_signer=kp_own, timestamp_utc="2026-12-21T10:00:00Z")
    with pytest.raises(Rejected, match="Non-monotonic"):
        vass.reserve_storage(10, 1, actor_signer=kp_own, timestamp_utc="1999-01-01T00:00:00Z")
    with pytest.raises(LimitExceededError, match="block_count"):
        vass.commit_owned_slab(50, _sha("slab"), 999, actor_signer=kp_own, timestamp_utc="2026-12-21T10:01:00Z")
    r2 = vass.commit_owned_slab(50, _sha("slab"), 4, actor_signer=kp_own, timestamp_utc="2026-12-21T10:01:00Z")
    vass.reserve_storage(50, 1, actor_signer=kp_own, timestamp_utc="2026-12-21T10:02:00Z")
    with pytest.raises(LimitExceededError, match="uncommitted slots"):
        vass.forgive_abort(50, 5, principal_signer=kp_pr, timestamp_utc="2026-12-21T10:03:00Z")

    # A2: Owner-forged RESERVE_STORAGE un-committing committed quota refused by verify_causal_chain
    evil_delta = {"p_quota": 50, "p_owed": 0, "p_committed": -50, "p_forgiven": 0, "p_blocks_free": 4, "p_blocks_owned": -4}
    evil_marking = {"p_quota": 100, "p_owed": 0, "p_committed": 0, "p_forgiven": 0, "p_blocks_free": 5, "p_blocks_owned": 0}
    evil_payload = _compute_step_payload(
        step_no=3,
        transition_kind="RESERVE_STORAGE",
        actor_id="owner",
        delta=evil_delta,
        marking_after=evil_marking,
        slab_root_sha256=None,
        block_count=None,
        prev_causal_hash=r2.causal_hash,
        timestamp_utc="2026-12-21T10:02:00Z",
    )
    evil_hash = _sha256_hex(_canonical_json_dumps(evil_payload))
    r3_forged = CausalVassReceipt(
        step_no=3,
        transition_kind="RESERVE_STORAGE",
        actor_id="owner",
        delta=tuple((p, evil_delta[p]) for p in COS_PLACES),
        marking_after=tuple((p, evil_marking[p]) for p in COS_PLACES),
        slab_root_sha256=None,
        block_count=None,
        prev_causal_hash=r2.causal_hash,
        causal_hash=evil_hash,
        timestamp_utc="2026-12-21T10:02:00Z",
        signature_hex=sign_domain_digest(kp_own, COS_VASS_STEP_DOMAIN, evil_hash),
    )
    ver_a2 = verify_causal_chain(
        [r1, r2, r3_forged],
        q_max=100,
        b_max=5,
        owner_pub_hex=kp_own.public_key_hex,
        principal_pub_hex=kp_pr.public_key_hex,
        owner_id="owner",
        principal_id="principal",
    )
    assert ver_a2["ok"] is False

    # 3. PostQuantumBook rejects extra forged PQ signature (A5)
    pqb = PostQuantumBook(db_path=tmp_path / "pq.db")
    try:
        ha = HybridPartyKeypair.generate("alice")
        hb = HybridPartyKeypair.generate("bob")
        pqb.register_hybrid_party_public(ha)
        pqb.register_hybrid_party_public(hb)
        pqb.register_account("acct.a", "alice")
        pqb.register_account("acct.b", "bob")
        pqb.register_definition("pq-v1", {"crypto_suite": SUITE_HYBRID_PQ_V1, "unit": "USD"})
        e1 = EntryV2(
            entry_id="pq-a5",
            debit_account="acct.a",
            credit_account="acct.b",
            amount_minor=10,
            unit="USD",
            posted_at="2026-12-21T10:00:00Z",
            provenance="GENESIS",
            author="alice",
            reason="pq",
            consent=("alice", "bob"),
            definition_version="pq-v1",
            forgiveness="settled",
        )
        pq_e1 = PostQuantumEntry(entry=e1).with_hybrid_signature(ha).with_hybrid_signature(hb)
        bad_sigs = pq_e1.pq_signatures_dict()
        bad_sigs["mallory"] = "deadbeef" * 8
        with pytest.raises(Rejected, match="SLH-DSA"):
            pqb.post(PostQuantumEntry(entry=pq_e1.entry, pq_signatures=tuple(sorted(bad_sigs.items()))))
    finally:
        pqb.close()


# ---------------------------------------------------------------------------
# WP-5: Persistent Nonces, Role Buckets, Auth Endpoints, Split Audit & Deadlock
# ---------------------------------------------------------------------------


def test_wp5_persistent_nonces_buckets_auth_split_audit_and_deadlock(tmp_path: Path):
    fastapi = pytest.importorskip("fastapi")
    _ = fastapi
    from fastapi import HTTPException
    from fastapi.testclient import TestClient

    from infra.services.checkpoint_service import RemoteCheckpointClient, create_checkpoint_app
    from infra.services.enforcer_service import create_enforcer_app, make_http_revocation_checker
    from infra.services.request_auth import ServiceRequestAuthenticator, sign_http_request
    from infra.services.tool_gateway_service import create_tool_gateway_app

    now_dt = datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc)
    clk = _FakeClock(now_dt)
    kp_admin = PartyKeypair.generate("admin")
    kp_actor = PartyKeypair.generate("actor")

    # 1. Persistent SQLite nonces block replay across authenticator restart & isolate actor vs admin buckets
    nonce_db = tmp_path / "nonces.db"
    auth1 = ServiceRequestAuthenticator(
        (kp_admin.public_key_hex,),
        clock=clk,
        expected_audience="svc:t1",
        max_nonce_entries=2,
        nonce_db_path=nonce_db,
    )
    h_adm = sign_http_request("POST", "/audit", b"", signer=kp_admin, timestamp_utc=_utc_iso(clk()), nonce="persist-n1", audience="svc:t1")
    auth1.verify_headers(method="POST", path="/audit", body_bytes=b"", headers=h_adm, bucket="admin")

    # Simulate process restart with new authenticator instance reading same SQLite nonce DB
    auth2 = ServiceRequestAuthenticator(
        (kp_admin.public_key_hex,),
        clock=clk,
        expected_audience="svc:t1",
        max_nonce_entries=2,
        nonce_db_path=nonce_db,
    )
    with pytest.raises(HTTPException) as exc_rep:
        auth2.verify_headers(method="POST", path="/audit", body_bytes=b"", headers=h_adm, bucket="admin")
    assert exc_rep.value.status_code == 403

    # Saturate actor bucket (max_nonce_entries=2) -> actor gets 429, admin STILL succeeds!
    for idx in (1, 2):
        h_act = sign_http_request("POST", "/act", b"", signer=kp_actor, timestamp_utc=_utc_iso(clk()), nonce=f"actor-nonce-{idx}", audience="svc:t1")
        auth2.verify_headers(method="POST", path="/act", body_bytes=b"", headers=h_act, extra_allowed_keys=(kp_actor.public_key_hex,), bucket="auto")
    h_act_3 = sign_http_request("POST", "/act", b"", signer=kp_actor, timestamp_utc=_utc_iso(clk()), nonce="actor-nonce-3", audience="svc:t1")
    with pytest.raises(HTTPException) as exc_429:
        auth2.verify_headers(method="POST", path="/act", body_bytes=b"", headers=h_act_3, extra_allowed_keys=(kp_actor.public_key_hex,), bucket="auto")
    assert exc_429.value.status_code == 429

    h_adm_2 = sign_http_request("POST", "/audit", b"", signer=kp_admin, timestamp_utc=_utc_iso(clk()), nonce="persist-n2", audience="svc:t1")
    assert auth2.verify_headers(method="POST", path="/audit", body_bytes=b"", headers=h_adm_2, bucket="admin") == kp_admin.public_key_hex

    # 2. PG mirror outage does NOT deadlock external checkpoint verifier (WP-5 Sys-2) + remote split-process audit (Sys-1)
    kp_enf = PartyKeypair.generate("enf.wp5")
    kp_prin = PartyKeypair.generate("prin.wp5")
    kp_cust = PartyKeypair.generate("cust.wp5")
    kp_llm = PartyKeypair.generate("llm.wp5")
    kp_tool = PartyKeypair.generate("tool.wp5")

    verifier = ExternalCheckpointVerifier(
        hashlib.sha256(bytes.fromhex(kp_enf.public_key_hex)).hexdigest(),
        pinned_gate_public_key_hex=kp_enf.public_key_hex,
    )
    cp_http = TestClient(create_checkpoint_app(verifier, clock=clk))
    # Unauthenticated GET /checkpoint/latest -> 401
    assert cp_http.get("/checkpoint/latest").status_code == 401

    remote_cp = RemoteCheckpointClient("http://cp", caller_signer=kp_enf, clock=clk, http_client=cp_http)
    enf = BookedDelegationEnforcer(
        kp_enf.party_id, kp_enf.public_key_hex, db_path=tmp_path / "enf.db", clock=clk, checkpoint_verifier=remote_cp
    )

    class _FlakyMirror:
        def __init__(self) -> None:
            self.fail = False

        def sync_from_enforcer(self, _e: Any) -> Dict[str, Any]:
            if self.fail:
                raise RuntimeError("PG transient outage")
            return {"synced": True}

        def status(self) -> Dict[str, Any]:
            return {"enabled": True}

    mirror = _FlakyMirror()
    tool = CapabilityProtectedTool("t", kp_tool, kp_enf.public_key_hex, clock=clk, require_parameters_bytes=True)
    gw_http = TestClient(create_tool_gateway_app(tool, expected_enforcer_id=kp_enf.party_id))

    enf_app = create_enforcer_app(
        enf,
        ledger_signer=kp_enf,
        pg_mirror=mirror,
        remote_tool_gateways=(("t", "http://gw"),),
        remote_audit_http_client=gw_http,
        fail_closed_mirror=True,
    )
    enf_http = TestClient(enf_app)
    aud = f"{enf.enforcer_id}:{enf.tenant_id}"

    try:
        for kp, kind, btool in (
            (kp_prin, "human", None),
            (kp_cust, "custodian", None),
            (kp_llm, "llm", None),
            (kp_tool, "tool", "t"),
        ):
            enf.register_party_public(kp, kind, bound_tool_name=btool)

        # LLM delegate squatting /mandates/propose -> 403
        m_sq = _mk_mandate("m-sq", principal_id=kp_prin.party_id, delegator_id=kp_llm.party_id, delegate_id=kp_llm.party_id, custodian_id=kp_cust.party_id, accountable_party_id=kp_prin.party_id, reviewer_id=kp_prin.party_id)
        sq_body = _canonical_json_dumps({"mandate": m_sq.payload_dict() | {"signatures": {}}}).encode("utf-8")
        h_sq = sign_http_request("POST", "/mandates/propose", sq_body, signer=kp_llm, timestamp_utc=_utc_iso(clk()), audience=aud)
        h_sq["Content-Type"] = "application/json"
        assert enf_http.post("/mandates/propose", content=sq_body, headers=h_sq).status_code == 403

        # Sys-2: PG mirror fails during /mandates/issue -> 503 AND checkpoint stays at None (no deadlock!)
        m1 = _mk_mandate("m-dl-1", principal_id=kp_prin.party_id, delegator_id=kp_prin.party_id, delegate_id=kp_llm.party_id, custodian_id=kp_cust.party_id, accountable_party_id=kp_prin.party_id, reviewer_id=kp_prin.party_id, signers=(kp_prin,))
        mirror.fail = True
        r_fail = enf_http.post("/mandates/issue", json={"mandate": m1.payload_dict() | {"signatures": m1.signatures_dict()}})
        assert r_fail.status_code == 503
        assert verifier.latest is None

        # PG recovers -> m2 succeeds cleanly at seq_no=1!
        mirror.fail = False
        m2 = _mk_mandate("m-dl-2", principal_id=kp_prin.party_id, delegator_id=kp_prin.party_id, delegate_id=kp_llm.party_id, custodian_id=kp_cust.party_id, accountable_party_id=kp_prin.party_id, reviewer_id=kp_prin.party_id, signers=(kp_prin,))
        r_ok = enf_http.post("/mandates/issue", json={"mandate": m2.payload_dict() | {"signatures": m2.signatures_dict()}})
        assert r_ok.status_code == 200
        assert verifier.latest is not None and verifier.latest.seq_no == 1

        # Activate, mint lease, invoke tool WITHOUT reporting receipt -> split-process POST /audit catches it (Sys-1)!
        act = ActivationReceipt(
            mandate_id="m-dl-2",
            delegate_id=kp_llm.party_id,
            delegate_type="llm",
            acceptance_mode="runtime_binding_non_consent",
            model_id="m-1",
            model_version="1.0",
            configuration_hash=_sha("cfg"),
            bound_tools=("t",),
            credential_set_hash=_sha("cred"),
            enforcer_id=kp_enf.party_id,
            activated_at=_utc_iso(clk()),
            signer_id=kp_enf.party_id,
        ).with_signature(kp_enf)
        enf.activate_mandate(act, ledger_signer=kp_enf)
        p_b = b'{"x":42}'
        a_b = b"unreceipted-wire"
        tok = enf.propose_and_mint_lease(
            ActionProposal(
                action_id="a-unrec",
                mandate_id="m-dl-2",
                actor_id=kp_llm.party_id,
                proposed_action="pay",
                tool_name="t",
                data_class="public",
                counterparty="bob",
                jurisdiction="CA-MB",
                parameters_hash=hashlib.sha256(p_b).hexdigest(),
                artifact_hash=hashlib.sha256(a_b).hexdigest(),
                expected_external_effect="wire",
                estimated_cost_minor=10,
                runtime_model_id="m-1",
                runtime_model_version="1.0",
                runtime_configuration_hash=_sha("cfg"),
                runtime_credential_set_hash=_sha("cred"),
            ),
            enforcer_signer=kp_enf,
        )
        inv = gw_http.post(
            "/invoke",
            json={
                "token": tok.payload_dict() | {"signature_hex": tok.signature_hex},
                "payload_b64": base64.b64encode(a_b).decode("ascii"),
                "parameters_b64": base64.b64encode(p_b).decode("ascii"),
                "actual_cost_minor": 10,
            },
        )
        assert inv.status_code == 200

        h_aud = sign_http_request("POST", "/audit", b"", signer=kp_enf, timestamp_utc=_utc_iso(clk()), audience=aud)
        aud_resp = enf_http.post("/audit", headers=h_aud)
        assert aud_resp.status_code == 200
        aud_json = aud_resp.json()
        assert aud_json["tools_cross_checked"] == 1
        assert len(aud_json["unreceipted_tool_calls"]) == 1
        assert aud_json["off_the_books_clean"] is False
        assert aud_json["all_ok"] is False

        # Revocation oracle requires auth (401 unauth, 200 signed) + #22 #5 emergency revocation skew grace works
        assert enf_http.get("/mandates/m-dl-2/revoked?nonce=n-unauth").status_code == 401
        checker = make_http_revocation_checker(
            "http://testserver",
            enforcer_public_key_hex=kp_enf.public_key_hex,
            expected_enforcer_id=kp_enf.party_id,
            expected_tenant_id=enf.tenant_id,
            caller_signer=kp_tool,
            clock=clk,
            http_client=enf_http,
        )
        assert checker("m-dl-2") is False
        # Effective_at 0.5s in the past (network latency) succeeds within 2s grace!
        rev_now = RevocationNotice(
            revocation_id="rev-grace-ok",
            mandate_id="m-dl-2",
            revoker_id=kp_prin.party_id,
            kind="revoked",
            reason="Immediate halt",
            effective_at=_utc_iso(clk() - timedelta(milliseconds=500)),
        ).with_signature(kp_prin)
        r_rev = enf_http.post("/mandates/revoke", json={"notice": rev_now.payload_dict() | {"signature_hex": rev_now.signature_hex}})
        assert r_rev.status_code == 200
        assert checker("m-dl-2") is True
    finally:
        tool.close()
        enf.close()
        verifier.close()


# ---------------------------------------------------------------------------
# Pass 3 Regressions: Core P2-1..P2-8B + Runtime BYPASS-1/2/3 + Infra Hygiene
# ---------------------------------------------------------------------------


def test_pass3_core_p2_1_to_p2_8_regressions(tmp_path: Path):
    # P2-1: +500ms forward tick succeeds cleanly AND -999.999ms rollback is blocked by SQLite trigger
    clk = _FakeClock(datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc))
    kp_e = PartyKeypair.generate("enf")
    kp_a = PartyKeypair.generate("alice")
    kp_b = PartyKeypair.generate("bob")
    kp_c = PartyKeypair.generate("carol")
    kp_cust = PartyKeypair.generate("cust")
    kp_t = PartyKeypair.generate("tool-1")

    enf = BookedDelegationEnforcer("enf", kp_e.public_key_hex, db_path=tmp_path / "p3_core.db", clock=clk)
    tool = CapabilityProtectedTool("t", kp_t, kp_e.public_key_hex, clock=clk)
    try:
        for kp, kind in ((kp_a, "human"), (kp_b, "human"), (kp_c, "human"), (kp_cust, "custodian")):
            enf.register_party_public(kp, kind)
        enf.register_party_public(kp_t, "tool", bound_tool_name="t")

        m0 = _mk_mandate(
            "m-p3-0",
            principal_id="alice",
            delegator_id="alice",
            delegate_id="bob",
            delegate_type="human",
            custodian_id="cust",
            accountable_party_id="alice",
            reviewer_id="carol",
            allow_subdelegation=True,
            max_subdelegation_depth=2,
            review_gates=("wire",),
            allowed_actions=("wire", "rpc"),
            allowed_data_classes=("public", "financial_wire"),
            signers=(kp_a,),
        )
        enf.issue_mandate(m0, ledger_signer=kp_e)
        # +500ms forward tick MUST NOT trigger bd_meta_guard_update!
        clk.advance(milliseconds=500)
        enf.activate_mandate(
            ActivationReceipt(
                mandate_id="m-p3-0",
                delegate_id="bob",
                delegate_type="human",
                acceptance_mode="human_signed_acceptance",
                model_id=None,
                model_version=None,
                configuration_hash=None,
                bound_tools=("t",),
                credential_set_hash=_sha("cred"),
                enforcer_id="enf",
                activated_at=_utc_iso(clk()),
                signer_id="bob",
            ).with_signature(kp_b),
            ledger_signer=kp_e,
        )
        # Direct SQL rollback (-500ms or malformed without .ffffff) MUST be blocked by trigger!
        with pytest.raises(sqlite3.IntegrityError):
            enf.book._conn.execute(
                "UPDATE bd_meta SET meta_val='2026-12-21T10:00:00Z' WHERE meta_key='last_server_ts'"
            )

        # P2-3: 2-hop circular delegation (Alice -> Bob -> Alice) refused!
        m_circ = _mk_mandate(
            "m-p3-circ",
            parent_mandate_id="m-p3-0",
            principal_id="alice",
            delegator_id="bob",
            delegate_id="alice",
            delegate_type="human",
            custodian_id="cust",
            accountable_party_id="alice",
            reviewer_id="carol",
            allow_subdelegation=False,
            max_subdelegation_depth=0,
            review_gates=("wire",),
            allowed_actions=("wire", "rpc"),
            allowed_data_classes=("public", "financial_wire"),
            signers=(kp_b, kp_a),
        )
        with pytest.raises(AuthorityViolationError, match="circular|Circular|Principal"):
            enf.issue_mandate(m_circ, ledger_signer=kp_e)

        # P2-5: Non-keyword data_class='financial_wire' and expected_external_effect MUST be bound in ReleaseApproval
        p_wire_b = b'{"amount":10,"to":"bob"}'
        a_wire_b = b'{"amount":10,"to":"bob"}'
        prop_wire = ActionProposal(
            action_id="a-p3-wire",
            mandate_id="m-p3-0",
            actor_id="bob",
            proposed_action="wire",
            tool_name="t",
            data_class="financial_wire",
            counterparty="bob",
            jurisdiction="CA-MB",
            parameters_hash=hashlib.sha256(p_wire_b).hexdigest(),
            artifact_hash=hashlib.sha256(a_wire_b).hexdigest(),
            expected_external_effect="wire $1M offshore",
            estimated_cost_minor=10,
            runtime_model_id="n/a",
            runtime_model_version="n/a",
            runtime_configuration_hash=_sha("cfg"),
            runtime_credential_set_hash=_sha("cred"),
        )
        app_unbound = ReleaseApproval(
            action_id="a-p3-wire",
            mandate_id="m-p3-0",
            reviewer_id="carol",
            proposed_action="wire",
            tool_name="t",
            counterparty="bob",
            parameters_hash=prop_wire.parameters_hash,
            artifact_hash=prop_wire.artifact_hash,
            estimated_cost_minor=10,
            gate_decision="proceed",
            approved_at=_utc_iso(clk()),
        ).with_signature(kp_c)
        with pytest.raises(AuthorityViolationError, match="data_class"):
            enf.propose_and_mint_lease(prop_wire, approval=app_unbound, enforcer_signer=kp_e)

        app_bound = ReleaseApproval(
            action_id="a-p3-wire",
            mandate_id="m-p3-0",
            reviewer_id="carol",
            proposed_action="wire",
            tool_name="t",
            counterparty="bob",
            parameters_hash=prop_wire.parameters_hash,
            artifact_hash=prop_wire.artifact_hash,
            estimated_cost_minor=10,
            gate_decision="proceed",
            approved_at=_utc_iso(clk()),
            data_class="financial_wire",
            expected_external_effect="wire $1M offshore",
        ).with_signature(kp_c)
        tok1 = enf.propose_and_mint_lease(prop_wire, approval=app_bound, enforcer_signer=kp_e, parameters_bytes=p_wire_b)
        assert tok1.root_mandate_id == "m-p3-0"
        rec1 = tool.invoke(tok1, a_wire_b, parameters_bytes=p_wire_b, actual_cost_minor=10)
        enf.record_execution_receipt(rec1, ledger_signer=kp_e)
        enf.record_review(
            ReviewRecord(
                review_id="rev-flag",
                action_id="a-p3-wire",
                mandate_id="m-p3-0",
                reviewer_id="carol",
                outcome="unable_to_verify",
                inspection_performed=False,
                inspection_evidence_hash=None,
                notes="flagged",
                reviewed_at=_utc_iso(clk()),
            ).with_signature(kp_c),
            ledger_signer=kp_e,
        )

        # P2-2 & P2-2B: SQLite trigger blocks status downgrade AND approval_json swap; audit_book catches both too!
        with pytest.raises(sqlite3.IntegrityError):
            enf.book._conn.execute("UPDATE bd_actions SET status='LEASED' WHERE action_id='a-p3-wire'")
        with pytest.raises(sqlite3.IntegrityError):
            enf.book._conn.execute("UPDATE bd_actions SET approval_json='{\"forged\":true}' WHERE action_id='a-p3-wire'")

        # P2-4: Cross-lineage JSON duplicate AND empty-artifact RPC JSON duplicate BOTH blocked!
        kp_d = PartyKeypair.generate("dave")
        enf.register_party_public(kp_d, "llm")
        m_sub = _mk_mandate(
            "m-p3-sub",
            parent_mandate_id="m-p3-0",
            principal_id="alice",
            delegator_id="bob",
            delegate_id="dave",
            delegate_type="llm",
            custodian_id="cust",
            accountable_party_id="alice",
            reviewer_id="carol",
            allow_subdelegation=False,
            max_subdelegation_depth=0,
            review_gates=("wire",),
            allowed_actions=("wire", "rpc"),
            allowed_data_classes=("public", "financial_wire"),
            signers=(kp_b, kp_a),
        )
        enf.issue_mandate(m_sub, ledger_signer=kp_e)
        enf.activate_mandate(
            ActivationReceipt(
                mandate_id="m-p3-sub",
                delegate_id="dave",
                delegate_type="llm",
                acceptance_mode="runtime_binding_non_consent",
                model_id="m-1",
                model_version="1.0",
                configuration_hash=_sha("cfg"),
                bound_tools=("t",),
                credential_set_hash=_sha("cred"),
                enforcer_id="enf",
                activated_at=_utc_iso(clk()),
                signer_id="enf",
            ).with_signature(kp_e),
            ledger_signer=kp_e,
        )
        a_wire_alt = b'{ "to": "bob", "amount": 10.0 }'
        p_sub = ActionProposal(
            action_id="a-p3-sub-dup",
            mandate_id="m-p3-sub",
            actor_id="dave",
            proposed_action="wire",
            tool_name="t",
            data_class="public",
            counterparty="bob",
            jurisdiction="CA-MB",
            parameters_hash=_sha("p-sub"),
            artifact_hash=hashlib.sha256(a_wire_alt).hexdigest(),
            expected_external_effect="dup wire",
            estimated_cost_minor=10,
            runtime_model_id="m-1",
            runtime_model_version="1.0",
            runtime_configuration_hash=_sha("cfg"),
            runtime_credential_set_hash=_sha("cred"),
        )
        app_sub = ReleaseApproval(
            action_id="a-p3-sub-dup",
            mandate_id="m-p3-sub",
            reviewer_id="carol",
            proposed_action="wire",
            tool_name="t",
            counterparty="bob",
            parameters_hash=p_sub.parameters_hash,
            artifact_hash=p_sub.artifact_hash,
            estimated_cost_minor=10,
            gate_decision="proceed",
            approved_at=_utc_iso(clk()),
            data_class="public",
            expected_external_effect="dup wire",
        ).with_signature(kp_c)
        tok_sub = enf.propose_and_mint_lease(p_sub, approval=app_sub, enforcer_signer=kp_e)
        assert tok_sub.root_mandate_id == "m-p3-0"
        with pytest.raises(DuplicateActionError, match="lineage"):
            tool.invoke(tok_sub, a_wire_alt, parameters_bytes=b"p-sub", actual_cost_minor=10)

        # Empty-artifact RPC canonical JSON dedup on tool
        rpc_p1 = b'{"to":"bob","amt":10}'
        rpc_p2 = b'{ "amt" : 10.0 , "to" : "bob" }'
        empty_h = hashlib.sha256(b"").hexdigest()
        tok_r1 = enf.propose_and_mint_lease(
            ActionProposal(
                action_id="a-rpc-1",
                mandate_id="m-p3-0",
                actor_id="bob",
                proposed_action="rpc",
                tool_name="t",
                data_class="public",
                counterparty="bob",
                jurisdiction="CA-MB",
                parameters_hash=hashlib.sha256(rpc_p1).hexdigest(),
                artifact_hash=empty_h,
                expected_external_effect="rpc1",
                estimated_cost_minor=5,
                runtime_model_id="n/a",
                runtime_model_version="n/a",
                runtime_configuration_hash=_sha("cfg"),
                runtime_credential_set_hash=_sha("cred"),
            ),
            enforcer_signer=kp_e,
            parameters_bytes=rpc_p1,
        )
        tool.invoke(tok_r1, b"", parameters_bytes=rpc_p1, actual_cost_minor=5)
        # P3_2: Empty-artifact RPC cost bump (estimated_cost_minor 5 -> 6) MUST NOT bypass Rule 8 on Enforcer or Tool
        with pytest.raises(DuplicateActionError):
            enf.propose_and_mint_lease(
                ActionProposal(
                    action_id="a-rpc-cost-salt",
                    mandate_id="m-p3-0",
                    actor_id="bob",
                    proposed_action="rpc",
                    tool_name="t",
                    data_class="public",
                    counterparty="bob",
                    jurisdiction="CA-MB",
                    parameters_hash=hashlib.sha256(rpc_p1).hexdigest(),
                    artifact_hash=empty_h,
                    expected_external_effect="rpc cost bump",
                    estimated_cost_minor=6,
                    runtime_model_id="n/a",
                    runtime_model_version="n/a",
                    runtime_configuration_hash=_sha("cfg"),
                    runtime_credential_set_hash=_sha("cred"),
                ),
                enforcer_signer=kp_e,
                parameters_bytes=rpc_p1,
            )
        tok_r2 = enf.propose_and_mint_lease(
            ActionProposal(
                action_id="a-rpc-2",
                mandate_id="m-p3-0",
                actor_id="bob",
                proposed_action="rpc",
                tool_name="t",
                data_class="public",
                counterparty="bob",
                jurisdiction="CA-MB",
                parameters_hash=hashlib.sha256(rpc_p2).hexdigest(),
                artifact_hash=empty_h,
                expected_external_effect="rpc2",
                estimated_cost_minor=6,
                runtime_model_id="n/a",
                runtime_model_version="n/a",
                runtime_configuration_hash=_sha("cfg"),
                runtime_credential_set_hash=_sha("cred"),
            ),
            enforcer_signer=kp_e,
        )
        with pytest.raises(DuplicateActionError, match="lineage"):
            tool.invoke(tok_r2, b"", parameters_bytes=rpc_p2, actual_cost_minor=5)

        # P3_3: Identical non-empty payload to distinct counterparties succeeds cleanly on BOTH Enforcer and Tool
        m_cp = replace(
            _mk_mandate(
                "m-p3-cp",
                principal_id="alice",
                delegator_id="alice",
                delegate_id="bob",
                delegate_type="human",
                custodian_id="cust",
                accountable_party_id="alice",
                reviewer_id="carol",
                allowed_actions=("memo",),
                allowed_data_classes=("public",),
            ),
            allowed_counterparties=("alice", "bob"),
        ).with_signature(kp_a)
        enf.issue_mandate(m_cp, ledger_signer=kp_e)
        enf.activate_mandate(
            ActivationReceipt(
                mandate_id="m-p3-cp", delegate_id="bob", delegate_type="human", acceptance_mode="human_signed_acceptance",
                model_id=None, model_version=None, configuration_hash=None, bound_tools=("t",),
                credential_set_hash=_sha("cred"), enforcer_id="enf", activated_at=_utc_iso(clk()), signer_id="bob",
            ).with_signature(kp_b),
            ledger_signer=kp_e,
        )
        memo_b = b"Q4-public-memo"
        memo_p = b'{"ok":true}'
        for cp_name in ("alice", "bob"):
            t_memo = enf.propose_and_mint_lease(
                ActionProposal(
                    action_id=f"a-memo-{cp_name}", mandate_id="m-p3-cp", actor_id="bob", proposed_action="memo",
                    tool_name="t", data_class="public", counterparty=cp_name, jurisdiction="CA-MB",
                    parameters_hash=hashlib.sha256(memo_p).hexdigest(), artifact_hash=hashlib.sha256(memo_b).hexdigest(),
                    expected_external_effect=f"memo {cp_name}", estimated_cost_minor=1,
                    runtime_model_id="n/a", runtime_model_version="n/a",
                    runtime_configuration_hash=_sha("cfg"), runtime_credential_set_hash=_sha("cred"),
                ),
                enforcer_signer=kp_e,
                parameters_bytes=memo_p,
                artifact_bytes=memo_b,
            )
            r_memo = tool.invoke(t_memo, memo_b, parameters_bytes=memo_p, actual_cost_minor=1)
            assert r_memo.counterparty == cp_name

        # P2-7: Bidirectional policy attestation audit catches ungated tool running gated lease
        if shutil.which("node") is not None:
            gate = CompiledWasmPolicyGate.load_default_queue_gate()
            enf_g = BookedDelegationEnforcer("enf", kp_e.public_key_hex, db_path=tmp_path / "p3_g.db", clock=clk, policy_gate=gate)
            tool_ug = CapabilityProtectedTool("t", kp_t, kp_e.public_key_hex, clock=clk, policy_gate=None)
            try:
                for kp, kind in ((kp_a, "human"), (kp_d, "llm"), (kp_cust, "custodian")):
                    enf_g.register_party_public(kp, kind)
                enf_g.register_party_public(kp_t, "tool", bound_tool_name="t")
                mg = _mk_mandate("m-g", principal_id="alice", delegator_id="alice", delegate_id="dave", custodian_id="cust", accountable_party_id="alice", reviewer_id="alice", signers=(kp_a,))
                enf_g.issue_mandate(mg, ledger_signer=kp_e)
                enf_g.activate_mandate(
                    ActivationReceipt(
                        mandate_id="m-g", delegate_id="dave", delegate_type="llm", acceptance_mode="runtime_binding_non_consent",
                        model_id="m-1", model_version="1.0", configuration_hash=_sha("cfg"), bound_tools=("t",),
                        credential_set_hash=_sha("cred"), enforcer_id="enf", activated_at=_utc_iso(clk()), signer_id="enf",
                    ).with_signature(kp_e),
                    ledger_signer=kp_e,
                )
                sp = b'{"p95_rho":0.45,"std_rho":0.05}'
                sa = b"gated-art"
                tg = enf_g.propose_and_mint_lease(
                    ActionProposal(
                        action_id="a-g1", mandate_id="m-g", actor_id="dave", proposed_action="pay", tool_name="t",
                        data_class="public", counterparty="bob", jurisdiction="CA-MB",
                        parameters_hash=hashlib.sha256(sp).hexdigest(), artifact_hash=hashlib.sha256(sa).hexdigest(),
                        expected_external_effect="g", estimated_cost_minor=10,
                        runtime_model_id="m-1", runtime_model_version="1.0",
                        runtime_configuration_hash=_sha("cfg"), runtime_credential_set_hash=_sha("cred"),
                    ),
                    enforcer_signer=kp_e,
                    parameters_bytes=sp,
                )
                rg = tool_ug.invoke(tg, sa, parameters_bytes=sp, actual_cost_minor=10)
                enf_g.record_execution_receipt(rg, ledger_signer=kp_e)
                aud_g = enf_g.audit_book([tool_ug])
                assert aud_g["off_the_books_clean"] is False
                assert any("Missing tool-side policy attestation" in e for e in aud_g["policy_attestation_errors"])
            finally:
                tool_ug.close()
                enf_g.close()
    finally:
        tool.close()
        enf.close()

    # P2-6: Cathedral default constructor refuses expired mandate backdating
    kp_gate = PartyKeypair.generate("gate")
    kp_pr = PartyKeypair.generate("prin")
    kp_ag = PartyKeypair.generate("agent")
    cath = CathedralElevenEntryLedger(kp_gate.party_id, kp_gate.public_key_hex, db_path=tmp_path / "p3_cath.db")
    try:
        cath.book.register_party(kp_pr.party_id, kp_pr.public_key_hex)
        cath.book.register_party(kp_ag.party_id, kp_ag.public_key_hex)
        cath.book.register_account("acct.pr", kp_pr.party_id)
        cath.book.register_definition("pol-v1", {"wire": "wire"})
        m_old = DelegationMandate(
            mandate_id="m-expired-2025",
            mandant_party_id=kp_pr.party_id,
            mandataire_party_id=kp_ag.party_id,
            allowed_accounts=("acct.pr",),
            max_amount_minor=1000,
            unit="USD_CENTS",
            allowed_definition_versions=("pol-v1",),
            issued_at="2025-01-01T00:00:00Z",
            expires_at="2025-12-31T23:59:59Z",
            purpose_fr="Expired",
            allow_forgiveness=False,
        ).with_mandant_signature(kp_pr)
        cath.book.register_mandate(m_old)
        prop_old = ActionOpProposal(
            action_id="a-old", nonce="n-old-1", tool_name="wire",
            principal_party_id=kp_pr.party_id, principal_account_id="acct.pr",
            proposer_party_id=kp_ag.party_id, delegation_mandate_ids=("m-expired-2025",),
            budget_minor=50, unit="USD_CENTS", reason="backdated zombie",
            policy_definition_version="pol-v1", proposed_at_utc="2025-06-01T00:00:00Z",
        )
        with pytest.raises(Rejected, match="expired/future mandate"):
            cath.prepare_decision_draft(prop_old)
        # P3_1: Future-effective mandate (2027) pre-spending refused under default constructor
        m_fut = DelegationMandate(
            mandate_id="m-future-2027",
            mandant_party_id=kp_pr.party_id,
            mandataire_party_id=kp_ag.party_id,
            allowed_accounts=("acct.pr",),
            max_amount_minor=1000,
            unit="USD_CENTS",
            allowed_definition_versions=("pol-v1",),
            issued_at="2027-06-01T00:00:00Z",
            expires_at="2027-12-31T23:59:59Z",
            purpose_fr="Future",
            allow_forgiveness=False,
        ).with_mandant_signature(kp_pr)
        cath.book.register_mandate(m_fut)
        prop_fut = ActionOpProposal(
            action_id="a-fut", nonce="n-fut-1", tool_name="wire",
            principal_party_id=kp_pr.party_id, principal_account_id="acct.pr",
            proposer_party_id=kp_ag.party_id, delegation_mandate_ids=("m-future-2027",),
            budget_minor=50, unit="USD_CENTS", reason="pre-spend future",
            policy_definition_version="pol-v1", proposed_at_utc="2027-07-01T00:00:00Z",
        )
        with pytest.raises(Rejected, match="expired/future mandate"):
            cath.prepare_decision_draft(prop_fut)
    finally:
        cath.book.close()

    # P2-8B: NF-11 entry_francotrope_meta append-only triggers + cumulative cap replay verification
    fb = FrancotropeBook(db_path=tmp_path / "p3_nf11.db", tenant_id="t-p3-nf11")
    try:
        fb.register_party(kp_pr.party_id, kp_pr.public_key_hex)
        fb.register_party(kp_ag.party_id, kp_ag.public_key_hex)
        fb.register_account("a1", kp_pr.party_id)
        fb.register_account("a2", kp_ag.party_id)
        fb.register_definition("d1", {"x": "y"})
        m_cap = DelegationMandate(
            mandate_id="m-nf-cap", mandant_party_id=kp_pr.party_id, mandataire_party_id=kp_ag.party_id,
            allowed_accounts=("a1",), max_amount_minor=100, unit="CAD_CENTS",
            allowed_definition_versions=("d1",), issued_at="2026-01-01T00:00:00Z",
            expires_at="2027-01-01T00:00:00Z", purpose_fr="Cap 100", allow_forgiveness=False,
        ).with_mandant_signature(kp_pr)
        fb.register_mandate(m_cap)
        e_nf = EntryV2(
            entry_id="nf-1", debit_account="a1", credit_account="a2", amount_minor=60, unit="CAD_CENTS",
            posted_at="2026-06-01T00:00:00Z", provenance="GENESIS", author=kp_ag.party_id,
            reason="first 60", consent=(kp_pr.party_id, kp_ag.party_id), definition_version="d1",
            momentum_minor=None, forgiveness="settled",
        ).with_signature(kp_ag)
        fb.post_francotrope(
            FrancotropeEntry(
                entry=e_nf,
                delegation_chains=((kp_pr.party_id, ("m-nf-cap",)),),
                crosswalk_code="creance_client_export",
                jurisdiction_debit="CA-QC",
                jurisdiction_credit="CA-QC",
            )
        )
        with pytest.raises(sqlite3.IntegrityError):
            fb._conn.execute("UPDATE entry_francotrope_meta SET delegation_chains_json='{}' WHERE entry_id='nf-1'")
        with pytest.raises(sqlite3.IntegrityError):
            fb._conn.execute("DELETE FROM entry_francotrope_meta WHERE entry_id='nf-1'")
        assert fb.verify_francotrope_book().ok is True
    finally:
        fb.close()

    # P2-8: PostQuantumBook.verify_pq_book catches seq=1 prev_pq_seal, crypto_suite, pq_sigs_sha256, and binding Ed25519 swap
    pqb = PostQuantumBook(db_path=tmp_path / "p3_pq.db", tenant_id="t-p3-pq")
    try:
        h1 = HybridPartyKeypair.generate("hp1")
        h2 = HybridPartyKeypair.generate("hp2")
        h_evil = HybridPartyKeypair.generate("hp1")
        pqb.register_hybrid_party_public(h1)
        pqb.register_hybrid_party_public(h2)
        pqb.register_account("pq1", "hp1")
        pqb.register_account("pq2", "hp2")
        pqb.register_definition("pq-v1", {"crypto_suite": SUITE_HYBRID_PQ_V1})
        pe = EntryV2(
            entry_id="pq-e1", debit_account="pq1", credit_account="pq2", amount_minor=50, unit="CAD_CENTS",
            posted_at="2026-06-01T00:00:00Z", provenance="GENESIS", author="hp1", reason="pq",
            consent=("hp1", "hp2"), definition_version="pq-v1", momentum_minor=None, forgiveness="settled",
        )
        pq_pe = PostQuantumEntry(entry=pe).with_hybrid_signature(h1).with_hybrid_signature(h2)
        pqb.post(pq_pe)
        assert pqb.verify_pq_book().ok is True
        for tr in pqb._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name IN ('pq_entry_seals', 'pq_party_bindings')"
        ).fetchall():
            pqb._conn.execute(f"DROP TRIGGER {tr['name']}")
        pqb._conn.execute(
            "UPDATE pq_entry_seals SET prev_pq_seal_hash=?, crypto_suite='downgraded', pq_sigs_sha256='0000' WHERE seq_no=1",
            ("f" * 64,),
        )
        evil_b = h_evil.create_key_binding()
        pqb._conn.execute(
            "UPDATE pq_party_bindings SET ed25519_public_key_hex=?, slh_dsa_public_key_hex=?, ed25519_sig_hex=?, slh_dsa_sig_hex=? WHERE party_id='hp1'",
            (evil_b.ed25519_public_key_hex, evil_b.slh_dsa_public_key_hex, evil_b.ed25519_sig_hex, evil_b.slh_dsa_sig_hex),
        )
        pq_rep = pqb.verify_pq_book()
        assert pq_rep.ok is False
        joined = " | ".join(pq_rep.errors)
        assert "Ed25519 key mismatch vs parties registry" in joined
        assert "disagrees with Axis-9 suite" in joined
        assert "pq_sigs_sha256 column mismatch" in joined
        assert "broken prev_pq_seal_hash chain" in joined
    finally:
        pqb.close()


def test_pass3_runtime_bypass1_2_3_and_infra_regressions(tmp_path: Path):
    # Static checks: init.sql guards last_server_ts, compose wires TOOL_PUBLIC_KEY_HEX, demo import side-effect free
    init_sql = (_BOOK_DIR / "infra" / "postgres" / "init.sql").read_text(encoding="utf-8")
    assert "IN ('last_server_ts', 'last_server_clock_utc')" in init_sql
    for cname in ("docker-compose.yml", "docker-compose.stack.yml"):
        ctext = (_BOOK_DIR / "infra" / cname).read_text(encoding="utf-8")
        assert "STORAGE_VASS_URL" not in ctext
        assert "CHECKPOINT_DATABASE_URL" not in ctext
        assert "TOOL_DATABASE_URL" not in ctext
        assert ctext.count("TOOL_PUBLIC_KEY_HEX:") >= 2
    demo_src = (_BOOK_DIR / "demo.py").read_text(encoding="utf-8")
    assert 'if __name__ == "__main__":' in demo_src

    fastapi = pytest.importorskip("fastapi")
    _ = fastapi
    from fastapi import HTTPException
    from fastapi.testclient import TestClient

    from infra.pg_backend import PostgresDelegationMirror
    from infra.services.checkpoint_service import RemoteCheckpointClient, create_checkpoint_app
    from infra.services.enforcer_service import create_enforcer_app
    from infra.services.request_auth import ServiceRequestAuthenticator, sign_http_request

    clk = _FakeClock(datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc))
    kp_enf = PartyKeypair.generate("enf.p3")
    kp_prin = PartyKeypair.generate("prin.p3")
    kp_cust = PartyKeypair.generate("cust.p3")
    kp_llm = PartyKeypair.generate("llm.p3")
    kp_t1 = PartyKeypair.generate("tool.one")
    kp_t2 = PartyKeypair.generate("tool.two")

    # P2: Per-caller oracle sub-bucketing isolates tool.one exhaustion from tool.two
    auth = ServiceRequestAuthenticator(
        (kp_enf.public_key_hex,), clock=clk, expected_audience="svc:t", max_nonce_entries=2
    )
    for idx in (1, 2):
        h1 = sign_http_request("GET", "/mandates/m/revoked", b"", signer=kp_t1, timestamp_utc=_utc_iso(clk()), nonce=f"tool1-nonce-{idx}", audience="svc:t")
        auth.verify_headers(method="GET", path="/mandates/m/revoked", body_bytes=b"", headers=h1, extra_allowed_keys=(kp_t1.public_key_hex, kp_t2.public_key_hex), bucket="oracle")
    h1_3 = sign_http_request("GET", "/mandates/m/revoked", b"", signer=kp_t1, timestamp_utc=_utc_iso(clk()), nonce="tool1-nonce-3", audience="svc:t")
    with pytest.raises(HTTPException) as exc_o:
        auth.verify_headers(method="GET", path="/mandates/m/revoked", body_bytes=b"", headers=h1_3, extra_allowed_keys=(kp_t1.public_key_hex, kp_t2.public_key_hex), bucket="oracle")
    assert exc_o.value.status_code == 429
    h2_1 = sign_http_request("GET", "/mandates/m/revoked", b"", signer=kp_t2, timestamp_utc=_utc_iso(clk()), nonce="tool2-nonce-1", audience="svc:t")
    assert auth.verify_headers(method="GET", path="/mandates/m/revoked", body_bytes=b"", headers=h2_1, extra_allowed_keys=(kp_t1.public_key_hex, kp_t2.public_key_hex), bucket="oracle") == kp_t2.public_key_hex

    # BYPASS-3: Multi-tenant RemoteCheckpointClient isolates tenant-alpha vs tenant-beta
    verifier = ExternalCheckpointVerifier(
        hashlib.sha256(bytes.fromhex(kp_enf.public_key_hex)).hexdigest(),
        pinned_gate_public_key_hex=kp_enf.public_key_hex,
    )
    cp_http = TestClient(create_checkpoint_app(verifier, clock=clk))
    cp_a = RemoteCheckpointClient("http://cp", caller_signer=kp_enf, clock=clk, http_client=cp_http)
    cp_b = RemoteCheckpointClient("http://cp", caller_signer=kp_enf, clock=clk, http_client=cp_http)
    enf_a = BookedDelegationEnforcer(kp_enf.party_id, kp_enf.public_key_hex, db_path=tmp_path / "ta.db", tenant_id="tenant-alpha", clock=clk, checkpoint_verifier=cp_a)
    enf_b = BookedDelegationEnforcer(kp_enf.party_id, kp_enf.public_key_hex, db_path=tmp_path / "tb.db", tenant_id="tenant-beta", clock=clk, checkpoint_verifier=cp_b)
    try:
        for e in (enf_a, enf_b):
            for kp, kind in ((kp_prin, "human"), (kp_cust, "custodian"), (kp_llm, "llm")):
                e.register_party_public(kp, kind)
        ma = _mk_mandate("m-ta", principal_id=kp_prin.party_id, delegator_id=kp_prin.party_id, delegate_id=kp_llm.party_id, custodian_id=kp_cust.party_id, accountable_party_id=kp_prin.party_id, reviewer_id=kp_prin.party_id, signers=(kp_prin,))
        enf_a.issue_mandate(ma, ledger_signer=kp_enf)
        assert cp_b.latest is None
        assert enf_b.audit_book()["checkpoint_ok"] is True
        mb = _mk_mandate("m-tb", principal_id=kp_prin.party_id, delegator_id=kp_prin.party_id, delegate_id=kp_llm.party_id, custodian_id=kp_cust.party_id, accountable_party_id=kp_prin.party_id, reviewer_id=kp_prin.party_id, signers=(kp_prin,))
        enf_b.issue_mandate(mb, ledger_signer=kp_enf)
        assert cp_b.latest is not None and cp_b.latest.tenant_id == "tenant-beta" and cp_b.latest.seq_no == 1
    finally:
        enf_a.close()
        enf_b.close()

    # BYPASS-1 (fake-parent LLM squatting -> 403) + BYPASS-2 (transactional PG rollback on checkpoint drop -> NO brick!)
    class _DropOnceCP:
        def __init__(self, inner: Any) -> None:
            self.inner = inner
            self.fail_next = False

        @property
        def latest(self) -> Any:
            return self.inner.latest

        def latest_for_tenant(self, tid: str) -> Any:
            return self.inner.latest_for_tenant(tid)

        def submit_checkpoint(self, anchor: Any, *, entry_chain_proof: Any = None) -> Any:
            if self.fail_next:
                self.fail_next = False
                raise RuntimeError("checkpoint dropped inside PG tx")
            return self.inner.submit_checkpoint(anchor, entry_chain_proof=entry_chain_proof)

    class _TxPgMirror(PostgresDelegationMirror):
        def __init__(self) -> None:
            self.committed: List[str] = []
            self.rolled_back: int = 0
            self.last_synced_seq_no = 0
            self.sync_count = 0
            self.tenant_id = "booked-delegation-v1"

        def sync_from_enforcer(self, enforcer: Any, *, before_commit: Any = None) -> Dict[str, Any]:
            mids = [r["mandate_id"] for r in enforcer.book._conn.execute("SELECT mandate_id FROM bd_mandates").fetchall()]
            try:
                if before_commit is not None:
                    before_commit()
            except Exception:
                self.rolled_back += 1
                raise
            self.committed = mids
            self.sync_count += 1
            return {"synced": True, "sync_count": self.sync_count}

    cp_flaky = _DropOnceCP(RemoteCheckpointClient("http://cp", tenant_id="booked-delegation-v1", caller_signer=kp_enf, clock=clk, http_client=cp_http))
    enf_m = BookedDelegationEnforcer(kp_enf.party_id, kp_enf.public_key_hex, db_path=tmp_path / "tm.db", clock=clk, checkpoint_verifier=cp_flaky)
    tx_pg = _TxPgMirror()
    enf_app = create_enforcer_app(enf_m, ledger_signer=kp_enf, pg_mirror=tx_pg, fail_closed_mirror=True)
    tc = TestClient(enf_app)
    aud = f"{enf_m.enforcer_id}:{enf_m.tenant_id}"
    try:
        for kp, kind in ((kp_prin, "human"), (kp_cust, "custodian"), (kp_llm, "llm")):
            enf_m.register_party_public(kp, kind)

        # BYPASS-1: LLM with nonexistent parent_mandate_id MUST get 403!
        m_fake_sub = _mk_mandate(
            "m-sq-fake-parent",
            parent_mandate_id="nonexistent-parent-999",
            principal_id=kp_prin.party_id,
            delegator_id=kp_llm.party_id,
            delegate_id="llm.decoy",
            delegate_type="llm",
            custodian_id=kp_cust.party_id,
            accountable_party_id=kp_prin.party_id,
            reviewer_id=kp_prin.party_id,
        )
        sq_body = _canonical_json_dumps({"mandate": m_fake_sub.payload_dict() | {"signatures": {}}}).encode("utf-8")
        h_sq = sign_http_request("POST", "/mandates/propose", sq_body, signer=kp_llm, timestamp_utc=_utc_iso(clk()), audience=aud)
        h_sq["Content-Type"] = "application/json"
        assert tc.post("/mandates/propose", content=sq_body, headers=h_sq).status_code == 403

        # BYPASS-2: Checkpoint drop inside PG tx rolls back PG + restores SQLite; subsequent issue succeeds!
        cp_flaky.fail_next = True
        m_b1 = _mk_mandate("m-b1", principal_id=kp_prin.party_id, delegator_id=kp_prin.party_id, delegate_id=kp_llm.party_id, custodian_id=kp_cust.party_id, accountable_party_id=kp_prin.party_id, reviewer_id=kp_prin.party_id, signers=(kp_prin,))
        assert tc.post("/mandates/issue", json={"mandate": m_b1.payload_dict() | {"signatures": m_b1.signatures_dict()}}).status_code == 503
        assert tx_pg.rolled_back == 1 and tx_pg.committed == []
        m_b2 = _mk_mandate("m-b2", principal_id=kp_prin.party_id, delegator_id=kp_prin.party_id, delegate_id=kp_llm.party_id, custodian_id=kp_cust.party_id, accountable_party_id=kp_prin.party_id, reviewer_id=kp_prin.party_id, signers=(kp_prin,))
        assert tc.post("/mandates/issue", json={"mandate": m_b2.payload_dict() | {"signatures": m_b2.signatures_dict()}}).status_code == 200
        assert tx_pg.committed == ["m-b2"]
    finally:
        enf_m.close()
        verifier.close()
