#!/usr/bin/env python3
"""
Hostile 12-Rule + §9.1 Capability Gateway Adversarial Test Suite (`test_booked_delegation.py`).

Tests every objection raised against specification-only specs:
  - Working end-to-end runtime enforcement (§8 Delegated Email + Before/During/After seats)
  - Timing attacks (clock backdating, pre-valid_from, automatic expiry)
  - Limits & concurrency races (cumulative budget, total count, sliding-window rate, 8-thread race)
  - Duplicate action attacks (Rule 8 semantic fingerprint blocking under fresh action_id + race)
  - Release approval & 1-byte tamper attacks (Rule 4)
  - Subdelegation monotonic attenuation & ancestral budget caps (Rule 5)
  - Prospective revocation & in-flight policies complete / halt / escalate (Rule 6)
  - Inspection-required review gates banning rubber stamps (Rule 7)
  - Anti-laundering & once-only forgiveness preserving breaches without retroactive authority (Rules 9 & 10)
  - Zero-ambient-authority off-the-books bypass blocks & missing external receipts (Rule 11 & §9.1)
  - Non-LLM/non-tool/non-custodian/non-unnamed accountability enforcement (Rule 12)
"""

from __future__ import annotations

import hashlib
import sqlite3
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import pytest

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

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
    ReviewRecord,
    RevocationNotice,
    TimingViolationError,
    canonical_mail_payload,
)
from cathedral_11e_adapter import ExternalCheckpointVerifier  # noqa: E402
from ledger_v2 import PartyKeypair, Rejected  # noqa: E402


class FakeClock:
    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: int) -> datetime:
        self.now = self.now + timedelta(**kwargs)
        return self.now


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _setup_world(tmp_path: Optional[Path] = None, start: Optional[datetime] = None):
    t0 = start or datetime(2026, 12, 16, 18, 0, 0, tzinfo=timezone.utc)
    clock = FakeClock(t0)
    enforcer_kp = PartyKeypair.generate("enforcer.bd")
    christopher = PartyKeypair.generate("christopher")
    reviewer = PartyKeypair.generate("christopher.reviewer")
    custodian = PartyKeypair.generate("book.custodian")
    dash = PartyKeypair.generate("llm.dash")
    sub_worker = PartyKeypair.generate("agent.subworker")
    mail_tool_kp = PartyKeypair.generate("tool.mail")
    compute_tool_kp = PartyKeypair.generate("tool.compute")

    pub_fp = hashlib.sha256(bytes.fromhex(enforcer_kp.public_key_hex)).hexdigest()
    verifier = ExternalCheckpointVerifier(
        pub_fp,
        pinned_gate_public_key_hex=enforcer_kp.public_key_hex,
        db_path=(tmp_path / "verifier.db") if tmp_path else ":memory:",
    )
    enforcer = BookedDelegationEnforcer(
        enforcer_kp.party_id,
        enforcer_kp.public_key_hex,
        db_path=(tmp_path / "delegation.db") if tmp_path else ":memory:",
        clock=clock,
        checkpoint_verifier=verifier,
        default_lease_ttl_seconds=60,
    )
    enforcer.register_party_public(christopher, "human")
    enforcer.register_party_public(reviewer, "human")
    enforcer.register_party_public(custodian, "custodian")
    enforcer.register_party_public(dash, "llm")
    enforcer.register_party_public(sub_worker, "agent_system")
    enforcer.register_party_public(mail_tool_kp, "tool", bound_tool_name="mail.send")
    enforcer.register_party_public(compute_tool_kp, "tool", bound_tool_name="compute.run")

    mail_sink = CapabilityProtectedMailSink(
        mail_tool_kp,
        enforcer_kp.public_key_hex,
        clock=clock,
    )
    compute_tool = CapabilityProtectedTool(
        "compute.run",
        compute_tool_kp,
        enforcer_kp.public_key_hex,
        clock=clock,
    )
    return {
        "clock": clock,
        "t0": t0,
        "enforcer_kp": enforcer_kp,
        "christopher": christopher,
        "reviewer": reviewer,
        "custodian": custodian,
        "dash": dash,
        "sub_worker": sub_worker,
        "mail_tool_kp": mail_tool_kp,
        "compute_tool_kp": compute_tool_kp,
        "verifier": verifier,
        "enforcer": enforcer,
        "mail_sink": mail_sink,
        "compute_tool": compute_tool,
    }


def _make_llm_mandate(
    w,
    *,
    mandate_id: str = "m-email-01",
    parent_mandate_id: Optional[str] = None,
    delegator_id: str = "christopher",
    delegate_id: str = "llm.dash",
    delegate_type: str = "llm",
    accountable_party_id: str = "christopher",
    reviewer_id: str = "christopher",
    allowed_actions=("draft_email", "send_email"),
    forbidden_actions=("delete_ledger",),
    allowed_tools=("mail.send", "compute.run"),
    allowed_counterparties=("alice@example.org",),
    budget_cap_minor: int = 1000,
    max_total_actions: int = 3,
    max_actions_per_window: int = 3,
    window_seconds: int = 60,
    valid_from: Optional[str] = None,
    valid_until: Optional[str] = None,
    review_gates=("send_email",),
    require_inspection_evidence: bool = True,
    require_external_receipt: bool = True,
    allow_subdelegation: bool = False,
    max_subdelegation_depth: int = 0,
    in_flight_policy: str = "halt",
    signers=None,
) -> BookedMandate:
    t0: datetime = w["t0"]
    vf = valid_from or (t0 + timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
    vu = valid_until or (t0 + timedelta(hours=2)).isoformat().replace("+00:00", "Z")
    m = BookedMandate(
        mandate_id=mandate_id,
        parent_mandate_id=parent_mandate_id,
        principal_id="christopher",
        delegator_id=delegator_id,
        delegate_id=delegate_id,
        delegate_type=delegate_type,
        model_id="dash-sonnet",
        model_version="2026-12-15",
        configuration_hash=_sha("prompt+tools+policy+v1"),
        custodian_id="book.custodian",
        accountable_party_id=accountable_party_id,
        reviewer_id=reviewer_id,
        objective="Draft and gated-send approved external email (§8).",
        instructions_hash=_sha("sealed-instructions-v1"),
        instructions_location="vault://sweetbrier/mandates/m-email-01.enc",
        instructions_disclosure_rule="Reveal to named reviewer or dispute adjudicator on signed order.",
        allowed_actions=tuple(allowed_actions),
        forbidden_actions=tuple(forbidden_actions),
        allowed_tools=tuple(allowed_tools),
        allowed_data_classes=("public", "business_correspondence"),
        allowed_counterparties=tuple(allowed_counterparties),
        jurisdiction="CA-MB",
        budget_cap_minor=budget_cap_minor,
        unit="CAD_CENTS",
        limits=RateCountLimits(max_total_actions, max_actions_per_window, window_seconds),
        valid_from=vf,
        valid_until=vu,
        review_gates=tuple(review_gates),
        require_inspection_evidence=require_inspection_evidence,
        require_external_receipt=require_external_receipt,
        allow_subdelegation=allow_subdelegation,
        max_subdelegation_depth=max_subdelegation_depth,
        in_flight_policy=in_flight_policy,
        revocation_conditions="Immediate halt on human revocation or scope breach.",
        escalation_contact="christopher@sweetbrier.si",
        required_evidence=("sha256_draft", "smtp_delivery_receipt"),
        definition_version="bd-v1",
    )
    for kp in (signers if signers is not None else (w["christopher"],)):
        m = m.with_signature(kp)
    return m


def _activate_llm(w, m: BookedMandate, *, credential_hash: Optional[str] = None, bound_tools=None) -> ActivationReceipt:
    act = ActivationReceipt(
        mandate_id=m.mandate_id,
        delegate_id=m.delegate_id,
        delegate_type=m.delegate_type,
        acceptance_mode="runtime_binding_non_consent",
        model_id=m.model_id,
        model_version=m.model_version,
        configuration_hash=m.configuration_hash,
        bound_tools=tuple(bound_tools or m.allowed_tools),
        credential_set_hash=credential_hash or _sha("scoped-enforcer-only-creds"),
        enforcer_id=w["enforcer"].enforcer_id,
        activated_at=w["clock"]().isoformat().replace("+00:00", "Z"),
        signer_id=w["enforcer"].enforcer_id,
    ).with_signature(w["enforcer_kp"])
    w["enforcer"].activate_mandate(act, ledger_signer=w["enforcer_kp"])
    return act


def test_worked_example_delegated_email_end_to_end_and_before_during_after_authority():
    w = _setup_world()
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]
    mail_sink: CapabilityProtectedMailSink = w["mail_sink"]

    m = _make_llm_mandate(w, max_total_actions=1, max_actions_per_window=1)
    # Stage 4.1 Proposed: confers ZERO authority
    prop_res = enforcer.propose_mandate(m)
    assert prop_res["authority_conferred"] is False
    with pytest.raises(AuthorityViolationError):
        enforcer.authority_at(m.mandate_id)

    # Stage 4.2 Issued -> Phase BEFORE (not yet valid_from / not yet activated)
    enforcer.issue_mandate(m, ledger_signer=w["enforcer_kp"])
    snap_before = enforcer.authority_at(m.mandate_id)
    assert snap_before.phase == "BEFORE"
    assert snap_before.decision_authority == "christopher"
    assert snap_before.execution_authority == "christopher"
    assert snap_before.release_authority == "christopher"
    assert snap_before.accountable_party == "christopher"
    assert snap_before.record_custodian == "book.custodian"

    # Stage 4.3 Advance into valid window & bind LLM runtime (non-consent)
    clock.advance(minutes=2)
    _activate_llm(w, m)
    snap_during = enforcer.authority_at(m.mandate_id)
    assert snap_during.phase == "DURING"
    assert snap_during.execution_authority == "BOUNDED_DELEGATE:llm.dash"
    assert snap_during.carroll_standing == "RED"

    # Stage 4.4 Draft email payload & exact hash-bound ReleaseApproval
    recipient = "alice@example.org"
    subject = "Booked Delegation Live Proof"
    body = "Every delegated action carries capability-enforced provenance."
    payload = canonical_mail_payload(recipient, subject, body)
    art_hash = hashlib.sha256(payload).hexdigest()
    param_bytes = f"smtp:{recipient}:{subject}".encode("utf-8")
    param_hash = hashlib.sha256(param_bytes).hexdigest()

    proposal = ActionProposal(
        action_id="act-mail-001",
        mandate_id=m.mandate_id,
        actor_id="llm.dash",
        proposed_action="send_email",
        tool_name="mail.send",
        data_class="business_correspondence",
        counterparty=recipient,
        jurisdiction="CA-MB",
        parameters_hash=param_hash,
        artifact_hash=art_hash,
        expected_external_effect="Transmit one approved email to alice@example.org",
        estimated_cost_minor=25,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=m.configuration_hash,
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    approval = ReleaseApproval(
        action_id=proposal.action_id,
        mandate_id=m.mandate_id,
        reviewer_id="christopher",
        proposed_action="send_email",
        tool_name="mail.send",
        counterparty=recipient,
        parameters_hash=param_hash,
        artifact_hash=art_hash,
        estimated_cost_minor=25,
        gate_decision="proceed",
        approved_at=clock().isoformat().replace("+00:00", "Z"),
        data_class=proposal.data_class,
        expected_external_effect=proposal.expected_external_effect,
    ).with_signature(w["christopher"])

    token = enforcer.propose_and_mint_lease(proposal, approval=approval, enforcer_signer=w["enforcer_kp"])

    # Stage 4.5 Capability-protected send_mail + record tool-signed receipt
    receipt = mail_sink.send_mail(
        token,
        recipient=recipient,
        subject=subject,
        body=body,
        parameters_bytes=param_bytes,
        actual_cost_minor=15,
    )
    enforcer.record_execution_receipt(receipt, ledger_signer=w["enforcer_kp"])

    # Stage 4.6 Post-execution review with verified inspection evidence
    review = ReviewRecord(
        review_id="rev-001",
        action_id=proposal.action_id,
        mandate_id=m.mandate_id,
        reviewer_id="christopher",
        outcome="accepted",
        inspection_performed=True,
        inspection_evidence_hash=receipt.result_hash,
        notes="Verified recipient, exact payload hash, and SMTP delivery receipt.",
        reviewed_at=clock().isoformat().replace("+00:00", "Z"),
    ).with_signature(w["christopher"])
    enforcer.record_review(review, ledger_signer=w["enforcer_kp"])

    # Stage 4.8 Final settlement discharge (reversible, append-only)
    discharge = DischargeRecord(
        discharge_id="dis-001",
        action_id=proposal.action_id,
        mandate_id=m.mandate_id,
        discharger_id="christopher",
        mode="settled",
        reason="Delivery receipt and payload match approved draft.",
        discharged_at=clock().isoformat().replace("+00:00", "Z"),
    ).with_signature(w["christopher"])
    enforcer.discharge_action(discharge, ledger_signer=w["enforcer_kp"])

    snap_after = enforcer.authority_at(m.mandate_id)
    assert snap_after.phase == "AFTER_DISCHARGED"
    assert snap_after.execution_authority == "EXTINGUISHED:christopher"
    assert snap_after.carroll_standing == "RED"

    audit = enforcer.audit_book(protected_tools=(mail_sink,))
    assert audit["all_ok"] is True
    assert audit["book_v2_ok"] is True
    assert audit["checkpoint_ok"] is True
    assert audit["off_the_books_clean"] is True
    assert audit["action_carroll_standing"]["act-mail-001"] == "RED"
    assert len(mail_sink.sent_messages) == 1


def test_rule01_and_rule03_unactivated_llm_non_consent_and_model_config_drift_blocked():
    w = _setup_world()
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]
    m = _make_llm_mandate(w)
    enforcer.issue_mandate(m, ledger_signer=w["enforcer_kp"])
    clock.advance(minutes=2)

    # Rule 3: Pretending the LLM signed human legal consent MUST fail
    fake_consent = ActivationReceipt(
        mandate_id=m.mandate_id,
        delegate_id="llm.dash",
        delegate_type="llm",
        acceptance_mode="human_signed_acceptance",
        model_id=m.model_id,
        model_version=m.model_version,
        configuration_hash=m.configuration_hash,
        bound_tools=m.allowed_tools,
        credential_set_hash=_sha("scoped-enforcer-only-creds"),
        enforcer_id=enforcer.enforcer_id,
        activated_at=clock().isoformat().replace("+00:00", "Z"),
        signer_id="llm.dash",
    ).with_signature(w["dash"])
    with pytest.raises(AuthorityViolationError, match="never fake LLM consent"):
        enforcer.activate_mandate(fake_consent, ledger_signer=w["enforcer_kp"])

    # Rule 1: Execution before activation fails
    p_base = ActionProposal(
        action_id="act-pre-act",
        mandate_id=m.mandate_id,
        actor_id="llm.dash",
        proposed_action="draft_email",
        tool_name="compute.run",
        data_class="business_correspondence",
        counterparty="alice@example.org",
        jurisdiction="CA-MB",
        parameters_hash=_sha("p1"),
        artifact_hash=_sha("a1"),
        expected_external_effect="Draft text",
        estimated_cost_minor=10,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=m.configuration_hash,
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    with pytest.raises(AuthorityViolationError, match="not been bound and activated"):
        enforcer.propose_and_mint_lease(p_base, enforcer_signer=w["enforcer_kp"])

    # Activate properly, then drift configuration_hash -> Rule 3 rejects
    _activate_llm(w, m)
    drifted = ActionProposal(
        action_id="act-drift",
        mandate_id=m.mandate_id,
        actor_id="llm.dash",
        proposed_action="draft_email",
        tool_name="compute.run",
        data_class="business_correspondence",
        counterparty="alice@example.org",
        jurisdiction="CA-MB",
        parameters_hash=_sha("p1"),
        artifact_hash=_sha("a1"),
        expected_external_effect="Draft text",
        estimated_cost_minor=10,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=_sha("TAMPERED-PROMPT-INJECTION"),
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    with pytest.raises(AuthorityViolationError, match="configuration/credential drift"):
        enforcer.propose_and_mint_lease(drifted, enforcer_signer=w["enforcer_kp"])


def test_rule02_timing_clock_backdating_valid_from_and_automatic_expiry():
    w = _setup_world()
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]
    # valid_from is t0 + 5 minutes; valid_until is t0 + 10 minutes
    m = _make_llm_mandate(
        w,
        mandate_id="m-timing",
        valid_from=(w["t0"] + timedelta(minutes=5)).isoformat().replace("+00:00", "Z"),
        valid_until=(w["t0"] + timedelta(minutes=10)).isoformat().replace("+00:00", "Z"),
        review_gates=(),
    )
    enforcer.issue_mandate(m, ledger_signer=w["enforcer_kp"])
    _activate_llm(w, m)

    def _prop(aid: str) -> ActionProposal:
        return ActionProposal(
            action_id=aid,
            mandate_id=m.mandate_id,
            actor_id="llm.dash",
            proposed_action="draft_email",
            tool_name="compute.run",
            data_class="public",
            counterparty="alice@example.org",
            jurisdiction="CA-MB",
            parameters_hash=_sha(aid),
            artifact_hash=_sha(aid + "-art"),
            expected_external_effect="Compute",
            estimated_cost_minor=5,
            runtime_model_id="dash-sonnet",
            runtime_model_version="2026-12-15",
            runtime_configuration_hash=m.configuration_hash,
            runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
        )

    # Before valid_from -> blocked
    with pytest.raises(TimingViolationError, match="not yet valid"):
        enforcer.propose_and_mint_lease(_prop("act-too-early"), enforcer_signer=w["enforcer_kp"])

    # Inside window -> succeeds
    clock.advance(minutes=6)
    tok = enforcer.propose_and_mint_lease(_prop("act-in-window"), enforcer_signer=w["enforcer_kp"])
    assert tok.lease_id.startswith("lease-")

    # Server clock regression (backdating attack!) -> blocked
    clock.now = clock.now - timedelta(minutes=1)
    with pytest.raises(TimingViolationError, match="clock regression"):
        enforcer.propose_and_mint_lease(_prop("act-backdate"), enforcer_signer=w["enforcer_kp"])

    # Advance past valid_until -> automatic expiry (silence does not renew!)
    clock.advance(minutes=10)
    with pytest.raises(TimingViolationError, match="expired"):
        enforcer.propose_and_mint_lease(_prop("act-expired"), enforcer_signer=w["enforcer_kp"])
    assert enforcer.authority_at(m.mandate_id).phase == "AFTER_EXPIRED"


def test_rule02_cumulative_budget_count_sliding_window_rate_and_concurrency_race(tmp_path: Path):
    w = _setup_world(tmp_path=tmp_path)
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]
    # Cumulative cap 100 cents, max 3 actions total, max 2 per 60s window
    m = _make_llm_mandate(
        w,
        mandate_id="m-limits",
        budget_cap_minor=100,
        max_total_actions=3,
        max_actions_per_window=2,
        window_seconds=60,
        review_gates=(),
    )
    enforcer.issue_mandate(m, ledger_signer=w["enforcer_kp"])
    clock.advance(minutes=2)
    _activate_llm(w, m)

    def _run_proposal(idx: int, cost: int):
        p = ActionProposal(
            action_id=f"race-{idx}",
            mandate_id=m.mandate_id,
            actor_id="llm.dash",
            proposed_action="draft_email",
            tool_name="compute.run",
            data_class="public",
            counterparty="alice@example.org",
            jurisdiction="CA-MB",
            parameters_hash=_sha(f"race-param-{idx}"),
            artifact_hash=_sha(f"race-art-{idx}"),
            expected_external_effect="Step",
            estimated_cost_minor=cost,
            runtime_model_id="dash-sonnet",
            runtime_model_version="2026-12-15",
            runtime_configuration_hash=m.configuration_hash,
            runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
        )
        return enforcer.propose_and_mint_lease(p, enforcer_signer=w["enforcer_kp"])

    # Race 8 concurrent threads each requesting cost=40 against cap=100 & window_rate=2
    def _worker(i: int):
        try:
            _run_proposal(i, 40)
            return "OK"
        except LimitExceededError:
            return "LIMIT"

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(_worker, range(8)))

    # At most 2 can succeed inside window_seconds=60 (80 <= 100 cumulative)
    assert outcomes.count("OK") == 2
    assert outcomes.count("LIMIT") == 6

    # Advance past 60s sliding window -> 3rd action with cost=40 breaches cumulative budget (80+40 > 100)
    clock.advance(seconds=61)
    with pytest.raises(LimitExceededError, match="Cumulative budget"):
        _run_proposal(99, 40)

    # Cost=20 fits cumulative budget (80+20 = 100), hits exact max_total_actions=3
    _run_proposal(100, 20)
    with pytest.raises(LimitExceededError, match="Total action count"):
        _run_proposal(101, 0)


def test_rule04_one_byte_artifact_or_recipient_swap_invalidates_release_approval():
    w = _setup_world()
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]
    m = _make_llm_mandate(w, allowed_counterparties=("alice@example.org", "mallory@evil.org"))
    enforcer.issue_mandate(m, ledger_signer=w["enforcer_kp"])
    clock.advance(minutes=2)
    _activate_llm(w, m)

    approved_payload = canonical_mail_payload("alice@example.org", "Hello", "Transfer $10")
    approved_art_hash = hashlib.sha256(approved_payload).hexdigest()
    param_hash = _sha("smtp-params")

    approval = ReleaseApproval(
        action_id="act-mail-swap",
        mandate_id=m.mandate_id,
        reviewer_id="christopher",
        proposed_action="send_email",
        tool_name="mail.send",
        counterparty="alice@example.org",
        parameters_hash=param_hash,
        artifact_hash=approved_art_hash,
        estimated_cost_minor=10,
        gate_decision="proceed",
        approved_at=clock().isoformat().replace("+00:00", "Z"),
        data_class="business_correspondence",
        expected_external_effect="Send",
    ).with_signature(w["christopher"])

    # 1-byte body change after human signed approval -> refused
    tampered_payload = canonical_mail_payload("alice@example.org", "Hello", "Transfer $11")
    tampered_art_hash = hashlib.sha256(tampered_payload).hexdigest()
    bad_prop = ActionProposal(
        action_id="act-mail-swap",
        mandate_id=m.mandate_id,
        actor_id="llm.dash",
        proposed_action="send_email",
        tool_name="mail.send",
        data_class="business_correspondence",
        counterparty="alice@example.org",
        jurisdiction="CA-MB",
        parameters_hash=param_hash,
        artifact_hash=tampered_art_hash,
        expected_external_effect="Send",
        estimated_cost_minor=10,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=m.configuration_hash,
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    with pytest.raises(AuthorityViolationError, match="tamper detected"):
        enforcer.propose_and_mint_lease(bad_prop, approval=approval, enforcer_signer=w["enforcer_kp"])

    # Recipient swap after human signed approval -> refused
    swap_rec = ActionProposal(
        action_id="act-mail-swap",
        mandate_id=m.mandate_id,
        actor_id="llm.dash",
        proposed_action="send_email",
        tool_name="mail.send",
        data_class="business_correspondence",
        counterparty="mallory@evil.org",
        jurisdiction="CA-MB",
        parameters_hash=param_hash,
        artifact_hash=approved_art_hash,
        expected_external_effect="Send",
        estimated_cost_minor=10,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=m.configuration_hash,
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    with pytest.raises(AuthorityViolationError, match="tamper detected"):
        enforcer.propose_and_mint_lease(swap_rec, approval=approval, enforcer_signer=w["enforcer_kp"])


def test_rule05_subdelegation_attenuation_and_ancestral_budget_cap():
    w = _setup_world()
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]
    parent = _make_llm_mandate(
        w,
        mandate_id="m-parent",
        budget_cap_minor=100,
        max_total_actions=3,
        max_actions_per_window=3,
        allow_subdelegation=True,
        max_subdelegation_depth=1,
        review_gates=(),
    )
    enforcer.issue_mandate(parent, ledger_signer=w["enforcer_kp"])
    clock.advance(minutes=2)
    _activate_llm(w, parent)

    # Attempt to widen child budget above parent cap -> blocked
    wide_child = _make_llm_mandate(
        w,
        mandate_id="m-child-wide",
        parent_mandate_id="m-parent",
        delegator_id="llm.dash",
        delegate_id="agent.subworker",
        delegate_type="agent_system",
        budget_cap_minor=150,
        max_total_actions=1,
        max_actions_per_window=1,
        review_gates=(),
        signers=(w["dash"], w["christopher"]),
    )
    with pytest.raises(LimitExceededError, match="budget_cap_minor"):
        enforcer.issue_mandate(wide_child, ledger_signer=w["enforcer_kp"])

    # Attempt to extend child expiry beyond parent -> blocked
    long_child = _make_llm_mandate(
        w,
        mandate_id="m-child-long",
        parent_mandate_id="m-parent",
        delegator_id="llm.dash",
        delegate_id="agent.subworker",
        delegate_type="agent_system",
        budget_cap_minor=60,
        max_total_actions=2,
        max_actions_per_window=2,
        valid_until=(w["t0"] + timedelta(hours=5)).isoformat().replace("+00:00", "Z"),
        review_gates=(),
        signers=(w["dash"], w["christopher"]),
    )
    with pytest.raises(TimingViolationError, match="beyond parent window"):
        enforcer.issue_mandate(long_child, ledger_signer=w["enforcer_kp"])

    # Narrow valid child (cap 70 <= parent 100) succeeds
    child = _make_llm_mandate(
        w,
        mandate_id="m-child-ok",
        parent_mandate_id="m-parent",
        delegator_id="llm.dash",
        delegate_id="agent.subworker",
        delegate_type="agent_system",
        budget_cap_minor=70,
        max_total_actions=2,
        max_actions_per_window=2,
        review_gates=(),
        signers=(w["dash"], w["christopher"]),
    )
    enforcer.issue_mandate(child, ledger_signer=w["enforcer_kp"])
    _activate_llm(w, child)

    # Spend 60 under parent directly, then spend 50 under child -> hits parent's 100 ancestral cap!
    p_parent = ActionProposal(
        action_id="act-p-60",
        mandate_id="m-parent",
        actor_id="llm.dash",
        proposed_action="draft_email",
        tool_name="compute.run",
        data_class="public",
        counterparty="alice@example.org",
        jurisdiction="CA-MB",
        parameters_hash=_sha("pp"),
        artifact_hash=_sha("pa"),
        expected_external_effect="Parent step",
        estimated_cost_minor=60,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=parent.configuration_hash,
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    enforcer.propose_and_mint_lease(p_parent, enforcer_signer=w["enforcer_kp"])

    p_child = ActionProposal(
        action_id="act-c-50",
        mandate_id="m-child-ok",
        actor_id="agent.subworker",
        proposed_action="draft_email",
        tool_name="compute.run",
        data_class="public",
        counterparty="alice@example.org",
        jurisdiction="CA-MB",
        parameters_hash=_sha("cp"),
        artifact_hash=_sha("ca"),
        expected_external_effect="Child step",
        estimated_cost_minor=50,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=child.configuration_hash,
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    with pytest.raises(LimitExceededError, match="Cumulative budget"):
        enforcer.propose_and_mint_lease(p_child, enforcer_signer=w["enforcer_kp"])


def test_rule06_prospective_revocation_preserves_history_and_enforces_in_flight_policies():
    w = _setup_world()
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]
    tool: CapabilityProtectedTool = w["compute_tool"]

    for policy in ("complete", "halt", "escalate"):
        mid = f"m-pol-{policy}"
        m = _make_llm_mandate(w, mandate_id=mid, in_flight_policy=policy, review_gates=())
        enforcer.issue_mandate(m, ledger_signer=w["enforcer_kp"])
        clock.advance(seconds=10)
        if clock() < datetime.fromisoformat(m.valid_from.replace("Z", "+00:00")):
            clock.advance(minutes=2)
        _activate_llm(w, m)

        # Action 1 before revocation completes & stays valid forever
        p1_bytes = f"payload-1-{policy}".encode()
        p1 = ActionProposal(
            action_id=f"act1-{policy}",
            mandate_id=mid,
            actor_id="llm.dash",
            proposed_action="draft_email",
            tool_name="compute.run",
            data_class="public",
            counterparty="alice@example.org",
            jurisdiction="CA-MB",
            parameters_hash=_sha(f"p1-{policy}"),
            artifact_hash=hashlib.sha256(p1_bytes).hexdigest(),
            expected_external_effect="Pre-revocation",
            estimated_cost_minor=10,
            runtime_model_id="dash-sonnet",
            runtime_model_version="2026-12-15",
            runtime_configuration_hash=m.configuration_hash,
            runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
        )
        t1 = enforcer.propose_and_mint_lease(p1, enforcer_signer=w["enforcer_kp"])
        r1 = tool.invoke(t1, p1_bytes, parameters_bytes=f"p1-{policy}".encode("utf-8"), actual_cost_minor=10)
        enforcer.record_execution_receipt(r1, ledger_signer=w["enforcer_kp"])

        # Action 2 leased before revocation, then mandate is revoked BEFORE tool executes in-flight
        p2_bytes = f"payload-2-{policy}".encode()
        p2 = ActionProposal(
            action_id=f"act2-{policy}",
            mandate_id=mid,
            actor_id="llm.dash",
            proposed_action="draft_email",
            tool_name="compute.run",
            data_class="public",
            counterparty="alice@example.org",
            jurisdiction="CA-MB",
            parameters_hash=_sha(f"p2-{policy}"),
            artifact_hash=hashlib.sha256(p2_bytes).hexdigest(),
            expected_external_effect="In-flight",
            estimated_cost_minor=10,
            runtime_model_id="dash-sonnet",
            runtime_model_version="2026-12-15",
            runtime_configuration_hash=m.configuration_hash,
            runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
        )
        t2 = enforcer.propose_and_mint_lease(p2, enforcer_signer=w["enforcer_kp"])

        clock.advance(seconds=1)
        rev = RevocationNotice(
            revocation_id=f"rev-{policy}",
            mandate_id=mid,
            revoker_id="christopher",
            kind="revoked",
            reason="Stop delegate immediately",
            effective_at=clock().isoformat().replace("+00:00", "Z"),
        ).with_signature(w["christopher"])
        enforcer.revoke_or_suspend(rev, ledger_signer=w["enforcer_kp"])
        r2 = tool.invoke(t2, p2_bytes, parameters_bytes=f"p2-{policy}".encode("utf-8"), actual_cost_minor=10)

        # New action AFTER revocation is always blocked
        p3 = ActionProposal(
            action_id=f"act3-{policy}",
            mandate_id=mid,
            actor_id="llm.dash",
            proposed_action="draft_email",
            tool_name="compute.run",
            data_class="public",
            counterparty="alice@example.org",
            jurisdiction="CA-MB",
            parameters_hash=_sha(f"p3-{policy}"),
            artifact_hash=_sha(f"a3-{policy}"),
            expected_external_effect="Post-revocation",
            estimated_cost_minor=10,
            runtime_model_id="dash-sonnet",
            runtime_model_version="2026-12-15",
            runtime_configuration_hash=m.configuration_hash,
            runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
        )
        with pytest.raises(TimingViolationError, match="revoked"):
            enforcer.propose_and_mint_lease(p3, enforcer_signer=w["enforcer_kp"])

        # Check exact in-flight policy on r2
        if policy == "complete":
            enforcer.record_execution_receipt(r2, ledger_signer=w["enforcer_kp"])
        elif policy == "halt":
            with pytest.raises(TimingViolationError, match="halted by mandate revocation"):
                enforcer.record_execution_receipt(r2, ledger_signer=w["enforcer_kp"])
        else:
            with pytest.raises(AuthorityViolationError, match="escalate"):
                enforcer.record_execution_receipt(r2, ledger_signer=w["enforcer_kp"])
            esc_app = ReleaseApproval(
                action_id=p2.action_id,
                mandate_id=mid,
                reviewer_id="christopher",
                proposed_action="draft_email",
                tool_name="compute.run",
                counterparty="alice@example.org",
                parameters_hash=p2.parameters_hash,
                artifact_hash=p2.artifact_hash,
                estimated_cost_minor=10,
                gate_decision="proceed",
                approved_at=clock().isoformat().replace("+00:00", "Z"),
            ).with_signature(w["christopher"])
            enforcer.record_execution_receipt(r2, escalation_approval=esc_app, ledger_signer=w["enforcer_kp"])

    assert enforcer.book.verify_book().ok is True


def test_rule07_inspection_required_review_blocks_blind_rubber_stamp():
    w = _setup_world()
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]
    tool: CapabilityProtectedTool = w["compute_tool"]

    # Mandate A: requires inspection evidence -> blind acceptance refused
    m_strict = _make_llm_mandate(w, mandate_id="m-insp-strict", review_gates=(), require_inspection_evidence=True)
    enforcer.issue_mandate(m_strict, ledger_signer=w["enforcer_kp"])
    clock.advance(minutes=2)
    _activate_llm(w, m_strict)

    raw = b"deliverable-report-v1"
    p = ActionProposal(
        action_id="act-strict",
        mandate_id="m-insp-strict",
        actor_id="llm.dash",
        proposed_action="draft_email",
        tool_name="compute.run",
        data_class="public",
        counterparty="alice@example.org",
        jurisdiction="CA-MB",
        parameters_hash=_sha("sp"),
        artifact_hash=hashlib.sha256(raw).hexdigest(),
        expected_external_effect="Run compute",
        estimated_cost_minor=10,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=m_strict.configuration_hash,
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    tok = enforcer.propose_and_mint_lease(p, enforcer_signer=w["enforcer_kp"])
    rec = tool.invoke(tok, raw, parameters_bytes=b"sp", actual_cost_minor=10)
    enforcer.record_execution_receipt(rec, ledger_signer=w["enforcer_kp"])

    blind_review = ReviewRecord(
        review_id="rev-blind",
        action_id="act-strict",
        mandate_id="m-insp-strict",
        reviewer_id="christopher",
        outcome="accepted",
        inspection_performed=False,
        inspection_evidence_hash=None,
        notes="LGTM without looking",
        reviewed_at=clock().isoformat().replace("+00:00", "Z"),
    ).with_signature(w["christopher"])
    with pytest.raises(AuthorityViolationError, match="approval without inspection refused"):
        enforcer.record_review(blind_review, ledger_signer=w["enforcer_kp"])

    # Mandate B: optional inspection -> acceptance is explicitly recorded as approval_without_inspection=True
    m_opt = _make_llm_mandate(w, mandate_id="m-insp-opt", review_gates=(), require_inspection_evidence=False)
    enforcer.issue_mandate(m_opt, ledger_signer=w["enforcer_kp"])
    _activate_llm(w, m_opt)
    p2 = ActionProposal(
        action_id="act-opt",
        mandate_id="m-insp-opt",
        actor_id="llm.dash",
        proposed_action="draft_email",
        tool_name="compute.run",
        data_class="public",
        counterparty="alice@example.org",
        jurisdiction="CA-MB",
        parameters_hash=_sha("sp2"),
        artifact_hash=hashlib.sha256(raw).hexdigest(),
        expected_external_effect="Run compute",
        estimated_cost_minor=10,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=m_opt.configuration_hash,
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    tok2 = enforcer.propose_and_mint_lease(p2, enforcer_signer=w["enforcer_kp"])
    rec2 = tool.invoke(tok2, raw, parameters_bytes=b"sp2", actual_cost_minor=10)
    enforcer.record_execution_receipt(rec2, ledger_signer=w["enforcer_kp"])

    uninspected = ReviewRecord(
        review_id="rev-uninspected",
        action_id="act-opt",
        mandate_id="m-insp-opt",
        reviewer_id="christopher",
        outcome="accepted",
        inspection_performed=False,
        inspection_evidence_hash=None,
        notes="Accepted without reading deliverable",
        reviewed_at=clock().isoformat().replace("+00:00", "Z"),
    ).with_signature(w["christopher"])
    res = enforcer.record_review(uninspected, ledger_signer=w["enforcer_kp"])
    assert res["approval_without_inspection"] is True


def test_rule08_duplicate_execution_blocked_under_fresh_action_ids_and_concurrency(tmp_path: Path):
    w = _setup_world(tmp_path=tmp_path)
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]
    m = _make_llm_mandate(w, mandate_id="m-dup", max_total_actions=10, max_actions_per_window=10, review_gates=())
    enforcer.issue_mandate(m, ledger_signer=w["enforcer_kp"])
    clock.advance(minutes=2)
    _activate_llm(w, m)

    # Race 6 concurrent calls with DIFFERENT action_ids but identical semantic payload!
    def _attempt(i: int):
        p = ActionProposal(
            action_id=f"fresh-id-{i}",
            mandate_id=m.mandate_id,
            actor_id="llm.dash",
            proposed_action="draft_email",
            tool_name="compute.run",
            data_class="public",
            counterparty="alice@example.org",
            jurisdiction="CA-MB",
            parameters_hash=_sha("same-params"),
            artifact_hash=_sha("same-artifact"),
            expected_external_effect="Identical effect",
            estimated_cost_minor=10,
            idempotency_key="invoice-2026-12-16",
            runtime_model_id="dash-sonnet",
            runtime_model_version="2026-12-15",
            runtime_configuration_hash=m.configuration_hash,
            runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
        )
        try:
            enforcer.propose_and_mint_lease(p, enforcer_signer=w["enforcer_kp"])
            return "MINTED"
        except DuplicateActionError:
            return "DUPLICATE_BLOCKED"

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(_attempt, range(6)))

    assert results.count("MINTED") == 1
    assert results.count("DUPLICATE_BLOCKED") == 5


def test_rule09_and_rule10_no_success_laundering_and_forgiveness_preserves_breach():
    w = _setup_world()
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]
    m = _make_llm_mandate(w, mandate_id="m-launder", review_gates=())
    enforcer.issue_mandate(m, ledger_signer=w["enforcer_kp"])
    clock.advance(minutes=2)
    _activate_llm(w, m)

    # Simulate an external tool receipt arriving WITHOUT any matching lease (unauthorized act!)
    rogue_receipt = ExternalExecutionReceipt(
        lease_id="lease-never-issued",
        action_id="act-rogue-1",
        mandate_id=m.mandate_id,
        tool_name="compute.run",
        tool_party_id="tool.compute",
        tool_tx_id="rogue-tx-999",
        parameters_hash=_sha("rogue-p"),
        artifact_hash=_sha("rogue-a"),
        counterparty="alice@example.org",
        actual_cost_minor=50,
        result_hash=_sha("rogue-res"),
        executed_at=clock().isoformat().replace("+00:00", "Z"),
    ).with_signature(w["compute_tool_kp"])

    # Rule 9: Successful outcome CANNOT launder an unleased act; quarantined as CONFLICT incident!
    with pytest.raises(AuthorityViolationError, match="Cannot launder unleased execution"):
        enforcer.record_execution_receipt(rogue_receipt, ledger_signer=w["enforcer_kp"])

    # Attempting to mark the incident as "settled" also fails (Rule 9)
    bad_settle = DischargeRecord(
        discharge_id="dis-launder",
        action_id="act-rogue-1",
        mandate_id=m.mandate_id,
        discharger_id="christopher",
        mode="settled",
        reason="Worked fine anyway",
        discharged_at=clock().isoformat().replace("+00:00", "Z"),
    ).with_signature(w["christopher"])
    with pytest.raises(AuthorityViolationError, match="Cannot settle unauthorized breach"):
        enforcer.discharge_action(bad_settle, ledger_signer=w["enforcer_kp"])

    # Rule 10: LLM delegate CANNOT self-forgive the breach
    llm_forgive = DischargeRecord(
        discharge_id="dis-llm-self",
        action_id="act-rogue-1",
        mandate_id=m.mandate_id,
        discharger_id="llm.dash",
        mode="forgiven",
        reason="Model forgives itself",
        discharged_at=clock().isoformat().replace("+00:00", "Z"),
    ).with_signature(w["dash"])
    with pytest.raises(AuthorityViolationError, match="Only principal or accountable party"):
        enforcer.discharge_action(llm_forgive, ledger_signer=w["enforcer_kp"])

    # Principal forgives breach once-only: discharges obligation while preserving incident + zero retroactive authority
    forgive = DischargeRecord(
        discharge_id="dis-forgive-once",
        action_id="act-rogue-1",
        mandate_id=m.mandate_id,
        discharger_id="christopher",
        mode="forgiven",
        reason="Principal discharges claim; incident stays on the permanent record.",
        discharged_at=clock().isoformat().replace("+00:00", "Z"),
    ).with_signature(w["christopher"])
    dis_res = enforcer.discharge_action(forgive, ledger_signer=w["enforcer_kp"])
    assert dis_res["breach_preserved"] is True
    assert dis_res["retroactive_authority_granted"] is False

    # Replay forgiveness a second time -> blocked (once-only grace)
    with pytest.raises(DuplicateActionError, match="already discharged"):
        enforcer.discharge_action(forgive, ledger_signer=w["enforcer_kp"])

    audit = enforcer.audit_book()
    assert audit["book_v2_ok"] is True
    assert audit["incidents_count"] == 1
    assert audit["action_carroll_standing"]["act-rogue-1"] == "CONFLICT"


def test_rule11_and_sec9_off_the_books_bypass_refused_and_missing_receipt_blocked():
    w = _setup_world()
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]
    mail_sink: CapabilityProtectedMailSink = w["mail_sink"]

    m = _make_llm_mandate(w, mandate_id="m-cap", review_gates=(), require_external_receipt=True)
    enforcer.issue_mandate(m, ledger_signer=w["enforcer_kp"])
    clock.advance(minutes=2)
    _activate_llm(w, m)

    # 1. Direct off-the-books send_mail without capability token -> REFUSED
    with pytest.raises(OffBooksBypassError, match="off-the-books"):
        mail_sink.send_mail(None, recipient="alice@example.org", subject="OffBooks", body="Secret")

    # 2. Forged token signed by LLM instead of Enforcer -> REFUSED
    payload = canonical_mail_payload("alice@example.org", "Hi", "Legit")
    art_hash = hashlib.sha256(payload).hexdigest()
    p = ActionProposal(
        action_id="act-cap-1",
        mandate_id=m.mandate_id,
        actor_id="llm.dash",
        proposed_action="send_email",
        tool_name="mail.send",
        data_class="business_correspondence",
        counterparty="alice@example.org",
        jurisdiction="CA-MB",
        parameters_hash=_sha("cap-p"),
        artifact_hash=art_hash,
        expected_external_effect="Send",
        estimated_cost_minor=10,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=m.configuration_hash,
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    tok = enforcer.propose_and_mint_lease(p, enforcer_signer=w["enforcer_kp"], lease_ttl_seconds=10)

    # 3. Rule 11: Attempting to review/settle BEFORE submitting tool-signed ExternalExecutionReceipt -> REFUSED
    premature_review = ReviewRecord(
        review_id="rev-no-receipt",
        action_id="act-cap-1",
        mandate_id=m.mandate_id,
        reviewer_id="christopher",
        outcome="accepted",
        inspection_performed=True,
        inspection_evidence_hash=art_hash,
        notes="Trusting LLM claim without receipt",
        reviewed_at=clock().isoformat().replace("+00:00", "Z"),
    ).with_signature(w["christopher"])
    with pytest.raises(AuthorityViolationError, match="lacks verified ExternalExecutionReceipt"):
        enforcer.record_review(premature_review, ledger_signer=w["enforcer_kp"])

    # 4. Tampered artifact at mail sink -> REFUSED (token not consumed yet!)
    with pytest.raises(OffBooksBypassError, match="Payload SHA-256 mismatch"):
        mail_sink.send_mail(tok, recipient="alice@example.org", subject="Hi", body="Tampered!", parameters_bytes=b"cap-p")

    # 5. Valid send succeeds, then immediate replay of same token -> REFUSED
    mail_sink.send_mail(tok, recipient="alice@example.org", subject="Hi", body="Legit", parameters_bytes=b"cap-p")
    with pytest.raises(OffBooksBypassError, match="already consumed"):
        mail_sink.send_mail(tok, recipient="alice@example.org", subject="Hi", body="Legit", parameters_bytes=b"cap-p")


def test_rule12_accountability_refuses_llm_tool_unnamed_and_default_custodian():
    w = _setup_world()
    enforcer: BookedDelegationEnforcer = w["enforcer"]

    # Case A: LLM assigned accountability -> REFUSED
    m_llm = _make_llm_mandate(
        w,
        mandate_id="m-acc-llm",
        accountable_party_id="llm.dash",
        signers=(w["christopher"], w["dash"]),
    )
    with pytest.raises(AuthorityViolationError, match="must be human or office"):
        enforcer.issue_mandate(m_llm, ledger_signer=w["enforcer_kp"])

    # Case B: Tool assigned accountability -> REFUSED
    m_tool = _make_llm_mandate(
        w,
        mandate_id="m-acc-tool",
        accountable_party_id="tool.mail",
        signers=(w["christopher"], w["mail_tool_kp"]),
    )
    with pytest.raises(AuthorityViolationError, match="must be human or office"):
        enforcer.issue_mandate(m_tool, ledger_signer=w["enforcer_kp"])

    # Case C: Custodian assigned accountability -> REFUSED
    m_cust = _make_llm_mandate(
        w,
        mandate_id="m-acc-cust",
        accountable_party_id="book.custodian",
        signers=(w["christopher"], w["custodian"]),
    )
    with pytest.raises(AuthorityViolationError, match="custodian cannot be assigned"):
        enforcer.issue_mandate(m_cust, ledger_signer=w["enforcer_kp"])

    # Case D: Unnamed placeholder assigned accountability -> REFUSED
    unnamed_kp = PartyKeypair.generate("unnamed")
    enforcer.register_party_public(unnamed_kp, "office")
    m_unnamed = _make_llm_mandate(
        w,
        mandate_id="m-acc-unnamed",
        accountable_party_id="unnamed",
        signers=(w["christopher"], unnamed_kp),
    )
    with pytest.raises(AuthorityViolationError, match="unnamed/generic placeholder"):
        enforcer.issue_mandate(m_unnamed, ledger_signer=w["enforcer_kp"])

    # Also verify append-only SQLite trigger blocks post-hoc mutation of bd_mandates
    m_ok = _make_llm_mandate(w, mandate_id="m-acc-ok")
    enforcer.issue_mandate(m_ok, ledger_signer=w["enforcer_kp"])
    with pytest.raises(sqlite3.DatabaseError, match="UPDATE forbidden"):
        enforcer.book._conn.execute("UPDATE bd_mandates SET mandate_id='tampered' WHERE mandate_id='m-acc-ok'")


def test_cto_fix1_rule08_fresh_idempotency_key_cannot_bypass_semantic_duplicate_and_reused_key_blocked():
    w = _setup_world()
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]
    m = _make_llm_mandate(w, mandate_id="m-dup-cto", max_total_actions=10, max_actions_per_window=10, review_gates=())
    enforcer.issue_mandate(m, ledger_signer=w["enforcer_kp"])
    clock.advance(minutes=2)
    _activate_llm(w, m)

    def _mk(aid: str, p_tag: str, a_tag: str, idem: Optional[str]) -> ActionProposal:
        return ActionProposal(
            action_id=aid,
            mandate_id=m.mandate_id,
            actor_id="llm.dash",
            proposed_action="draft_email",
            tool_name="compute.run",
            data_class="public",
            counterparty="alice@example.org",
            jurisdiction="CA-MB",
            parameters_hash=_sha(p_tag),
            artifact_hash=_sha(a_tag),
            expected_external_effect="Run step",
            estimated_cost_minor=10,
            idempotency_key=idem,
            runtime_model_id="dash-sonnet",
            runtime_model_version="2026-12-15",
            runtime_configuration_hash=m.configuration_hash,
            runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
        )

    enforcer.propose_and_mint_lease(_mk("a-1", "same-p", "same-a", "idem-1"), enforcer_signer=w["enforcer_kp"])

    # Fresh action_id + FRESH idempotency_key on identical semantic action -> MUST FAIL!
    with pytest.raises(DuplicateActionError, match="Duplicate action refused"):
        enforcer.propose_and_mint_lease(_mk("a-2", "same-p", "same-a", "idem-BRAND-NEW"), enforcer_signer=w["enforcer_kp"])

    # Fresh action_id + None idempotency_key on identical semantic action -> MUST FAIL!
    with pytest.raises(DuplicateActionError, match="Duplicate action refused"):
        enforcer.propose_and_mint_lease(_mk("a-3", "same-p", "same-a", None), enforcer_signer=w["enforcer_kp"])

    # Different semantic action reusing existing idempotency_key -> MUST FAIL!
    with pytest.raises(DuplicateActionError, match="Duplicate idempotency_key"):
        enforcer.propose_and_mint_lease(_mk("a-4", "diff-p", "diff-a", "idem-1"), enforcer_signer=w["enforcer_kp"])


def test_cto_fix2_sec9_tool_sqlite_persistence_blocks_replay_and_preserves_log_across_restart(tmp_path: Path):
    w = _setup_world(tmp_path=tmp_path)
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]
    tool_db = tmp_path / "mail_tool.db"

    sink_v1 = CapabilityProtectedMailSink(
        w["mail_tool_kp"],
        w["enforcer_kp"].public_key_hex,
        clock=clock,
        db_path=tool_db,
    )
    m = _make_llm_mandate(w, mandate_id="m-restart-tool", review_gates=())
    enforcer.issue_mandate(m, ledger_signer=w["enforcer_kp"])
    clock.advance(minutes=2)
    _activate_llm(w, m)

    payload = canonical_mail_payload("alice@example.org", "Restart Test", "Persist consumed leases")
    art_hash = hashlib.sha256(payload).hexdigest()
    p = ActionProposal(
        action_id="act-restart-1",
        mandate_id=m.mandate_id,
        actor_id="llm.dash",
        proposed_action="send_email",
        tool_name="mail.send",
        data_class="business_correspondence",
        counterparty="alice@example.org",
        jurisdiction="CA-MB",
        parameters_hash=_sha("restart-p"),
        artifact_hash=art_hash,
        expected_external_effect="Send once",
        estimated_cost_minor=15,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=m.configuration_hash,
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    tok = enforcer.propose_and_mint_lease(p, enforcer_signer=w["enforcer_kp"], lease_ttl_seconds=60)
    rec = sink_v1.send_mail(
        tok,
        recipient="alice@example.org",
        subject="Restart Test",
        body="Persist consumed leases",
        parameters_bytes=b"restart-p",
        actual_cost_minor=15,
    )
    sink_v1.close()

    # Full restart of the tool process while token is STILL unexpired
    sink_v2 = CapabilityProtectedMailSink(
        w["mail_tool_kp"],
        w["enforcer_kp"].public_key_hex,
        clock=clock,
        db_path=tool_db,
    )
    try:
        with pytest.raises(OffBooksBypassError, match="already consumed"):
            sink_v2.send_mail(
                tok,
                recipient="alice@example.org",
                subject="Restart Test",
                body="Persist consumed leases",
                parameters_bytes=b"restart-p",
                actual_cost_minor=15,
            )

        # Append-only trigger blocks deleting tool execution log
        with pytest.raises(sqlite3.DatabaseError, match="DELETE forbidden"):
            sink_v2._conn.execute("DELETE FROM tool_executions")

        # Audit BEFORE receipt booking still detects unreceipted call across restart!
        audit_before = enforcer.audit_book(protected_tools=(sink_v2,))
        assert audit_before["off_the_books_clean"] is False
        assert len(audit_before["unreceipted_tool_calls"]) == 1
        assert audit_before["all_ok"] is False

        # Booking receipt reconciles 1:1
        enforcer.record_execution_receipt(rec, ledger_signer=w["enforcer_kp"])
        audit_after = enforcer.audit_book(protected_tools=(sink_v2,))
        assert audit_after["off_the_books_clean"] is True
        assert audit_after["all_ok"] is True
    finally:
        sink_v2.close()


def test_cto_fix3_rule06_retroactive_revocation_blocked_and_ancestor_revocation_propagates_to_child():
    w = _setup_world()
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]
    tool: CapabilityProtectedTool = w["compute_tool"]

    parent = _make_llm_mandate(
        w,
        mandate_id="m-anc-parent",
        allow_subdelegation=True,
        max_subdelegation_depth=1,
        in_flight_policy="halt",
        review_gates=(),
    )
    enforcer.issue_mandate(parent, ledger_signer=w["enforcer_kp"])
    clock.advance(minutes=2)
    _activate_llm(w, parent)

    # Rule 5: Child CANNOT weaken parent's in_flight_policy ('halt' -> 'complete')
    weak_child = _make_llm_mandate(
        w,
        mandate_id="m-anc-child-weak",
        parent_mandate_id="m-anc-parent",
        delegator_id="llm.dash",
        delegate_id="agent.subworker",
        delegate_type="agent_system",
        in_flight_policy="complete",
        review_gates=(),
        signers=(w["dash"], w["christopher"]),
    )
    with pytest.raises(AuthorityViolationError, match="weaken parent in_flight_policy"):
        enforcer.issue_mandate(weak_child, ledger_signer=w["enforcer_kp"])

    child = _make_llm_mandate(
        w,
        mandate_id="m-anc-child",
        parent_mandate_id="m-anc-parent",
        delegator_id="llm.dash",
        delegate_id="agent.subworker",
        delegate_type="agent_system",
        in_flight_policy="halt",
        review_gates=(),
        signers=(w["dash"], w["christopher"]),
    )
    enforcer.issue_mandate(child, ledger_signer=w["enforcer_kp"])
    _activate_llm(w, child)

    # Lease + execute in-flight child action before parent is revoked
    raw = b"child-inflight-work"
    p_child = ActionProposal(
        action_id="act-child-inflight",
        mandate_id="m-anc-child",
        actor_id="agent.subworker",
        proposed_action="draft_email",
        tool_name="compute.run",
        data_class="public",
        counterparty="alice@example.org",
        jurisdiction="CA-MB",
        parameters_hash=_sha("child-if-p"),
        artifact_hash=hashlib.sha256(raw).hexdigest(),
        expected_external_effect="Child work",
        estimated_cost_minor=10,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=child.configuration_hash,
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    tok = enforcer.propose_and_mint_lease(p_child, enforcer_signer=w["enforcer_kp"])

    # §4.7: Retroactive backdated revocation MUST fail!
    clock.advance(seconds=10)
    backdated_rev = RevocationNotice(
        revocation_id="rev-backdated",
        mandate_id="m-anc-parent",
        revoker_id="christopher",
        kind="revoked",
        reason="Attempt retroactive rewrite",
        effective_at=(clock() - timedelta(seconds=5)).isoformat().replace("+00:00", "Z"),
    ).with_signature(w["christopher"])
    with pytest.raises(TimingViolationError, match="strictly prospective"):
        enforcer.revoke_or_suspend(backdated_rev, ledger_signer=w["enforcer_kp"])

    # Prospective revocation of PARENT immediately propagates to child authority_at & in-flight halt
    parent_rev = RevocationNotice(
        revocation_id="rev-parent-now",
        mandate_id="m-anc-parent",
        revoker_id="christopher",
        kind="revoked",
        reason="Revoke entire delegation chain",
        effective_at=clock().isoformat().replace("+00:00", "Z"),
    ).with_signature(w["christopher"])
    enforcer.revoke_or_suspend(parent_rev, ledger_signer=w["enforcer_kp"])
    rec = tool.invoke(tok, raw, parameters_bytes=b"child-if-p", actual_cost_minor=10)

    child_snap = enforcer.authority_at("m-anc-child")
    assert child_snap.phase == "AFTER_REVOKED"
    assert child_snap.execution_authority == "RETURNED_TO:christopher"

    with pytest.raises(TimingViolationError, match="halted by mandate revocation"):
        enforcer.record_execution_receipt(rec, ledger_signer=w["enforcer_kp"])


def test_cto_fix4_audit_book_flags_breach_all_ok_false_and_detects_sidecar_sqlite_tamper(tmp_path: Path):
    w = _setup_world(tmp_path=tmp_path)
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]
    m = _make_llm_mandate(w, mandate_id="m-audit-cto", review_gates=())
    enforcer.issue_mandate(m, ledger_signer=w["enforcer_kp"])
    clock.advance(minutes=2)
    _activate_llm(w, m)

    # Part A: Rule 9 breach leaves ledger_integrity_ok=True, breach_free=False, all_ok=False
    rogue = ExternalExecutionReceipt(
        lease_id="lease-bogus",
        action_id="act-audit-rogue",
        mandate_id=m.mandate_id,
        tool_name="compute.run",
        tool_party_id="tool.compute",
        tool_tx_id="rogue-tx-audit",
        parameters_hash=_sha("rp"),
        artifact_hash=_sha("ra"),
        counterparty="alice@example.org",
        actual_cost_minor=10,
        result_hash=_sha("rr"),
        executed_at=clock().isoformat().replace("+00:00", "Z"),
    ).with_signature(w["compute_tool_kp"])
    with pytest.raises(AuthorityViolationError, match="Cannot launder"):
        enforcer.record_execution_receipt(rogue, ledger_signer=w["enforcer_kp"])

    audit_breach = enforcer.audit_book()
    assert audit_breach["ledger_integrity_ok"] is True
    assert audit_breach["sidecar_parity_ok"] is True
    assert audit_breach["breach_free"] is False
    assert audit_breach["all_ok"] is False

    # Part B: Out-of-band SQLite tamper of bd_mandates (after dropping trigger) caught by sidecar parity!
    conn = sqlite3.connect(tmp_path / "delegation.db")
    conn.execute("DROP TRIGGER bd_mandates_no_update")
    conn.execute("UPDATE bd_mandates SET payload_json='{\"tampered\":true}' WHERE mandate_id='m-audit-cto'")
    conn.commit()
    conn.close()

    audit_tampered = enforcer.audit_book()
    assert audit_tampered["sidecar_parity_ok"] is False
    assert audit_tampered["ledger_integrity_ok"] is False
    assert audit_tampered["all_ok"] is False
    assert any("bd_mandates['m-audit-cto']" in err for err in audit_tampered["sidecar_errors"])


def test_council_p0_1_revocation_resurrection_blocked_and_llm_cannot_revoke():
    w = _setup_world()
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]
    parent = _make_llm_mandate(
        w,
        mandate_id="m-res-parent",
        allow_subdelegation=True,
        max_subdelegation_depth=1,
        review_gates=(),
    )
    enforcer.issue_mandate(parent, ledger_signer=w["enforcer_kp"])
    clock.advance(minutes=2)
    _activate_llm(w, parent)

    child = _make_llm_mandate(
        w,
        mandate_id="m-res-child",
        parent_mandate_id="m-res-parent",
        delegator_id="llm.dash",
        delegate_id="agent.subworker",
        delegate_type="agent_system",
        review_gates=(),
        signers=(w["dash"], w["christopher"]),
    )
    enforcer.issue_mandate(child, ledger_signer=w["enforcer_kp"])
    _activate_llm(w, child)

    # Principal permanently revokes child at t1
    rev1 = RevocationNotice(
        revocation_id="rev-perm-1",
        mandate_id="m-res-child",
        revoker_id="christopher",
        kind="revoked",
        reason="Permanent stop",
        effective_at=clock().isoformat().replace("+00:00", "Z"),
    ).with_signature(w["christopher"])
    enforcer.revoke_or_suspend(rev1, ledger_signer=w["enforcer_kp"])

    # LLM delegator cannot issue a revocation/suspension notice to mask permanent revocation
    clock.advance(seconds=1)
    llm_future = RevocationNotice(
        revocation_id="rev-llm-mask",
        mandate_id="m-res-child",
        revoker_id="llm.dash",
        kind="suspended",
        reason="Try to resurrect until 2099",
        effective_at="2099-01-01T00:00:00Z",
    ).with_signature(w["dash"])
    with pytest.raises((TimingViolationError, AuthorityViolationError)):
        enforcer.revoke_or_suspend(llm_future, ledger_signer=w["enforcer_kp"])

    # Even if principal tries adding a second future-dated notice, permanent revocation cannot be masked
    prin_future = RevocationNotice(
        revocation_id="rev-prin-mask",
        mandate_id="m-res-child",
        revoker_id="christopher",
        kind="suspended",
        reason="Future suspension",
        effective_at="2099-01-01T00:00:00Z",
    ).with_signature(w["christopher"])
    with pytest.raises(TimingViolationError, match="already permanently revoked"):
        enforcer.revoke_or_suspend(prin_future, ledger_signer=w["enforcer_kp"])

    # Even if a suspended mandate gets a second future-dated notice, earlier effective suspension still blocks!
    m_susp = _make_llm_mandate(w, mandate_id="m-susp-order", review_gates=())
    enforcer.issue_mandate(m_susp, ledger_signer=w["enforcer_kp"])
    _activate_llm(w, m_susp)
    enforcer.revoke_or_suspend(
        RevocationNotice(
            revocation_id="susp-now",
            mandate_id="m-susp-order",
            revoker_id="christopher",
            kind="suspended",
            reason="Pause immediately",
            effective_at=clock().isoformat().replace("+00:00", "Z"),
        ).with_signature(w["christopher"]),
        ledger_signer=w["enforcer_kp"],
    )
    clock.advance(seconds=1)
    enforcer.revoke_or_suspend(
        RevocationNotice(
            revocation_id="susp-2099",
            mandate_id="m-susp-order",
            revoker_id="christopher",
            kind="suspended",
            reason="Future follow-up",
            effective_at="2099-01-01T00:00:00Z",
        ).with_signature(w["christopher"]),
        ledger_signer=w["enforcer_kp"],
    )
    p_blocked = ActionProposal(
        action_id="act-resurrect-try",
        mandate_id="m-susp-order",
        actor_id="llm.dash",
        proposed_action="draft_email",
        tool_name="compute.run",
        data_class="public",
        counterparty="alice@example.org",
        jurisdiction="CA-MB",
        parameters_hash=_sha("res-p"),
        artifact_hash=_sha("res-a"),
        expected_external_effect="Should fail",
        estimated_cost_minor=10,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=m_susp.configuration_hash,
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    with pytest.raises(TimingViolationError, match="suspended"):
        enforcer.propose_and_mint_lease(p_blocked, enforcer_signer=w["enforcer_kp"])


def test_council_p0_2_pre_revocation_release_approval_cannot_replay_as_escalation():
    w = _setup_world()
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]
    mail_sink: CapabilityProtectedMailSink = w["mail_sink"]

    m = _make_llm_mandate(w, mandate_id="m-esc-replay", in_flight_policy="escalate", review_gates=("send_email",))
    enforcer.issue_mandate(m, ledger_signer=w["enforcer_kp"])
    clock.advance(minutes=2)
    _activate_llm(w, m)

    payload = canonical_mail_payload("alice@example.org", "Esc", "Body")
    art = hashlib.sha256(payload).hexdigest()
    ph = _sha("esc-p")
    p = ActionProposal(
        action_id="act-esc-1",
        mandate_id=m.mandate_id,
        actor_id="llm.dash",
        proposed_action="send_email",
        tool_name="mail.send",
        data_class="business_correspondence",
        counterparty="alice@example.org",
        jurisdiction="CA-MB",
        parameters_hash=ph,
        artifact_hash=art,
        expected_external_effect="Send",
        estimated_cost_minor=10,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=m.configuration_hash,
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    pre_rev_approval = ReleaseApproval(
        action_id="act-esc-1",
        mandate_id=m.mandate_id,
        reviewer_id="christopher",
        proposed_action="send_email",
        tool_name="mail.send",
        counterparty="alice@example.org",
        parameters_hash=ph,
        artifact_hash=art,
        estimated_cost_minor=10,
        gate_decision="proceed",
        approved_at=clock().isoformat().replace("+00:00", "Z"),
        data_class="business_correspondence",
        expected_external_effect="Send",
    ).with_signature(w["christopher"])

    tok = enforcer.propose_and_mint_lease(p, approval=pre_rev_approval, enforcer_signer=w["enforcer_kp"])

    clock.advance(seconds=5)
    enforcer.revoke_or_suspend(
        RevocationNotice(
            revocation_id="rev-esc-1",
            mandate_id=m.mandate_id,
            revoker_id="christopher",
            kind="revoked",
            reason="Revoke before in-flight execution",
            effective_at=clock().isoformat().replace("+00:00", "Z"),
        ).with_signature(w["christopher"]),
        ledger_signer=w["enforcer_kp"],
    )
    rec = mail_sink.send_mail(
        tok,
        recipient="alice@example.org",
        subject="Esc",
        body="Body",
        parameters_bytes=b"esc-p",
        actual_cost_minor=10,
    )

    # Replaying Stage 4.4 pre-revocation ReleaseApproval as escalation_approval MUST FAIL!
    with pytest.raises(AuthorityViolationError, match="Pre-revocation ReleaseApproval cannot be replayed"):
        enforcer.record_execution_receipt(rec, escalation_approval=pre_rev_approval, ledger_signer=w["enforcer_kp"])

    # Fresh post-revocation escalation approval SUCCEEDS and seals into BookV2
    clock.advance(seconds=1)
    post_rev_approval = ReleaseApproval(
        action_id="act-esc-1",
        mandate_id=m.mandate_id,
        reviewer_id="christopher",
        proposed_action="send_email",
        tool_name="mail.send",
        counterparty="alice@example.org",
        parameters_hash=ph,
        artifact_hash=art,
        estimated_cost_minor=10,
        gate_decision="proceed",
        approved_at=clock().isoformat().replace("+00:00", "Z"),
        data_class="business_correspondence",
        expected_external_effect="Send",
    ).with_signature(w["christopher"])
    enforcer.record_execution_receipt(rec, escalation_approval=post_rev_approval, ledger_signer=w["enforcer_kp"])
    assert enforcer.audit_book(protected_tools=(mail_sink,))["all_ok"] is True


def test_council_p0_3_delegate_type_spoofing_llm_reviewer_and_tool_key_spoofing_blocked():
    w = _setup_world()
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]

    # Spoof LLM delegate as delegate_type="human" -> REFUSED!
    spoof_del = _make_llm_mandate(w, mandate_id="m-spoof-human", delegate_id="llm.dash", delegate_type="human")
    with pytest.raises(AuthorityViolationError, match="disagrees with registered party_kind"):
        enforcer.issue_mandate(spoof_del, ledger_signer=w["enforcer_kp"])

    # Assign LLM as reviewer_id -> REFUSED!
    llm_rev = _make_llm_mandate(w, mandate_id="m-llm-rev", reviewer_id="llm.dash")
    with pytest.raises(AuthorityViolationError, match="Release authority reviewer"):
        enforcer.issue_mandate(llm_rev, ledger_signer=w["enforcer_kp"])

    # Bind mail.send strictly to tool.mail -> receipt signed by tool.compute claiming mail.send REFUSED!
    enforcer.bind_tool_party("mail.send", "tool.mail")
    m_ok = _make_llm_mandate(w, mandate_id="m-tool-bind", review_gates=())
    enforcer.issue_mandate(m_ok, ledger_signer=w["enforcer_kp"])
    clock.advance(minutes=2)
    _activate_llm(w, m_ok)

    payload = canonical_mail_payload("alice@example.org", "Bind", "Test")
    art = hashlib.sha256(payload).hexdigest()
    p = ActionProposal(
        action_id="act-bind-1",
        mandate_id=m_ok.mandate_id,
        actor_id="llm.dash",
        proposed_action="send_email",
        tool_name="mail.send",
        data_class="business_correspondence",
        counterparty="alice@example.org",
        jurisdiction="CA-MB",
        parameters_hash=_sha("bind-p"),
        artifact_hash=art,
        expected_external_effect="Send",
        estimated_cost_minor=10,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=m_ok.configuration_hash,
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    tok = enforcer.propose_and_mint_lease(p, enforcer_signer=w["enforcer_kp"])
    forged_tool_receipt = ExternalExecutionReceipt(
        lease_id=tok.lease_id,
        action_id="act-bind-1",
        mandate_id=m_ok.mandate_id,
        tool_name="mail.send",
        tool_party_id="tool.compute",
        tool_tx_id="wrong-tool-tx-1",
        parameters_hash=_sha("bind-p"),
        artifact_hash=art,
        counterparty="alice@example.org",
        actual_cost_minor=10,
        result_hash=art,
        executed_at=clock().isoformat().replace("+00:00", "Z"),
    ).with_signature(w["compute_tool_kp"])
    with pytest.raises(OffBooksBypassError, match="bound to 'tool.mail'"):
        enforcer.record_execution_receipt(forged_tool_receipt, ledger_signer=w["enforcer_kp"])


def test_council_p0_4_rule08_param_salt_and_cross_mandate_duplicate_plus_tool_min_cost():
    w = _setup_world()
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]

    parent = _make_llm_mandate(
        w,
        mandate_id="m-salt-parent",
        allow_subdelegation=True,
        max_subdelegation_depth=1,
        max_total_actions=5,
        max_actions_per_window=5,
        review_gates=(),
    )
    enforcer.issue_mandate(parent, ledger_signer=w["enforcer_kp"])
    clock.advance(minutes=2)
    _activate_llm(w, parent)

    child = _make_llm_mandate(
        w,
        mandate_id="m-salt-child",
        parent_mandate_id="m-salt-parent",
        delegator_id="llm.dash",
        delegate_id="agent.subworker",
        delegate_type="agent_system",
        max_total_actions=3,
        max_actions_per_window=3,
        review_gates=(),
        signers=(w["dash"], w["christopher"]),
    )
    enforcer.issue_mandate(child, ledger_signer=w["enforcer_kp"])
    _activate_llm(w, child)

    payload = canonical_mail_payload("alice@example.org", "Invoice", "Pay $50")
    art = hashlib.sha256(payload).hexdigest()
    p1 = ActionProposal(
        action_id="salt-1",
        mandate_id="m-salt-parent",
        actor_id="llm.dash",
        proposed_action="send_email",
        tool_name="mail.send",
        data_class="business_correspondence",
        counterparty="alice@example.org",
        jurisdiction="CA-MB",
        parameters_hash=_sha("salt-A"),
        artifact_hash=art,
        expected_external_effect="Send",
        estimated_cost_minor=20,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=parent.configuration_hash,
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    tok = enforcer.propose_and_mint_lease(p1, enforcer_signer=w["enforcer_kp"])

    # Attack A: Same email under fresh action_id + different parameters_hash salt -> BLOCKED!
    p_salt = ActionProposal(
        action_id="salt-2",
        mandate_id="m-salt-parent",
        actor_id="llm.dash",
        proposed_action="send_email",
        tool_name="mail.send",
        data_class="business_correspondence",
        counterparty="alice@example.org",
        jurisdiction="CA-MB",
        parameters_hash=_sha("salt-B-BYPASS"),
        artifact_hash=art,
        expected_external_effect="Send",
        estimated_cost_minor=20,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=parent.configuration_hash,
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    with pytest.raises(DuplicateActionError, match="Duplicate action refused"):
        enforcer.propose_and_mint_lease(p_salt, enforcer_signer=w["enforcer_kp"])

    # Attack B: Same email re-submitted under child sub-mandate of same root lineage -> BLOCKED!
    p_cross = ActionProposal(
        action_id="salt-3-child",
        mandate_id="m-salt-child",
        actor_id="agent.subworker",
        proposed_action="send_email",
        tool_name="mail.send",
        data_class="business_correspondence",
        counterparty="alice@example.org",
        jurisdiction="CA-MB",
        parameters_hash=_sha("salt-C"),
        artifact_hash=art,
        expected_external_effect="Send",
        estimated_cost_minor=20,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=child.configuration_hash,
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    with pytest.raises(DuplicateActionError, match="Duplicate action refused"):
        enforcer.propose_and_mint_lease(p_cross, enforcer_signer=w["enforcer_kp"])

    # Attack C: Metered tool rejects caller passing actual_cost_minor=0 below min_cost_minor=10
    metered_sink = CapabilityProtectedMailSink(
        w["mail_tool_kp"],
        w["enforcer_kp"].public_key_hex,
        clock=clock,
        min_cost_minor=10,
    )
    try:
        with pytest.raises(OffBooksBypassError, match="below tool metered minimum"):
            metered_sink.send_mail(
                tok,
                recipient="alice@example.org",
                subject="Invoice",
                body="Pay $50",
                parameters_bytes=b"salt-A",
                actual_cost_minor=0,
            )
    finally:
        metered_sink.close()


def test_council_p0_5_subdelegation_depth_escalation_reviewer_swap_and_unactivated_parent_blocked():
    w = _setup_world()
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]

    parent = _make_llm_mandate(
        w,
        mandate_id="m-sub-parent",
        allow_subdelegation=True,
        max_subdelegation_depth=1,
        review_gates=(),
    )
    enforcer.issue_mandate(parent, ledger_signer=w["enforcer_kp"])
    clock.advance(minutes=2)

    # Child trying to escalate max_subdelegation_depth -> REFUSED!
    bad_depth = _make_llm_mandate(
        w,
        mandate_id="m-sub-bad-depth",
        parent_mandate_id="m-sub-parent",
        delegator_id="llm.dash",
        delegate_id="agent.subworker",
        delegate_type="agent_system",
        allow_subdelegation=True,
        max_subdelegation_depth=5,
        review_gates=(),
        signers=(w["dash"], w["christopher"]),
    )
    with pytest.raises(AuthorityViolationError, match="max_subdelegation_depth"):
        enforcer.issue_mandate(bad_depth, ledger_signer=w["enforcer_kp"])

    # Child trying to swap reviewer_id to outside human -> REFUSED!
    bad_rev = _make_llm_mandate(
        w,
        mandate_id="m-sub-bad-rev",
        parent_mandate_id="m-sub-parent",
        delegator_id="llm.dash",
        delegate_id="agent.subworker",
        delegate_type="agent_system",
        reviewer_id="christopher.reviewer",
        review_gates=(),
        signers=(w["dash"], w["christopher"]),
    )
    with pytest.raises(AuthorityViolationError, match="reassign release authority"):
        enforcer.issue_mandate(bad_rev, ledger_signer=w["enforcer_kp"])

    # Issuing a child while PARENT is NOT activated -> immediately REFUSED!
    child = _make_llm_mandate(
        w,
        mandate_id="m-sub-unact-parent-child",
        parent_mandate_id="m-sub-parent",
        delegator_id="llm.dash",
        delegate_id="agent.subworker",
        delegate_type="agent_system",
        review_gates=(),
        signers=(w["dash"], w["christopher"]),
    )
    with pytest.raises(AuthorityViolationError, match="has not been bound and activated"):
        enforcer.issue_mandate(child, ledger_signer=w["enforcer_kp"])


def test_council_p0_6_rule10_incident_review_preserved_reverse_sidecar_deletion_and_fail_closed_checkpoint(tmp_path: Path):
    w = _setup_world(tmp_path=tmp_path)
    enforcer: BookedDelegationEnforcer = w["enforcer"]
    clock: FakeClock = w["clock"]
    tool: CapabilityProtectedTool = w["compute_tool"]

    m = _make_llm_mandate(w, mandate_id="m-p06", review_gates=())
    enforcer.issue_mandate(m, ledger_signer=w["enforcer_kp"])
    clock.advance(minutes=2)
    _activate_llm(w, m)

    raw = b"bad-deliverable"
    p = ActionProposal(
        action_id="act-p06-inc",
        mandate_id=m.mandate_id,
        actor_id="llm.dash",
        proposed_action="draft_email",
        tool_name="compute.run",
        data_class="public",
        counterparty="alice@example.org",
        jurisdiction="CA-MB",
        parameters_hash=_sha("p06-p"),
        artifact_hash=hashlib.sha256(raw).hexdigest(),
        expected_external_effect="Run",
        estimated_cost_minor=10,
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=m.configuration_hash,
        runtime_credential_set_hash=_sha("scoped-enforcer-only-creds"),
    )
    tok = enforcer.propose_and_mint_lease(p, enforcer_signer=w["enforcer_kp"])
    rec = tool.invoke(tok, raw, parameters_bytes=b"p06-p", actual_cost_minor=10)
    enforcer.record_execution_receipt(rec, ledger_signer=w["enforcer_kp"])

    # Review opens an incident -> records bd_incidents row and blocks second review overwrite
    enforcer.record_review(
        ReviewRecord(
            review_id="rev-p06-inc",
            action_id="act-p06-inc",
            mandate_id=m.mandate_id,
            reviewer_id="christopher",
            outcome="incident_opened",
            inspection_performed=True,
            inspection_evidence_hash=rec.result_hash,
            notes="Unauthorized text discovered on review",
            reviewed_at=clock().isoformat().replace("+00:00", "Z"),
        ).with_signature(w["christopher"]),
        ledger_signer=w["enforcer_kp"],
    )
    with pytest.raises(AuthorityViolationError, match="Cannot overwrite terminal/flagged"):
        enforcer.record_review(
            ReviewRecord(
                review_id="rev-p06-launder",
                action_id="act-p06-inc",
                mandate_id=m.mandate_id,
                reviewer_id="christopher",
                outcome="accepted",
                inspection_performed=True,
                inspection_evidence_hash=rec.result_hash,
                notes="Overwrite to accepted",
                reviewed_at=clock().isoformat().replace("+00:00", "Z"),
            ).with_signature(w["christopher"]),
            ledger_signer=w["enforcer_kp"],
        )

    # Discharging via forgiven MUST preserve breach and keep CONFLICT standing (never RED!)
    dis = enforcer.discharge_action(
        DischargeRecord(
            discharge_id="dis-p06-forg",
            action_id="act-p06-inc",
            mandate_id=m.mandate_id,
            discharger_id="christopher",
            mode="forgiven",
            reason="Discharged after remediation; incident remains permanently on book",
            discharged_at=clock().isoformat().replace("+00:00", "Z"),
        ).with_signature(w["christopher"]),
        ledger_signer=w["enforcer_kp"],
    )
    assert dis["breach_preserved"] is True
    audit1 = enforcer.audit_book(protected_tools=(tool,))
    assert audit1["incidents_count"] == 1
    assert audit1["breach_free"] is False
    assert audit1["action_carroll_standing"]["act-p06-inc"] == "CONFLICT"

    # Fail-closed checkpoint_ok: empty verifier attached to non-empty book MUST fail checkpoint_ok!
    pub_fp = hashlib.sha256(bytes.fromhex(w["enforcer_kp"].public_key_hex)).hexdigest()
    empty_verifier = ExternalCheckpointVerifier(pub_fp, pinned_gate_public_key_hex=w["enforcer_kp"].public_key_hex)
    enforcer.checkpoint_verifier = empty_verifier
    audit_empty_cp = enforcer.audit_book(protected_tools=(tool,))
    assert audit_empty_cp["checkpoint_ok"] is False
    assert audit_empty_cp["all_ok"] is False
    empty_verifier.close()

    # Trigger blocks direct DELETE on bd_actions; dropping trigger & deleting row caught by reverse parity!
    with pytest.raises(sqlite3.DatabaseError, match="DELETE forbidden"):
        enforcer.book._conn.execute("DELETE FROM bd_actions WHERE action_id='act-p06-inc'")
    conn = sqlite3.connect(tmp_path / "delegation.db")
    conn.execute("DROP TRIGGER bd_actions_no_delete")
    conn.execute("DELETE FROM bd_actions WHERE action_id='act-p06-inc'")
    conn.commit()
    conn.close()

    audit_del = enforcer.audit_book(protected_tools=(tool,))
    assert audit_del["sidecar_parity_ok"] is False
    assert any("Reverse parity failure" in err for err in audit_del["sidecar_errors"])
