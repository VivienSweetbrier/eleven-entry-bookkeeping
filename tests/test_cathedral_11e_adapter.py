#!/usr/bin/env python3
"""Adversarial pytest suite for Cathedral v0.2 x Eleven-Entry Bookkeeping (`cathedral_11e_adapter.py`)."""
from __future__ import annotations

import dataclasses
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cathedral_11e_adapter import (  # noqa: E402
    ActionOpProposal,
    CathedralElevenEntryLedger,
    ExternalCheckpointVerifier,
    sign_francotrope_draft,
    sign_quota_update,
)
from ledger_v2 import PartyKeypair, Rejected  # noqa: E402
from nf11_francotrope import DelegationMandate  # noqa: E402


def _setup_fixture():
    principal = PartyKeypair.generate("principal.hq")
    service = PartyKeypair.generate("service.router")
    agent = PartyKeypair.generate("agent.exec")
    rogue = PartyKeypair.generate("agent.rogue")
    gate = PartyKeypair.generate("cathedral.gate")

    led = CathedralElevenEntryLedger(
        gate_party_id=gate.party_id,
        gate_public_key_hex=gate.public_key_hex,
    )
    for kp in (principal, service, agent, rogue):
        led.book.register_party_public(kp)
    led.book.register_account("acct.hq.budget", principal.party_id)
    q_ts = "2026-12-14T00:00:00Z"
    led.set_account_spend_quota(
        "acct.hq.budget",
        "CREDITS",
        20_000,
        signed_by_party_id=principal.party_id,
        quota_signature_hex=sign_quota_update(
            principal,
            tenant_id=led.book.tenant_id,
            account_id="acct.hq.budget",
            unit="CREDITS",
            max_cumulative_minor=20_000,
            set_at_utc=q_ts,
        ),
        set_at_utc=q_ts,
    )

    led.book.register_definition(
        "policy.v1",
        {"db.mutate": "Authorized row insert", "scope": "staging"},
    )

    m1 = DelegationMandate(
        mandate_id="M-1",
        mandant_party_id=principal.party_id,
        mandataire_party_id=service.party_id,
        allowed_accounts=("acct.hq.budget",),
        max_amount_minor=25_000,
        unit="CREDITS",
        allowed_definition_versions=("policy.v1",),
        issued_at="2026-12-14T00:00:00Z",
        expires_at="2026-12-30T00:00:00Z",
        purpose_fr="Service delegation",
        allow_forgiveness=False,
    ).with_mandant_signature(principal)
    led.book.register_mandate(m1)

    m2 = DelegationMandate(
        mandate_id="M-2",
        mandant_party_id=service.party_id,
        mandataire_party_id=agent.party_id,
        allowed_accounts=("acct.hq.budget",),
        max_amount_minor=10_000,
        unit="CREDITS",
        allowed_definition_versions=("policy.v1",),
        issued_at="2026-12-14T01:00:00Z",
        expires_at="2026-12-25T00:00:00Z",
        purpose_fr="Worker sub-delegation",
        allow_forgiveness=False,
        is_software_agent=True,
        parent_mandate_id="M-1",
    ).with_mandant_signature(service)
    led.book.register_mandate(m2)

    return led, principal, service, agent, rogue, gate


def test_full_admissibility_settlement_and_zero_governance_debt():
    led, principal, _, agent, _, gate = _setup_fixture()
    verifier = ExternalCheckpointVerifier(led.gate_pubkey_sha256)

    prop = ActionOpProposal(
        action_id="A1",
        nonce="N-001",
        tool_name="db.mutate",
        principal_party_id=principal.party_id,
        principal_account_id="acct.hq.budget",
        proposer_party_id=agent.party_id,
        delegation_mandate_ids=("M-1", "M-2"),
        budget_minor=8_000,
        unit="CREDITS",
        reason="Insert verified customer record",
        policy_definition_version="policy.v1",
        proposed_at_utc="2026-12-15T10:00:00Z",
    )
    dec = sign_francotrope_draft(led.prepare_decision_draft(prop), agent, gate)
    led.commit_signed_decision(prop, dec)

    # Mid-flight: 1 open 'owed' decision receipt shows up as CGA-001 Governance Debt
    mid_rep = led.generate_cga001_debt_register("policy.v1")
    assert mid_rep.debt_free is False
    assert len(mid_rep.unsettled_decisions) == 1

    # Post execution settlement
    out = sign_francotrope_draft(
        led.prepare_outcome_draft(
            "dec-A1",
            outcome_status="EXECUTED",
            completed_at_utc="2026-12-15T10:00:05Z",
            outcome_reason="Row committed",
            author_party_id=agent.party_id,
            delegation_mandate_ids=("M-1", "M-2"),
        ),
        agent,
        gate,
    )
    led.commit_signed_outcome(out)

    anc, proof = led.export_checkpoint_anchor(0)
    res = verifier.submit_checkpoint(anc, proof)
    assert res["accepted"] is True

    end_rep = led.generate_cga001_debt_register("policy.v1")
    assert end_rep.debt_free is True
    assert end_rep.replay_verified is True
    assert end_rep.total_entries == 2


def test_direct_bypass_without_gate_signature_and_nonce_replay_refused():
    led, principal, _, agent, rogue, gate = _setup_fixture()
    prop = ActionOpProposal(
        action_id="A2",
        nonce="N-002",
        tool_name="db.mutate",
        principal_party_id=principal.party_id,
        principal_account_id="acct.hq.budget",
        proposer_party_id=agent.party_id,
        delegation_mandate_ids=("M-1", "M-2"),
        budget_minor=5_000,
        unit="CREDITS",
        reason="Authorized op",
        policy_definition_version="policy.v1",
        proposed_at_utc="2026-12-15T11:00:00Z",
    )
    draft = led.prepare_decision_draft(prop)

    # Agent signs alone without Cathedral Gate -> refused!
    with pytest.raises(Rejected):
        led.commit_signed_decision(prop, sign_francotrope_draft(draft, agent))

    # Rogue key pretends to be Gate -> refused!
    with pytest.raises(Rejected):
        led.commit_signed_decision(prop, sign_francotrope_draft(draft, agent, rogue))

    # Valid bilateral signature succeeds once
    led.commit_signed_decision(prop, sign_francotrope_draft(draft, agent, gate))

    # Replaying same nonce under new action_id -> refused!
    prop_replay = dataclasses.replace(prop, action_id="A2-replay")
    with pytest.raises(Rejected):
        led.prepare_decision_draft(prop_replay)


def test_mandate_ceiling_quota_and_unauthorized_agent_forgiveness_blocked():
    led, principal, _, agent, _, gate = _setup_fixture()

    # 1. Exceeds M-2 attenuated ceiling (12,000 > 10,000) -> refused!
    over_mandate = ActionOpProposal(
        action_id="A-OVER",
        nonce="N-OVER",
        tool_name="db.mutate",
        principal_party_id=principal.party_id,
        principal_account_id="acct.hq.budget",
        proposer_party_id=agent.party_id,
        delegation_mandate_ids=("M-1", "M-2"),
        budget_minor=12_000,
        unit="CREDITS",
        reason="Over agent sub-mandate ceiling",
        policy_definition_version="policy.v1",
        proposed_at_utc="2026-12-15T12:00:00Z",
    )
    d_over = sign_francotrope_draft(led.prepare_decision_draft(over_mandate), agent, gate)
    with pytest.raises(Rejected):
        led.commit_signed_decision(over_mandate, d_over)

    # 2. Valid reservation of 9,000, then agent tries to self-forgive -> refused!
    p_ok = dataclasses.replace(over_mandate, action_id="A-9K", nonce="N-9K", budget_minor=9_000)
    led.commit_signed_decision(p_ok, sign_francotrope_draft(led.prepare_decision_draft(p_ok), agent, gate))

    bad_forg = led.prepare_outcome_draft(
        "dec-A-9K",
        outcome_status="ABORTED_FORGIVEN",
        completed_at_utc="2026-12-15T12:01:00Z",
        outcome_reason="Agent self-pardon attempt",
        author_party_id=agent.party_id,
        delegation_mandate_ids=("M-1", "M-2"),
    )
    with pytest.raises(Rejected):
        led.commit_signed_outcome(sign_francotrope_draft(bad_forg, agent, gate))

    # 3. Principal directly countersigning forgiveness on aborted op succeeds & frees quota!
    good_forg = led.prepare_outcome_draft(
        "dec-A-9K",
        outcome_status="ABORTED_FORGIVEN",
        completed_at_utc="2026-12-15T12:02:00Z",
        outcome_reason="Principal approved clean rollback cancellation",
        author_party_id=principal.party_id,
    )
    led.commit_signed_outcome(sign_francotrope_draft(good_forg, principal, gate))
    assert led.get_account_committed_minor("acct.hq.budget", "CREDITS") == 0

    # Double-forgiveness / outcome reuse on already-forgiven decision -> refused!
    with pytest.raises(Rejected):
        led.prepare_outcome_draft(
            "dec-A-9K",
            outcome_status="EXECUTED",
            completed_at_utc="2026-12-15T12:03:00Z",
            outcome_reason="Replay after forgiveness",
            author_party_id=agent.party_id,
        )


def test_external_checkpoint_verifier_rejects_rollback_and_cga001_catches_policy_drift():
    led, principal, _, agent, _, gate = _setup_fixture()
    verifier = ExternalCheckpointVerifier(led.gate_pubkey_sha256)

    for idx in (1, 2):
        prop = ActionOpProposal(
            action_id=f"B{idx}",
            nonce=f"NB-{idx}",
            tool_name="db.mutate",
            principal_party_id=principal.party_id,
            principal_account_id="acct.hq.budget",
            proposer_party_id=agent.party_id,
            delegation_mandate_ids=("M-1", "M-2"),
            budget_minor=4_000,
            unit="CREDITS",
            reason=f"Batch {idx}",
            policy_definition_version="policy.v1",
            proposed_at_utc=f"2026-12-15T13:0{idx}:00Z",
        )
        led.commit_signed_decision(prop, sign_francotrope_draft(led.prepare_decision_draft(prop), agent, gate))
        out = led.prepare_outcome_draft(
            f"dec-B{idx}",
            outcome_status="EXECUTED",
            completed_at_utc=f"2026-12-15T13:0{idx}:30Z",
            outcome_reason="Done",
            author_party_id=agent.party_id,
            delegation_mandate_ids=("M-1", "M-2"),
        )
        led.commit_signed_outcome(sign_francotrope_draft(out, agent, gate))

    anc_tip, proof_tip = led.export_checkpoint_anchor(0)
    verifier.submit_checkpoint(anc_tip, proof_tip)

    # Simulate rollback attack (presenting an older seq_no=2 checkpoint after seq_no=4 was anchored)
    rolled_back = dataclasses.replace(anc_tip, seq_no=2)
    with pytest.raises(Rejected):
        verifier.submit_checkpoint(rolled_back)

    # Register drifted policy.v2 (redefining scope: staging -> production_unrestricted)
    led.book.register_definition(
        "policy.v2",
        {"db.mutate": "Authorized row insert", "scope": "production_unrestricted"},
    )
    cga_drift = led.generate_cga001_debt_register("policy.v2")
    assert cga_drift.debt_free is False
    assert len(cga_drift.policy_drift_findings) == 4
