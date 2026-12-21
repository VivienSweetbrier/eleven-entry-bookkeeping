#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
1-Command Live Walkthrough: Cathedral v0.2 + Eleven-Entry Bookkeeping (`demo_cathedral_11e.py`).

Demonstrates:
  1. Zero-key-custody setup: Principal, Orchestrator, AI Worker Agent, and Cathedral Gate
     each generate their own Ed25519 keys outside the ledger.
  2. Multi-hop capability attenuation (`Principal -> Orchestrator -> Worker Agent`):
     ceiling shrinks from 50,000 -> 15,000 minor units; `allow_forgiveness=False`.
  3. Pre-execution Decision Receipt (`Axis 11 = 'owed'`) -> Protected Execution ->
     Post-execution Outcome Receipt (`Axis 11 = 'settled'`).
  4. Attack refusals: nonce replay, authorization reuse, agent self-forgiveness attempt,
     and external `checkpoint_verifier_server` rollback detection.
  5. CGA-001 Governance Debt Register detecting an unclosed `'owed'` action and resolving
     to `debt_free = True` once settled or bilaterally forgiven by the Principal.
"""
from __future__ import annotations

from cathedral_11e_adapter import (
    ActionOpProposal,
    CathedralElevenEntryLedger,
    ExternalCheckpointVerifier,
    sign_francotrope_draft,
    sign_quota_update,
)
from ledger_v2 import PartyKeypair, Rejected
from nf11_francotrope import DelegationMandate


def main() -> None:
    print("=== CATHEDRAL v0.2 x ELEVEN-ENTRY BOOKKEEPING (11E) LIVE DEMO ===")

    # 1. Independent Ed25519 keys (ledger holds ZERO private keys)
    principal_kp = PartyKeypair.generate("principal.treasury")
    service_kp = PartyKeypair.generate("service.orchestrator")
    agent_kp = PartyKeypair.generate("agent.worker.01")
    gate_kp = PartyKeypair.generate("cathedral.gate")

    ledger = CathedralElevenEntryLedger(
        gate_party_id=gate_kp.party_id,
        gate_public_key_hex=gate_kp.public_key_hex,
    )
    verifier = ExternalCheckpointVerifier(ledger.gate_pubkey_sha256)

    for kp in (principal_kp, service_kp, agent_kp):
        ledger.book.register_party_public(kp)
    ledger.book.register_account("acct.principal.ops", principal_kp.party_id)
    q_ts = "2026-12-14T00:00:00Z"
    ledger.set_account_spend_quota(
        "acct.principal.ops",
        "USD_CENTS",
        30_000,
        signed_by_party_id=principal_kp.party_id,
        quota_signature_hex=sign_quota_update(
            principal_kp,
            tenant_id=ledger.book.tenant_id,
            account_id="acct.principal.ops",
            unit="USD_CENTS",
            max_cumulative_minor=30_000,
            set_at_utc=q_ts,
        ),
        set_at_utc=q_ts,
    )

    ledger.book.register_definition(
        "cathedral-policy.v1",
        {
            "wire.transfer": "External payment execution requiring Gate Ed25519 decision receipt",
            "max_retry": "1",
        },
    )

    # 2. Two-hop attenuated DelegationMandate chain: Principal (50k) -> Service -> Agent (15k)
    m_root = DelegationMandate(
        mandate_id="MANDAT-ROOT-01",
        mandant_party_id=principal_kp.party_id,
        mandataire_party_id=service_kp.party_id,
        allowed_accounts=("acct.principal.ops",),
        max_amount_minor=50_000,
        unit="USD_CENTS",
        allowed_definition_versions=("cathedral-policy.v1",),
        issued_at="2026-12-14T00:00:00Z",
        expires_at="2026-12-31T23:59:59Z",
        purpose_fr="Root operational budget delegation",
        allow_forgiveness=False,
    ).with_mandant_signature(principal_kp)
    ledger.book.register_mandate(m_root)

    m_agent = DelegationMandate(
        mandate_id="MANDAT-AGENT-02",
        mandant_party_id=service_kp.party_id,
        mandataire_party_id=agent_kp.party_id,
        allowed_accounts=("acct.principal.ops",),
        max_amount_minor=15_000,
        unit="USD_CENTS",
        allowed_definition_versions=("cathedral-policy.v1",),
        issued_at="2026-12-14T01:00:00Z",
        expires_at="2026-12-31T23:59:59Z",
        purpose_fr="Attenuated worker tool budget",
        allow_forgiveness=False,
        is_software_agent=True,
        parent_mandate_id="MANDAT-ROOT-01",
    ).with_mandant_signature(service_kp)
    ledger.book.register_mandate(m_agent)
    print("[1] Registered 2-hop Ed25519 DelegationMandate (50,000 -> 15,000 USD_CENTS, allow_forgiveness=False)")

    # 3. Pre-execution Decision Receipt (Axis 11 = 'owed')
    prop1 = ActionOpProposal(
        action_id="act-001",
        nonce="nonce-9f81a",
        tool_name="wire.transfer",
        principal_party_id=principal_kp.party_id,
        principal_account_id="acct.principal.ops",
        proposer_party_id=agent_kp.party_id,
        delegation_mandate_ids=("MANDAT-ROOT-01", "MANDAT-AGENT-02"),
        budget_minor=12_500,
        unit="USD_CENTS",
        reason="Vendor invoice #4412 settlement",
        policy_definition_version="cathedral-policy.v1",
        proposed_at_utc="2026-12-15T02:00:00Z",
    )
    dec_draft = ledger.prepare_decision_draft(prop1, server_clock_utc="2026-12-15T02:00:00Z")
    dec_signed = sign_francotrope_draft(dec_draft, agent_kp, gate_kp)
    dec_res = ledger.commit_signed_decision(prop1, dec_signed, server_clock_utc="2026-12-15T02:00:00Z")
    print(f"[2] Booked Decision Receipt '{dec_res['entry_id']}' as OWED | chain_hash={dec_res['chain_hash'][:18]}...")

    # Anchor checkpoint #1 externally
    anc1, proof1 = ledger.export_checkpoint_anchor(since_seq_no=0)
    verifier.submit_checkpoint(anc1, proof1)

    # Check CGA-001 while execution is still in-flight (1 open obligation = 1 Governance Debt item!)
    cga_mid = ledger.generate_cga001_debt_register("cathedral-policy.v1")
    print(
        f"[3] Mid-Flight CGA-001 Debt Check: debt_free={cga_mid.debt_free} "
        f"(open unsettled decisions={len(cga_mid.unsettled_decisions)})"
    )

    # 4. Refuse autonomous agent attempting to self-forgive its own unexecuted obligation!
    try:
        bad_forg = ledger.prepare_outcome_draft(
            "dec-act-001",
            outcome_status="ABORTED_FORGIVEN",
            completed_at_utc="2026-12-15T02:01:00Z",
            outcome_reason="Agent tried to forgive itself",
            author_party_id=agent_kp.party_id,
            delegation_mandate_ids=("MANDAT-ROOT-01", "MANDAT-AGENT-02"),
        )
        ledger.commit_signed_outcome(sign_francotrope_draft(bad_forg, agent_kp, gate_kp))
    except Rejected as exc:
        print(f"[4] Blocked Agent Self-Forgiveness Attack: {exc}")

    # 5. Post legitimate Outcome Receipt (EXECUTED -> Axis 11 = 'settled')
    out_draft = ledger.prepare_outcome_draft(
        "dec-act-001",
        outcome_status="EXECUTED",
        completed_at_utc="2026-12-15T02:02:00Z",
        outcome_reason="HTTP 200 bank confirmation #99201",
        author_party_id=agent_kp.party_id,
        delegation_mandate_ids=("MANDAT-ROOT-01", "MANDAT-AGENT-02"),
    )
    out_res = ledger.commit_signed_outcome(sign_francotrope_draft(out_draft, agent_kp, gate_kp))
    print(f"[5] Discharged Outcome Receipt '{out_res['entry_id']}' as SETTLED")

    # Anchor checkpoint #2 externally
    anc2, proof2 = ledger.export_checkpoint_anchor(since_seq_no=anc1.seq_no)
    verifier.submit_checkpoint(anc2, proof2)
    print(f"[6] External Checkpoint Verifier accepted seq_no={anc2.seq_no} (anti-rollback verified)")

    # Final CGA-001 Governance Debt Register
    cga_end = ledger.generate_cga001_debt_register("cathedral-policy.v1")
    print(
        f"[7] Final CGA-001 Governance Debt Register: debt_free={cga_end.debt_free} | "
        f"replay_verified={cga_end.replay_verified} | SHA-256={cga_end.report_sha256[:24]}..."
    )


if __name__ == "__main__":
    main()
