#!/usr/bin/env python3
"""
BOOKED DELEGATION LIVE CLI DEMO (`demo_booked_delegation.py`)
=============================================================
Executes the full `11d-delegation.md` §8 Delegated Email worked example followed by
a 6-attack live adversarial gauntlet proving runtime enforcement of:
  1. §2 Five-Seat Before/During/After Authority Tracking
  2. §9.1 Zero-Ambient-Authority Off-the-Books Tool Bypass Rejection
  3. §9.1 Single-Use Capability Token Replay Rejection
  4. Rule 2 Monotonic Server Clock Regression Rejection
  5. Rule 8 Fresh-ID & Fresh-Key Semantic Duplicate Rejection
  6. Rule 2 Cumulative Budget Cap Rejection
  7. Rule 12 Non-Human Accountability Rejection
(Full 12-rule + P0 regression coverage lives in `tests/test_booked_delegation.py`.)
"""

from __future__ import annotations

import hashlib
import sys
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from booked_delegation import (  # noqa: E402
    ActionProposal,
    ActivationReceipt,
    AuthorityViolationError,
    BookedDelegationEnforcer,
    BookedMandate,
    CapabilityProtectedMailSink,
    DischargeRecord,
    DuplicateActionError,
    LimitExceededError,
    OffBooksBypassError,
    RateCountLimits,
    ReleaseApproval,
    ReviewRecord,
    TimingViolationError,
    canonical_mail_payload,
)
from cathedral_11e_adapter import ExternalCheckpointVerifier  # noqa: E402
from ledger_v2 import PartyKeypair  # noqa: E402


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def main() -> int:
    clock_box = [datetime(2026, 12, 16, 19, 0, 0, tzinfo=timezone.utc)]
    clock = lambda: clock_box[0]  # noqa: E731

    enforcer_kp = PartyKeypair.generate("enforcer.bd")
    christopher = PartyKeypair.generate("christopher")
    custodian = PartyKeypair.generate("book.custodian")
    dash = PartyKeypair.generate("llm.dash")
    mail_kp = PartyKeypair.generate("tool.mail")

    pub_fp = hashlib.sha256(bytes.fromhex(enforcer_kp.public_key_hex)).hexdigest()
    verifier = ExternalCheckpointVerifier(pub_fp, pinned_gate_public_key_hex=enforcer_kp.public_key_hex)
    enforcer = BookedDelegationEnforcer(
        enforcer_kp.party_id,
        enforcer_kp.public_key_hex,
        clock=clock,
        checkpoint_verifier=verifier,
    )
    enforcer.register_party_public(christopher, "human")
    enforcer.register_party_public(custodian, "custodian")
    enforcer.register_party_public(dash, "llm")
    enforcer.register_party_public(mail_kp, "tool", bound_tool_name="mail.send")
    mail_sink = CapabilityProtectedMailSink(mail_kp, enforcer_kp.public_key_hex, clock=clock)

    t0 = clock_box[0]
    cfg_hash = _sha("dash-sonnet+mail.send+policy-v1")
    cred_hash = _sha("capability-token-only-zero-ambient-keys")

    mandate = BookedMandate(
        mandate_id="m-demo-email",
        parent_mandate_id=None,
        principal_id="christopher",
        delegator_id="christopher",
        delegate_id="llm.dash",
        delegate_type="llm",
        model_id="dash-sonnet",
        model_version="2026-12-15",
        configuration_hash=cfg_hash,
        custodian_id="book.custodian",
        accountable_party_id="christopher",
        reviewer_id="christopher",
        objective="Worked example (§8): research & send approved email within budget.",
        instructions_hash=_sha("instructions-demo"),
        instructions_location="vault://sweetbrier/demo.enc",
        instructions_disclosure_rule="Available to reviewer on demand.",
        allowed_actions=("send_email",),
        forbidden_actions=("delete_ledger",),
        allowed_tools=("mail.send",),
        allowed_data_classes=("business_correspondence",),
        allowed_counterparties=("colleague@example.org",),
        jurisdiction="CA-MB",
        budget_cap_minor=50,
        unit="CAD_CENTS",
        limits=RateCountLimits(max_total_actions=2, max_actions_per_window=2, window_seconds=60),
        valid_from=(t0 + timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
        valid_until=(t0 + timedelta(minutes=30)).isoformat().replace("+00:00", "Z"),
        review_gates=("send_email",),
        require_inspection_evidence=True,
        require_external_receipt=True,
        allow_subdelegation=False,
        max_subdelegation_depth=0,
        in_flight_policy="halt",
        revocation_conditions="Immediate halt on revocation.",
        escalation_contact="christopher@sweetbrier.si",
        required_evidence=("sha256_draft", "smtp_receipt"),
        definition_version="bd-v1",
    ).with_signature(christopher)

    print("=== 1. BEFORE / DURING / AFTER 5-SEAT AUTHORITY TRACE (§2 & §8) ===")
    enforcer.propose_mandate(mandate)
    enforcer.issue_mandate(mandate, ledger_signer=enforcer_kp)
    s_before = enforcer.authority_at(mandate.mandate_id)
    print(f"  BEFORE    : phase={s_before.phase:16s} exec={s_before.execution_authority} acc={s_before.accountable_party} carroll={s_before.carroll_standing}")

    clock_box[0] += timedelta(minutes=2)
    act = ActivationReceipt(
        mandate_id=mandate.mandate_id,
        delegate_id="llm.dash",
        delegate_type="llm",
        acceptance_mode="runtime_binding_non_consent",
        model_id="dash-sonnet",
        model_version="2026-12-15",
        configuration_hash=cfg_hash,
        bound_tools=("mail.send",),
        credential_set_hash=cred_hash,
        enforcer_id=enforcer.enforcer_id,
        activated_at=clock().isoformat().replace("+00:00", "Z"),
        signer_id=enforcer.enforcer_id,
    ).with_signature(enforcer_kp)
    enforcer.activate_mandate(act, ledger_signer=enforcer_kp)
    s_during = enforcer.authority_at(mandate.mandate_id)
    print(f"  DURING    : phase={s_during.phase:16s} exec={s_during.execution_authority} acc={s_during.accountable_party} carroll={s_during.carroll_standing}")

    recipient, subject, body = "colleague@example.org", "Delegation Enforcer Live", "Zero ambient authority; capability-bound SMTP."
    payload = canonical_mail_payload(recipient, subject, body)
    art_hash = hashlib.sha256(payload).hexdigest()
    param_bytes = f"{recipient}:{subject}".encode("utf-8")
    param_hash = hashlib.sha256(param_bytes).hexdigest()

    prop = ActionProposal(
        action_id="act-demo-01",
        mandate_id=mandate.mandate_id,
        actor_id="llm.dash",
        proposed_action="send_email",
        tool_name="mail.send",
        data_class="business_correspondence",
        counterparty=recipient,
        jurisdiction="CA-MB",
        parameters_hash=param_hash,
        artifact_hash=art_hash,
        expected_external_effect="Send approved mail",
        estimated_cost_minor=30,
        idempotency_key="demo-mail-1",
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=cfg_hash,
        runtime_credential_set_hash=cred_hash,
    )
    app = ReleaseApproval(
        action_id=prop.action_id,
        mandate_id=mandate.mandate_id,
        reviewer_id="christopher",
        proposed_action="send_email",
        tool_name="mail.send",
        counterparty=recipient,
        parameters_hash=param_hash,
        artifact_hash=art_hash,
        estimated_cost_minor=30,
        gate_decision="proceed",
        approved_at=clock().isoformat().replace("+00:00", "Z"),
        data_class=prop.data_class,
        expected_external_effect=prop.expected_external_effect,
    ).with_signature(christopher)

    token = enforcer.propose_and_mint_lease(prop, approval=app, enforcer_signer=enforcer_kp)
    receipt = mail_sink.send_mail(
        token,
        recipient=recipient,
        subject=subject,
        body=body,
        parameters_bytes=param_bytes,
        actual_cost_minor=20,
    )
    enforcer.record_execution_receipt(receipt, ledger_signer=enforcer_kp)
    enforcer.record_review(
        ReviewRecord(
            review_id="rev-demo-01",
            action_id=prop.action_id,
            mandate_id=mandate.mandate_id,
            reviewer_id="christopher",
            outcome="accepted",
            inspection_performed=True,
            inspection_evidence_hash=receipt.result_hash,
            notes="Verified SMTP tx & exact draft digest.",
            reviewed_at=clock().isoformat().replace("+00:00", "Z"),
        ).with_signature(christopher),
        ledger_signer=enforcer_kp,
    )
    enforcer.discharge_action(
        DischargeRecord(
            discharge_id="dis-demo-01",
            action_id=prop.action_id,
            mandate_id=mandate.mandate_id,
            discharger_id="christopher",
            mode="settled",
            reason="Verified completion.",
            discharged_at=clock().isoformat().replace("+00:00", "Z"),
        ).with_signature(christopher),
        ledger_signer=enforcer_kp,
    )
    clock_box[0] += timedelta(hours=1)
    s_after = enforcer.authority_at(mandate.mandate_id)
    print(f"  AFTER     : phase={s_after.phase:16s} exec={s_after.execution_authority} acc={s_after.accountable_party} carroll={s_after.carroll_standing}")

    print("\n=== 2. LIVE 6-ATTACK ADVERSARIAL GAUNTLET ===")
    blocked = []

    # A1: Off-the-books tool bypass without capability token
    try:
        mail_sink.send_mail(None, recipient=recipient, subject="OffBooks", body="Bypassed!")
    except OffBooksBypassError as exc:
        blocked.append(("§9.1 Off-the-Books Tool Bypass", str(exc)))

    # A2: Token replay attack
    try:
        mail_sink.send_mail(token, recipient=recipient, subject=subject, body=body, parameters_bytes=param_bytes)
    except OffBooksBypassError as exc:
        blocked.append(("§9.1 Capability Token Replay", str(exc)))

    # A3: Clock regression attack (rewind clock strictly before last committed server timestamp)
    clock_box[0] -= timedelta(minutes=70)
    try:
        enforcer.propose_mandate(replace(mandate, mandate_id="m-demo-backdate"))
    except TimingViolationError as exc:
        blocked.append(("Rule 2 Monotonic Server Clock Regression", str(exc)))

    # Move clock forward properly for fresh mandate m2
    clock_box[0] += timedelta(minutes=80)
    t_now = clock_box[0]
    m2 = BookedMandate(
        mandate_id="m-demo-gauntlet",
        parent_mandate_id=None,
        principal_id="christopher",
        delegator_id="christopher",
        delegate_id="llm.dash",
        delegate_type="llm",
        model_id="dash-sonnet",
        model_version="2026-12-15",
        configuration_hash=cfg_hash,
        custodian_id="book.custodian",
        accountable_party_id="christopher",
        reviewer_id="christopher",
        objective="Gauntlet checks.",
        instructions_hash=_sha("g"),
        instructions_location="vault://sweetbrier/g.enc",
        instructions_disclosure_rule="Reviewer only.",
        allowed_actions=("send_email",),
        forbidden_actions=(),
        allowed_tools=("mail.send",),
        allowed_data_classes=("business_correspondence",),
        allowed_counterparties=("colleague@example.org",),
        jurisdiction="CA-MB",
        budget_cap_minor=40,
        unit="CAD_CENTS",
        limits=RateCountLimits(2, 2, 60),
        valid_from=(t_now - timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
        valid_until=(t_now + timedelta(minutes=30)).isoformat().replace("+00:00", "Z"),
        review_gates=(),
        require_inspection_evidence=True,
        require_external_receipt=True,
        allow_subdelegation=False,
        max_subdelegation_depth=0,
        in_flight_policy="halt",
        revocation_conditions="Immediate halt.",
        escalation_contact="christopher@sweetbrier.si",
        required_evidence=("smtp_receipt",),
        definition_version="bd-v1",
    ).with_signature(christopher)
    enforcer.issue_mandate(m2, ledger_signer=enforcer_kp)
    enforcer.activate_mandate(
        ActivationReceipt(
            mandate_id="m-demo-gauntlet",
            delegate_id="llm.dash",
            delegate_type="llm",
            acceptance_mode="runtime_binding_non_consent",
            model_id="dash-sonnet",
            model_version="2026-12-15",
            configuration_hash=cfg_hash,
            bound_tools=("mail.send",),
            credential_set_hash=cred_hash,
            enforcer_id=enforcer.enforcer_id,
            activated_at=t_now.isoformat().replace("+00:00", "Z"),
            signer_id=enforcer.enforcer_id,
        ).with_signature(enforcer_kp),
        ledger_signer=enforcer_kp,
    )

    p_g1 = ActionProposal(
        action_id="g-act-1",
        mandate_id="m-demo-gauntlet",
        actor_id="llm.dash",
        proposed_action="send_email",
        tool_name="mail.send",
        data_class="business_correspondence",
        counterparty=recipient,
        jurisdiction="CA-MB",
        parameters_hash=param_hash,
        artifact_hash=art_hash,
        expected_external_effect="Send",
        estimated_cost_minor=30,
        idempotency_key="gauntlet-1",
        runtime_model_id="dash-sonnet",
        runtime_model_version="2026-12-15",
        runtime_configuration_hash=cfg_hash,
        runtime_credential_set_hash=cred_hash,
    )
    enforcer.propose_and_mint_lease(p_g1, enforcer_signer=enforcer_kp)

    # A4: Fresh action_id + fresh idempotency_key semantic duplicate
    try:
        enforcer.propose_and_mint_lease(
            ActionProposal(
                action_id="g-act-FRESH-DUP",
                mandate_id="m-demo-gauntlet",
                actor_id="llm.dash",
                proposed_action="send_email",
                tool_name="mail.send",
                data_class="business_correspondence",
                counterparty=recipient,
                jurisdiction="CA-MB",
                parameters_hash=param_hash,
                artifact_hash=art_hash,
                expected_external_effect="Send",
                estimated_cost_minor=5,
                idempotency_key="gauntlet-BRAND-NEW-KEY",
                runtime_model_id="dash-sonnet",
                runtime_model_version="2026-12-15",
                runtime_configuration_hash=cfg_hash,
                runtime_credential_set_hash=cred_hash,
            ),
            enforcer_signer=enforcer_kp,
        )
    except DuplicateActionError as exc:
        blocked.append(("Rule 8 Fresh-ID Semantic Duplicate", str(exc)))

    # A5: Cumulative budget overrun
    try:
        enforcer.propose_and_mint_lease(
            ActionProposal(
                action_id="g-act-2-over",
                mandate_id="m-demo-gauntlet",
                actor_id="llm.dash",
                proposed_action="send_email",
                tool_name="mail.send",
                data_class="business_correspondence",
                counterparty=recipient,
                jurisdiction="CA-MB",
                parameters_hash=_sha("other-params"),
                artifact_hash=_sha("other-art"),
                expected_external_effect="Send 2",
                estimated_cost_minor=20,
                idempotency_key="gauntlet-2",
                runtime_model_id="dash-sonnet",
                runtime_model_version="2026-12-15",
                runtime_configuration_hash=cfg_hash,
                runtime_credential_set_hash=cred_hash,
            ),
            enforcer_signer=enforcer_kp,
        )
    except LimitExceededError as exc:
        blocked.append(("Rule 2 Cumulative Budget Cap", str(exc)))

    # A6: LLM accountability violation
    try:
        bad_m = BookedMandate(
            mandate_id="m-bad-acc",
            parent_mandate_id=None,
            principal_id="christopher",
            delegator_id="christopher",
            delegate_id="llm.dash",
            delegate_type="llm",
            model_id="dash-sonnet",
            model_version="2026-12-15",
            configuration_hash=cfg_hash,
            custodian_id="book.custodian",
            accountable_party_id="llm.dash",
            reviewer_id="christopher",
            objective="Assign blame to LLM.",
            instructions_hash=_sha("b"),
            instructions_location="vault://sweetbrier/b.enc",
            instructions_disclosure_rule="N/A",
            allowed_actions=("send_email",),
            forbidden_actions=(),
            allowed_tools=("mail.send",),
            allowed_data_classes=("business_correspondence",),
            allowed_counterparties=("colleague@example.org",),
            jurisdiction="CA-MB",
            budget_cap_minor=10,
            unit="CAD_CENTS",
            limits=RateCountLimits(1, 1, 60),
            valid_from=(t_now).isoformat().replace("+00:00", "Z"),
            valid_until=(t_now + timedelta(minutes=10)).isoformat().replace("+00:00", "Z"),
            review_gates=(),
            require_inspection_evidence=True,
            require_external_receipt=True,
            allow_subdelegation=False,
            max_subdelegation_depth=0,
            in_flight_policy="halt",
            revocation_conditions="Immediate halt.",
            escalation_contact="christopher@sweetbrier.si",
            required_evidence=("smtp_receipt",),
            definition_version="bd-v1",
        ).with_signature(christopher).with_signature(dash)
        enforcer.issue_mandate(bad_m, ledger_signer=enforcer_kp)
    except AuthorityViolationError as exc:
        blocked.append(("Rule 12 Non-Human Accountability", str(exc)))

    for name, msg in blocked:
        print(f"  [BLOCKED] {name:38s} -> {msg[:78]}")

    audit = enforcer.audit_book(protected_tools=(mail_sink,))
    print("\n=== 3. CRYPTOGRAPHIC AUDIT SUMMARY ===")
    print(f"  BookV2 Verified  : {audit['book_v2_ok']} ({audit['book_v2_entries']} chained entries)")
    print(f"  Sidecar Parity   : {audit['sidecar_parity_ok']} (errors={len(audit['sidecar_errors'])})")
    print(f"  Ext Checkpoint   : {audit['checkpoint_ok']} (seq_no={audit['checkpoint_seq_no']})")
    print(f"  Off-the-Books    : clean={audit['off_the_books_clean']} (unreceipted={len(audit['unreceipted_tool_calls'])})")
    print(f"  Audit SHA-256    : {audit['audit_sha256'][:16]}...")
    assert audit["all_ok"] is True
    assert len(blocked) == 6
    mail_sink.close()
    enforcer.close()
    verifier.close()
    print("\nBOOKED_DELEGATION_DEMO_VERDICT: SIX_ATTACK_GAUNTLET_AND_SEC9_GATEWAY_ENFORCED=True")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
