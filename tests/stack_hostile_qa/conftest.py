"""Shared isolated fixtures and workspace anchors for 8-layer Sweetbrier Hostile QA.

Strictly read-only with respect to production databases, live servers (:8734, :5050..:5062),
and host OS controls. All dynamic tests execute against ephemeral tmp_path stores or mocks.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import sys
from typing import Any, Dict

STACK_QA_DIR = Path(__file__).resolve().parent
TESTS_DIR = STACK_QA_DIR.parent
BOOK_DIR = TESTS_DIR.parent
DREAM_ROOT = BOOK_DIR.parent
DESKTOP_ROOT = DREAM_ROOT.parent

REPOS: Dict[str, Path] = {
    "eleven-entry-bookkeeping": BOOK_DIR,
    "mcp-chassis": DREAM_ROOT / "mcp-chassis",
    "aladdin-infra": DREAM_ROOT / "aladdin-infra",
    "one-big-backend": DREAM_ROOT / "one-big-backend",
    "bulletin_board": DESKTOP_ROOT / "bulletin_board",
    "locus_solum": DREAM_ROOT / "locus_solum",
    "helix_rhizome": DREAM_ROOT / "helix_rhizome",
    "bsa-r": DREAM_ROOT / "bsa-r",
}

for _path in (str(BOOK_DIR), str(REPOS["locus_solum"])):
    if _path not in sys.path:
        sys.path.insert(0, _path)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class DeterministicClock:
    """Monotonic test clock for deterministic lease/expiry/revocation testing."""

    def __init__(self, start: datetime | None = None) -> None:
        self.now = start or datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: int) -> datetime:
        self.now = self.now + timedelta(**kwargs)
        return self.now


def make_delegation_fixture(
    tmp_path: Path,
    *,
    enforcer_id: str = "enforcer.qa",
    tenant_id: str = "tenant.qa",
    tool_name: str = "payment.wire",
    budget_minor: int = 1000,
) -> Dict[str, Any]:
    """Build an isolated BookedDelegationEnforcer + active mandate + CapabilityProtectedTool."""
    from booked_delegation import (
        ActivationReceipt,
        BookedDelegationEnforcer,
        BookedMandate,
        CapabilityProtectedTool,
        RateCountLimits,
    )
    from ledger_v2 import PartyKeypair

    clock = DeterministicClock()
    t0 = clock()
    principal_kp = PartyKeypair.generate("principal.qa")
    delegate_kp = PartyKeypair.generate("delegate.llm")
    enforcer_kp = PartyKeypair.generate(enforcer_id)
    tool_kp = PartyKeypair.generate("tool.qa")
    custodian_kp = PartyKeypair.generate("custodian.qa")

    enforcer = BookedDelegationEnforcer(
        enforcer_id,
        enforcer_kp.public_key_hex,
        tenant_id=tenant_id,
        db_path=tmp_path / f"{tenant_id}_delegation.db",
        clock=clock,
    )
    enforcer.register_party(principal_kp.party_id, principal_kp.public_key_hex, "human")
    enforcer.register_party(delegate_kp.party_id, delegate_kp.public_key_hex, "llm")
    enforcer.register_party(enforcer_kp.party_id, enforcer_kp.public_key_hex, "enforcer")
    enforcer.register_party(tool_kp.party_id, tool_kp.public_key_hex, "tool")
    enforcer.register_party(custodian_kp.party_id, custodian_kp.public_key_hex, "custodian")
    enforcer.bind_tool_party(tool_name, tool_kp.party_id)

    mandate = BookedMandate(
        mandate_id="m-qa-root",
        parent_mandate_id=None,
        principal_id=principal_kp.party_id,
        delegator_id=principal_kp.party_id,
        delegate_id=delegate_kp.party_id,
        delegate_type="llm",
        model_id="sofia-qa",
        model_version="2026-12-18",
        configuration_hash=sha256_text("cfg-qa"),
        custodian_id=custodian_kp.party_id,
        accountable_party_id=principal_kp.party_id,
        reviewer_id=principal_kp.party_id,
        objective="QA bounded execution",
        instructions_hash=sha256_text("inst-qa"),
        instructions_location="vault://qa",
        instructions_disclosure_rule="Reviewer only",
        allowed_actions=("execute_action",),
        forbidden_actions=(),
        allowed_tools=(tool_name,),
        allowed_data_classes=("qa_data",),
        allowed_counterparties=("counterparty.qa",),
        jurisdiction="CA-MB",
        budget_cap_minor=budget_minor,
        unit="CAD_CENTS",
        limits=RateCountLimits(10, 10, 60),
        valid_from=utc_iso(t0),
        valid_until=utc_iso(t0 + timedelta(hours=2)),
        review_gates=(),
        require_inspection_evidence=True,
        require_external_receipt=True,
        allow_subdelegation=True,
        max_subdelegation_depth=2,
        in_flight_policy="halt",
        revocation_conditions="Immediate halt",
        escalation_contact=principal_kp.party_id,
        required_evidence=("tool_receipt",),
        definition_version="bd-v1",
    ).with_signature(principal_kp)

    enforcer.issue_mandate(mandate, ledger_signer=enforcer_kp)
    cred_hash = sha256_text("creds-qa")
    act = ActivationReceipt(
        mandate_id=mandate.mandate_id,
        delegate_id=mandate.delegate_id,
        delegate_type=mandate.delegate_type,
        acceptance_mode="runtime_binding_non_consent",
        model_id=mandate.model_id,
        model_version=mandate.model_version,
        configuration_hash=mandate.configuration_hash,
        bound_tools=(tool_name,),
        credential_set_hash=cred_hash,
        enforcer_id=enforcer_id,
        activated_at=utc_iso(t0),
        signer_id=enforcer_kp.party_id,
    ).with_signature(enforcer_kp)
    enforcer.activate_mandate(act, ledger_signer=enforcer_kp)

    tool = CapabilityProtectedTool(
        tool_name,
        tool_kp,
        enforcer_kp.public_key_hex,
        db_path=tmp_path / f"{tenant_id}_tool.db",
        clock=clock,
        revocation_checker=enforcer.is_mandate_revoked,
        require_parameters_bytes=True,
    )
    return {
        "clock": clock,
        "enforcer": enforcer,
        "tool": tool,
        "mandate": mandate,
        "cred_hash": cred_hash,
        "principal_kp": principal_kp,
        "delegate_kp": delegate_kp,
        "enforcer_kp": enforcer_kp,
        "tool_kp": tool_kp,
        "custodian_kp": custodian_kp,
    }


def make_action_proposal(
    fx: Dict[str, Any],
    *,
    action_id: str,
    params_bytes: bytes,
    payload_bytes: bytes,
    cost_minor: int = 100,
    tool_name: str = "payment.wire",
) -> Any:
    """Create a valid ActionProposal matching the fixture's active mandate."""
    from booked_delegation import ActionProposal

    m = fx["mandate"]
    return ActionProposal(
        action_id=action_id,
        mandate_id=m.mandate_id,
        actor_id=fx["delegate_kp"].party_id,
        proposed_action="execute_action",
        tool_name=tool_name,
        data_class="qa_data",
        counterparty="counterparty.qa",
        jurisdiction="CA-MB",
        parameters_hash=sha256_text(params_bytes.decode("utf-8")),
        artifact_hash=sha256_text(payload_bytes.decode("utf-8")),
        expected_external_effect="qa_effect",
        estimated_cost_minor=cost_minor,
        idempotency_key=f"idem-{action_id}",
        runtime_model_id=m.model_id,
        runtime_model_version=m.model_version,
        runtime_configuration_hash=m.configuration_hash,
        runtime_credential_set_hash=fx["cred_hash"],
    )
