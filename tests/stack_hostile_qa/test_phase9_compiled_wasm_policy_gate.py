"""Phase 9 Micro-Hostility QA: Compiled Zero-Import WebAssembly Policy Gate + Sofia Provenance Lock.

Exercises the end-to-end integration between the SophyC x BSA-R x EML-VM Verified Compiler Tower
(`EMLQueueGate.wasm`, `EMLBayes1PLNegLogPost.wasm`, `sofia_provenance_bundle.json`) and
`eleven-entry-bookkeeping`'s live Booked Delegation enforcement boundary:
  - Control plane: `BookedDelegationEnforcer` + `infra/services/enforcer_service.py`
  - Data plane: `CapabilityProtectedTool` + `infra/services/tool_gateway_service.py`

All tests execute against isolated ephemeral `tmp_path` SQLite stores and in-process ASGI
`TestClient` instances with live Node.js V8 `WebAssembly.instantiate(bytes, {})` execution.
"""
from __future__ import annotations

import base64
from dataclasses import asdict
from datetime import timedelta
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
from typing import Any, Dict

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

if shutil.which("node") is None:
    pytest.skip("optional Node.js ('node') runtime not installed for compiled WASM policy gate", allow_module_level=True)

from booked_delegation import (
    ActivationReceipt,
    BookedDelegationEnforcer,
    BookedMandate,
    CapabilityProtectedTool,
    ExternalExecutionReceipt,
    OffBooksBypassError,
    RateCountLimits,
)
from compiled_policy_gate import (
    DEFAULT_POLICY_ARTIFACTS_DIR,
    GATE_HOLD_UNSTABLE,
    GATE_PASS_STABLE,
    GATE_QUARANTINE_BOUNDARY,
    GATE_QUARANTINE_OOD,
    CompiledWasmPolicyGate,
    PolicyGateRefusalError,
    parse_wasm_sections_strict,
)
from infra.services.enforcer_service import RemoteEnforcerClient, create_enforcer_app
from infra.services.request_auth import sign_http_request
from infra.services.tool_gateway_service import create_tool_gateway_app
from ledger_v2 import PartyKeypair

from .conftest import DeterministicClock, make_action_proposal, sha256_text, utc_iso


def _make_gated_fixture(
    tmp_path: Path,
    *,
    enforcer_gate: CompiledWasmPolicyGate | None,
    tool_gate: CompiledWasmPolicyGate | None,
    tenant_id: str = "tenant.p9",
    tool_name: str = "payment.wire",
) -> Dict[str, Any]:
    """Create isolated Enforcer + Mandate + CapabilityProtectedTool with explicit policy gates."""
    clock = DeterministicClock()
    t0 = clock()
    principal_kp = PartyKeypair.generate("principal.p9")
    delegate_kp = PartyKeypair.generate("delegate.llm.p9")
    enforcer_kp = PartyKeypair.generate("enforcer.p9")
    tool_kp = PartyKeypair.generate("tool.p9")
    custodian_kp = PartyKeypair.generate("custodian.p9")

    enforcer = BookedDelegationEnforcer(
        "enforcer.p9",
        enforcer_kp.public_key_hex,
        tenant_id=tenant_id,
        db_path=tmp_path / f"{tenant_id}_delegation.db",
        clock=clock,
        policy_gate=enforcer_gate,
    )
    enforcer.register_party(principal_kp.party_id, principal_kp.public_key_hex, "human")
    enforcer.register_party(delegate_kp.party_id, delegate_kp.public_key_hex, "llm")
    enforcer.register_party(enforcer_kp.party_id, enforcer_kp.public_key_hex, "enforcer")
    enforcer.register_party(tool_kp.party_id, tool_kp.public_key_hex, "tool")
    enforcer.register_party(custodian_kp.party_id, custodian_kp.public_key_hex, "custodian")
    enforcer.bind_tool_party(tool_name, tool_kp.party_id)

    mandate = BookedMandate(
        mandate_id="m-p9-root",
        parent_mandate_id=None,
        principal_id=principal_kp.party_id,
        delegator_id=principal_kp.party_id,
        delegate_id=delegate_kp.party_id,
        delegate_type="llm",
        model_id="sofia-p9",
        model_version="2026-12-21",
        configuration_hash=sha256_text("cfg-p9"),
        custodian_id=custodian_kp.party_id,
        accountable_party_id=principal_kp.party_id,
        reviewer_id=principal_kp.party_id,
        objective="Phase 9 compiled WASM policy gate bounded execution",
        instructions_hash=sha256_text("inst-p9"),
        instructions_location="vault://p9",
        instructions_disclosure_rule="Reviewer only",
        allowed_actions=("execute_action",),
        forbidden_actions=(),
        allowed_tools=(tool_name,),
        allowed_data_classes=("qa_data",),
        allowed_counterparties=("counterparty.qa",),
        jurisdiction="CA-MB",
        budget_cap_minor=5000,
        unit="CAD_CENTS",
        limits=RateCountLimits(20, 20, 60),
        valid_from=utc_iso(t0),
        valid_until=utc_iso(t0 + timedelta(hours=2)),
        review_gates=(),
        require_inspection_evidence=True,
        require_external_receipt=True,
        allow_subdelegation=False,
        max_subdelegation_depth=0,
        in_flight_policy="halt",
        revocation_conditions="Immediate halt",
        escalation_contact=principal_kp.party_id,
        required_evidence=("tool_receipt",),
        definition_version="bd-v1",
    ).with_signature(principal_kp)

    enforcer.issue_mandate(mandate, ledger_signer=enforcer_kp)
    cred_hash = sha256_text("creds-p9")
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
        enforcer_id=enforcer.enforcer_id,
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
        policy_gate=tool_gate,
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


def _rehash_bundle(bundle: Dict[str, Any]) -> Dict[str, Any]:
    body = {k: v for k, v in bundle.items() if k != "bundle_sha256"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    out = dict(body)
    out["bundle_sha256"] = hashlib.sha256(raw).hexdigest()
    return out


def _build_wasm_with_import_section() -> bytes:
    """Construct a syntactically valid WASM 1.0 binary carrying an Import section (id=2)."""
    # Type section (id=1): 1 func type () -> ()
    sec_type = bytes([1, 4, 1, 0x60, 0, 0])
    # Import section (id=2): 1 import env.phone_home (func type 0)
    mod = b"env"
    name = b"phone_home"
    imp_body = bytes([1, len(mod)]) + mod + bytes([len(name)]) + name + bytes([0x00, 0x00])
    sec_import = bytes([2, len(imp_body)]) + imp_body
    return b"\x00asm\x01\x00\x00\x00" + sec_type + sec_import


def test_phase9_e2e_compiled_wasm_policy_gate_enforcer_and_gateway_admitted(tmp_path: Path) -> None:
    """[PHASE 9] Full split-process HTTP E2E flow seals compiled WASM + Sofia provenance into 11D ledger & tool DB."""
    gate = CompiledWasmPolicyGate.load_default_queue_gate()
    fx = _make_gated_fixture(tmp_path, enforcer_gate=gate, tool_gate=gate, tenant_id="tenant.p9.e2e")
    enforcer: BookedDelegationEnforcer = fx["enforcer"]
    tool: CapabilityProtectedTool = fx["tool"]

    enforcer_app = create_enforcer_app(enforcer, ledger_signer=fx["enforcer_kp"])
    gateway_app = create_tool_gateway_app(tool, expected_enforcer_id=enforcer.enforcer_id)

    params_bytes = json.dumps({"p95_rho": 0.70, "std_rho": 0.05}, sort_keys=True).encode("utf-8")
    payload_bytes = b'{"wire_id":"p9-safe-001","amount":100}'
    proposal = make_action_proposal(
        fx,
        action_id="act-p9-admit",
        params_bytes=params_bytes,
        payload_bytes=payload_bytes,
        cost_minor=100,
    )

    with TestClient(enforcer_app) as enf_tc, TestClient(gateway_app) as gw_tc:
        # 1. Both /health endpoints expose sealed zero-import WASM + REA + Graphify summary
        eh = enf_tc.get("/health").json()
        gh = gw_tc.get("/health").json()
        for h in (eh, gh):
            assert h["status"] == "ok"
            pg = h["policy_gate"]
            assert pg is not None
            assert pg["module_name"] == "EMLQueueGate"
            assert pg["wasm_bytes"] == 658
            assert pg["wasm_zero_imports"] is True
            assert pg["wasm_sha256"] == gate.wasm_sha256
            assert pg["rea_obj_symbols_evidence_id"].startswith("ev_")
            assert pg["graphify_source"] == "EMLQueueGate.c:L72"

        # 2. Control-plane HTTP minting via RemoteEnforcerClient with canonical parameters_bytes
        client = RemoteEnforcerClient(
            "http://testserver",
            signer=fx["enforcer_kp"],
            audience=f"{enforcer.enforcer_id}:{enforcer.tenant_id}",
            clock=fx["clock"],
            http_client=enf_tc,
        )
        token = client.propose_and_mint_lease(
            proposal,
            actor_signer=fx["delegate_kp"],
            parameters_bytes=params_bytes,
        )
        assert token.action_id == "act-p9-admit"

        # 3. Verify 11D BookV2 ledger permanently recorded `compiled_policy_gate` on ACTION_LEASED
        row = enforcer.book._conn.execute(
            "SELECT canonical_json FROM entries WHERE entry_id=?",
            ("bd-owed-act-p9-admit",),
        ).fetchone()
        assert row is not None
        entry_doc = json.loads(row["canonical_json"])
        reason_doc = json.loads(entry_doc["reason"])
        cpg = reason_doc["compiled_policy_gate"]
        assert cpg["admitted"] is True
        assert cpg["gate_code"] == GATE_PASS_STABLE
        assert cpg["gate_name"] == "PASS_STABLE"
        assert cpg["wasm_sha256"] == gate.wasm_sha256
        assert cpg["bundle_sha256"] == gate.bundle_sha256
        assert cpg["rea_obj_symbols_evidence_id"].startswith("ev_")
        assert cpg["graphify_source_file"] == "EMLQueueGate.c"
        assert cpg["graphify_source_location"] == "L72"

        # 4. Data-plane HTTP execution on Tool Gateway independently re-runs EMLQueueGate.wasm
        inv_resp = gw_tc.post(
            "/invoke",
            json={
                "token": token.payload_dict() | {"signature_hex": token.signature_hex},
                "payload_b64": base64.b64encode(payload_bytes).decode("ascii"),
                "parameters_b64": base64.b64encode(params_bytes).decode("ascii"),
                "actual_cost_minor": 100,
            },
        )
        assert inv_resp.status_code == 200, inv_resp.text
        rec_dict = inv_resp.json()
        expected_result_hash = hashlib.sha256(
            payload_bytes + b"|POLICY_GATE|" + cpg["decision_sha256"].encode("ascii")
        ).hexdigest()
        assert rec_dict["result_hash"] == expected_result_hash

        # 5. Book the execution receipt on the Enforcer & run full 11D audit_book() + tool cross-check
        receipt = ExternalExecutionReceipt(**rec_dict)
        client.record_execution_receipt(receipt)
        audit = client.audit_book()
        assert audit["all_ok"] is True
        assert audit["book_v2_ok"] is True
        assert audit["sidecar_parity_ok"] is True
        assert audit["ledger_integrity_ok"] is True
        cross_audit = enforcer.audit_book(protected_tools=[tool])
        assert cross_audit["all_ok"] is True
        assert cross_audit["tools_cross_checked"] is True
        assert cross_audit["off_the_books_clean"] is True
        assert cross_audit["unreceipted_tool_calls"] == []
        assert cross_audit["crash_limbo_leases"] == []

        # 6. Authenticated Tool Gateway /audit/leases exposes persisted policy_attestations
        auth_headers = sign_http_request(
            "GET",
            "/audit/leases",
            b"",
            signer=fx["enforcer_kp"],
            timestamp_utc=utc_iso(fx["clock"]()),
            audience=f"tool-gateway:{tool.tool_name}",
        )
        audit_leases = gw_tc.get("/audit/leases", headers=auth_headers)
        assert audit_leases.status_code == 200, audit_leases.text
        att_list = audit_leases.json()["policy_attestations"]
        assert len(att_list) == 1
        att = att_list[0]
        assert att["lease_id"] == token.lease_id
        assert att["gate_code"] == GATE_PASS_STABLE
        assert att["decision_sha256"] == cpg["decision_sha256"]
        assert att["wasm_sha256"] == gate.wasm_sha256
        assert att["rea_evidence_id"] == gate.rea_obj_symbols_evidence_id
        assert att["graphify_source"] == "EMLQueueGate.c:L72"

    # 7. Append-only SQLite triggers forbid UPDATE and DELETE on tool_policy_attestations
    with pytest.raises(sqlite3.IntegrityError, match="UPDATE forbidden"):
        tool._conn.execute("UPDATE tool_policy_attestations SET gate_code=99 WHERE lease_id=?", (token.lease_id,))
    with pytest.raises(sqlite3.IntegrityError, match="DELETE forbidden"):
        tool._conn.execute("DELETE FROM tool_policy_attestations WHERE lease_id=?", (token.lease_id,))


def test_phase9_adversarial_q88_false_safe_trap_refused_zero_leases(tmp_path: Path) -> None:
    """[PHASE 9] Exact-grid Q8_8 false-safe witness (251/256, 64/256) MUST be refused as HOLD_UNSTABLE."""
    gate = CompiledWasmPolicyGate.load_default_queue_gate()
    fx = _make_gated_fixture(tmp_path, enforcer_gate=gate, tool_gate=gate, tenant_id="tenant.p9.q88")
    enforcer: BookedDelegationEnforcer = fx["enforcer"]
    enforcer_app = create_enforcer_app(enforcer, ledger_signer=fx["enforcer_kp"])

    # Exact dyadic Q8_8 grid point where true M = 1.000656 >= 1.0 (unsafe!), while naive Q8_8 rounds below 1.0
    trap_params = json.dumps({"p95_rho": 251 / 256, "std_rho": 64 / 256}, sort_keys=True).encode("utf-8")
    payload = b'{"wire_id":"p9-q88-trap"}'
    proposal = make_action_proposal(fx, action_id="act-p9-q88", params_bytes=trap_params, payload_bytes=payload)

    entries_before = enforcer.book._conn.execute("SELECT COUNT(*) AS c FROM entries").fetchone()["c"]
    with pytest.raises(PolicyGateRefusalError) as exc_info:
        enforcer.propose_and_mint_lease(
            proposal,
            enforcer_signer=fx["enforcer_kp"],
            parameters_bytes=trap_params,
        )
    assert exc_info.value.decision is not None
    assert exc_info.value.decision.gate_code == GATE_HOLD_UNSTABLE
    assert exc_info.value.decision.gate_name == "HOLD_UNSTABLE"
    assert exc_info.value.decision.margin_float >= 1.0

    # Also verify HTTP /actions/propose-lease returns 403 and writes ZERO ledger entries
    with TestClient(enforcer_app) as enf_tc:
        body = json.dumps(
            {
                "proposal": asdict(proposal),
                "parameters_b64": base64.b64encode(trap_params).decode("ascii"),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        headers = sign_http_request(
            "POST",
            "/actions/propose-lease",
            body,
            signer=fx["delegate_kp"],
            timestamp_utc=utc_iso(fx["clock"]()),
            audience=f"{enforcer.enforcer_id}:{enforcer.tenant_id}",
        )
        headers["Content-Type"] = "application/json"
        resp = enf_tc.post("/actions/propose-lease", content=body, headers=headers)
        assert resp.status_code == 403
        assert "HOLD_UNSTABLE" in resp.json()["detail"]

    entries_after = enforcer.book._conn.execute("SELECT COUNT(*) AS c FROM entries").fetchone()["c"]
    assert entries_after == entries_before


def test_phase9_belnap_boundary_quarantine_zero_false_safes(tmp_path: Path) -> None:
    """[PHASE 9] Inputs within +/-4 ULP of M=1.0 (even 1 ULP BELOW 1.0) MUST be conservatively QUARANTINED."""
    gate = CompiledWasmPolicyGate.load_default_queue_gate()
    fx = _make_gated_fixture(tmp_path, enforcer_gate=gate, tool_gate=gate, tenant_id="tenant.p9.belnap")
    enforcer: BookedDelegationEnforcer = fx["enforcer"]

    # 0.98122 -> margin_q16 = 65535 (1 ULP below 1.0!); 0.98124 -> margin_q16 = 65537 (1 ULP above 1.0)
    for idx, p95_val in enumerate((0.98122, 0.98124)):
        params = json.dumps({"p95_rho": p95_val, "std_rho": 0.05}, sort_keys=True).encode("utf-8")
        proposal = make_action_proposal(
            fx,
            action_id=f"act-p9-boundary-{idx}",
            params_bytes=params,
            payload_bytes=f"boundary-{idx}".encode("utf-8"),
        )
        with pytest.raises(PolicyGateRefusalError) as exc_info:
            enforcer.propose_and_mint_lease(
                proposal,
                enforcer_signer=fx["enforcer_kp"],
                parameters_bytes=params,
            )
        dec = exc_info.value.decision
        assert dec is not None
        assert dec.gate_code == GATE_QUARANTINE_BOUNDARY
        assert dec.gate_name == "QUARANTINE_BOUNDARY"


def test_phase9_ood_wraparound_and_malformed_parameters_refused() -> None:
    """[PHASE 9] OOD inputs (wraparound/under-domain/extreme) and malformed JSON/NaN/bool MUST fail closed."""
    gate = CompiledWasmPolicyGate.load_default_queue_gate()

    for bad_ood in (
        {"p95_rho": 60.0, "std_rho": 0.5},
        {"p95_rho": 0.0, "std_rho": 0.1},
        {"p95_rho": 1e9, "std_rho": 0.5},
        {"p95_rho": -100.0, "std_rho": 0.5},
    ):
        with pytest.raises(PolicyGateRefusalError) as exc_info:
            gate.require_admitted(json.dumps(bad_ood).encode("utf-8"))
        assert exc_info.value.decision is not None
        assert exc_info.value.decision.gate_code == GATE_QUARANTINE_OOD

    for malformed in (
        b'{"p95_rho": true, "std_rho": 0.05}',
        b'{"p95_rho": NaN, "std_rho": 0.05}',
        b'{"p95_rho": Infinity, "std_rho": 0.05}',
        b'{"p95_rho": 0.70}',
        b'{"policy_inputs": [0.70]}',
        b"[0.70, 0.05]",
        b"not-json",
    ):
        with pytest.raises(PolicyGateRefusalError):
            gate.require_admitted(malformed)


def test_phase9_supply_chain_and_tamper_exploits_all_refused(tmp_path: Path) -> None:
    """[PHASE 9] Byte flips, TOCTOU disk swaps, WASM imports, forged bundles, and param swaps MUST fail closed."""
    # Copy sealed artifacts to an isolated tmp directory so we can attack them safely
    art_copy = tmp_path / "artifacts"
    shutil.copytree(DEFAULT_POLICY_ARTIFACTS_DIR, art_copy)
    wasm_path = art_copy / "EMLQueueGate.wasm"
    bundle_path = art_copy / "sofia_provenance_bundle.json"
    suite_path = art_copy / "eml_all5_suite_receipt.json"
    orig_wasm = wasm_path.read_bytes()
    orig_bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    orig_suite = json.loads(suite_path.read_text(encoding="utf-8"))

    # (5a) 1-byte flip in .wasm refused at load time
    flipped_wasm = bytearray(orig_wasm)
    flipped_wasm[-1] ^= 0x01
    with pytest.raises(PolicyGateRefusalError, match="WASM_SHA256_MISMATCH"):
        CompiledWasmPolicyGate(
            wasm_bytes=bytes(flipped_wasm),
            provenance_bundle=orig_bundle,
            suite_receipt=orig_suite,
        )

    # (5b) TOCTOU on-disk .wasm swap AFTER load refused at execution time
    live_gate = CompiledWasmPolicyGate.load_default_queue_gate(art_copy)
    wasm_path.write_bytes(bytes(flipped_wasm))
    with pytest.raises(PolicyGateRefusalError, match="WASM_ON_DISK_TAMPERED"):
        live_gate.require_admitted(b'{"p95_rho": 0.70, "std_rho": 0.05}')
    wasm_path.write_bytes(orig_wasm)  # restore

    # (5c) Valid WASM 1.0 binary with Import section (id=2) refused unconditionally
    import_wasm = _build_wasm_with_import_section()
    parsed_imp = parse_wasm_sections_strict(import_wasm)
    assert parsed_imp["has_import_section"] is True
    with pytest.raises(PolicyGateRefusalError, match="WASM_IMPORT_SECTION_PRESENT"):
        CompiledWasmPolicyGate(
            wasm_bytes=import_wasm,
            provenance_bundle=orig_bundle,
            suite_receipt=orig_suite,
        )

    # (5d) Tampered provenance bundles: un-rehashed, forged external import, unverified rogue test, non-zero calls, unpinned
    bad_digest_bundle = dict(orig_bundle)
    bad_digest_bundle["verdict"] = "FORGED"
    with pytest.raises(PolicyGateRefusalError, match="PROVENANCE_BUNDLE_TAMPERED"):
        CompiledWasmPolicyGate(
            wasm_bytes=orig_wasm,
            provenance_bundle=bad_digest_bundle,
            suite_receipt=orig_suite,
        )

    forged_imp_bundle = json.loads(json.dumps(orig_bundle))
    forged_imp_bundle["module_verdicts"]["verified_queue_bound.json"]["undefined_external_symbols"] = ["malloc"]
    forged_imp_bundle = _rehash_bundle(forged_imp_bundle)
    with pytest.raises(PolicyGateRefusalError, match="MODULE_HAS_EXTERNAL_IMPORTS"):
        CompiledWasmPolicyGate(
            wasm_bytes=orig_wasm,
            provenance_bundle=forged_imp_bundle,
            suite_receipt=orig_suite,
        )

    forged_rogue_bundle = json.loads(json.dumps(orig_bundle))
    forged_rogue_bundle["hostile_rogue_binary_refused"] = False
    forged_rogue_bundle = _rehash_bundle(forged_rogue_bundle)
    with pytest.raises(PolicyGateRefusalError, match="PROVENANCE_ROGUE_SELFTEST_UNVERIFIED"):
        CompiledWasmPolicyGate(
            wasm_bytes=orig_wasm,
            provenance_bundle=forged_rogue_bundle,
            suite_receipt=orig_suite,
        )

    forged_call_bundle = json.loads(json.dumps(orig_bundle))
    forged_call_bundle["module_verdicts"]["verified_queue_bound.json"]["call_instruction_count"] = 1
    forged_call_bundle = _rehash_bundle(forged_call_bundle)
    with pytest.raises(PolicyGateRefusalError, match="MODULE_BINARY_HAS_RELOCATIONS_OR_CALLS"):
        CompiledWasmPolicyGate(
            wasm_bytes=orig_wasm,
            provenance_bundle=forged_call_bundle,
            suite_receipt=orig_suite,
        )

    with pytest.raises(PolicyGateRefusalError, match="PROVENANCE_BUNDLE_UNPINNED"):
        CompiledWasmPolicyGate.load_default_queue_gate(expected_bundle_sha256="0" * 64)

    # Forged module_name JS-injection attempt MUST be refused even with re-hashed bundle
    forged_mod_bundle = json.loads(json.dumps(orig_bundle))
    forged_mod_bundle["module_verdicts"]["verified_queue_bound.json"]["module_name"] = 'EML"];process.exit(9);//'
    forged_mod_bundle = _rehash_bundle(forged_mod_bundle)
    with pytest.raises(PolicyGateRefusalError, match="INVALID_MODULE_NAME"):
        CompiledWasmPolicyGate(
            wasm_bytes=orig_wasm,
            provenance_bundle=forged_mod_bundle,
            suite_receipt=orig_suite,
        )

    # (5e & 5f) Omitting parameters_b64 or swapping parameters_b64 after minting -> HTTP 403, 0 consumed leases
    gate = CompiledWasmPolicyGate.load_default_queue_gate()
    fx = _make_gated_fixture(tmp_path, enforcer_gate=gate, tool_gate=gate, tenant_id="tenant.p9.swap")
    safe_params = b'{"p95_rho":0.7,"std_rho":0.05}'
    swap_params = b'{"p95_rho":1.15,"std_rho":0.18}'
    payload = b'{"wire_id":"p9-swap"}'
    proposal = make_action_proposal(fx, action_id="act-p9-swap", params_bytes=safe_params, payload_bytes=payload)

    # Enforcer refuses missing parameters_bytes
    with pytest.raises(OffBooksBypassError, match="requires canonical parameters_bytes"):
        fx["enforcer"].propose_and_mint_lease(proposal, enforcer_signer=fx["enforcer_kp"], parameters_bytes=None)

    # Mint valid token with safe_params, then attack Tool Gateway with missing & swapped parameters_b64
    token = fx["enforcer"].propose_and_mint_lease(
        proposal, enforcer_signer=fx["enforcer_kp"], parameters_bytes=safe_params
    )
    gw_app = create_tool_gateway_app(fx["tool"], expected_enforcer_id=fx["enforcer"].enforcer_id)
    with TestClient(gw_app) as gw_tc:
        tok_dict = token.payload_dict() | {"signature_hex": token.signature_hex}
        r_missing = gw_tc.post(
            "/invoke",
            json={
                "token": tok_dict,
                "payload_b64": base64.b64encode(payload).decode("ascii"),
                "actual_cost_minor": 100,
            },
        )
        assert r_missing.status_code == 403

        r_swapped = gw_tc.post(
            "/invoke",
            json={
                "token": tok_dict,
                "payload_b64": base64.b64encode(payload).decode("ascii"),
                "parameters_b64": base64.b64encode(swap_params).decode("ascii"),
                "actual_cost_minor": 100,
            },
        )
        assert r_swapped.status_code == 403
        assert "Parameters SHA-256 mismatch" in r_swapped.json()["detail"]

    assert len(fx["tool"].consumed_leases) == 0
    assert len(fx["tool"].execution_log) == 0


def test_phase9_independent_data_plane_defense_in_depth(tmp_path: Path) -> None:
    """[PHASE 9] Even if an ungated/compromised Enforcer mints a valid token, Tool Gateway's WASM gate blocks it with 0 burned leases."""
    gate = CompiledWasmPolicyGate.load_default_queue_gate()
    fx = _make_gated_fixture(tmp_path, enforcer_gate=None, tool_gate=gate, tenant_id="tenant.p9.defense")
    gw_app = create_tool_gateway_app(fx["tool"], expected_enforcer_id=fx["enforcer"].enforcer_id)

    for idx, (bad_params, expected_label) in enumerate(
        (
            (b'{"p95_rho":1.15,"std_rho":0.18}', "HOLD_UNSTABLE"),
            (b'{"p95_rho":0.98122,"std_rho":0.05}', "QUARANTINE_BOUNDARY"),
        )
    ):
        payload = f'{{"wire_id":"p9-bypass-{idx}"}}'.encode("utf-8")
        proposal = make_action_proposal(
            fx,
            action_id=f"act-p9-bypass-{idx}",
            params_bytes=bad_params,
            payload_bytes=payload,
        )
        # Ungated enforcer validly signs a capability token!
        token = fx["enforcer"].propose_and_mint_lease(proposal, enforcer_signer=fx["enforcer_kp"])

        with TestClient(gw_app) as gw_tc:
            resp = gw_tc.post(
                "/invoke",
                json={
                    "token": token.payload_dict() | {"signature_hex": token.signature_hex},
                    "payload_b64": base64.b64encode(payload).decode("ascii"),
                    "parameters_b64": base64.b64encode(bad_params).decode("ascii"),
                    "actual_cost_minor": 100,
                },
            )
            assert resp.status_code == 403
            assert expected_label in resp.json()["detail"]

    # Zero burned leases, zero executions, zero policy attestations on data plane!
    assert len(fx["tool"].consumed_leases) == 0
    assert len(fx["tool"].execution_log) == 0
    assert len(fx["tool"].policy_attestations) == 0


def test_phase9_nonlinear_op_eml_signed_bayes_1pl_policy_gate_live(tmp_path: Path) -> None:
    """[PHASE 9] Nonlinear OP_EML_SIGNED kernel (`EMLBayes1PLNegLogPost.wasm`, 1,928 B) enforces live tool invocation."""
    bayes_gate = CompiledWasmPolicyGate.load_default_bayes_1pl_gate()
    fx = _make_gated_fixture(
        tmp_path,
        enforcer_gate=bayes_gate,
        tool_gate=bayes_gate,
        tenant_id="tenant.p9.bayes1pl",
    )

    # 1. Safe in-domain (th=0.0, y=0.0) -> PASS_STABLE (0) admitted end-to-end
    safe_params = b'{"th":0.0,"y":0.0}'
    payload = b'{"model":"bayes-1pl","step":"admit"}'
    proposal = make_action_proposal(fx, action_id="act-p9-bayes-ok", params_bytes=safe_params, payload_bytes=payload)
    token = fx["enforcer"].propose_and_mint_lease(
        proposal,
        enforcer_signer=fx["enforcer_kp"],
        parameters_bytes=safe_params,
    )
    receipt = fx["tool"].invoke(token, payload, actual_cost_minor=100, parameters_bytes=safe_params)
    fx["enforcer"].record_execution_receipt(receipt, ledger_signer=fx["enforcer_kp"])

    atts = fx["tool"].policy_attestations
    assert len(atts) == 1
    assert atts[0]["module_name"] == "EMLBayes1PLNegLogPost"
    assert atts[0]["gate_code"] == GATE_PASS_STABLE
    assert atts[0]["graphify_source"] == "EMLBayes1PLNegLogPost.c:L86"
    assert atts[0]["rea_evidence_id"].startswith("ev_")

    # 2. High-energy unstable (th=-3.5, y=3.5) -> HOLD_UNSTABLE (1) refused
    bad_params = b'{"th":-3.5,"y":3.5}'
    bad_prop = make_action_proposal(fx, action_id="act-p9-bayes-bad", params_bytes=bad_params, payload_bytes=b"bad")
    with pytest.raises(PolicyGateRefusalError) as exc_hold:
        fx["enforcer"].propose_and_mint_lease(
            bad_prop,
            enforcer_signer=fx["enforcer_kp"],
            parameters_bytes=bad_params,
        )
    assert exc_hold.value.decision is not None
    assert exc_hold.value.decision.gate_code == GATE_HOLD_UNSTABLE

    # 3. Out-of-domain (th=5.0, y=0.0) -> QUARANTINE_OOD (3) refused
    ood_params = b'{"th":5.0,"y":0.0}'
    ood_prop = make_action_proposal(fx, action_id="act-p9-bayes-ood", params_bytes=ood_params, payload_bytes=b"ood")
    with pytest.raises(PolicyGateRefusalError) as exc_ood:
        fx["enforcer"].propose_and_mint_lease(
            ood_prop,
            enforcer_signer=fx["enforcer_kp"],
            parameters_bytes=ood_params,
        )
    assert exc_ood.value.decision is not None
    assert exc_ood.value.decision.gate_code == GATE_QUARANTINE_OOD


def test_phase9_ludics_cfg_zero_k4_zero_omega_on_policy_gate() -> None:
    """[PHASE 9] compiled_policy_gate.py and this Phase 9 suite MUST maintain 0 K4 / 0 OMEGA CFG soundness."""
    import contextlib
    import io
    code_unfucker = pytest.importorskip("code_unfucker")
    audit_source = code_unfucker.audit_source
    from .conftest import BOOK_DIR

    for path in (BOOK_DIR / "compiled_policy_gate.py", Path(__file__).resolve()):
        with contextlib.redirect_stdout(io.StringIO()):
            diags = audit_source(path.read_text(encoding="utf-8"), label=path.name)
        k4 = [d.name for d in diags if d.has_k4_minor]
        omega = [d.name for d in diags if d.ludics_class.startswith("OMEGA")]
        assert not k4 and not omega, f"{path.name}: K4={k4}, OMEGA={omega}"

