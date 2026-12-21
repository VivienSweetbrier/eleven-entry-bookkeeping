#!/usr/bin/env python3
"""
Split-Process Enforcer Control Plane, Ed25519 Request Auth, Revocation Hardening,
and PostgreSQL 16 Mirror Verification Suite.
"""
from __future__ import annotations

import base64
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Sequence, Tuple

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
httpx = pytest.importorskip("httpx")

_TESTS_DIR = Path(__file__).resolve().parent
_BOOK_DIR = _TESTS_DIR.parent
_LUDICS_DIR = _BOOK_DIR.parent / "locus_solum"

for _p in (str(_BOOK_DIR), str(_LUDICS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from booked_delegation import (  # noqa: E402
    ActionProposal,
    ActivationReceipt,
    BookedDelegationEnforcer,
    BookedMandate,
    CapabilityProtectedTool,
    DischargeRecord,
    ExternalExecutionReceipt,
    RateCountLimits,
    ReviewRecord,
    RevocationNotice,
)
from cathedral_11e_adapter import ExternalCheckpointVerifier  # noqa: E402
try:
    from code_unfucker import audit_source  # noqa: E402
except ImportError:
    audit_source = None  # type: ignore[assignment]
from infra.pg_backend import PostgresDelegationMirror  # noqa: E402
from infra.services.asgi_entrypoints import build_enforcer_asgi  # noqa: E402
from infra.services.checkpoint_service import RemoteCheckpointClient, create_checkpoint_app  # noqa: E402
from infra.services.enforcer_service import (  # noqa: E402
    RemoteEnforcerClient,
    create_enforcer_app,
    make_http_revocation_checker,
)
from infra.services.key_custody import provision_service_keyfile  # noqa: E402
from infra.services.request_auth import sign_http_request  # noqa: E402
from infra.services.tool_gateway_service import create_tool_gateway_app  # noqa: E402
from ledger_v2 import PartyKeypair  # noqa: E402


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class _RecordingPgCursor:
    def __init__(self, log: List[Tuple[str, Tuple[Any, ...]]], *, fail: bool = False) -> None:
        self._log = log
        self._fail = fail

    def __enter__(self) -> "_RecordingPgCursor":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    def execute(self, sql: str, params: Sequence[Any] = ()) -> "_RecordingPgCursor":
        if self._fail:
            raise RuntimeError("simulated postgres outage")
        self._log.append((" ".join(sql.split()), tuple(params)))
        return self


class _RecordingPgConn:
    def __init__(self, log: List[Tuple[str, Tuple[Any, ...]]], *, fail: bool = False) -> None:
        self._log = log
        self._fail = fail

    def __enter__(self) -> "_RecordingPgConn":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    def cursor(self) -> _RecordingPgCursor:
        return _RecordingPgCursor(self._log, fail=self._fail)


def test_full_split_process_http_lifecycle_and_pg_mirror() -> None:
    now_dt = datetime(2026, 12, 18, 3, 0, tzinfo=timezone.utc)
    clock = lambda: now_dt

    enf_kp = PartyKeypair.generate("enforcer.split")
    prin_kp = PartyKeypair.generate("vivian")
    cust_kp = PartyKeypair.generate("custodian.split")
    llm_kp = PartyKeypair.generate("llm.split")
    tool_kp = PartyKeypair.generate("tool.wire")
    rogue_kp = PartyKeypair.generate("attacker.split")

    verifier = ExternalCheckpointVerifier(
        hashlib.sha256(bytes.fromhex(enf_kp.public_key_hex)).hexdigest(),
        pinned_gate_public_key_hex=enf_kp.public_key_hex,
    )
    cp_http = TestClient(create_checkpoint_app(verifier, clock=clock))
    remote_cp = RemoteCheckpointClient("http://cp", caller_signer=enf_kp, clock=clock, http_client=cp_http)

    enf = BookedDelegationEnforcer(
        enf_kp.party_id,
        enf_kp.public_key_hex,
        clock=clock,
        checkpoint_verifier=remote_cp,
    )
    sql_log: List[Tuple[str, Tuple[Any, ...]]] = []
    mirror = PostgresDelegationMirror(lambda: _RecordingPgConn(sql_log), tenant_id=enf.tenant_id)
    enf_app = create_enforcer_app(enf, ledger_signer=enf_kp, pg_mirror=mirror)
    enf_http = TestClient(enf_app)

    enf_aud = f"{enf.enforcer_id}:{enf.tenant_id}"
    client = RemoteEnforcerClient(
        "http://enforcer",
        signer=enf_kp,
        audience=enf_aud,
        clock=clock,
        http_client=enf_http,
    )
    rev_checker = make_http_revocation_checker(
        "http://enforcer",
        enforcer_public_key_hex=enf_kp.public_key_hex,
        expected_enforcer_id=enf_kp.party_id,
        expected_tenant_id=enf.tenant_id,
        caller_signer=tool_kp,
        clock=clock,
        http_client=enf_http,
    )
    tool = CapabilityProtectedTool(
        "payment.wire",
        tool_kp,
        enf_kp.public_key_hex,
        clock=clock,
        revocation_checker=rev_checker,
        require_parameters_bytes=True,
    )
    gw_http = TestClient(create_tool_gateway_app(tool, expected_enforcer_id=enf_kp.party_id))

    try:
        # 1. Register parties over authenticated HTTP
        assert enf_http.post("/parties/register", json={"party_id": "x", "public_key_hex": prin_kp.public_key_hex, "party_kind": "human"}).status_code == 401
        client.register_party(prin_kp.party_id, prin_kp.public_key_hex, "human")
        client.register_party(cust_kp.party_id, cust_kp.public_key_hex, "custodian")
        client.register_party(llm_kp.party_id, llm_kp.public_key_hex, "llm")
        client.register_party(tool_kp.party_id, tool_kp.public_key_hex, "tool", bound_tool_name="payment.wire")

        # 2. Issue & activate mandate over HTTP
        mandate = BookedMandate(
            mandate_id="m-split-1",
            parent_mandate_id=None,
            principal_id=prin_kp.party_id,
            delegator_id=prin_kp.party_id,
            delegate_id=llm_kp.party_id,
            delegate_type="llm",
            model_id="sofia-core",
            model_version="2026-12-18",
            configuration_hash=_sha("cfg-split"),
            custodian_id=cust_kp.party_id,
            accountable_party_id=prin_kp.party_id,
            reviewer_id=prin_kp.party_id,
            objective="Split-process end-to-end test",
            instructions_hash=_sha("inst-split"),
            instructions_location="vault://split",
            instructions_disclosure_rule="Reviewer only",
            allowed_actions=("wire_transfer",),
            forbidden_actions=(),
            allowed_tools=("payment.wire",),
            allowed_data_classes=("settlement",),
            allowed_counterparties=("vendor@example.org",),
            jurisdiction="CA-MB",
            budget_cap_minor=1000,
            unit="CAD_CENTS",
            limits=RateCountLimits(5, 5, 60),
            valid_from=_utc_iso(now_dt - timedelta(minutes=5)),
            valid_until=_utc_iso(now_dt + timedelta(hours=1)),
            review_gates=(),
            require_inspection_evidence=True,
            require_external_receipt=True,
            allow_subdelegation=False,
            max_subdelegation_depth=0,
            in_flight_policy="halt",
            revocation_conditions="Halt immediately",
            escalation_contact=prin_kp.party_id,
            required_evidence=("tool_receipt",),
            definition_version="bd-v1",
        ).with_signature(prin_kp)
        issue_res = client.issue_mandate(mandate)
        assert issue_res["stage"] == "ISSUED"
        assert issue_res["pg_mirror"]["synced"] is True

        act = ActivationReceipt(
            mandate_id="m-split-1",
            delegate_id=llm_kp.party_id,
            delegate_type="llm",
            acceptance_mode="runtime_binding_non_consent",
            model_id=mandate.model_id,
            model_version=mandate.model_version,
            configuration_hash=mandate.configuration_hash,
            bound_tools=("payment.wire",),
            credential_set_hash=_sha("creds-split"),
            enforcer_id=enf_kp.party_id,
            activated_at=_utc_iso(now_dt),
            signer_id=enf_kp.party_id,
        )
        # Unauthenticated sign_as_enforcer MUST fail closed (401)
        assert enf_http.post("/mandates/activate", json={"activation": act.payload_dict(), "sign_as_enforcer": True}).status_code == 401
        act_res = client.activate_mandate(act, sign_as_enforcer=True)
        assert act_res["stage"] == "ACTIVATED"

        # 3. Propose & mint lease authenticated by llm_kp (unauthenticated & rogue rejected)
        params_bytes = b'{"amount":250}'
        art_bytes = b"wire-payload-split"
        proposal = ActionProposal(
            action_id="act-split-1",
            mandate_id="m-split-1",
            actor_id=llm_kp.party_id,
            proposed_action="wire_transfer",
            tool_name="payment.wire",
            data_class="settlement",
            counterparty="vendor@example.org",
            jurisdiction="CA-MB",
            parameters_hash=hashlib.sha256(params_bytes).hexdigest(),
            artifact_hash=hashlib.sha256(art_bytes).hexdigest(),
            expected_external_effect="Wire 250 cents",
            estimated_cost_minor=250,
            runtime_model_id=mandate.model_id,
            runtime_model_version=mandate.model_version,
            runtime_configuration_hash=mandate.configuration_hash,
            runtime_credential_set_hash=_sha("creds-split"),
        )
        assert enf_http.post("/actions/propose-lease", json={"proposal": asdict(proposal)}).status_code == 401
        rogue_body = json.dumps({"proposal": asdict(proposal)}).encode("utf-8")
        rogue_hdrs = sign_http_request(
            "POST",
            "/actions/propose-lease",
            rogue_body,
            signer=rogue_kp,
            timestamp_utc=_utc_iso(now_dt),
            audience=enf_aud,
        )
        rogue_hdrs["Content-Type"] = "application/json"
        assert enf_http.post("/actions/propose-lease", content=rogue_body, headers=rogue_hdrs).status_code == 403

        tok = client.propose_and_mint_lease(proposal, actor_signer=llm_kp)
        assert tok.action_id == "act-split-1"

        # 4. Invoke isolated tool gateway (bool cost rejected; valid passes)
        tok_dict = tok.payload_dict() | {"signature_hex": tok.signature_hex}
        bad_bool = gw_http.post(
            "/invoke",
            json={
                "token": tok_dict,
                "payload_b64": base64.b64encode(art_bytes).decode("ascii"),
                "parameters_b64": base64.b64encode(params_bytes).decode("ascii"),
                "actual_cost_minor": True,
            },
        )
        assert bad_bool.status_code == 422

        inv = gw_http.post(
            "/invoke",
            json={
                "token": tok_dict,
                "payload_b64": base64.b64encode(art_bytes).decode("ascii"),
                "parameters_b64": base64.b64encode(params_bytes).decode("ascii"),
                "actual_cost_minor": 250,
            },
        )
        assert inv.status_code == 200
        rdata = inv.json()

        # 5. Record execution receipt, review, discharge, and revoke over HTTP
        rec_obj = ExternalExecutionReceipt(**rdata)
        rec_res = client.record_execution_receipt(rec_obj)
        assert rec_res["stage"] == "EXECUTED"

        review = ReviewRecord(
            review_id="rev-split-1",
            action_id="act-split-1",
            mandate_id="m-split-1",
            reviewer_id=prin_kp.party_id,
            outcome="accepted",
            inspection_performed=True,
            inspection_evidence_hash=_sha("insp-split-1"),
            notes="Verified split wire",
            reviewed_at=_utc_iso(now_dt),
        ).with_signature(prin_kp)
        rev_resp = enf_http.post("/actions/review", json={"review": review.payload_dict() | {"signature_hex": review.signature_hex}})
        assert rev_resp.status_code == 200

        dis = DischargeRecord(
            discharge_id="dis-split-1",
            action_id="act-split-1",
            mandate_id="m-split-1",
            discharger_id=prin_kp.party_id,
            mode="settled",
            reason="Settled cleanly",
            discharged_at=_utc_iso(now_dt),
        ).with_signature(prin_kp)
        dis_resp = enf_http.post("/actions/discharge", json={"discharge": dis.payload_dict() | {"signature_hex": dis.signature_hex}})
        assert dis_resp.status_code == 200

        audit_res = client.audit_book()
        assert audit_res["all_ok"] is True
        assert audit_res["pg_mirror"]["enabled"] is True
        assert audit_res["pg_mirror"]["last_synced_seq_no"] >= 5
        assert any("INSERT INTO bd_mandates" in sql for sql, _ in sql_log)
        assert any("INSERT INTO bd_actions" in sql for sql, _ in sql_log)
        assert any("INSERT INTO bd_receipts" in sql for sql, _ in sql_log)
        assert any("INSERT INTO bd_discharges" in sql for sql, _ in sql_log)

        # 6. Signed request replay & audience-less requests MUST fail closed
        no_aud_hdrs = sign_http_request("POST", "/audit", b"", signer=enf_kp, timestamp_utc=_utc_iso(now_dt))
        assert enf_http.post("/audit", headers=no_aud_hdrs).status_code == 401
        replay_hdrs = sign_http_request(
            "POST",
            "/audit",
            b"",
            signer=enf_kp,
            timestamp_utc=_utc_iso(now_dt),
            nonce="fixednonce123456",
            audience=enf_aud,
        )
        assert enf_http.post("/audit", headers=replay_hdrs).status_code == 200
        assert enf_http.post("/audit", headers=replay_hdrs).status_code == 403

        # 7. Revoke over HTTP -> revocation checker sees True
        notice = RevocationNotice(
            revocation_id="revoke-split-1",
            mandate_id="m-split-1",
            revoker_id=prin_kp.party_id,
            kind="revoked",
            reason="End split test",
            effective_at=_utc_iso(now_dt),
        ).with_signature(prin_kp)
        assert client.revoke_or_suspend(notice)["kind"] == "revoked"
        assert rev_checker("m-split-1") is True
    finally:
        tool.close()
        enf.close()


def test_revocation_oracle_hardening_and_pg_mirror_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    now_dt = datetime(2026, 12, 18, 4, 0, tzinfo=timezone.utc)
    enf_kp = PartyKeypair.generate("enforcer.failclosed")
    prin_kp = PartyKeypair.generate("vivian")

    # 1. Revocation checker WITHOUT enforcer_public_key_hex MUST fail closed even if server returns revoked=False!
    unsigned_client = httpx.Client(
        transport=httpx.MockTransport(
            lambda req: httpx.Response(
                200,
                json={
                    "enforcer_id": enf_kp.party_id,
                    "tenant_id": "booked-delegation-v1",
                    "mandate_id": "m-1",
                    "revoked": False,
                    "nonce": req.url.params["nonce"],
                    "checked_at_utc": _utc_iso(now_dt),
                    "signature_hex": "",
                },
            )
        )
    )
    try:
        no_key_checker = make_http_revocation_checker(
            "http://mitm",
            enforcer_public_key_hex=None,
            clock=lambda: now_dt,
            http_client=unsigned_client,
        )
        assert no_key_checker("m-1") is True
        # Path traversal mandate_id MUST fail closed immediately
        assert no_key_checker("../health") is True
        assert no_key_checker("m-1?evil=1") is True
    finally:
        unsigned_client.close()

    # 2. Postgres mirror failure returns HTTP 503 when fail_closed_mirror=True
    enf = BookedDelegationEnforcer(enf_kp.party_id, enf_kp.public_key_hex, clock=lambda: now_dt)
    broken_mirror = PostgresDelegationMirror(lambda: _RecordingPgConn([], fail=True), tenant_id=enf.tenant_id)
    app = create_enforcer_app(enf, ledger_signer=enf_kp, pg_mirror=broken_mirror, fail_closed_mirror=True)
    tc = TestClient(app)
    try:
        payload = json.dumps(
            {"party_id": prin_kp.party_id, "public_key_hex": prin_kp.public_key_hex, "party_kind": "human"}
        ).encode("utf-8")
        hdrs = sign_http_request(
            "POST",
            "/parties/register",
            payload,
            signer=enf_kp,
            timestamp_utc=_utc_iso(now_dt),
            audience=f"{enf.enforcer_id}:{enf.tenant_id}",
        )
        hdrs["Content-Type"] = "application/json"
        resp = tc.post("/parties/register", content=payload, headers=hdrs)
        assert resp.status_code == 503
    finally:
        enf.close()

    # 3. build_enforcer_asgi enables pg_mirror when DATABASE_URL is set
    kf = tmp_path / "enf.key.json"
    pf = tmp_path / "enf.pass"
    pf.write_text("strong-pass-1234", encoding="utf-8")
    kp = provision_service_keyfile("enforcer.asgi", kf, "strong-pass-1234")
    monkeypatch.setenv("ENFORCER_ID", "enforcer.asgi")
    monkeypatch.setenv("ENFORCER_DB_PATH", str(tmp_path / "enf.db"))
    monkeypatch.setenv("ENFORCER_KEYFILE_PATH", str(kf))
    monkeypatch.setenv("ENFORCER_KEY_PASSPHRASE_FILE", str(pf))
    monkeypatch.setenv("ENFORCER_PUBLIC_KEY_HEX", kp.public_key_hex)
    monkeypatch.setenv("DATABASE_URL", "postgresql://enforcer_svc:secret@postgres:5432/bookkeeping_11d")
    asgi_app = build_enforcer_asgi()
    health = TestClient(asgi_app).get("/health").json()
    assert health["status"] == "ok"
    assert health["pg_mirror"]["enabled"] is True


def test_request_auth_bounded_nonce_cache_and_mandatory_audience() -> None:
    from fastapi import HTTPException
    from infra.services.request_auth import ServiceRequestAuthenticator

    now_dt = datetime(2026, 12, 18, 6, 0, tzinfo=timezone.utc)
    kp = PartyKeypair.generate("admin.bounded")
    auth = ServiceRequestAuthenticator(
        (kp.public_key_hex,),
        clock=lambda: now_dt,
        expected_audience="svc.bounded:tenant.1",
        max_nonce_entries=2,
    )
    # Missing audience fails closed (401)
    h_missing = sign_http_request("POST", "/audit", b"", signer=kp, timestamp_utc=_utc_iso(now_dt), nonce="n-missing-1")
    with pytest.raises(HTTPException) as exc_miss:
        auth.verify_headers(method="POST", path="/audit", body_bytes=b"", headers=h_missing)
    assert exc_miss.value.status_code == 401

    # Wrong audience fails closed (403)
    h_wrong = sign_http_request(
        "POST", "/audit", b"", signer=kp, timestamp_utc=_utc_iso(now_dt), nonce="n-wrong-1", audience="svc.other:tenant.2"
    )
    with pytest.raises(HTTPException) as exc_wrong:
        auth.verify_headers(method="POST", path="/audit", body_bytes=b"", headers=h_wrong)
    assert exc_wrong.value.status_code == 403

    # Fill bounded cache (max_nonce_entries=2), then 3rd unique nonce inside window returns 429
    for idx in (1, 2):
        h_ok = sign_http_request(
            "POST", "/audit", b"", signer=kp, timestamp_utc=_utc_iso(now_dt), nonce=f"n-bound-{idx}", audience="svc.bounded:tenant.1"
        )
        auth.verify_headers(method="POST", path="/audit", body_bytes=b"", headers=h_ok)
    h_full = sign_http_request(
        "POST", "/audit", b"", signer=kp, timestamp_utc=_utc_iso(now_dt), nonce="n-bound-3", audience="svc.bounded:tenant.1"
    )
    with pytest.raises(HTTPException) as exc_full:
        auth.verify_headers(method="POST", path="/audit", body_bytes=b"", headers=h_full)
    assert exc_full.value.status_code == 429


def test_split_process_test_file_cfg_clean() -> None:
    if audit_source is None:
        pytest.skip("optional sibling repo locus_solum/code_unfucker not present")
    diags = audit_source(Path(__file__).read_text(encoding="utf-8"), label=Path(__file__).name)
    assert [d.name for d in diags if d.has_k4_minor] == []
    assert [d.name for d in diags if d.ludics_class.startswith("OMEGA")] == []
