"""Pass 2 Mandatory Re-Audit — Adversarial Regression Suite Attacking Every Pass 1 Remediation & Seam.

Targets:
- IC-1: Bounded nonce saturation (429, zero premature active-nonce eviction), mandatory audience on storage-vass.
- IC-2: Unified docker-compose.stack.yml least-privilege roles + LF line endings on 02_service_logins.sh scripts.
- OE-1: OBB action-confusion refusal receipt (GREY, lease unburned), bytearray/memoryview/MappingProxyType PII,
        and unique suspend->revoke revocation IDs.
- OE-2: bulletin_board POST /cv/save-video Origin bypass variants (127.0.0.1.evil.com, null, cross-site).
- SR-1: SOFIA drift detector negative controls (real stale sweetbrier-node paths still trigger CONFLICT).
- SR-2: Helix Rhizome DNS-rebinding host variants, --mcp JSON-RPC fail-closed refusal, and TX1->DB-fail zero-phantom-receipt.
- SR-3: BSA-R non-human signed resume rejection, single-use stop_challenge replay rejection, valid human resume,
        and burned-lease non-replay after failed files_write (zero phantom receipt).
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sqlite3
import sys
from types import MappingProxyType

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
yaml = pytest.importorskip("yaml")

from .conftest import REPOS, make_delegation_fixture, utc_iso


def _load_iso(name: str, path: Path, extra_dir: Path | None = None):
    if extra_dir is not None and str(extra_dir) not in sys.path:
        sys.path.insert(0, str(extra_dir))
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_pass2_ic1_bounded_nonce_saturation_and_storage_vass_audience(tmp_path: Path) -> None:
    """[PASS 2 / IC-1] Nonce cache saturation must fail closed (429) without evicting live nonces; storage-vass must bind audience."""
    from fastapi import HTTPException
    from infra.services import request_auth
    from infra.services.storage_vass_service import (
        PersistentCausalStorageVASS,
        create_storage_vass_app,
        sign_vass_request,
    )
    from ledger_v2 import PartyKeypair

    kp = PartyKeypair.generate("caller.p2")
    auth = request_auth.ServiceRequestAuthenticator(
        (kp.public_key_hex,),
        expected_audience="svc.p2:tenant.1",
        max_nonce_entries=2,
    )
    h1 = request_auth.sign_http_request("POST", "/op", b"{}", signer=kp, audience="svc.p2:tenant.1", nonce="p2-nonce-0001")
    h2 = request_auth.sign_http_request("POST", "/op", b"{}", signer=kp, audience="svc.p2:tenant.1", nonce="p2-nonce-0002")
    h3 = request_auth.sign_http_request("POST", "/op", b"{}", signer=kp, audience="svc.p2:tenant.1", nonce="p2-nonce-0003")

    assert auth.verify_headers(method="POST", path="/op", body_bytes=b"{}", headers=h1) == kp.public_key_hex.lower()
    assert auth.verify_headers(method="POST", path="/op", body_bytes=b"{}", headers=h2) == kp.public_key_hex.lower()
    with pytest.raises(HTTPException) as exc_cap:
        auth.verify_headers(method="POST", path="/op", body_bytes=b"{}", headers=h3)
    assert exc_cap.value.status_code == 429
    # Crucial: nonce #1 must STILL be rejected as a replay (not evicted!)
    with pytest.raises(HTTPException) as exc_rep:
        auth.verify_headers(method="POST", path="/op", body_bytes=b"{}", headers=h1)
    assert exc_rep.value.status_code == 403

    # Storage VASS cross-owner audience binding check
    owner_a = PartyKeypair.generate("owner.alpha")
    prin = PartyKeypair.generate("principal.vass")
    store_a = PersistentCausalStorageVASS(
        tmp_path / "vass_a.db",
        q_max=100,
        b_max=4,
        owner_id=owner_a.party_id,
        principal_id=prin.party_id,
        owner_pub_hex=owner_a.public_key_hex,
        principal_pub_hex=prin.public_key_hex,
    )
    try:
        app_a = create_storage_vass_app(store_a, owner_signer=owner_a, principal_pub_hex=prin.public_key_hex)
        body = b'{"cost_minor":1,"slots":1,"timestamp_utc":"2026-12-18T12:00:00Z"}'
        wrong_aud_hdrs = sign_vass_request("POST", "/vass/reserve", body, signer=owner_a, audience="storage-vass:owner.beta")
        no_aud_hdrs = request_auth.sign_http_request("POST", "/vass/reserve", body, signer=owner_a)
        with TestClient(app_a) as tc:
            assert tc.post(
                "/vass/reserve",
                content=body,
                headers={**wrong_aud_hdrs, "Content-Type": "application/json"},
            ).status_code == 403
            assert tc.post(
                "/vass/reserve",
                content=body,
                headers={**no_aud_hdrs, "Content-Type": "application/json"},
            ).status_code == 401
    finally:
        store_a.close()


def test_pass2_ic2_unified_stack_least_privilege_and_lf_init_scripts() -> None:
    """[PASS 2 / IC-2] Unified docker-compose.stack.yml must use least-privilege PG roles and all initdb .sh files must be LF-only."""
    stack_doc = yaml.safe_load(
        (REPOS["eleven-entry-bookkeeping"] / "infra" / "docker-compose.stack.yml").read_text(encoding="utf-8")
    )
    mcp_dsn = str(stack_doc["services"]["mcp-chassis"]["environment"]["MCP_DATABASE_URL"])
    ala_dsn = str(stack_doc["services"]["aladdin-worker"]["environment"]["DATABASE_URL"])
    assert "mcp_chassis_role" in mcp_dsn and "//sophia:" not in mcp_dsn
    assert "aladdin_worker_role" in ala_dsn and "ALADDIN_POSTGRES_USER" not in ala_dsn

    mcp_vols = "\n".join(str(v) for v in stack_doc["services"]["mcp-postgres"]["volumes"])
    ala_vols = "\n".join(str(v) for v in stack_doc["services"]["aladdin-postgres"]["volumes"])
    assert "02_service_logins.sh" in mcp_vols
    assert "02_service_logins.sh" in ala_vols

    # Linux /bin/sh breaks on CRLF (\r\n) shebangs inside official Postgres alpine containers
    sh_paths = [
        REPOS["eleven-entry-bookkeeping"] / "infra" / "postgres" / "02_service_logins.sh",
    ]
    for opt_repo in ("mcp-chassis", "aladdin-infra"):
        opt_sh = REPOS[opt_repo] / "02_service_logins.sh"
        if opt_sh.is_file():
            sh_paths.append(opt_sh)
    for sh_path in sh_paths:
        raw_bytes = sh_path.read_bytes()
        assert sh_path.is_file()
        assert b"\r\n" not in raw_bytes, f"CRLF line endings in {sh_path} will break Linux Postgres initdb!"
        assert b"NOSUPERUSER" in raw_bytes and b"LOGIN" in raw_bytes


def test_pass2_oe1_obb_gate_pii_variants_refusal_receipt_and_unique_revoke(tmp_path: Path) -> None:
    """[PASS 2 / OE-1] OBB gate must reject bytearray/memoryview/MappingProxyType PII, emit GREY refusal, and support suspend->revoke."""
    obb_dir = REPOS["one-big-backend"]
    if not (obb_dir / "obb_11d_delegation_gate.py").is_file():
        pytest.skip("optional sibling repo one-big-backend not present")
    gm = _load_iso("qa_p2_obb_gate", obb_dir / "obb_11d_delegation_gate.py", obb_dir)
    rt = gm.ObbDelegationRuntime(db_dir=tmp_path / "obb_p2")
    try:
        rt.issue_and_activate_mandate(
            mandate_id="m-obb-p2",
            allowed_tools=(gm.OBB_TOOL_UNDO,),
            allowed_actions=("undo.simulate_clobber", "undo.revert_commit"),
            allowed_counterparties=("dataset:1",),
            budget_cap_minor=50,
        )
        # 1. PII variants: bytearray, memoryview, MappingProxyType, raw str SSN
        for bad_payload in (
            bytearray(b'{"resident_ssn":"123-45-6789"}'),
            memoryview(b"patient_phone=555-123-4567 ssn:123-45-6789"),
            MappingProxyType({"nested": ("clean", "999-88-7777")}),
            "plain string containing 123-45-6789",
        ):
            with pytest.raises(ValueError):
                gm.assert_zero_pii_recursive(bad_payload, rt.gate(gm.OBB_TOOL_UNDO).safety_floor)

        # 2. Action-confusion refusal must emit GREY SOFIA receipt and leave lease unburned for legitimate action
        tok = rt.mint_lease(
            mandate_id="m-obb-p2",
            action_id="act-p2-1",
            tool_name=gm.OBB_TOOL_UNDO,
            proposed_action="undo.simulate_clobber",
            counterparty="dataset:1",
            parameters={"dataset_id": 1},
            payload_obj={"ok": True},
        )
        gate = rt.gate(gm.OBB_TOOL_UNDO)
        with pytest.raises(gm.OffBooksBypassError):
            gate.execute_with_lease(
                tok,
                operation="undo.revert_commit",
                parameters={"dataset_id": 1},
                payload_obj={"ok": True},
                effect_fn=lambda b: ({"done": True}, b),
            )
        assert gate.sofia_receipts[-1].belnap_value == "GREY"

        # 3. Suspend -> Revoke must not collide on revocation_id
        rt.revoke_mandate("m-obb-p2", reason="temporary hold", kind="suspended")
        rt.revoke_mandate("m-obb-p2", reason="permanent revoke", kind="revoked")
        assert rt.enforcer.is_mandate_revoked("m-obb-p2") is True
    finally:
        rt.close()


def test_pass2_oe2_bulletin_board_cv_origin_bypass_variants() -> None:
    """[PASS 2 / OE-2] _is_loopback_origin_allowed must reject lookalike hosts (127.0.0.1.evil.com, null, evil.com)."""
    bb_srv = REPOS["bulletin_board"] / "server.py"
    if not bb_srv.is_file():
        pytest.skip("optional sibling repo bulletin_board not present")
    bb_src = bb_srv.read_text(encoding="utf-8")
    # Extract pure helper without importing bulletin_board/server.py (which touches live OBB DBs via obb_bridge)
    import re
    import urllib.parse

    m = re.search(r"def _is_loopback_origin_allowed[\s\S]*?(?=\n\ndef )", bb_src)
    assert m is not None, "Missing _is_loopback_origin_allowed in bulletin_board/server.py"
    ns = {"urllib": urllib}
    exec(m.group(0), ns)
    fn = ns["_is_loopback_origin_allowed"]

    for bad_origin in (
        "https://evil.example",
        "http://127.0.0.1.evil.example",
        "http://localhost.attacker.tld:8734",
        "null",
        "file://127.0.0.1/index.html",
        "javascript://127.0.0.1/%0aalert(1)",
    ):
        assert fn(bad_origin) is False, f"Origin bypass accepted: {bad_origin!r}"
    for ok_origin in ("", "http://127.0.0.1:8734", "http://localhost:8734", "http://[::1]:8734"):
        assert fn(ok_origin) is True, f"Valid loopback origin rejected: {ok_origin!r}"


def test_pass2_sr1_sofia_drift_detector_negative_controls(tmp_path: Path) -> None:
    """[PASS 2 / SR-1] Narrowing SOFIA drift regex must STILL catch real stale sweetbrier-node/11d-spreadsheet-poc paths."""
    if not (REPOS["locus_solum"] / "sofia_product.py").is_file():
        pytest.skip("optional sibling repo locus_solum not present")
    sp = _load_iso("qa_p2_sofia_product", REPOS["locus_solum"] / "sofia_product.py", REPOS["locus_solum"])

    bad_file = tmp_path / "bad_drift.py"
    bad_file.write_text(
        'LEDGER = r"C:\\Users\\Vivian\\Desktop\\sweetbrier-node\\11d\\ledger.py"\n',
        encoding="utf-8",
    )
    findings_bad = sp._audit_drift_file(bad_file, tmp_path)
    assert any(f["standing"] == "CONFLICT" and f["code"] == "stale_ledger_pointer" for f in findings_bad), (
        "Negative control failed: real stale sweetbrier-node filesystem path was NOT flagged CONFLICT!"
    )

    ok_file = tmp_path / "clean_html.py"
    ok_file.write_text(
        '@app.get("/sweetbrier-node")\n'
        'HTML = \'<a href="https://github.com/VivienSweetbrier/sweetbrier-node">Repo</a>\'\n',
        encoding="utf-8",
    )
    findings_ok = sp._audit_drift_file(ok_file, tmp_path)
    assert findings_ok == [], f"False positive on clean HTML/GitHub link: {findings_ok}"


def test_pass2_sr2_helix_host_variants_mcp_refusal_and_tx2_no_phantom_receipt(tmp_path: Path) -> None:
    """[PASS 2 / SR-2] Helix must block Host rebinding variants, refuse unleased MCP mutations, and avoid phantom BookV2 receipts on DB error."""
    rh_dir = REPOS["helix_rhizome"]
    if not (rh_dir / "helix_rhizome_engine.py").is_file():
        pytest.skip("optional sibling repo helix_rhizome not present")
    hr = _load_iso("qa_p2_helix_engine", rh_dir / "helix_rhizome_engine.py", rh_dir)
    rg = _load_iso("qa_p2_rhizome_gate", rh_dir / "rhizome_delegation_gate.py", rh_dir)

    # 1. Host header DNS-rebinding bypass variants
    for bad_host in (None, "", "evil.com", "127.0.0.1.evil.com:6969", "localhost.evil.tld", "192.168.1.10:6969"):
        assert hr._is_allowed_http_host(bad_host) is False, f"DNS rebinding host accepted: {bad_host!r}"
    for good_host in ("127.0.0.1", "127.0.0.1:6969", "localhost:6969", "[::1]:6969"):
        assert hr._is_allowed_http_host(good_host) is True, f"Valid loopback host rejected: {good_host!r}"

    # 2. MCP stdio handler must fail closed (-32003) on unleased mutating tools while allowing read-only status
    db_ungated = hr.HelixRhizomeDB(db_path=str(tmp_path / "mcp_ungated.db"))
    try:
        for mut_tool in ("rhizome_ingest", "rhizome_connect", "rhizome_sync_harnesses"):
            resp = hr._handle_mcp_request(
                db_ungated,
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": mut_tool, "arguments": {}}},
            )
            assert resp.get("error", {}).get("code") == -32003, f"Unleased MCP tool {mut_tool} was not refused: {resp}"
        st_resp = hr._handle_mcp_request(
            db_ungated,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "rhizome_status", "arguments": {}}},
        )
        assert "result" in st_resp
    finally:
        db_ungated.close()

    # 3. TX1 -> SQLite write failure (query_only DB) -> NO phantom BookV2 execution receipt!
    ctx = rg.create_rhizome_delegation_context(
        enforcer_db_path=tmp_path / "rh_enf.db",
        tool_db_path=tmp_path / "rh_tool.db",
    )
    db_gated = hr.HelixRhizomeDB(
        db_path=str(tmp_path / "rh_gated.db"),
        delegation_gate=ctx.gate,
        require_delegation=True,
    )
    try:
        edge_payload = {
            "from_slug": "node-a",
            "to_slug": "node-b",
            "relation": "links",
            "weight": 1.0,
            "harness_bridge": "qa",
            "note": "",
        }
        tok = ctx.mint_lease("rhizome.connect_edge", edge_payload)
        db_gated.conn.execute("PRAGMA query_only = ON")
        with pytest.raises(sqlite3.OperationalError):
            db_gated.connect_rhizome(
                "node-a",
                "node-b",
                "links",
                weight=1.0,
                harness_bridge="qa",
                note="",
                delegation_token=tok,
            )
        audit = ctx.enforcer.audit_book()
        assert audit["receipts_count"] == 0, (
            f"P1: Phantom BookV2 receipt ({audit['receipts_count']}) recorded despite SQLite write failure!"
        )
    finally:
        db_gated.close()
        ctx.close()


def test_pass2_sr3_bsar_human_resume_authz_challenge_replay_and_burned_lease(tmp_path: Path) -> None:
    """[PASS 2 / SR-3] BSA-R must reject agent-signed resume, reject replayed challenge, accept human-signed resume, and burn lease on failed effect."""
    bsar_dir = REPOS["bsa-r"]
    if not (bsar_dir / "bsar" / "delegation_capability_gate.py").is_file():
        pytest.skip("optional sibling repo bsa-r not present")
    gm = _load_iso("qa_p2_bsar_gate", bsar_dir / "bsar" / "delegation_capability_gate.py", bsar_dir)

    class _FlakyEngine:
        def __init__(self) -> None:
            self.fail = True

        def computer_session(self, action: str, **_kw):
            return {"ok": True, "action": action}

        def files_write(self, path: str, content: str):
            if self.fail:
                raise RuntimeError("Simulated I/O error")
            Path(path).write_text(content, encoding="utf-8")
            return {"ok": True, "path": path}

    sandbox = tmp_path / "bsar_p2"
    sandbox.mkdir()
    eng = _FlakyEngine()
    ctx = gm.create_bsar_delegation_context(eng, allowed_roots=(sandbox,))
    try:
        # 1. Stop latch engaged -> agent_system keypair signing the exact stop_challenge MUST be rejected!
        stop_info = ctx.muse_harness.stop_by_user()
        ch1 = stop_info["stop_challenge"]
        agent_proof = gm.sign_human_resume_proof(ctx.delegate_kp, challenge=ch1)
        with pytest.raises(PermissionError, match="human"):
            ctx.muse_harness.human_resume_session(
                agent_proof["human_signer_id"],
                resume_signature_hex=agent_proof["signature_hex"],
                challenge=agent_proof["challenge"],
                resumed_at=agent_proof["resumed_at"],
                reason=agent_proof["reason"],
            )
        assert ctx.muse_harness._stopped_by_user is True

        # 2. Valid registered human party signature clears stop latch
        human_proof = gm.sign_human_resume_proof(ctx.principal_kp, challenge=ch1)
        res = ctx.muse_harness.human_resume_session(
            human_proof["human_signer_id"],
            resume_signature_hex=human_proof["signature_hex"],
            challenge=human_proof["challenge"],
            resumed_at=human_proof["resumed_at"],
            reason=human_proof["reason"],
        )
        assert res["ok"] is True and ctx.muse_harness._stopped_by_user is False

        # 3. Re-engaging stop rotates challenge -> replaying ch1 human_proof MUST fail!
        stop_info_2 = ctx.muse_harness.stop_by_user()
        assert stop_info_2["stop_challenge"] != ch1
        with pytest.raises(PermissionError, match="stop_challenge"):
            ctx.muse_harness.human_resume_session(
                human_proof["human_signer_id"],
                resume_signature_hex=human_proof["signature_hex"],
                challenge=human_proof["challenge"],
                resumed_at=human_proof["resumed_at"],
                reason=human_proof["reason"],
            )
        assert ctx.muse_harness._stopped_by_user is True

        # Resume cleanly with ch2
        human_proof_2 = gm.sign_human_resume_proof(ctx.principal_kp, challenge=stop_info_2["stop_challenge"])
        ctx.muse_harness.human_resume_session(
            human_proof_2["human_signer_id"],
            resume_signature_hex=human_proof_2["signature_hex"],
            challenge=human_proof_2["challenge"],
            resumed_at=human_proof_2["resumed_at"],
            reason=human_proof_2["reason"],
        )

        # 4. Failed files_write burns lease (cannot replay!) AND records ZERO phantom BookV2 receipt
        target = sandbox / "atomic.txt"
        params = {"path": str(target.resolve()), "content_sha256": gm._sha256_bytes(b"payload")}
        tok = ctx.mint_lease(gm.MUSE_FILES_TOOL, "muse.files.write", params)
        with pytest.raises(RuntimeError):
            ctx.muse_harness.files_write(str(target), "payload", delegation_token=tok)
        assert ctx.enforcer.audit_book()["receipts_count"] == 0

        # Flip engine to succeed and attempt to replay the ALREADY-BURNED token -> MUST fail closed!
        eng.fail = False
        with pytest.raises(gm.OffBooksBypassError):
            ctx.muse_harness.files_write(str(target), "payload", delegation_token=tok)
    finally:
        ctx.close()
