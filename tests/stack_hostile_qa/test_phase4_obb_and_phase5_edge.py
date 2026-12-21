"""Phase 4 (one-big-backend) & Phase 5 (bulletin_board / sweetbrier.si) Micro-Hostility QA.

Strictly isolated: never mutates live :8734/:5050..:5062 processes or production SQLite/JSONL files.
"""
from __future__ import annotations

import importlib.util
import io
import os
from pathlib import Path
import re
import sys
import zipfile

import pytest

pytest.importorskip("flask")
from flask import Flask  # noqa: E402

from .conftest import REPOS  # noqa: E402

OBB_DIR = REPOS["one-big-backend"]
BB_DIR = REPOS["bulletin_board"]

if not (OBB_DIR.is_dir() and BB_DIR.is_dir()):
    pytest.skip("optional sibling repos one-big-backend / bulletin_board not present", allow_module_level=True)


def _load_module_isolated(mod_name: str, path: Path, extra_sys_path: Path | None = None):
    if extra_sys_path is not None and str(extra_sys_path) not in sys.path:
        sys.path.insert(0, str(extra_sys_path))
    spec = importlib.util.spec_from_file_location(mod_name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_two_sheet_xlsx() -> bytes:
    """Build a synthetic 2-sheet XLSX with shared-formula follower and inline string."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets>'
            '<sheet name="Prices" sheetId="1" r:id="rId1"/>'
            '<sheet name="Payroll" sheetId="2" r:id="rId2"/>'
            '</sheets></workbook>',
        )
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
            '</Relationships>',
        )
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            '<row r="1">'
            '<c r="A1" t="inlineStr"><is><t>InlineHeader</t></is></c>'
            '<c r="B1"><f t="shared" ref="B1:B2" si="0">1+1</f><v>2</v></c>'
            '</row>'
            '<row r="2">'
            '<c r="B2"><f t="shared" si="0"/><v>2</v></c>'
            '</row>'
            '</sheetData></worksheet>',
        )
        zf.writestr(
            "xl/worksheets/sheet2.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            '<row r="1"><c r="A1"><f>SUM(1,2)</f><v>3</v></c></row>'
            '</sheetData></worksheet>',
        )
    return buf.getvalue()


# =============================================================================
# PHASE 4: one-big-backend
# =============================================================================

def test_phase4_semantic_git_blocks_one_sided_formula_clobber() -> None:
    """[PHASE 4] P0: One-sided formula replacement by a hardcoded literal must NEVER silently CLEAN_MERGE."""
    sg = _load_module_isolated("qa_obbe_semantic_git", OBB_DIR / "obbe_semantic_git.py", OBB_DIR)
    base = {
        "Sheet1::SKU1::Total": sg.SemanticCellAtom("Sheet1", "SKU1", "Total", 20.0, "=Qty*Price", "formula")
    }
    ours = dict(base)  # Unchanged
    theirs = {
        "Sheet1::SKU1::Total": sg.SemanticCellAtom("Sheet1", "SKU1", "Total", 99.0, None, "float")
    }
    res = sg.SemanticGitEngine.three_way_merge(base, ours, theirs)
    assert res.status != "CLEAN_MERGE", "P0: One-sided formula clobber was accepted as CLEAN_MERGE!"
    assert any("FORMULA" in c.conflict_kind for c in res.conflicts), "Missing FORMULA clobber conflict record"


def test_phase4_semantic_git_xlsx_preserves_multisheet_inline_and_shared_formulas() -> None:
    """[PHASE 4] P1: XLSX normalizer must handle multi-sheet, inlineStr, and shared-formula followers (or fail closed)."""
    sg = _load_module_isolated("qa_obbe_semantic_git_xlsx", OBB_DIR / "obbe_semantic_git.py", OBB_DIR)
    xlsx = _make_two_sheet_xlsx()
    try:
        atoms = sg.FormatSpecificNormalizer.from_xlsx_bytes(xlsx, sheet_name="Payroll")
    except ValueError:
        # Fail-closed rejection of unsupported multi-sheet/shared-formula subset is acceptable per Node 1
        return
    # If parsed instead of rejected, inlineStr / shared formula / requested sheet must NOT silently drop!
    values = {a.raw_value for a in atoms.values()}
    formulas = [a.formula_ast for a in atoms.values() if a.formula_ast]
    assert ("3" in values or 3 in values) or ("InlineHeader" in values and len(formulas) >= 2), (
        f"P1: XLSX parser silently dropped Payroll sheet, inlineStr, or shared-formula follower: {atoms}"
    )


def test_phase4_semantic_git_tenant_isolation_and_append_only_commits(tmp_path: Path) -> None:
    """[PHASE 4] P0: OneBigBackEndHub must enforce tenant authorization on checkout and block INSERT OR REPLACE."""
    sg = _load_module_isolated("qa_obbe_semantic_git_hub", OBB_DIR / "obbe_semantic_git.py", OBB_DIR)
    hub = sg.OneBigBackEndHub(str(tmp_path / "semgit.db"))
    try:
        hub.onboard_local_business("tenant_alpha", "Alpha Bakery", "Food")
        hub.onboard_local_business("tenant_beta", "Beta Hardware", "Retail")
        state_a = {
            "S::1::X": sg.SemanticCellAtom("S", "1", "X", "tenant-a-secret", None, "str")
        }
        c_hash = hub.commit_state("tenant_alpha", "main", "alice", "init", state_a)
        # Cross-tenant checkout MUST be blocked
        try:
            leaked = hub.checkout_state(c_hash, tenant_id="tenant_beta")
            pytest.fail(f"P0: Cross-tenant checkout succeeded and returned {leaked}")
        except TypeError:
            pytest.fail("P0: checkout_state() accepts no tenant_id parameter — zero tenant isolation!")
        except (PermissionError, KeyError, ValueError):
            pass
    finally:
        hub.conn.close()


def test_phase4_obb_delegation_gate_blocks_action_confusion_and_raw_bytes_pii(tmp_path: Path) -> None:
    """[PHASE 4] P0/P1: ObbCapabilityGate must bind token.proposed_action == operation and scrub raw bytes PII."""
    gate_mod = _load_module_isolated("qa_obb_11d_gate", OBB_DIR / "obb_11d_delegation_gate.py", OBB_DIR)
    rt = gate_mod.ObbDelegationRuntime(db_dir=tmp_path / "obb_rt")
    try:
        rt.issue_and_activate_mandate(
            mandate_id="m-obb-qa-1",
            allowed_tools=(gate_mod.OBB_TOOL_UNDO,),
            allowed_actions=("simulate_clobber", "undo_commit"),
            allowed_counterparties=("dataset:1",),
            budget_cap_minor=100,
        )
        # 1. Action-Confusion test: mint lease for simulate_clobber, attempt to execute operation="undo_commit"
        params = {"dataset_id": 1}
        payload = {"note": "clean"}
        tok = rt.mint_lease(
            mandate_id="m-obb-qa-1",
            action_id="obb-act-confuse-1",
            tool_name=gate_mod.OBB_TOOL_UNDO,
            proposed_action="simulate_clobber",
            counterparty="dataset:1",
            parameters=params,
            payload_obj=payload,
            estimated_cost_minor=1,
        )
        with pytest.raises(gate_mod.OffBooksBypassError):
            rt.gate(gate_mod.OBB_TOOL_UNDO).execute_with_lease(
                tok,
                operation="undo_commit",
                parameters=params,
                payload_obj=payload,
                effect_fn=lambda b: ({"ok": True}, b),
                actual_cost_minor=1,
                enforcer=rt.enforcer,
                ledger_signer=rt.enforcer_kp,
            )

        # 2. Raw-bytes Zero-PII floor bypass test
        raw_pii = b'{"resident_ssn":"123-45-6789","note":"pii leak in bytes"}'
        tok_pii = rt.mint_lease(
            mandate_id="m-obb-qa-1",
            action_id="obb-act-pii-bytes-1",
            tool_name=gate_mod.OBB_TOOL_UNDO,
            proposed_action="undo_commit",
            counterparty="dataset:1",
            parameters={"dataset_id": 1},
            payload_obj=raw_pii,
            estimated_cost_minor=1,
        )
        with pytest.raises((ValueError, PermissionError)):
            rt.gate(gate_mod.OBB_TOOL_UNDO).execute_with_lease(
                tok_pii,
                operation="undo_commit",
                parameters={"dataset_id": 1},
                payload_obj=raw_pii,
                effect_fn=lambda b: ({"ok": True}, b),
                actual_cost_minor=1,
                enforcer=rt.enforcer,
                ledger_signer=rt.enforcer_kp,
            )
    finally:
        rt.close()


def test_phase4_obb_sanctuary_shield_blocks_header_spoofing_rate_limit_bypass() -> None:
    """[PHASE 4] P1: Spoofing CF-Connecting-IP from an untrusted peer must NOT bypass rate limits."""
    shield = _load_module_isolated("qa_obb_sanctuary_shield", OBB_DIR / "obb_sanctuary_shield.py", OBB_DIR)
    app = Flask("qa_shield_test")
    shield.install_sanctuary_shield(app, get_rpm=3, post_rpm=2)

    @app.route("/ping")
    def ping():
        return "pong", 200

    client = app.test_client()
    statuses = []
    for i in range(6):
        # Untrusted non-proxy remote_addr attempting to rotate CF-Connecting-IP on every request
        r = client.get(
            "/ping",
            environ_base={"REMOTE_ADDR": "203.0.113.55"},
            headers={"CF-Connecting-IP": f"198.51.100.{i + 1}"},
        )
        statuses.append(r.status_code)
    assert 429 in statuses, (
        f"P1: Rotating fake CF-Connecting-IP from untrusted peer bypassed get_rpm=3 (statuses={statuses})"
    )


def test_phase4_obb_xroad_bridge_rejects_envelope_replay() -> None:
    """[PHASE 4] P1: XRoadSecurityServer.receive_from_peer must reject replay of an already-processed envelope."""
    xroad = _load_module_isolated("qa_obb_xroad_bridge", OBB_DIR / "obb_xroad_bridge.py", OBB_DIR)
    from obb_epistemic_lattice import EpistemicTruth, SourceKind

    directory = xroad.XRoadCentralDirectory("CA-MB-QA")
    tsa = xroad.XRoadTsaAuthority("QA-TSA")
    puf_a = xroad.RingOscillatorPuf.from_silicon_lot("CHIP-A", "seed-a")
    puf_b = xroad.RingOscillatorPuf.from_silicon_lot("CHIP-B", "seed-b")
    hsm_a = xroad.HsmSigningToken("SLOT-A", puf_a, "sec-a")
    hsm_b = xroad.HsmSigningToken("SLOT-B", puf_b, "sec-b")
    mid_a = xroad.XRoadMemberId("CA", "NGO", "A", "client")
    mid_b = xroad.XRoadMemberId("CA", "NGO", "B", "server")
    srv_a = xroad.XRoadSecurityServer(mid_a, hsm_a, directory, tsa)
    srv_b = xroad.XRoadSecurityServer(mid_b, hsm_b, directory, tsa)
    directory.grant_service_acl(mid_b, "test.svc.v1", mid_a)

    claim = srv_a.epistemic_gate.ingest(
        claim_id="CLM-1",
        subject="food:crate:1",
        payload={"crates": 10},
        proposed_truth=EpistemicTruth.VERIFIED,
        source_kind=SourceKind.HUMAN_ATTESTED,
        source_id="op1",
    )
    env, _rcpt = srv_a.send_to_peer(srv_b, "test.svc.v1", claim, lane="FINALIZED")
    # Replaying the exact same signed envelope must raise XRoadSecurityError
    with pytest.raises(xroad.XRoadSecurityError):
        srv_b.receive_from_peer(env)


def test_phase4_obb_undo_atomicity_reundo_guard_and_11d_gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[PHASE 4] P0: obb-undo must prevent /ds/ public bypass, duplicate re-undo inflation, and wire 11D gate."""
    undo_path = OBB_DIR / "obb-undo" / "app.py"
    src = undo_path.read_text(encoding="utf-8")
    assert (OBB_DIR / "obb_11d_delegation_gate.py").is_file(), (
        "P0: Missing additive one-big-backend/obb_11d_delegation_gate.py"
    )
    assert 'preset_safe_post_prefixes=("/ds/",)' not in src, (
        "P0: obb-undo/app.py still broadly exempts all /ds/ POST routes from Sanctuary Shield"
    )

    monkeypatch.setenv("OBB_UNDO_DB", str(tmp_path / "undo_qa.db"))
    undo_mod = _load_module_isolated("qa_obb_undo_app", undo_path, OBB_DIR)
    undo_mod.seed_default_workspaces()
    client = undo_mod.app.test_client()

    with undo_mod.app.app_context():
        commits = undo_mod.q("SELECT id, reverted FROM undo_commits WHERE dataset_id=1 ORDER BY id DESC")
        assert len(commits) >= 2
        bad_id = commits[0]["id"]
        target_id = commits[1]["id"]
        before_undos = undo_mod.q1("SELECT undos_performed FROM workspaces WHERE id=1")["undos_performed"]

    # First undo (from loopback with any required expected_head if added)
    client.post(
        "/ds/1/undo",
        data={"target_commit_id": str(target_id), "bad_commit_id": str(bad_id)},
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
    )
    with undo_mod.app.app_context():
        after_first = undo_mod.q1("SELECT undos_performed FROM workspaces WHERE id=1")["undos_performed"]

    # Re-submitting exact same bad_commit_id MUST NOT increment counters a second time!
    client.post(
        "/ds/1/undo",
        data={"target_commit_id": str(target_id), "bad_commit_id": str(bad_id)},
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
    )
    with undo_mod.app.app_context():
        after_second = undo_mod.q1("SELECT undos_performed FROM workspaces WHERE id=1")["undos_performed"]

    assert after_second == after_first, (
        f"P0: Replaying /ds/1/undo with already-reverted bad_commit_id inflated undos_performed "
        f"({before_undos} -> {after_first} -> {after_second})"
    )


# =============================================================================
# PHASE 5: bulletin_board / sweetbrier.si
# =============================================================================

def test_phase5_bulletin_board_no_stale_imports_fake_hashes_or_return_httpexception() -> None:
    """[PHASE 5] P0/P1: bulletin_board must remove stale 11d-spreadsheet-poc paths, fake JS hashes, and return-HTTPException bugs."""
    xroad_lines = [
        ln for ln in (BB_DIR / "xroad_gateway.py").read_text(encoding="utf-8").splitlines()
        if not ln.lstrip().startswith("#")
    ]
    assert "11d-spreadsheet-poc" not in "\n".join(xroad_lines), (
        "P0: bulletin_board/xroad_gateway.py imports from stale sweetbrier_repo/11d-spreadsheet-poc"
    )

    server_src = (BB_DIR / "server.py").read_text(encoding="utf-8")
    assert "return HTTPException(" not in server_src, (
        "P1: bulletin_board/server.py uses 'return HTTPException(...)' instead of 'raise HTTPException(...)'"
    )
    # /11d/pdf should point to canonical eleven-entry-bookkeeping first (not stale sweetbrier-node)
    pdf_block = re.search(r"def\s+get_eleven_entry_pdf[\s\S]*?(?=\n@app\.)", server_src)
    assert pdf_block is not None
    assert "eleven-entry-bookkeeping" in pdf_block.group(0), (
        "P1: /11d/pdf in bulletin_board/server.py does not serve from canonical eleven-entry-bookkeeping"
    )

    # /tour open-redirect / parameter injection check
    tour_block = re.search(r"def\s+redirect_to_obb_tour[\s\S]*?(?=\n@app\.)", server_src)
    assert tour_block is not None
    assert 'f"https://obb.sweetbrier.si/tour?lens={lens}"' not in tour_block.group(0), (
        "P1: /tour interpolates raw unsanitized lens parameter directly into RedirectResponse URL"
    )

    js_src = (BB_DIR / "eleven_entry.js").read_text(encoding="utf-8")
    for fake in ("8f4c...d91a", "3a19...72e0", "c71b...04fa", "99e2...b18c"):
        assert fake not in js_src, f"P1: eleven_entry.js still embeds fabricated static receipt hash '{fake}'"

    # JSONL ledger write concurrency lock check in bulletin_board/server.py
    assert re.search(r"threading\.Lock\(|_LEDGER_LOCK|_NOTES_LOCK", server_src), (
        "P1: bulletin_board/server.py appends to board_ledger.jsonl without a threading.Lock()"
    )


def test_phase5_xroad_gateway_rate_limiter_resists_header_spoofing() -> None:
    """[PHASE 5] P1: xroad_gateway._client_ip must not trust spoofed CF-Connecting-IP/XFF from untrusted peers."""
    xg = _load_module_isolated("qa_bb_xroad_gateway", BB_DIR / "xroad_gateway.py", BB_DIR)

    class _DummyClient:
        host = "198.51.100.77"

    class _DummyReq:
        client = _DummyClient()
        headers = {"cf-connecting-ip": "1.2.3.4", "x-forwarded-for": "5.6.7.8"}

    resolved = xg._client_ip(_DummyReq())
    assert resolved == "198.51.100.77", (
        f"P1: xroad_gateway._client_ip trusted spoofed header '{resolved}' from untrusted peer 198.51.100.77"
    )


def test_phase5_bulletin_board_cv_save_video_csrf_and_auth_guard() -> None:
    """[PHASE 5] P1: POST /cv/save-video writes files & spawns ffmpeg; loopback-only check alone allows browser CSRF."""
    server_src = (BB_DIR / "server.py").read_text(encoding="utf-8")
    cv_block = re.search(
        r'@app\.post\("/cv/save-video"\)[\s\S]*?(?=\n@app\.)', server_src
    )
    assert cv_block is not None, "Could not locate POST /cv/save-video route"
    body = cv_block.group(0)
    has_auth = bool(re.search(r"verify_write_token|Authorization|Bearer|X-CV-Token", body, re.IGNORECASE))
    has_origin_guard = bool(re.search(r"Sec-Fetch-Site|headers\.get\([\"']origin[\"']", body, re.IGNORECASE))
    assert has_auth or has_origin_guard, (
        "P1: POST /cv/save-video relies solely on loopback IP + absence of proxy headers, with ZERO "
        "bearer authentication and ZERO Origin/Sec-Fetch-Site CSRF check — any local browser tab can "
        "issue a CORS simple POST to 127.0.0.1:8734/cv/save-video, overwrite Desktop video, and invoke ffmpeg!"
    )
