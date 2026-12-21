"""Phase 6 (locus_solum / SOFIA), Phase 7 (helix_rhizome) & Phase 8 (bsa-r) Micro-Hostility QA.

Strictly sandboxed: NEVER executes live Win32 GUI/StartFile actions or touches production DBs/snapshots.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import sys

import pytest

from .conftest import REPOS

LOCUS_DIR = REPOS["locus_solum"]
RHIZOME_DIR = REPOS["helix_rhizome"]
BSAR_DIR = REPOS["bsa-r"]

if not (LOCUS_DIR.is_dir() and RHIZOME_DIR.is_dir() and BSAR_DIR.is_dir()):
    pytest.skip("optional sibling repos locus_solum / helix_rhizome / bsa-r not present", allow_module_level=True)


def _load_mod(name: str, path: Path, extra_path: Path | None = None):
    if extra_path is not None and str(extra_path) not in sys.path:
        sys.path.insert(0, str(extra_path))
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# =============================================================================
# PHASE 6: locus_solum / SOFIA
# =============================================================================

def test_phase6_sofia_nitpick_z3_rejects_bool_float_and_exposes_8repo_auditor() -> None:
    """[PHASE 6] sofia_nitpick_z3 must reject bool/float direct calls; sofia_product must expose 8-repo sweeper."""
    nz3 = _load_mod("qa_sofia_nitpick_z3", LOCUS_DIR / "sofia_nitpick_z3.py", LOCUS_DIR)
    v_bool = nz3.nitpick_delegation_rules_z3(root_cap=True, k_actions=3)
    assert v_bool.z3_status == "invalid" and v_bool.belnap_value == "CONFLICT", (
        f"P1: sofia_nitpick_z3 accepted bool root_cap=True instead of invalid/CONFLICT (got {v_bool})"
    )

    sp = _load_mod("qa_sofia_product", LOCUS_DIR / "sofia_product.py", LOCUS_DIR)
    assert hasattr(sp, "audit_sweetbrier_stack"), (
        "P0: locus_solum/sofia_product.py missing unified 8-repo audit_sweetbrier_stack orchestrator"
    )


def test_phase6_sofia_8layer_audit_achieves_clean_standing_without_html_false_positives() -> None:
    """[PHASE 6<->5] P1: SOFIA 8-layer audit must detect real stale ledger paths without false-positive CONFLICT on HTML links."""
    sp = _load_mod("qa_sofia_product_sweep", LOCUS_DIR / "sofia_product.py", LOCUS_DIR)
    res = sp.audit_sweetbrier_stack()
    assert res["layer_count"] == 8
    assert res["delegation_z3_gate"]["belnap_value"] == "RED"
    relevant_findings = [
        f
        for f in res["findings"]
        if f.get("code") == "stale_ledger_pointer"
        or "eleven-entry-bookkeeping" in str(f.get("path", "")).replace("\\", "/")
    ]
    assert relevant_findings == [], (
        f"P1: 8-layer SOFIA sweep found stale-pointer or eleven-entry-bookkeeping conflicts: "
        f"(total_findings={res['total_findings']}, relevant={relevant_findings[:5]})"
    )


# =============================================================================
# PHASE 7: helix_rhizome
# =============================================================================

def test_phase7_helix_rhizome_sqlite_hardening_snapshot_isolation_and_11d_gate(tmp_path: Path) -> None:
    """[PHASE 7] P0: HelixRhizomeDB must enable busy_timeout+FK, isolate snapshots, and gate mutations with 11D leases."""
    eng_path = RHIZOME_DIR / "helix_rhizome_engine.py"
    src = eng_path.read_text(encoding="utf-8")

    assert re.search(r"busy_timeout", src, re.IGNORECASE), "P0: helix_rhizome_engine.py missing PRAGMA busy_timeout"
    assert re.search(r"foreign_keys\s*=\s*ON", src, re.IGNORECASE), "P0: helix_rhizome_engine.py missing PRAGMA foreign_keys=ON"
    assert re.search(r"delegation|lease|capability", src, re.IGNORECASE), (
        "P0: helix_rhizome_engine.py lacks 11D Booked Delegation mutation gate"
    )
    assert re.search(r"MAX_.*BODY|MAX_CONTENT|content_length.*>", src, re.IGNORECASE), (
        "P0: HelixHTTPHandler.do_POST lacks Content-Length ceiling (memory DoS)"
    )

    hr = _load_mod("qa_helix_rhizome_engine", eng_path, RHIZOME_DIR)
    prod_snap = Path(hr.SNAPSHOT_PATH)
    prod_mtime_before = prod_snap.stat().st_mtime_ns if prod_snap.exists() else None
    prod_bytes_before = prod_snap.read_bytes() if prod_snap.exists() else None

    iso_db = tmp_path / "iso_rhizome.db"
    db = hr.HelixRhizomeDB(db_path=str(iso_db))
    try:
        # Must NOT touch production SNAPSHOT_PATH when exporting from an isolated DB!
        out_snap = Path(db.export_snapshot())
        assert out_snap.resolve() != prod_snap.resolve(), (
            f"P0: Isolated HelixRhizomeDB({iso_db}) overwrote production SNAPSHOT_PATH ({prod_snap})!"
        )
        if prod_bytes_before is not None:
            assert prod_snap.read_bytes() == prod_bytes_before
            assert prod_snap.stat().st_mtime_ns == prod_mtime_before
    finally:
        db.conn.close()


def test_phase7_eml_cobordism_bridge_rejects_stripped_sha256(tmp_path: Path) -> None:
    """[PHASE 7] P1: eml_cobordism_bridge.ingest_verified_eml_artifact must fail closed if meta.sha256 is stripped."""
    bridge = _load_mod("qa_eml_cobordism_bridge", RHIZOME_DIR / "eml_cobordism_bridge.py", RHIZOME_DIR)
    sample = {
        "inputs": [{"name": "x", "polarity": "SIGNED"}],
        "ops": [{"op": bridge.OP_EML_POS, "u": {"terms": [{"idx": 0, "w": 1}], "b": 0}, "c": 0}],
        "readout": {"terms": [{"idx": 1, "w": 1}], "b": 0},
        "meta": {"title": "Stripped SHA test"},  # meta.sha256 intentionally omitted
    }
    p = tmp_path / "stripped_eml.json"
    p.write_text(json.dumps(sample), encoding="utf-8")
    with pytest.raises(ValueError, match="sha256"):
        bridge.ingest_verified_eml_artifact(p, db_path=str(tmp_path / "eml_qa.db"))


def test_phase7_helix_rhizome_pipe_collision_mcp_gate_and_host_check(tmp_path: Path) -> None:
    """[PHASE 7] P1: HelixRhizome must prevent pipe-delimiter hash collisions, guard HTTP Host, and default-gate --mcp."""
    eng_path = RHIZOME_DIR / "helix_rhizome_engine.py"
    src = eng_path.read_text(encoding="utf-8")
    hr = _load_mod("qa_helix_rhizome_p1", eng_path, RHIZOME_DIR)

    # 1. Pipe-delimiter hash collision check on ingest_and_box_lift
    db = hr.HelixRhizomeDB(db_path=str(tmp_path / "pipe_qa.db"))
    try:
        r1 = db.ingest_and_box_lift("node-a", "h", "d", "foo|bar", "baz", "https://example.org", 0, 0)
        r2 = db.ingest_and_box_lift("node-b", "h", "d", "foo", "bar|baz", "https://example.org", 0, 1)
        # Check full stored hashes in N_RhizomeNode
        h1 = db.conn.execute("SELECT sha256 FROM N_RhizomeNode WHERE slug='node-a'").fetchone()[0]
        h2 = db.conn.execute("SELECT sha256 FROM N_RhizomeNode WHERE slug='node-b'").fetchone()[0]
        # Same slug wouldn't collide, so test with same fields shifted across title/summary!
        db.ingest_and_box_lift("same-s", "h", "d", "foo|bar", "baz", "https://example.org", 0, 0)
        h_shift_1 = db.conn.execute("SELECT sha256 FROM N_RhizomeNode WHERE slug='same-s'").fetchone()[0]
        db.ingest_and_box_lift("same-s", "h", "d", "foo", "bar|baz", "https://example.org", 0, 0)
        h_shift_2 = db.conn.execute("SELECT sha256 FROM N_RhizomeNode WHERE slug='same-s'").fetchone()[0]
        assert h_shift_1 != h_shift_2, (
            f"P1: Pipe-delimiter hash collision! ('foo|bar','baz') and ('foo','bar|baz') produced identical sha256={h_shift_1}"
        )
        assert r1["slug"] != r2["slug"]
    finally:
        db.close()

    # 2. HTTP Host header DNS-rebinding check
    assert re.search(r"headers\.get\(['\"]Host['\"]|allowed_hosts|127\.0\.0\.1.*localhost", src, re.IGNORECASE), (
        "P1: HelixHTTPHandler lacks Host header validation against localhost DNS rebinding"
    )

    # 3. --mcp stdio server must fail-closed on mutations unless delegation gate is active
    mcp_block = re.search(r"def\s+run_stdio_mcp_server[\s\S]*?(?=\ndef\s+main)", src)
    assert mcp_block is not None
    assert "require_delegation" in mcp_block.group(0) or "MUTATING_ENDPOINTS" in mcp_block.group(0), (
        "P1: run_stdio_mcp_server does not enforce require_delegation fail-closed on mutating tools"
    )


# =============================================================================
# PHASE 8: bsa-r (muse_pc_harness & epistemic_concordance)
# =============================================================================

def test_phase8_bsar_win32_delegation_gate_and_guard_bypasses(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[PHASE 8] P0: bsa-r must gate Win32/files mutations via 11D leases, protect secrets, and preserve HITL stop."""
    # 1. Check additive delegation capability gate module exists
    gate_candidates = list((BSAR_DIR / "bsar").glob("*delegation*gate*.py"))
    assert gate_candidates, "P0: Missing additive bsa-r/bsar/delegation_capability_gate.py"

    # 2. Static + isolated sandbox tests on endo_win32_engine.py (never invokes live Win32 GUI/StartFile!)
    monkeypatch.setenv("MUSE_PC_ROOT", str(tmp_path / "muse_sandbox"))
    monkeypatch.delenv("MUSE_ALLOWED_ROOTS", raising=False)
    win32 = _load_mod("qa_endo_win32_engine", BSAR_DIR / "muse_pc_harness" / "endo_win32_engine.py")

    # Secret filenames like .env, .obb_secrets.json, .sovereign_secrets.json MUST be protected
    for secret_name in (".env", ".obb_secrets.json", ".sovereign_secrets.json", "enforcer.key.json"):
        assert win32._is_protected_path(tmp_path / secret_name), (
            f"P0: endo_win32_engine._is_protected_path failed to protect '{secret_name}'"
        )

    # HITL emergency stop (stopped_by_user=True) MUST NOT be unilaterally cleared by computer_session('start')!
    eng = win32.EndoWin32Engine()
    eng.computer_session("stop")
    res = eng.computer_session("start", task="unsupervised restart attempt")
    state = eng._load_state()
    assert state["cua_session"].get("stopped_by_user") is True or res.get("ok") is False, (
        "P0: Unprivileged computer_session('start') unilaterally cleared human Node 0 stopped_by_user override!"
    )


def test_phase8_epistemic_concordance_pii_tuple_and_negative_mdl(tmp_path: Path) -> None:
    """[PHASE 8] P1: ReplicabilityLedger must detect PII inside tuples and reject negative cromwell_epsilon/MDL patches."""
    ec_dir = BSAR_DIR / "epistemic_concordance"
    rl = _load_mod("qa_replicability_ledger", ec_dir / "replicability_ledger.py", ec_dir)

    floor = rl.ZeroPiiSafetyFloor()
    with pytest.raises(ValueError):
        floor.assert_clean({"nested": ({"ssn": "123-45-6789"},)})

    ledger = rl.ReplicabilityLedger()
    ch = rl.WitnessChannel("C1", "CL1", "T", "L", "HOSTILE_CONVERT", 0.8, 0.2, "note")
    with pytest.raises((ValueError, rl.CromwellViolationError)):
        ledger.register_crux("X1", "Q?", "H1", "H0", 0.5, [ch], cromwell_epsilon=-0.5)

    crux = ledger.register_crux("X2", "Q?", "H1", "H0", 0.5, [ch])
    with pytest.raises(ValueError):
        ledger.evaluate_crux(crux, crux.rubric_sha256, ad_hoc_patches_hypothesis=-5)


def test_phase8_bsar_stop_latch_requires_signed_human_resume_and_no_phantom_receipt(tmp_path: Path) -> None:
    """[PHASE 8] P1: GatedMuseWin32Harness must not clear Node 0 stop latch on an unsigned string, nor book phantom receipts."""
    gate_mod = _load_mod("qa_bsar_gate_p1", BSAR_DIR / "bsar" / "delegation_capability_gate.py", BSAR_DIR)

    class _FailingMockEngine:
        def computer_session(self, action: str, **_kw):
            return {"ok": True, "action": action}

        def files_write(self, _path: str, _content: str):
            raise RuntimeError("Simulated disk full failure")

    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    ctx = gate_mod.create_bsar_delegation_context(
        _FailingMockEngine(),
        allowed_roots=(sandbox,),
    )
    try:
        # 1. Stop latch must NOT be cleared by an arbitrary unsigned string ("spoofed_llm")
        ctx.muse_harness.stop_by_user()
        with pytest.raises((PermissionError, TypeError, ValueError)):
            ctx.muse_harness.human_resume_session("spoofed_llm_unsigned")
            # If it returned without raising, check that the stop latch was NOT cleared!
            assert ctx.muse_harness._stopped_by_user is True, (
                "P1: Unauthenticated string 'spoofed_llm_unsigned' cleared Node 0 stop latch!"
            )

        # 2. Failed underlying files_write must NOT leave a phantom BookV2 execution receipt claiming success
        ctx.muse_harness._stopped_by_user = False
        target = sandbox / "fail_write.txt"
        content = "hello"
        params = {
            "path": str(target.resolve()),
            "content_sha256": gate_mod._sha256_bytes(content.encode("utf-8")),
        }
        tok = ctx.mint_lease(gate_mod.MUSE_FILES_TOOL, "muse.files.write", params)
        with pytest.raises(RuntimeError):
            ctx.muse_harness.files_write(str(target), content, delegation_token=tok)
        audit = ctx.enforcer.audit_book()
        assert audit["receipts_count"] == 0, (
            f"P1: Phantom BookV2 ExternalExecutionReceipt recorded (receipts_count={audit['receipts_count']}) "
            "even though underlying engine.files_write raised RuntimeError!"
        )
    finally:
        ctx.close()
