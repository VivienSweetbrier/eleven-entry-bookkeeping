"""Macro-Hostility QA: Cross-Layer [SYSTEMIC FRACTURE] Verification Harnesses.

Tests seams across all 8 Sweetbrier stack layers:
  - FRACTURE-1: Split-Brain Shadow-Ledger Drift (zero stale 11d-spreadsheet-poc imports)
  - FRACTURE-2: Cross-Tenant / Cross-Enforcer Capability Replay
  - FRACTURE-3: Stack-Wide Docker Network Isolation, Secret Hygiene & Resource Limits
  - FRACTURE-4: Unified 11D Revocation Fail-Closed Across Tool Gateway + Stack Gates
  - FRACTURE-5: SOFIA CFG Soundness (0 K4 / 0 OMEGA) on Core Audited Stack Modules
"""
from __future__ import annotations

from pathlib import Path
import re
from typing import List

import pytest

yaml = pytest.importorskip("yaml")
try:
    from code_unfucker import audit_source
except ImportError:
    audit_source = None  # type: ignore[assignment]

from .conftest import BOOK_DIR, REPOS, make_action_proposal, make_delegation_fixture, utc_iso


def test_macro_fracture1_zero_stale_shadow_ledger_imports_across_8_layers() -> None:
    """[SYSTEMIC FRACTURE 1] No active runtime file across the 8 layers may import stale 11d-spreadsheet-poc."""
    target_files = [
        REPOS["bulletin_board"] / "xroad_gateway.py",
        REPOS["one-big-backend"] / "obb_pq_xroad.py",
        REPOS["one-big-backend"] / "obb-foodbank" / "shadow_pricing_11d_pilot.py",
    ]
    offenders: List[str] = []
    for path in target_files:
        if not path.is_file():
            continue
        code_lines = [
            ln for ln in path.read_text(encoding="utf-8").splitlines()
            if not ln.lstrip().startswith("#")
        ]
        if "11d-spreadsheet-poc" in "\n".join(code_lines):
            offenders.append(str(path))
    assert not offenders, (
        f"[SYSTEMIC FRACTURE 1] Shadow-ledger drift: active runtime modules still point to stale "
        f"11d-spreadsheet-poc instead of canonical eleven-entry-bookkeeping: {offenders}"
    )


def test_macro_fracture2_cross_enforcer_token_replay_fails_closed(tmp_path: Path) -> None:
    """[SYSTEMIC FRACTURE 2] A valid capability token issued by Enforcer A must fail closed on Tool B."""
    from booked_delegation import ActionProposal, OffBooksBypassError

    fx_a = make_delegation_fixture(tmp_path / "a", enforcer_id="enforcer.alpha", tenant_id="tenant.alpha")
    fx_b = make_delegation_fixture(tmp_path / "b", enforcer_id="enforcer.beta", tenant_id="tenant.beta")

    params = b'{"recipient":"counterparty.qa"}'
    payload = b"cross-enforcer-payload"
    prop = make_action_proposal(
        fx_a, action_id="act-cross-1", params_bytes=params, payload_bytes=payload, cost_minor=50
    )
    tok_a = fx_a["enforcer"].propose_and_mint_lease(prop, enforcer_signer=fx_a["enforcer_kp"])

    with pytest.raises(OffBooksBypassError):
        fx_b["tool"].invoke(tok_a, payload, actual_cost_minor=50, parameters_bytes=params)


def test_macro_fracture3_unified_compose_stack_and_all_manifests_hardened() -> None:
    """[SYSTEMIC FRACTURE 3] Unified docker-compose.stack.yml must exist and all Compose manifests must enforce isolation+limits."""
    unified_compose = BOOK_DIR / "infra" / "docker-compose.stack.yml"
    assert unified_compose.is_file(), (
        "[SYSTEMIC FRACTURE 3] Missing unified eleven-entry-bookkeeping/infra/docker-compose.stack.yml"
    )

    compose_files = [
        p
        for p in (
            BOOK_DIR / "infra" / "docker-compose.yml",
            unified_compose,
            REPOS["mcp-chassis"] / "docker-compose.yml",
            REPOS["aladdin-infra"] / "docker-compose.yml",
        )
        if p.is_file()
    ]
    weak_secrets = ("sweetbrier_password", "change_me_pg_secret")

    for cpath in compose_files:
        raw = cpath.read_text(encoding="utf-8")
        for weak in weak_secrets:
            assert weak not in raw, f"[SYSTEMIC FRACTURE 3] Weak default secret '{weak}' found in {cpath}"
        doc = yaml.safe_load(raw)
        services = doc.get("services", {})
        assert services, f"{cpath} defines zero services"
        for svc_name, svc in services.items():
            limits = svc.get("deploy", {}).get("resources", {}).get("limits", {})
            assert limits.get("cpus") and limits.get("memory"), (
                f"[SYSTEMIC FRACTURE 3] {cpath.name}:{svc_name} missing deploy.resources.limits"
            )
            sec_opt = svc.get("security_opt", [])
            assert "no-new-privileges:true" in sec_opt, (
                f"[SYSTEMIC FRACTURE 3] {cpath.name}:{svc_name} missing security_opt no-new-privileges:true"
            )


def test_macro_fracture4_revoked_mandate_blocks_live_execution_and_replay(tmp_path: Path) -> None:
    """[SYSTEMIC FRACTURE 4] Once a mandate is revoked, pre-issued leases MUST fail closed on invoke."""
    from booked_delegation import OffBooksBypassError, RevocationNotice

    fx = make_delegation_fixture(tmp_path)
    params = b'{"recipient":"counterparty.qa"}'
    payload = b"revoked-payload"
    prop = make_action_proposal(
        fx, action_id="act-rev-1", params_bytes=params, payload_bytes=payload, cost_minor=100
    )
    tok = fx["enforcer"].propose_and_mint_lease(prop, enforcer_signer=fx["enforcer_kp"])

    fx["clock"].advance(seconds=5)
    rev = RevocationNotice(
        revocation_id="rev-qa-1",
        mandate_id=fx["mandate"].mandate_id,
        revoker_id=fx["principal_kp"].party_id,
        kind="revoked",
        reason="Emergency red-team revocation",
        effective_at=utc_iso(fx["clock"]()),
    ).with_signature(fx["principal_kp"])
    fx["enforcer"].revoke_or_suspend(rev, ledger_signer=fx["enforcer_kp"])

    with pytest.raises(OffBooksBypassError):
        fx["tool"].invoke(tok, payload, actual_cost_minor=100, parameters_bytes=params)


def test_macro_fracture4b_concurrent_toctou_lease_burn_and_crash_limbo(tmp_path: Path) -> None:
    """[SYSTEMIC FRACTURE 4B] Concurrent double-spend on one lease must burn exactly once; unlogged execution flags crash-limbo."""
    import threading
    from booked_delegation import OffBooksBypassError

    fx = make_delegation_fixture(tmp_path)
    params = b'{"recipient":"counterparty.qa"}'
    payload = b"toctou-payload"
    prop = make_action_proposal(
        fx, action_id="act-toctou-1", params_bytes=params, payload_bytes=payload, cost_minor=75
    )
    tok = fx["enforcer"].propose_and_mint_lease(prop, enforcer_signer=fx["enforcer_kp"])

    barrier = threading.Barrier(2)
    outcomes: List[str] = []
    lock = threading.Lock()

    def _worker() -> None:
        barrier.wait()
        try:
            fx["tool"].invoke(tok, payload, actual_cost_minor=75, parameters_bytes=params)
            res = "ok"
        except OffBooksBypassError:
            res = "blocked"
        with lock:
            outcomes.append(res)

    t1 = threading.Thread(target=_worker)
    t2 = threading.Thread(target=_worker)
    t1.start()
    t2.start()
    t1.join(timeout=5)
    t2.join(timeout=5)

    assert sorted(outcomes) == ["blocked", "ok"], f"TOCTOU race violated single-use lease: {outcomes}"

    # Tool executed & burned lease, but receipt was NOT recorded in enforcer -> off-books / unreceipted call MUST be caught!
    audit = fx["enforcer"].audit_book(protected_tools=(fx["tool"],))
    assert audit.get("all_ok") is False and audit.get("off_the_books_clean") is False, (
        f"Unreceipted tool execution was NOT flagged by audit_book: {audit}"
    )
    assert len(audit.get("unreceipted_tool_calls", [])) == 1


def test_macro_fracture5_core_11d_and_qa_modules_zero_k4_zero_omega() -> None:
    """[SYSTEMIC FRACTURE 5] Core 11D runtime, infra services, and this QA suite must stay at 0 K4 / 0 OMEGA."""
    if audit_source is None:
        pytest.skip("optional sibling repo locus_solum/code_unfucker not present")
    targets = [
        BOOK_DIR / "booked_delegation.py",
        BOOK_DIR / "infra" / "pg_backend.py",
        BOOK_DIR / "infra" / "services" / "enforcer_service.py",
        BOOK_DIR / "infra" / "services" / "checkpoint_service.py",
        BOOK_DIR / "infra" / "services" / "tool_gateway_service.py",
        BOOK_DIR / "infra" / "services" / "key_custody.py",
        BOOK_DIR / "infra" / "services" / "asgi_entrypoints.py",
        BOOK_DIR / "infra" / "services" / "storage_vass_service.py",
        Path(__file__).resolve(),
    ]
    # Also include newly added stack gates and locus_solum files when present
    optional_gates = [
        REPOS["locus_solum"] / "sofia_product.py",
        REPOS["locus_solum"] / "sofia_nitpick_z3.py",
        REPOS["one-big-backend"] / "obb_11d_delegation_gate.py",
        REPOS["helix_rhizome"] / "rhizome_delegation_gate.py",
        REPOS["bsa-r"] / "bsar" / "delegation_capability_gate.py",
    ]
    for opt in optional_gates:
        if opt.is_file():
            targets.append(opt)

    import contextlib
    import io

    failures: List[str] = []
    for path in targets:
        with contextlib.redirect_stdout(io.StringIO()):
            diags = audit_source(path.read_text(encoding="utf-8"), label=path.name)
        k4_fns = [d.name for d in diags if d.has_k4_minor]
        omega_fns = [d.name for d in diags if d.ludics_class.startswith("OMEGA")]
        if k4_fns or omega_fns:
            failures.append(f"{path.name}: K4={k4_fns}, OMEGA={omega_fns}")
    assert not failures, f"[SYSTEMIC FRACTURE 5] CFG soundness regression: {failures}"
