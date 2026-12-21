#!/usr/bin/env python3
"""
Pass 2 Iterative Hostile QA + Production Infrastructure Verification Suite.

Covers Track A & Track B invariants:
  1. Crash-limbo burned-lease leak in CapabilityProtectedTool vs audit_book()
  2. Checkpoint split-brain detection & idempotent reconcile_checkpoints() recovery
  3. Indexed SQLite WITH RECURSIVE CTE across 3-level subdelegation trees
  4. Real multi-process (spawn) concurrent writes to JsonlDesignStore
  5. Live FastAPI isolated HTTP services (checkpoint, enforcer, tool-gateway)
     with fail-closed RemoteCheckpointClient & make_http_revocation_checker
  6. Hostile static audit of docker-compose.yml, Dockerfile.service, postgres/init.sql
  7. Zero K4 minors & zero OMEGA traps across all hardened & infra Python modules
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import multiprocessing
from pathlib import Path
import re
import sys

import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
httpx = pytest.importorskip("httpx")
yaml = pytest.importorskip("yaml")

_TESTS_DIR = Path(__file__).resolve().parent
_BOOK_DIR = _TESTS_DIR.parent
_DREAM_ROOT = _BOOK_DIR.parent
_LUDICS_DIR = _DREAM_ROOT / "locus_solum"

for _p in (str(_BOOK_DIR), str(_LUDICS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from booked_delegation import (  # noqa: E402
    ActionProposal,
    ActivationReceipt,
    BookedDelegationEnforcer,
    BookedMandate,
    CapabilityProtectedTool,
    LimitExceededError,
    OffBooksBypassError,
    RateCountLimits,
    RevocationNotice,
)
from cathedral_11e_adapter import ExternalCheckpointVerifier  # noqa: E402
try:
    from code_unfucker import audit_source  # noqa: E402
except ImportError:
    audit_source = None  # type: ignore[assignment]
from infra.services.checkpoint_service import RemoteCheckpointClient, create_checkpoint_app  # noqa: E402
from infra.services.enforcer_service import create_enforcer_app, make_http_revocation_checker  # noqa: E402
from infra.services.request_auth import sign_http_request  # noqa: E402
from infra.services.tool_gateway_service import create_tool_gateway_app  # noqa: E402
from ledger_v2 import PartyKeypair  # noqa: E402
try:
    from ludics_checker import DAIMON, JsonlDesignStore, canonical_design_sha256  # noqa: E402
except ImportError:
    DAIMON = None  # type: ignore[assignment]
    JsonlDesignStore = None  # type: ignore[assignment]
    canonical_design_sha256 = None  # type: ignore[assignment]


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class _Clock:
    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: int) -> None:
        self.now = self.now + timedelta(**kwargs)


def _mp_put_worker(store_path_str: str, worker_id: int, count: int) -> None:
    if str(_LUDICS_DIR) not in sys.path:
        sys.path.insert(0, str(_LUDICS_DIR))
    from ludics_checker import DAIMON as W_DAIMON, JsonlDesignStore as W_Store

    store = W_Store(store_path_str)
    for k in range(count):
        did = f"W{worker_id}_D{k}"
        design = ((), frozenset({worker_id + 1, k + 10}), {worker_id + 1: {frozenset({k}): W_DAIMON}})
        store.put(did, design)


def _make_mandate(
    mid: str,
    *,
    parent_id: str | None,
    principal_kp: PartyKeypair,
    delegator_id: str,
    delegator_kp: PartyKeypair,
    delegate_id: str,
    t0: datetime,
    custodian_id: str = "custodian.p2",
    budget_minor: int = 500,
    max_total: int = 5,
    max_window: int = 5,
    window_s: int = 60,
    allow_sub: bool = True,
    depth: int = 2,
) -> BookedMandate:
    m = BookedMandate(
        mandate_id=mid,
        parent_mandate_id=parent_id,
        principal_id=principal_kp.party_id,
        delegator_id=delegator_id,
        delegate_id=delegate_id,
        delegate_type="llm",
        model_id="sofia-core",
        model_version="2026-12-17",
        configuration_hash=_sha(f"cfg-{mid}"),
        custodian_id=custodian_id,
        accountable_party_id=principal_kp.party_id,
        reviewer_id=principal_kp.party_id,
        objective=f"Pass 2 mandate {mid}",
        instructions_hash=_sha(f"inst-{mid}"),
        instructions_location="vault://pass2",
        instructions_disclosure_rule="Reviewer only",
        allowed_actions=("wire_transfer",),
        forbidden_actions=(),
        allowed_tools=("payment.wire",),
        allowed_data_classes=("settlement",),
        allowed_counterparties=("vendor@example.org",),
        jurisdiction="CA-MB",
        budget_cap_minor=budget_minor,
        unit="CAD_CENTS",
        limits=RateCountLimits(max_total, max_window, window_s),
        valid_from=_utc_iso(t0),
        valid_until=_utc_iso(t0 + timedelta(hours=2)),
        review_gates=(),
        require_inspection_evidence=True,
        require_external_receipt=True,
        allow_subdelegation=allow_sub,
        max_subdelegation_depth=depth,
        in_flight_policy="halt",
        revocation_conditions="Immediate halt",
        escalation_contact=principal_kp.party_id,
        required_evidence=("tool_receipt",),
        definition_version="bd-v1",
    )
    signed = m.with_signature(principal_kp)
    if delegator_kp.party_id != principal_kp.party_id:
        signed = signed.with_signature(delegator_kp)
    return signed


def _activate_llm(enf: BookedDelegationEnforcer, m: BookedMandate, enf_kp: PartyKeypair, t_iso: str) -> None:
    act = ActivationReceipt(
        mandate_id=m.mandate_id,
        delegate_id=m.delegate_id,
        delegate_type=m.delegate_type,
        acceptance_mode="runtime_binding_non_consent",
        model_id=m.model_id,
        model_version=m.model_version,
        configuration_hash=m.configuration_hash,
        bound_tools=("payment.wire",),
        credential_set_hash=_sha("creds-p2"),
        enforcer_id=enf.enforcer_id,
        activated_at=t_iso,
        signer_id=enf.enforcer_id,
    ).with_signature(enf_kp)
    enf.activate_mandate(act, ledger_signer=enf_kp)


# ---------------------------------------------------------------------------
# 1. Track A: Crash-Limbo Detection + Checkpoint Recovery + Recursive CTE
# ---------------------------------------------------------------------------


def test_track_a_crash_limbo_checkpoint_reconcile_and_recursive_cte():
    t0 = datetime(2026, 12, 17, 14, 0, tzinfo=timezone.utc)
    clock = _Clock(t0)
    enf_kp = PartyKeypair.generate("enforcer.p2")
    prin_kp = PartyKeypair.generate("vivian")
    cust_kp = PartyKeypair.generate("custodian.p2")
    l1_kp = PartyKeypair.generate("llm.l1")
    l2_kp = PartyKeypair.generate("llm.l2")
    l3_kp = PartyKeypair.generate("llm.l3")
    tool_kp = PartyKeypair.generate("tool.wire")

    verifier = ExternalCheckpointVerifier(
        hashlib.sha256(bytes.fromhex(enf_kp.public_key_hex)).hexdigest(),
        pinned_gate_public_key_hex=enf_kp.public_key_hex,
    )
    enf = BookedDelegationEnforcer(enf_kp.party_id, enf_kp.public_key_hex, clock=clock, checkpoint_verifier=verifier)
    for kp, kind in (
        (prin_kp, "human"),
        (cust_kp, "custodian"),
        (l1_kp, "llm"),
        (l2_kp, "llm"),
        (l3_kp, "llm"),
        (tool_kp, "tool"),
    ):
        enf.register_party_public(kp, kind, bound_tool_name=("payment.wire" if kind == "tool" else None))

    tool = CapabilityProtectedTool(
        "payment.wire",
        tool_kp,
        enf_kp.public_key_hex,
        clock=clock,
        revocation_checker=enf.is_mandate_revoked,
        require_parameters_bytes=True,
    )
    try:
        # Build 3-level subdelegation tree (root -> child -> leaf) for recursive CTE check
        m_root = _make_mandate(
            "m-cte-root",
            parent_id=None,
            principal_kp=prin_kp,
            delegator_id="vivian",
            delegator_kp=prin_kp,
            delegate_id="llm.l1",
            t0=t0,
            budget_minor=150,
            max_total=5,
            max_window=5,
            allow_sub=True,
            depth=3,
        )
        enf.issue_mandate(m_root, ledger_signer=enf_kp)
        _activate_llm(enf, m_root, enf_kp, _utc_iso(clock()))

        m_mid = _make_mandate(
            "m-cte-mid",
            parent_id="m-cte-root",
            principal_kp=prin_kp,
            delegator_id="llm.l1",
            delegator_kp=l1_kp,
            delegate_id="llm.l2",
            t0=t0,
            budget_minor=150,
            max_total=5,
            max_window=5,
            allow_sub=True,
            depth=2,
        )
        enf.issue_mandate(m_mid, ledger_signer=enf_kp)
        _activate_llm(enf, m_mid, enf_kp, _utc_iso(clock()))

        m_leaf = _make_mandate(
            "m-cte-leaf",
            parent_id="m-cte-mid",
            principal_kp=prin_kp,
            delegator_id="llm.l2",
            delegator_kp=l2_kp,
            delegate_id="llm.l3",
            t0=t0,
            budget_minor=150,
            max_total=5,
            max_window=5,
            allow_sub=False,
            depth=0,
        )
        enf.issue_mandate(m_leaf, ledger_signer=enf_kp)
        _activate_llm(enf, m_leaf, enf_kp, _utc_iso(clock()))

        # First lease uses 100 minor from leaf (accumulates along CTE onto mid & root!)
        p1 = ActionProposal(
            action_id="act-cte-1",
            mandate_id="m-cte-leaf",
            actor_id="llm.l3",
            proposed_action="wire_transfer",
            tool_name="payment.wire",
            data_class="settlement",
            counterparty="vendor@example.org",
            jurisdiction="CA-MB",
            parameters_hash=_sha('{"amt":100}'),
            artifact_hash=_sha("wire-1"),
            expected_external_effect="Send 100 minor",
            estimated_cost_minor=100,
            runtime_model_id=m_leaf.model_id,
            runtime_model_version=m_leaf.model_version,
            runtime_configuration_hash=m_leaf.configuration_hash,
            runtime_credential_set_hash=_sha("creds-p2"),
        )
        tok1 = enf.propose_and_mint_lease(p1, enforcer_signer=enf_kp)

        # Sibling branch on root trying to spend 60 fails cumulative 150 cap via WITH RECURSIVE CTE!
        p_over = ActionProposal(
            action_id="act-cte-over",
            mandate_id="m-cte-root",
            actor_id="llm.l1",
            proposed_action="wire_transfer",
            tool_name="payment.wire",
            data_class="settlement",
            counterparty="vendor@example.org",
            jurisdiction="CA-MB",
            parameters_hash=_sha('{"amt":60}'),
            artifact_hash=_sha("wire-over"),
            expected_external_effect="Exceed ancestral cap",
            estimated_cost_minor=60,
            runtime_model_id=m_root.model_id,
            runtime_model_version=m_root.model_version,
            runtime_configuration_hash=m_root.configuration_hash,
            runtime_credential_set_hash=_sha("creds-p2"),
        )
        with pytest.raises(LimitExceededError, match="Cumulative budget 160 exceeds cap 150"):
            enf.propose_and_mint_lease(p_over, enforcer_signer=enf_kp)

        # Simulate Crash-Limbo: TX1 burned lease in tool_consumed_leases, effect ran, TX2 never committed tool_executions!
        tool._burn_lease_before_effect(tok1, b"wire-1", 100, b'{"amt":100}')
        audit_limbo = enf.audit_book(protected_tools=(tool,))
        assert len(audit_limbo["crash_limbo_leases"]) == 1
        assert audit_limbo["crash_limbo_leases"][0]["lease_id"] == tok1.lease_id
        assert audit_limbo["off_the_books_clean"] is False
        assert audit_limbo["all_ok"] is False
        assert audit_limbo["action_carroll_standing"]["act-cte-1"] == "CONFLICT"

        # Simulate Checkpoint Split-Brain: attach fresh verifier lagging at seq_no=None, audit fails closed, reconcile fixes it!
        fresh_verifier = ExternalCheckpointVerifier(
            hashlib.sha256(bytes.fromhex(enf_kp.public_key_hex)).hexdigest(),
            pinned_gate_public_key_hex=enf_kp.public_key_hex,
        )
        enf.checkpoint_verifier = fresh_verifier
        split_audit = enf.audit_book()
        assert split_audit["checkpoint_ok"] is False
        assert split_audit["all_ok"] is False

        rec_res = enf.reconcile_checkpoints(ledger_signer=enf_kp)
        assert rec_res is not None
        fixed_audit = enf.audit_book()
        assert fixed_audit["checkpoint_ok"] is True
        assert fixed_audit["book_v2_ok"] is True
    finally:
        tool.close()
        enf.close()


# ---------------------------------------------------------------------------
# 2. Track A: Multi-Process Concurrent JsonlDesignStore Stress Test
# ---------------------------------------------------------------------------


def test_track_a_multiprocess_jsonl_design_store(tmp_path: Path):
    if JsonlDesignStore is None:
        pytest.skip("optional sibling repo locus_solum/ludics_checker not present")
    store_path = tmp_path / "concurrent_designs.jsonl"
    ctx = multiprocessing.get_context("spawn")
    workers = [
        ctx.Process(target=_mp_put_worker, args=(str(store_path), wid, 5))
        for wid in range(4)
    ]
    for p in workers:
        p.start()
    for p in workers:
        p.join(timeout=30)
        assert p.exitcode == 0

    reopened = JsonlDesignStore(store_path, require_manifest=True)
    for wid in range(4):
        for k in range(5):
            did = f"W{wid}_D{k}"
            expected = ((), frozenset({wid + 1, k + 10}), {wid + 1: {frozenset({k}): DAIMON}})
            got = reopened.get(did)
            assert got == expected
            assert canonical_design_sha256(got) == canonical_design_sha256(expected)


# ---------------------------------------------------------------------------
# 3. Track B: Live Isolated HTTP Boundary Services + Fail-Closed Revocation
# ---------------------------------------------------------------------------


def test_track_b_live_isolated_http_services_and_fail_closed():
    t0 = datetime(2026, 12, 17, 15, 0, tzinfo=timezone.utc)
    clock = _Clock(t0)
    enf_kp = PartyKeypair.generate("enforcer.http")
    prin_kp = PartyKeypair.generate("vivian")
    cust_kp = PartyKeypair.generate("custodian.http")
    llm_kp = PartyKeypair.generate("llm.http")
    tool_kp = PartyKeypair.generate("tool.wire")

    verifier = ExternalCheckpointVerifier(
        hashlib.sha256(bytes.fromhex(enf_kp.public_key_hex)).hexdigest(),
        pinned_gate_public_key_hex=enf_kp.public_key_hex,
    )
    cp_http = TestClient(create_checkpoint_app(verifier, clock=clock))
    remote_cp = RemoteCheckpointClient("http://testserver", caller_signer=enf_kp, clock=clock, http_client=cp_http)

    enf = BookedDelegationEnforcer(enf_kp.party_id, enf_kp.public_key_hex, clock=clock, checkpoint_verifier=remote_cp)
    for kp, kind in ((prin_kp, "human"), (cust_kp, "custodian"), (llm_kp, "llm"), (tool_kp, "tool")):
        enf.register_party_public(kp, kind, bound_tool_name=("payment.wire" if kind == "tool" else None))

    enf_http = TestClient(create_enforcer_app(enf, ledger_signer=enf_kp))
    rev_checker = make_http_revocation_checker(
        "http://testserver",
        enforcer_public_key_hex=enf_kp.public_key_hex,
        expected_enforcer_id=enf_kp.party_id,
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
    gw_http = TestClient(create_tool_gateway_app(tool))

    try:
        m = _make_mandate(
            "m-http-1",
            parent_id=None,
            principal_kp=prin_kp,
            delegator_id="vivian",
            delegator_kp=prin_kp,
            delegate_id="llm.http",
            custodian_id="custodian.http",
            t0=t0,
            allow_sub=False,
            depth=0,
        )
        enf.issue_mandate(m, ledger_signer=enf_kp)
        _activate_llm(enf, m, enf_kp, _utc_iso(clock()))
        assert cp_http.get("/health").json()["latest_seq_no"] >= 2

        params = b'{"recipient":"vendor"}'
        art = b"wire-payload-http"
        p1 = ActionProposal(
            action_id="act-http-1",
            mandate_id="m-http-1",
            actor_id="llm.http",
            proposed_action="wire_transfer",
            tool_name="payment.wire",
            data_class="settlement",
            counterparty="vendor@example.org",
            jurisdiction="CA-MB",
            parameters_hash=hashlib.sha256(params).hexdigest(),
            artifact_hash=hashlib.sha256(art).hexdigest(),
            expected_external_effect="Remote HTTP tool invocation",
            estimated_cost_minor=25,
            runtime_model_id=m.model_id,
            runtime_model_version=m.model_version,
            runtime_configuration_hash=m.configuration_hash,
            runtime_credential_set_hash=_sha("creds-p2"),
        )
        tok1 = enf.propose_and_mint_lease(p1, enforcer_signer=enf_kp)

        # Invoke isolated tool gateway over HTTP
        tok1_dict = tok1.payload_dict() | {"signature_hex": tok1.signature_hex}
        resp = gw_http.post(
            "/invoke",
            json={
                "token": tok1_dict,
                "payload_b64": base64.b64encode(art).decode("ascii"),
                "parameters_b64": base64.b64encode(params).decode("ascii"),
                "actual_cost_minor": 25,
            },
        )
        assert resp.status_code == 200
        assert resp.json()["action_id"] == "act-http-1"
        assert gw_http.get("/audit/leases").status_code == 401
        leases_hdrs = sign_http_request(
            "GET",
            "/audit/leases",
            b"",
            signer=enf_kp,
            timestamp_utc=_utc_iso(clock()),
            audience=f"tool-gateway:{tool.tool_name}",
        )
        leases_view = gw_http.get("/audit/leases", headers=leases_hdrs).json()
        assert len(leases_view["execution_log"]) == 1
        assert len(leases_view["consumed_leases"]) == 1

        # Now lease tok2, revoke mandate via enforcer, and prove gateway returns 403 over HTTP!
        p2 = ActionProposal(
            action_id="act-http-2",
            mandate_id="m-http-1",
            actor_id="llm.http",
            proposed_action="wire_transfer",
            tool_name="payment.wire",
            data_class="settlement",
            counterparty="vendor@example.org",
            jurisdiction="CA-MB",
            parameters_hash=hashlib.sha256(params).hexdigest(),
            artifact_hash=hashlib.sha256(b"wire-2").hexdigest(),
            expected_external_effect="Blocked after revocation",
            estimated_cost_minor=25,
            runtime_model_id=m.model_id,
            runtime_model_version=m.model_version,
            runtime_configuration_hash=m.configuration_hash,
            runtime_credential_set_hash=_sha("creds-p2"),
        )
        tok2 = enf.propose_and_mint_lease(p2, enforcer_signer=enf_kp)
        enf.revoke_or_suspend(
            RevocationNotice(
                revocation_id="rev-http",
                mandate_id="m-http-1",
                revoker_id="vivian",
                kind="revoked",
                reason="Stop remote tool",
                effective_at=_utc_iso(clock()),
            ).with_signature(prin_kp),
            ledger_signer=enf_kp,
        )
        tok2_dict = tok2.payload_dict() | {"signature_hex": tok2.signature_hex}
        blocked = gw_http.post(
            "/invoke",
            json={
                "token": tok2_dict,
                "payload_b64": base64.b64encode(b"wire-2").decode("ascii"),
                "parameters_b64": base64.b64encode(params).decode("ascii"),
                "actual_cost_minor": 25,
            },
        )
        assert blocked.status_code == 403
        assert "revoked" in blocked.json()["detail"]

        # Enforcer HTTP 503 outage -> revocation_checker MUST fail closed (True -> block)!
        outage_client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(503)))
        try:
            fail_closed_checker = make_http_revocation_checker("http://enforcer-down", http_client=outage_client)
            assert fail_closed_checker("m-http-1") is True
        finally:
            outage_client.close()

        # Enforcer POST /audit & POST /checkpoints/reconcile fail closed unauthed, pass when Ed25519-signed
        assert enf_http.post("/audit").status_code == 401
        assert enf_http.post("/checkpoints/reconcile").status_code == 401
        enf_aud = f"{enf.enforcer_id}:{enf.tenant_id}"
        audit_hdrs = sign_http_request(
            "POST", "/audit", b"", signer=enf_kp, timestamp_utc=_utc_iso(clock()), audience=enf_aud
        )
        rec_hdrs = sign_http_request(
            "POST", "/checkpoints/reconcile", b"", signer=enf_kp, timestamp_utc=_utc_iso(clock()), audience=enf_aud
        )
        assert enf_http.post("/audit", headers=audit_hdrs).json()["checkpoint_ok"] is True
        assert enf_http.post("/checkpoints/reconcile", headers=rec_hdrs).status_code == 200
    finally:
        tool.close()
        enf.close()


# ---------------------------------------------------------------------------
# 4. Hostile Infrastructure Audit: Compose, SQL, Stale Build, & CFG Gate
# ---------------------------------------------------------------------------


def test_track_b_hostile_infra_compose_sql_stale_build_and_cfg_gate():
    infra_dir = _BOOK_DIR / "infra"
    build_root = (_BOOK_DIR / "build").resolve()
    import booked_delegation as _bd_mod
    import ledger_v2 as _lv2_mod

    for _mod in (_bd_mod, _lv2_mod):
        mod_path = Path(_mod.__file__).resolve()
        assert mod_path.parent == _BOOK_DIR.resolve(), (
            f"Module {_mod.__name__} resolved to {mod_path} instead of {_BOOK_DIR}"
        )
        assert build_root not in mod_path.parents, (
            f"Stale build/ directory must not shadow source module {_mod.__name__} ({mod_path})"
        )

    # A. Docker Compose Hostile QA
    compose = yaml.safe_load((infra_dir / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]
    assert set(services.keys()) == {
        "postgres",
        "checkpoint-verifier",
        "enforcer",
        "tool-gateway",
        "storage-vass",
    }
    for svc_name, svc in services.items():
        limits = svc["deploy"]["resources"]["limits"]
        assert "memory" in limits and "cpus" in limits, f"Missing CPU/RAM limits on {svc_name}"
        assert "healthcheck" in svc, f"Missing healthcheck on {svc_name}"
        assert svc.get("volumes"), f"Missing persistent volume mount on {svc_name}"

    for py_svc in ("checkpoint-verifier", "enforcer", "tool-gateway", "storage-vass"):
        svc = services[py_svc]
        assert svc["user"] == "10001:10001"
        assert svc["read_only"] is True
        assert "ALL" in svc["cap_drop"]
        assert "no-new-privileges:true" in svc["security_opt"]

    # Strict trust-zone network isolation checks (5 containers across 4 internal bridges)
    assert set(services["postgres"]["networks"]) == {"db_net"}
    assert set(services["checkpoint-verifier"]["networks"]) == {"checkpoint_net"}
    assert set(services["tool-gateway"]["networks"]) == {"gateway_net"}
    assert set(services["storage-vass"]["networks"]) == {"storage_net"}
    assert set(services["enforcer"]["networks"]) == {
        "db_net",
        "checkpoint_net",
        "gateway_net",
        "storage_net",
    }
    assert set(compose["networks"].keys()) == {
        "db_net",
        "checkpoint_net",
        "gateway_net",
        "storage_net",
    }
    for net_name, net_cfg in compose["networks"].items():
        assert net_cfg["internal"] is True, f"Network {net_name} must be internal: true"

    sv_svc = services["storage-vass"]
    assert sv_svc["environment"]["STORAGE_OWNER_KEYFILE_PATH"] == "/run/secrets/storage.key.json"
    assert sv_svc["environment"]["STORAGE_OWNER_KEY_PASSPHRASE_FILE"] == "/run/secrets/storage.passphrase"
    assert "storage_keys:/run/secrets:ro" in sv_svc["volumes"]
    assert "storage_data:/data/storage" in sv_svc["volumes"]

    # B. Postgres init.sql Hostile QA
    sql_txt = (infra_dir / "postgres" / "init.sql").read_text(encoding="utf-8")
    sql_no_comments = re.sub(r"--[^\n]*", "", sql_txt)
    assert not re.search(r"\b(?:FLOAT|REAL|DOUBLE PRECISION)\b", sql_no_comments, re.IGNORECASE)
    for immutable_tbl in (
        "entries",
        "bd_parties",
        "bd_mandates",
        "bd_activations",
        "bd_revocations",
        "bd_receipts",
        "bd_reviews",
        "bd_discharges",
        "bd_incidents",
        "bd_tool_bindings",
        "tool_consumed_leases",
        "tool_executions",
        "checkpoint_anchors",
    ):
        assert f"BEFORE UPDATE OR DELETE ON {immutable_tbl}" in sql_txt, f"Missing append-only trigger on {immutable_tbl}"
    assert "ON CONFLICT" in sql_txt
    assert "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC" in sql_txt
    for role in ("enforcer_role", "tool_role", "verifier_role"):
        assert role in sql_txt

    # C. CFG soundness across hardened Track A + Track B Python files
    if audit_source is not None:
        targets = [
            _BOOK_DIR / "booked_delegation.py",
            infra_dir / "services" / "checkpoint_service.py",
            infra_dir / "services" / "enforcer_service.py",
            infra_dir / "services" / "tool_gateway_service.py",
            infra_dir / "services" / "asgi_entrypoints.py",
        ]
        if (_LUDICS_DIR / "ludics_checker.py").is_file():
            targets.append(_LUDICS_DIR / "ludics_checker.py")
        for target in targets:
            diags = audit_source(target.read_text(encoding="utf-8"), label=target.name)
            assert [d.name for d in diags if d.has_k4_minor] == [], f"K4 minor in {target.name}"
            assert [d.name for d in diags if d.ludics_class.startswith("OMEGA")] == [], f"OMEGA trap in {target.name}"
