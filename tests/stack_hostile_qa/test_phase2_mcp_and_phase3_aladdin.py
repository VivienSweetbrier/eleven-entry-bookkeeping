"""Phase 2 (mcp-chassis) & Phase 3 (aladdin-infra) Micro-Hostility QA Harnesses."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import re
import sys

import pytest

yaml = pytest.importorskip("yaml")

from .conftest import REPOS  # noqa: E402

if not (REPOS["mcp-chassis"].is_dir() and REPOS["aladdin-infra"].is_dir()):
    pytest.skip("optional sibling repos mcp-chassis / aladdin-infra not present", allow_module_level=True)


# =============================================================================
# PHASE 2: mcp-chassis (Go MCP Router + NATS JetStream + pgvector)
# =============================================================================

def test_phase2_mcp_compose_and_dockerfile_hardening() -> None:
    """[PHASE 2] mcp-chassis compose must eliminate hardcoded passwords, 0.0.0.0 DB/NATS exposure, and root Alpine."""
    mcp_dir = REPOS["mcp-chassis"]
    compose_raw = (mcp_dir / "docker-compose.yml").read_text(encoding="utf-8")
    doc = yaml.safe_load(compose_raw)

    assert "sweetbrier_password" not in compose_raw, "P0: Hardcoded sweetbrier_password in mcp-chassis/docker-compose.yml"

    services = doc.get("services", {})
    for name, svc in services.items():
        limits = svc.get("deploy", {}).get("resources", {}).get("limits", {})
        assert limits.get("cpus") and limits.get("memory"), f"mcp-chassis service {name} missing resource limits"
        sec_opt = svc.get("security_opt", [])
        assert "no-new-privileges:true" in sec_opt, f"mcp-chassis service {name} missing no-new-privileges:true"
        for port_entry in svc.get("ports", []):
            p_str = str(port_entry)
            assert p_str.startswith("127.0.0.1:"), (
                f"P0: mcp-chassis service {name} exposes port '{p_str}' broadly instead of 127.0.0.1 or internal-only"
            )

    networks = doc.get("networks", {})
    assert any(net.get("internal") is True for net in networks.values()), (
        "P0: mcp-chassis docker-compose.yml has zero internal: true isolated networks"
    )

    dockerfile = (mcp_dir / "Dockerfile").read_text(encoding="utf-8")
    assert "alpine:latest" not in dockerfile.lower(), "P1: mcp-chassis Dockerfile uses unpinned alpine:latest"
    assert re.search(r"^\s*USER\s+(?!root\b)\S+", dockerfile, re.MULTILINE), (
        "P0: mcp-chassis Dockerfile runs container as root"
    )


def test_phase2_mcp_go_no_hardcoded_secrets_and_11d_delegation_gate() -> None:
    """[PHASE 2] Go MCP router must use env-driven DSN and enforce 11D capability lease + revocation check."""
    mcp_dir = REPOS["mcp-chassis"]
    main_go = (mcp_dir / "main.go").read_text(encoding="utf-8")
    assert "sweetbrier_password" not in main_go, "P0: Hardcoded Postgres password in mcp-chassis/main.go"

    mcp_go_files = list((mcp_dir / "internal" / "mcp").glob("*.go"))
    combined_mcp = "\n".join(p.read_text(encoding="utf-8") for p in mcp_go_files)
    assert "pending-verification" not in combined_mcp, (
        "P1: mcp-chassis/internal/mcp/stdio.go returns placeholder hash 'pending-verification'"
    )
    assert re.search(r"lease|delegation|revok|ed25519", combined_mcp, re.IGNORECASE), (
        "P0: mcp-chassis/internal/mcp/ lacks 11D Booked Delegation capability-lease / revocation middleware"
    )


def test_phase2_mcp_init_sql_append_only_and_no_float() -> None:
    """[PHASE 2] mcp-chassis/init.sql must enforce append-only mutation protection and avoid unchecked FLOAT."""
    sql = (REPOS["mcp-chassis"] / "init.sql").read_text(encoding="utf-8")
    upper = sql.upper()
    assert "BEFORE UPDATE OR DELETE" in upper, "P1: mcp-chassis/init.sql lacks append-only triggers"
    assert "ON DELETE SET NULL" not in upper, "P1: mcp-chassis/init.sql allows destructive ON DELETE SET NULL"


# =============================================================================
# PHASE 3: aladdin-infra (Postgres + Redis + pilot_worker.py)
# =============================================================================

def test_phase3_aladdin_init_sql_append_only_and_least_privilege() -> None:
    """[PHASE 3] aladdin-infra/init.sql must enforce append-only audit tables and prevent CASCADE wipes."""
    sql = (REPOS["aladdin-infra"] / "init.sql").read_text(encoding="utf-8")
    upper = sql.upper()
    assert "BEFORE UPDATE OR DELETE" in upper, (
        "P0: aladdin-infra/init.sql lacks append-only BEFORE UPDATE OR DELETE triggers on audit/forecast tables"
    )
    assert "ON DELETE CASCADE" not in upper, (
        "P0: aladdin-infra/init.sql ON DELETE CASCADE allows deleting one parent row to wipe audit history"
    )


def test_phase3_aladdin_compose_hardening() -> None:
    """[PHASE 3] aladdin-infra/docker-compose.yml must avoid CLI password exposure and drop Linux capabilities."""
    raw = (REPOS["aladdin-infra"] / "docker-compose.yml").read_text(encoding="utf-8")
    doc = yaml.safe_load(raw)

    assert "redis-cli -a" not in raw, "P1: Redis healthcheck passes REDIS_PASSWORD on CLI argv (-a)"

    for name, svc in doc.get("services", {}).items():
        limits = svc.get("deploy", {}).get("resources", {}).get("limits", {})
        assert limits.get("cpus") and limits.get("memory"), f"aladdin service {name} missing resource limits"
        cap_drop = svc.get("cap_drop", [])
        assert "ALL" in cap_drop, f"P1: aladdin service {name} missing cap_drop: [ALL]"


def test_phase3_aladdin_pilot_worker_11d_gate_no_overwrite_and_path_traversal(tmp_path: Path) -> None:
    """[PHASE 3] pilot_worker.py must enforce 11D delegation, never mutate locked forecasts, and block traversal."""
    worker_path = REPOS["aladdin-infra"] / "pilot_worker.py"
    src = worker_path.read_text(encoding="utf-8")

    # 1. Must wire 11D delegation verification before mutating sync writes
    assert re.search(r"booked_delegation|delegation|mandate|lease", src, re.IGNORECASE), (
        "P0: aladdin-infra/pilot_worker.py has zero 11D Booked Delegation mandate/lease gating"
    )
    # 2. Must NOT silently mutate already-locked prospective forecasts via ON CONFLICT DO UPDATE
    assert not re.search(
        r"INSERT\s+INTO\s+queue_prospective_forecasts[\s\S]*?ON\s+CONFLICT[\s\S]*?DO\s+UPDATE",
        src,
        re.IGNORECASE,
    ), "P0: pilot_worker.py overwrites locked queue_prospective_forecasts via ON CONFLICT DO UPDATE"

    # 3. Path traversal check on _write_receipt
    spec = importlib.util.spec_from_file_location("qa_pilot_worker", str(worker_path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    orig_dir = mod.RECEIPT_DIR
    mod.RECEIPT_DIR = tmp_path / "receipts"
    try:
        with pytest.raises((ValueError, PermissionError)):
            mod._write_receipt("../escaped.json", {"bad": True})
    finally:
        mod.RECEIPT_DIR = orig_dir


def test_phase2_mcp_go_blocks_restart_replay_and_empty_tenant() -> None:
    """[PHASE 2] P0/P1: Go MCP gate must check RowsAffected on lease persistence (no restart replay) and require tenant_id."""
    mcp_dir = REPOS["mcp-chassis"]
    pg_go = (mcp_dir / "internal" / "db" / "postgres.go").read_text(encoding="utf-8")
    gate_go = (mcp_dir / "internal" / "mcp" / "delegation_gate.go").read_text(encoding="utf-8")

    # P0: ON CONFLICT (lease_id) DO NOTHING with ignored RowsAffected silently allows post-restart lease replay!
    assert "RowsAffected" in pg_go or "ON CONFLICT (lease_id) DO NOTHING" not in pg_go, (
        "P0: mcp-chassis/internal/db/postgres.go ignores RowsAffected() on ON CONFLICT (lease_id) DO NOTHING, "
        "allowing consumed leases to replay cleanly after container restart!"
    )
    # P1: NewDelegationGate must fail closed on empty expectedTenantID
    assert not re.search(r"if\s+g\.ExpectedTenantID\s*!=\s*\"\"", gate_go), (
        "P1: delegation_gate.go silently skips tenant_id binding when ExpectedTenantID is empty"
    )


def test_phase3_aladdin_decimal_cents_no_phantom_receipt_and_strict_tenant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[PHASE 3] P1: Aladdin worker must use exact Decimal cents, enforce tenant_id, and avoid phantom BookV2 receipts on PG error."""
    from datetime import datetime, timedelta, timezone
    from booked_delegation import (
        ActionProposal,
        ActivationReceipt,
        BookedDelegationEnforcer,
        BookedMandate,
        RateCountLimits,
    )
    from ledger_v2 import PartyKeypair
    from .conftest import sha256_text, utc_iso

    ala_dir = REPOS["aladdin-infra"]
    if str(ala_dir) not in sys.path:
        sys.path.insert(0, str(ala_dir))

    spec_w = importlib.util.spec_from_file_location("qa_pilot_worker_p1", str(ala_dir / "pilot_worker.py"))
    assert spec_w is not None and spec_w.loader is not None
    pw = importlib.util.module_from_spec(spec_w)
    spec_w.loader.exec_module(pw)

    # 1. Exact Decimal rounding check (binary float(1.005)*100 == 100.49999... -> 100 instead of 101!)
    assert pw._cad_to_cents("1.005") == 101, (
        f"P1: _cad_to_cents('1.005') suffered binary float rounding loss (got {pw._cad_to_cents('1.005')}, expected 101)"
    )

    # 2. from_env with empty ENFORCER_TENANT_ID must NOT disable cross-tenant verification
    monkeypatch.setenv("ENFORCER_PUBLIC_KEY_HEX", "a" * 64)
    monkeypatch.setenv("ENFORCER_URL", "http://enforcer:8000")
    monkeypatch.setenv("ENFORCER_TENANT_ID", "   ")
    with pytest.raises(Exception):
        g_bad = pw.AladdinDelegationGate.from_env(receipt_db_path=tmp_path / "env_gate.db")
        assert g_bad.expected_tenant_id, "ENFORCER_TENANT_ID whitespace disabled tenant check!"
        g_bad.close()

    # 3. Phantom BookV2 receipt on Postgres failure
    t0 = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)
    p_kp = PartyKeypair.generate("principal.ala")
    d_kp = PartyKeypair.generate("worker.ala")
    e_kp = PartyKeypair.generate("enforcer.prod")
    c_kp = PartyKeypair.generate("cust.ala")
    t_kp = PartyKeypair.generate("tool.ala")
    enf = BookedDelegationEnforcer("enforcer.prod", e_kp.public_key_hex, db_path=tmp_path / "enf.db", clock=lambda: t0)
    enf.register_party(p_kp.party_id, p_kp.public_key_hex, "human")
    enf.register_party(d_kp.party_id, d_kp.public_key_hex, "agent_system")
    enf.register_party(c_kp.party_id, c_kp.public_key_hex, "custodian")
    enf.register_party(t_kp.party_id, t_kp.public_key_hex, "tool")
    enf.bind_tool_party("aladdin.pilot_sync", t_kp.party_id)

    m = BookedMandate(
        mandate_id="m-ala-1",
        parent_mandate_id=None,
        principal_id=p_kp.party_id,
        delegator_id=p_kp.party_id,
        delegate_id=d_kp.party_id,
        delegate_type="agent_system",
        model_id="aladdin",
        model_version="2.1",
        configuration_hash=sha256_text("cfg"),
        custodian_id=c_kp.party_id,
        accountable_party_id=p_kp.party_id,
        reviewer_id=p_kp.party_id,
        objective="Aladdin pilot sync",
        instructions_hash=sha256_text("inst"),
        instructions_location="aladdin",
        instructions_disclosure_rule="audit",
        allowed_actions=("sync_msa",),
        forbidden_actions=(),
        allowed_tools=("aladdin.pilot_sync",),
        allowed_data_classes=("public_queue",),
        allowed_counterparties=("aladdin-postgres",),
        jurisdiction="CA-MB",
        budget_cap_minor=100,
        unit="OPS",
        limits=RateCountLimits(10, 10, 60),
        valid_from=utc_iso(t0 - timedelta(seconds=5)),
        valid_until=utc_iso(t0 + timedelta(hours=1)),
        review_gates=(),
        require_inspection_evidence=False,
        require_external_receipt=True,
        allow_subdelegation=False,
        max_subdelegation_depth=0,
        in_flight_policy="halt",
        revocation_conditions="halt",
        escalation_contact=p_kp.party_id,
        required_evidence=("receipt",),
        definition_version="bd-v1",
    ).with_signature(p_kp)
    enf.issue_mandate(m, ledger_signer=e_kp)
    cred_h = sha256_text("cred")
    act = ActivationReceipt(
        mandate_id=m.mandate_id,
        delegate_id=d_kp.party_id,
        delegate_type="agent_system",
        acceptance_mode="runtime_binding_non_consent",
        model_id="aladdin",
        model_version="2.1",
        configuration_hash=m.configuration_hash,
        bound_tools=("aladdin.pilot_sync",),
        credential_set_hash=cred_h,
        enforcer_id="enforcer.prod",
        activated_at=utc_iso(t0),
        signer_id=e_kp.party_id,
    ).with_signature(e_kp)
    enf.activate_mandate(act, ledger_signer=e_kp)

    fake_msa = {"packet_sha256": "b" * 64, "forecasts": []}
    params_b, art_b = pw.build_sync_canonical_payloads(
        target="msa", forecast_iso="2026-12-18", seed=42, msa_pkt=fake_msa, aladdin_pkt=None
    )
    prop = ActionProposal(
        action_id="ala-act-fail-1",
        mandate_id=m.mandate_id,
        actor_id=d_kp.party_id,
        proposed_action="sync_msa",
        tool_name="aladdin.pilot_sync",
        data_class="public_queue",
        counterparty="aladdin-postgres",
        jurisdiction="CA-MB",
        parameters_hash=pw.sha256_hex_bytes(params_b),
        artifact_hash=pw.sha256_hex_bytes(art_b),
        expected_external_effect="sync msa",
        estimated_cost_minor=0,
        runtime_model_id="aladdin",
        runtime_model_version="2.1",
        runtime_configuration_hash=m.configuration_hash,
        runtime_credential_set_hash=cred_h,
    )
    tok = enf.propose_and_mint_lease(prop, enforcer_signer=e_kp)
    tok_dict = tok.payload_dict() | {"signature_hex": tok.signature_hex}

    gate = pw.AladdinDelegationGate(
        enforcer_public_key_hex=e_kp.public_key_hex,
        expected_enforcer_id="enforcer.prod",
        expected_tenant_id="booked-delegation-v1",
        revocation_checker=enf.is_mandate_revoked,
        receipt_db_path=tmp_path / "ala_gate.db",
        clock=lambda: t0,
    )
    try:
        def _boom(_dsn: str):
            raise RuntimeError("Simulated Postgres outage")

        with pytest.raises(RuntimeError):
            pw.sync_to_postgres(
                "postgresql://fail",
                "msa",
                "2026-12-18",
                42,
                delegation_lease=tok_dict,
                gate=gate,
                msa_packet=fake_msa,
                conn_factory=_boom,
            )
        # Lease MAY be burned (crash-limbo safe), but aladdin_bookv2_receipts must NOT falsely claim sync succeeded!
        cnt = gate._conn.execute("SELECT COUNT(*) FROM aladdin_bookv2_receipts").fetchone()[0]
        assert cnt == 0, (
            f"P1: Phantom BookV2 success receipt ({cnt} rows) persisted even though Postgres sync crashed!"
        )
    finally:
        gate.close()
        enf.close()


def test_phase2_and_phase3_compose_use_least_privilege_pg_login_roles() -> None:
    """[PHASE 2/3] P1: Runtime worker DSNs in mcp-chassis & aladdin-infra must use least-privilege LOGIN roles, not PG superuser."""
    mcp_compose = yaml.safe_load((REPOS["mcp-chassis"] / "docker-compose.yml").read_text(encoding="utf-8"))
    mcp_pg_user = str(mcp_compose["services"]["postgres"]["environment"]["POSTGRES_USER"])
    mcp_dsn = str(mcp_compose["services"]["mcp-chassis"]["environment"]["MCP_DATABASE_URL"])
    assert f"//{mcp_pg_user}:" not in mcp_dsn and "mcp_chassis_role" in mcp_dsn, (
        f"P1: mcp-chassis connects as Postgres superuser '{mcp_pg_user}' (can DROP append-only triggers); "
        "must wire least-privilege LOGIN NOSUPERUSER role 'mcp_chassis_role'!"
    )

    ala_compose = yaml.safe_load((REPOS["aladdin-infra"] / "docker-compose.yml").read_text(encoding="utf-8"))
    ala_dsn = str(ala_compose["services"]["aladdin-worker"]["environment"]["DATABASE_URL"])
    assert "aladdin_worker_role" in ala_dsn and "POSTGRES_USER" not in ala_dsn, (
        "P1: aladdin-worker connects as Postgres superuser (POSTGRES_USER), bypassing append-only triggers; "
        "must wire least-privilege LOGIN NOSUPERUSER role 'aladdin_worker_role'!"
    )
