"""Phase 1 Micro-Hostility QA: eleven-entry-bookkeeping Core 11D, PostgreSQL & Services."""
from __future__ import annotations

import base64
from dataclasses import asdict
from pathlib import Path
import re
from typing import Any, Dict, List, Tuple

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
httpx = pytest.importorskip("httpx")
yaml = pytest.importorskip("yaml")

from .conftest import BOOK_DIR, make_action_proposal, make_delegation_fixture, sha256_text, utc_iso


class _RecordingCursor:
    """In-memory cursor stub for auditing SQL behavior in infra/pg_backend.py."""

    def __init__(self, responses: List[Any]) -> None:
        self.executed: List[Tuple[str, Any]] = []
        self._responses = list(responses)

    def __enter__(self) -> "_RecordingCursor":
        return self

    def __exit__(self, *_exc: Any) -> None:
        return None

    def execute(self, sql: str, params: Any = None) -> None:
        self.executed.append((sql, params))

    def fetchone(self) -> Any:
        return self._responses.pop(0) if self._responses else None

    def fetchall(self) -> List[Any]:
        return self._responses.pop(0) if self._responses else []


class _RecordingConn:
    def __init__(self, responses: List[Any]) -> None:
        self.cur = _RecordingCursor(responses)

    def __enter__(self) -> "_RecordingConn":
        return self

    def __exit__(self, *_exc: Any) -> None:
        return None

    def cursor(self) -> _RecordingCursor:
        return self.cur


def test_phase1_postgres_init_sql_login_roles_indexes_and_no_floats() -> None:
    """[PHASE 1] init.sql must have BIGINT-only money, append-only triggers, loginable roles & indexes."""
    sql_path = BOOK_DIR / "infra" / "postgres" / "init.sql"
    sql = sql_path.read_text(encoding="utf-8")
    sql_no_comments = re.sub(r"--[^\n]*", "", sql)
    upper = sql_no_comments.upper()

    assert not re.search(r"\b(FLOAT|REAL|DOUBLE\s+PRECISION)\b", upper), (
        "Phase 1 init.sql must not define FLOAT/REAL/DOUBLE columns"
    )
    assert "BEFORE UPDATE OR DELETE" in upper, "Missing append-only mutation triggers"
    assert "ON CONFLICT" in upper, "Missing ON CONFLICT concurrency immunity"

    # enforcer_role is used in docker-compose DATABASE_URL and MUST be permitted to LOGIN
    assert not re.search(r"CREATE\s+ROLE\s+enforcer_role\s+NOLOGIN", sql, re.IGNORECASE), (
        "P0: enforcer_role created NOLOGIN breaks docker-compose DATABASE_URL login"
    )

    # Required secondary indexes for audit/revocation/lease queries
    for tbl_hint in ("bd_revocations", "bd_receipts", "tool_consumed_leases"):
        assert re.search(rf"CREATE\s+INDEX\b.*\bON\s+{tbl_hint}\b", sql, re.IGNORECASE), (
            f"Missing secondary index on {tbl_hint} in infra/postgres/init.sql"
        )

    # Tenant isolation on tool tables prevents cross-tenant crash-limbo contamination
    tool_leases_block = re.search(
        r"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+tool_consumed_leases\s*\((.*?)\);",
        sql,
        re.IGNORECASE | re.DOTALL,
    )
    assert tool_leases_block is not None
    assert "tenant_id" in tool_leases_block.group(1).lower(), (
        "P1: tool_consumed_leases lacks tenant_id, causing cross-tenant crash-limbo leaks"
    )


def test_phase1_docker_compose_hardening_and_secret_hygiene() -> None:
    """[PHASE 1] infra/docker-compose.yml must reject weak fallback secrets and harden postgres."""
    compose_path = BOOK_DIR / "infra" / "docker-compose.yml"
    raw = compose_path.read_text(encoding="utf-8")
    doc = yaml.safe_load(raw)

    assert "change_me_pg_secret" not in raw, "Weak fallback password change_me_pg_secret in docker-compose.yml"
    assert ":-00}" not in raw, "Placeholder '00' public-key fallback in docker-compose.yml"

    services = doc.get("services", {})
    assert services, "No services defined"
    for svc_name, svc in services.items():
        limits = svc.get("deploy", {}).get("resources", {}).get("limits", {})
        assert limits.get("cpus") and limits.get("memory"), f"{svc_name} missing deploy.resources.limits"
        sec_opt = svc.get("security_opt", [])
        assert "no-new-privileges:true" in sec_opt, f"{svc_name} missing no-new-privileges:true"

    networks = doc.get("networks", {})
    for net_name in ("db_net", "checkpoint_net", "gateway_net"):
        assert networks.get(net_name, {}).get("internal") is True, f"Network {net_name} must be internal: true"


def test_phase1_pg_backend_rejects_forged_chain_hash_and_obligation_downgrade() -> None:
    """[PHASE 1] PostgresBookV2Store must verify supplied chain_hash and guard obligation monotonicity."""
    from infra.pg_backend import GENESIS_CHAIN_HASH, PostgresBookV2Store

    conn = _RecordingConn(responses=[None])
    store = PostgresBookV2Store(lambda: conn, tenant_id="tenant-a")
    with pytest.raises(ValueError, match="chain_hash"):
        store.append_entry(
            entry_id="e1",
            debit_account="a",
            credit_account="b",
            amount_minor=100,
            unit="CAD_CENTS",
            posted_at="2026-12-18T00:00:00Z",
            provenance="GENESIS",
            canonical_json='{"id":"e1"}',
            receipt_sha256="a" * 64,
            signatures_json="{}",
            prev_chain_hash=GENESIS_CHAIN_HASH,
            chain_hash="f" * 64,  # Forged hash not matching computed chain hash
        )

    # Check upsert_obligation SQL does not allow silently overwriting principal_minor or reverting terminal status
    conn2 = _RecordingConn(responses=[])
    store2 = PostgresBookV2Store(lambda: conn2, tenant_id="tenant-a")
    try:
        store2.upsert_obligation("ob-1", 500, 100, "PARTIAL", "[]")
    except Exception:
        pass
    sql_joined = " ".join(q for q, _ in conn2.cur.executed).upper()
    assert "PRINCIPAL_MINOR = EXCLUDED.PRINCIPAL_MINOR" not in sql_joined, (
        "P1: upsert_obligation SQL silently overwrites immutable principal_minor on conflict"
    )


def test_phase1_enforcer_revocation_oracle_fails_closed_on_missing_key_and_cross_tenant(tmp_path: Path) -> None:
    """[PHASE 1] Remote revocation checker must require pubkey/tenant binding and encode mandate_id."""
    from infra.services.enforcer_service import (
        _verify_signed_revocation_body,
        create_enforcer_app,
        make_http_revocation_checker,
    )

    fx_a = make_delegation_fixture(tmp_path, enforcer_id="enf.a", tenant_id="tenant.a")
    app_a = create_enforcer_app(fx_a["enforcer"], ledger_signer=fx_a["enforcer_kp"])

    # 1. URL path injection in mandate_id must not alter endpoint route
    with TestClient(app_a) as tc:
        checker = make_http_revocation_checker(
            "http://testserver",
            enforcer_public_key_hex=fx_a["enforcer_kp"].public_key_hex,
            expected_enforcer_id="enf.a",
            http_client=tc,
            clock=fx_a["clock"],
        )
        # Path-traversal-shaped mandate_id must fail closed (True = revoked)
        assert checker("../health#") is True

        # 2. Missing enforcer_public_key_hex must fail closed (raise or return True=revoked, NEVER False!)
        try:
            unkeyed = make_http_revocation_checker("http://testserver", http_client=tc, clock=fx_a["clock"])
        except (ValueError, TypeError):
            pass
        else:
            assert unkeyed("m-qa-root") is True, (
                "P1: make_http_revocation_checker(enforcer_public_key_hex=None) failed OPEN and accepted unsigned response!"
            )

        # 3. Unauthenticated revocation oracle query must fail closed (401); authenticated query returns signed body
        from infra.services.request_auth import sign_http_request

        unauth_resp = tc.get("/mandates/m-qa-root/revoked", params={"nonce": "n12345"})
        assert unauth_resp.status_code == 401
        rev_headers = sign_http_request(
            "GET",
            "/mandates/m-qa-root/revoked?nonce=n12345",
            b"",
            signer=fx_a["enforcer_kp"],
            timestamp_utc=utc_iso(fx_a["clock"]()),
            audience="enf.a:tenant.a",
        )
        resp = tc.get("/mandates/m-qa-root/revoked", params={"nonce": "n12345"}, headers=rev_headers)
        assert resp.status_code == 200
        signed_body = resp.json()
        assert signed_body["tenant_id"] == "tenant.a"

        assert "expected_tenant_id" in _verify_signed_revocation_body.__code__.co_varnames, (
            "P1: _verify_signed_revocation_body does not enforce expected_tenant_id (cross-tenant replay)"
        )
        res = _verify_signed_revocation_body(
            signed_body,
            mandate_id="m-qa-root",
            req_nonce="n12345",
            enforcer_public_key_hex=fx_a["enforcer_kp"].public_key_hex,
            expected_enforcer_id="enf.a",
            expected_tenant_id="tenant.b",
            max_response_age_seconds=30,
            now_utc=fx_a["clock"](),
        )
        assert res is True, "P1: Cross-tenant revocation response did not fail closed (returned False)"


def test_phase1_tool_gateway_rejects_bool_and_float_amounts(tmp_path: Path) -> None:
    """[PHASE 1] tool_gateway_service must reject boolean and float coercion on integer minor units."""
    from booked_delegation import ActionProposal
    from infra.services.tool_gateway_service import create_tool_gateway_app

    fx = make_delegation_fixture(tmp_path)
    params_bytes = b'{"recipient":"counterparty.qa"}'
    payload_bytes = b"wire-payload"
    prop = make_action_proposal(
        fx,
        action_id="act-bool-1",
        params_bytes=params_bytes,
        payload_bytes=payload_bytes,
        cost_minor=100,
    )
    tok = fx["enforcer"].propose_and_mint_lease(prop, enforcer_signer=fx["enforcer_kp"])
    gw_app = create_tool_gateway_app(fx["tool"])
    tc = TestClient(gw_app)

    # Boolean actual_cost_minor (True == 1 in Python) MUST be rejected with 400/422
    r_bool = tc.post(
        "/invoke",
        json={
            "token": asdict(tok),
            "payload_b64": base64.b64encode(payload_bytes).decode("ascii"),
            "parameters_b64": base64.b64encode(params_bytes).decode("ascii"),
            "actual_cost_minor": True,
        },
    )
    assert r_bool.status_code in (400, 422), f"Tool gateway accepted bool actual_cost_minor: {r_bool.status_code}"

    # Float max_cost_minor inside token MUST be rejected with 400/422
    bad_tok = asdict(tok)
    bad_tok["max_cost_minor"] = 100.9
    r_float = tc.post(
        "/invoke",
        json={
            "token": bad_tok,
            "payload_b64": base64.b64encode(payload_bytes).decode("ascii"),
            "parameters_b64": base64.b64encode(params_bytes).decode("ascii"),
            "actual_cost_minor": 100,
        },
    )
    assert r_float.status_code in (400, 422), f"Tool gateway coerced float max_cost_minor: {r_float.status_code}"


def test_phase1_storage_vass_mutating_routes_require_caller_auth(tmp_path: Path) -> None:
    """[PHASE 1] P0: POST /vass/reserve and /vass/commit must NOT allow unauthenticated quota exhaustion."""
    from infra.services.storage_vass_service import PersistentCausalStorageVASS, create_storage_vass_app
    from ledger_v2 import PartyKeypair

    owner_kp = PartyKeypair.generate("storage.owner")
    prin_kp = PartyKeypair.generate("principal.root")
    store = PersistentCausalStorageVASS(
        tmp_path / "vass.db",
        q_max=1000,
        b_max=8,
        owner_id=owner_kp.party_id,
        principal_id=prin_kp.party_id,
        owner_pub_hex=owner_kp.public_key_hex,
        principal_pub_hex=prin_kp.public_key_hex,
    )
    try:
        app = create_storage_vass_app(store, owner_signer=owner_kp, principal_pub_hex=prin_kp.public_key_hex)
        tc = TestClient(app)
        resp = tc.post(
            "/vass/reserve",
            json={"cost_minor": 1000, "slots": 8, "timestamp_utc": "2026-12-18T12:00:00Z"},
        )
        assert resp.status_code in (401, 403), (
            f"P0: Unauthenticated POST /vass/reserve succeeded (HTTP {resp.status_code}) and drained owner quota!"
        )
    finally:
        store.close()


def test_phase1_asgi_entrypoints_wires_database_url() -> None:
    """[PHASE 1] P0: build_enforcer_asgi must consume DATABASE_URL when configured instead of ignoring it."""
    asgi_src = (BOOK_DIR / "infra" / "services" / "asgi_entrypoints.py").read_text(encoding="utf-8")
    assert "DATABASE_URL" in asgi_src, (
        "P0: asgi_entrypoints.py completely ignores DATABASE_URL passed by docker-compose.yml"
    )


def test_phase1_request_auth_binds_query_string_and_service_audience(tmp_path: Path) -> None:
    """[PHASE 1] P1: Signed HTTP auth must bind query parameters and enforce audience across separate container processes."""
    from infra.services import request_auth
    from infra.services.enforcer_service import create_enforcer_app
    from infra.services.request_auth import sign_http_request

    fx_a = make_delegation_fixture(tmp_path / "a", enforcer_id="enforcer.alpha", tenant_id="tenant.alpha")
    fx_b = make_delegation_fixture(tmp_path / "b", enforcer_id="enforcer.beta", tenant_id="tenant.beta")

    shared_admin_kp = fx_a["principal_kp"]
    app_a = create_enforcer_app(
        fx_a["enforcer"],
        ledger_signer=fx_a["enforcer_kp"],
        admin_public_keys_hex=(shared_admin_kp.public_key_hex,),
    )
    app_b = create_enforcer_app(
        fx_b["enforcer"],
        ledger_signer=fx_b["enforcer_kp"],
        admin_public_keys_hex=(shared_admin_kp.public_key_hex,),
    )

    # 1. Query-string tampering: sign GET /mandates/m-qa-root/authority without query, replay WITH ?at_iso=...
    hdrs_q = sign_http_request(
        "GET",
        "/mandates/m-qa-root/authority",
        b"",
        signer=shared_admin_kp,
        timestamp_utc=utc_iso(fx_a["clock"]()),
        audience="enforcer.alpha:tenant.alpha",
    )
    with TestClient(app_a) as tc_a:
        resp_q = tc_a.get(
            "/mandates/m-qa-root/authority?at_iso=2026-12-18T12:05:00Z",
            headers=hdrs_q,
        )
        assert resp_q.status_code in (401, 403), (
            f"P1: Query-string tampering on signed GET /authority succeeded (HTTP {resp_q.status_code})"
        )

    # 2. Cross-container replay: simulate two separate Docker processes (no shared in-memory _GLOBAL_SEEN_NONCES).
    # If require_audience is False, an audience-less signed POST /audit accepted by container A replays onto container B!
    hdrs_no_aud = sign_http_request(
        "POST",
        "/audit",
        b"",
        signer=shared_admin_kp,
        timestamp_utc=utc_iso(fx_a["clock"]()),
    )
    with TestClient(app_a) as tc_a, TestClient(app_b) as tc_b:
        r_a = tc_a.post("/audit", headers=hdrs_no_aud)
        # Simulate separate OS container process memory between enforcer.alpha and enforcer.beta
        with request_auth._GLOBAL_NONCE_LOCK:
            request_auth._GLOBAL_SEEN_NONCES_BY_BUCKET.clear()
        r_b = tc_b.post("/audit", headers=hdrs_no_aud)
        assert not (r_a.status_code == 200 and r_b.status_code == 200), (
            "P1: Cross-container replay! Audience-less signed POST /audit succeeded on BOTH "
            "enforcer.alpha and enforcer.beta when containers do not share in-process _GLOBAL_SEEN_NONCES "
            "(require_audience=False allows omitting X-Sweetbrier-Audience)!"
        )

    # 3. Also verify explicit audience-bound request succeeds on target and fails closed on wrong container
    hdrs_aud = sign_http_request(
        "POST",
        "/audit",
        b"",
        signer=shared_admin_kp,
        timestamp_utc=utc_iso(fx_a["clock"]()),
        audience="enforcer.alpha:tenant.alpha",
    )
    with TestClient(app_a) as tc_a, TestClient(app_b) as tc_b:
        r_a2 = tc_a.post("/audit", headers=hdrs_aud)
        assert r_a2.status_code == 200
        with request_auth._GLOBAL_NONCE_LOCK:
            request_auth._GLOBAL_SEEN_NONCES_BY_BUCKET.clear()
        r_b2 = tc_b.post("/audit", headers=hdrs_aud)
        assert r_b2.status_code in (401, 403)


def test_phase1_pg_mirror_failure_does_not_commit_split_brain_sqlite(tmp_path: Path) -> None:
    """[PHASE 1] P1: If fail_closed_mirror=True and PG mirror fails (503), SQLite must NOT stay mutated and must lock."""
    import json
    from infra.services.enforcer_service import create_enforcer_app
    from infra.services.request_auth import sign_http_request
    from ledger_v2 import PartyKeypair

    class _FailingMirror:
        def status(self) -> Dict[str, Any]:
            return {"enabled": True, "healthy": False}

        def sync_from_enforcer(self, _enforcer: Any) -> Dict[str, Any]:
            raise RuntimeError("Simulated PostgreSQL outage")

    fx = make_delegation_fixture(tmp_path)
    app = create_enforcer_app(
        fx["enforcer"],
        ledger_signer=fx["enforcer_kp"],
        pg_mirror=_FailingMirror(),
        fail_closed_mirror=True,
    )
    new_kp = PartyKeypair.generate("party.ghost")
    body = json.dumps(
        {"party_id": new_kp.party_id, "public_key_hex": new_kp.public_key_hex, "party_kind": "human"}
    ).encode("utf-8")
    hdrs = sign_http_request(
        "POST",
        "/parties/register",
        body,
        signer=fx["enforcer_kp"],
        timestamp_utc=utc_iso(fx["clock"]()),
        audience=f"{fx['enforcer'].enforcer_id}:{fx['enforcer'].tenant_id}",
    )
    with TestClient(app) as tc:
        r = tc.post("/parties/register", content=body, headers=hdrs)
        assert r.status_code == 503

    # Verify SQLite did NOT silently keep party.ghost after returning 503 to caller!
    row = fx["enforcer"].book._conn.execute(
        "SELECT 1 FROM bd_parties WHERE party_id=?",
        (new_kp.party_id,),
    ).fetchone()
    assert row is None, (
        "P1: Split-brain! Enforcer returned HTTP 503 on PG mirror failure, yet SQLite permanently committed party.ghost"
    )

    # Verify _execute_mirrored_mutation serializes access under enforcer.book._lock
    enf_src = (BOOK_DIR / "infra" / "services" / "enforcer_service.py").read_text(encoding="utf-8")
    mirror_fn = re.search(r"def _execute_mirrored_mutation[\s\S]*?(?=\ndef )", enf_src)
    assert mirror_fn is not None
    assert "book._lock" in mirror_fn.group(0), (
        "P1: _execute_mirrored_mutation snapshots/restores SQLite without holding enforcer.book._lock "
        "(concurrent request commits can be overwritten on rollback!)"
    )
