#!/usr/bin/env python3
"""
Hostile QA Suite for Option 2: Persistent Encrypted Key Custody,
Nonce-Bound Ed25519 Signed Revocation Oracle, and Cold-Restart Continuity.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Dict

import pytest

pytest.importorskip("fastapi")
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
    AuthorityViolationError,
    BookedDelegationEnforcer,
    BookedMandate,
    RateCountLimits,
    sign_domain_digest,
)
try:
    from code_unfucker import audit_source  # noqa: E402
except ImportError:
    audit_source = None  # type: ignore[assignment]
from infra.services.asgi_entrypoints import (  # noqa: E402
    build_checkpoint_asgi,
    build_enforcer_asgi,
    build_tool_gateway_asgi,
)
from infra.services.checkpoint_service import RemoteCheckpointClient  # noqa: E402
from infra.services.enforcer_service import (  # noqa: E402
    DELEGATION_REVOCATION_STATUS_DOMAIN,
    create_enforcer_app,
    make_http_revocation_checker,
)
from infra.services.key_custody import load_service_keypair, provision_service_keyfile  # noqa: E402
from ledger_v2 import PartyKeypair, _canonical_json_dumps, _sha256_hex  # noqa: E402


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# 1. Persistent Encrypted Key Custody & Fail-Closed Pinning
# ---------------------------------------------------------------------------


def test_encrypted_key_custody_provision_overwrite_refusal_and_fail_closed_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    keyfile = tmp_path / "enforcer.key.json"
    passfile = tmp_path / "enforcer.passphrase"
    secret = "sweetbrier-node2-correct-horse-battery"
    passfile.write_text(secret + "\n", encoding="utf-8")

    kp = provision_service_keyfile("enforcer.prod", keyfile, secret)
    assert kp.party_id == "enforcer.prod"

    # Silent overwrite refused
    with pytest.raises(FileExistsError):
        provision_service_keyfile("enforcer.prod", keyfile, secret)

    # Valid load from passphrase_file with party_id + pubkey pin
    loaded = load_service_keypair(
        keyfile_path=keyfile,
        passphrase_file=passfile,
        expected_party_id="enforcer.prod",
        expected_public_key_hex=kp.public_key_hex,
    )
    assert loaded.public_key_hex == kp.public_key_hex
    assert loaded._seed_bytes == kp._seed_bytes

    # Valid load via passphrase_env fallback
    monkeypatch.setenv("TEST_SVC_PASS", secret)
    loaded_env = load_service_keypair(
        keyfile_path=keyfile,
        passphrase_env="TEST_SVC_PASS",
        expected_party_id="enforcer.prod",
    )
    assert loaded_env.public_key_hex == kp.public_key_hex

    # Missing file, missing passphrase, wrong passphrase, wrong party_id, wrong pubkey -> AuthorityViolationError
    with pytest.raises(AuthorityViolationError):
        load_service_keypair(keyfile_path=tmp_path / "nonexistent.json", passphrase_file=passfile)
    with pytest.raises(AuthorityViolationError):
        load_service_keypair(keyfile_path=keyfile, passphrase_file=tmp_path / "no_pass.txt")
    bad_passfile = tmp_path / "bad.pass"
    bad_passfile.write_text("wrong-passphrase-1234", encoding="utf-8")
    with pytest.raises(AuthorityViolationError):
        load_service_keypair(keyfile_path=keyfile, passphrase_file=bad_passfile)
    with pytest.raises(AuthorityViolationError, match="party_id mismatch"):
        load_service_keypair(keyfile_path=keyfile, passphrase_file=passfile, expected_party_id="other.enforcer")
    with pytest.raises(AuthorityViolationError, match="public_key_hex mismatch"):
        load_service_keypair(keyfile_path=keyfile, passphrase_file=passfile, expected_public_key_hex="00" * 32)

    # Tampered keyfile AAD / party_id rejected cleanly
    bundle = json.loads(keyfile.read_text(encoding="utf-8"))
    bundle["party_id"] = "attacker"
    tampered = tmp_path / "tampered.json"
    tampered.write_text(json.dumps(bundle), encoding="utf-8")
    with pytest.raises(AuthorityViolationError):
        load_service_keypair(keyfile_path=tampered, passphrase_file=passfile)


# ---------------------------------------------------------------------------
# 2. Signed Nonce-Bound Revocation Oracle Hostile Attacks
# ---------------------------------------------------------------------------


def test_signed_revocation_oracle_blocks_forgeries_replays_swaps_and_stale_responses():
    now_dt = datetime(2026, 12, 18, 1, 0, tzinfo=timezone.utc)
    enf_kp = PartyKeypair.generate("enforcer.oracle")
    rogue_kp = PartyKeypair.generate("attacker.oracle")
    prin_kp = PartyKeypair.generate("vivian")
    cust_kp = PartyKeypair.generate("custodian.oracle")
    llm_kp = PartyKeypair.generate("llm.oracle")

    enf = BookedDelegationEnforcer(enf_kp.party_id, enf_kp.public_key_hex, clock=lambda: now_dt)
    enf.register_party_public(prin_kp, "human")
    enf.register_party_public(cust_kp, "custodian")
    enf.register_party_public(llm_kp, "llm")

    try:
        m = BookedMandate(
            mandate_id="m-oracle-1",
            parent_mandate_id=None,
            principal_id="vivian",
            delegator_id="vivian",
            delegate_id="llm.oracle",
            delegate_type="llm",
            model_id="sofia-core",
            model_version="2026-12-18",
            configuration_hash=_sha("cfg-oracle"),
            custodian_id="custodian.oracle",
            accountable_party_id="vivian",
            reviewer_id="vivian",
            objective="Oracle test",
            instructions_hash=_sha("inst-oracle"),
            instructions_location="vault://oracle",
            instructions_disclosure_rule="Reviewer only",
            allowed_actions=("wire",),
            forbidden_actions=(),
            allowed_tools=("payment.wire",),
            allowed_data_classes=("settlement",),
            allowed_counterparties=("vendor@example.org",),
            jurisdiction="CA-MB",
            budget_cap_minor=100,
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
            revocation_conditions="Halt",
            escalation_contact="vivian",
            required_evidence=("tool_receipt",),
            definition_version="bd-v1",
        ).with_signature(prin_kp)
        enf.issue_mandate(m, ledger_signer=enf_kp)

        app = create_enforcer_app(enf, ledger_signer=enf_kp)
        client = TestClient(app)

        # 1. Valid live signed query succeeds (revoked=False); unauthenticated returns 401
        assert client.get("/mandates/m-oracle-1/revoked?nonce=unauth-1").status_code == 401
        checker = make_http_revocation_checker(
            "http://testserver",
            enforcer_public_key_hex=enf_kp.public_key_hex,
            expected_enforcer_id=enf_kp.party_id,
            caller_signer=enf_kp,
            clock=lambda: now_dt,
            http_client=client,
        )
        assert checker("m-oracle-1") is False

        # Helper to mint signed mock oracle payloads
        def _signed_resp(
            signer: PartyKeypair,
            *,
            enforcer_id: str,
            mandate_id: str,
            revoked: bool,
            nonce: str,
            checked_at: str,
        ) -> Dict[str, Any]:
            payload = {
                "enforcer_id": enforcer_id,
                "tenant_id": enf.tenant_id,
                "mandate_id": mandate_id,
                "revoked": revoked,
                "nonce": nonce,
                "checked_at_utc": checked_at,
            }
            dig = _sha256_hex(_canonical_json_dumps(payload))
            sig = sign_domain_digest(signer, DELEGATION_REVOCATION_STATUS_DOMAIN, dig)
            return {**payload, "signature_hex": sig}

        # 2. Attack A: Forged signature by rogue keypair claiming revoked=False -> FAIL CLOSED (True)
        forged_client = httpx.Client(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200,
                    json=_signed_resp(
                        rogue_kp,
                        enforcer_id=enf_kp.party_id,
                        mandate_id="m-oracle-1",
                        revoked=False,
                        nonce=req.url.params["nonce"],
                        checked_at=_utc_iso(now_dt),
                    ),
                )
            )
        )
        # 3. Attack B: Captured valid response replayed with wrong nonce -> FAIL CLOSED (True)
        replay_body = _signed_resp(
            enf_kp,
            enforcer_id=enf_kp.party_id,
            mandate_id="m-oracle-1",
            revoked=False,
            nonce="captured-old-nonce",
            checked_at=_utc_iso(now_dt),
        )
        replay_client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, json=replay_body)))
        # 4. Attack C: Cross-mandate response swap signed by real enforcer -> FAIL CLOSED (True)
        swap_client = httpx.Client(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200,
                    json=_signed_resp(
                        enf_kp,
                        enforcer_id=enf_kp.party_id,
                        mandate_id="m-other-mandate",
                        revoked=False,
                        nonce=req.url.params["nonce"],
                        checked_at=_utc_iso(now_dt),
                    ),
                )
            )
        )
        # 5. Attack D: Stale signed response (2 minutes old > 30s) -> FAIL CLOSED (True)
        stale_client = httpx.Client(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200,
                    json=_signed_resp(
                        enf_kp,
                        enforcer_id=enf_kp.party_id,
                        mandate_id="m-oracle-1",
                        revoked=False,
                        nonce=req.url.params["nonce"],
                        checked_at=_utc_iso(now_dt - timedelta(minutes=2)),
                    ),
                )
            )
        )
        # 6. Attack E: Wrong enforcer_id -> FAIL CLOSED (True)
        wrong_id_client = httpx.Client(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200,
                    json=_signed_resp(
                        enf_kp,
                        enforcer_id="enforcer.spoofed",
                        mandate_id="m-oracle-1",
                        revoked=False,
                        nonce=req.url.params["nonce"],
                        checked_at=_utc_iso(now_dt),
                    ),
                )
            )
        )
        try:
            for hostile_http in (forged_client, replay_client, swap_client, stale_client, wrong_id_client):
                hostile_checker = make_http_revocation_checker(
                    "http://mitm",
                    enforcer_public_key_hex=enf_kp.public_key_hex,
                    expected_enforcer_id=enf_kp.party_id,
                    max_response_age_seconds=30,
                    clock=lambda: now_dt,
                    http_client=hostile_http,
                )
                assert hostile_checker("m-oracle-1") is True
        finally:
            for c in (forged_client, replay_client, swap_client, stale_client, wrong_id_client):
                c.close()
    finally:
        enf.close()


# ---------------------------------------------------------------------------
# 3. Full Cold-Restart Continuity Across Persistent DBs & Encrypted Keyfiles
# ---------------------------------------------------------------------------


def test_cold_restart_continuity_with_persistent_encrypted_keys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    enf_keyfile = tmp_path / "enforcer.key.json"
    enf_passfile = tmp_path / "enforcer.passphrase"
    tool_keyfile = tmp_path / "tool.key.json"
    tool_passfile = tmp_path / "tool.passphrase"
    enf_passfile.write_text("enforcer-passphrase-sweetbrier-node2", encoding="utf-8")
    tool_passfile.write_text("tool-gateway-passphrase-sweetbrier-node2", encoding="utf-8")

    enf_kp = provision_service_keyfile("enforcer.prod", enf_keyfile, enf_passfile.read_text(encoding="utf-8"))
    tool_kp = provision_service_keyfile("tool.gateway", tool_keyfile, tool_passfile.read_text(encoding="utf-8"))
    enf_pub_sha = hashlib.sha256(bytes.fromhex(enf_kp.public_key_hex)).hexdigest()

    cp_db = tmp_path / "checkpoints.db"
    enf_db = tmp_path / "delegation.db"
    tool_db = tmp_path / "tool.db"

    monkeypatch.setenv("CHECKPOINT_DB_PATH", str(cp_db))
    monkeypatch.setenv("PINNED_GATE_PUBLIC_KEY_HEX", enf_kp.public_key_hex)
    monkeypatch.setenv("PINNED_GATE_PUBKEY_SHA256", enf_pub_sha)
    monkeypatch.setenv("ENFORCER_ID", "enforcer.prod")
    monkeypatch.setenv("ENFORCER_DB_PATH", str(enf_db))
    monkeypatch.setenv("ENFORCER_KEYFILE_PATH", str(enf_keyfile))
    monkeypatch.setenv("ENFORCER_KEY_PASSPHRASE_FILE", str(enf_passfile))
    monkeypatch.setenv("ENFORCER_PUBLIC_KEY_HEX", enf_kp.public_key_hex)
    monkeypatch.setenv("TOOL_DB_PATH", str(tool_db))
    monkeypatch.setenv("TOOL_NAME", "payment.wire")
    monkeypatch.setenv("TOOL_PARTY_ID", "tool.gateway")
    monkeypatch.setenv("TOOL_KEYFILE_PATH", str(tool_keyfile))
    monkeypatch.setenv("TOOL_KEY_PASSPHRASE_FILE", str(tool_passfile))
    monkeypatch.setenv("TOOL_PUBLIC_KEY_HEX", tool_kp.public_key_hex)
    monkeypatch.setenv("ENFORCER_URL", "http://enforcer:8000")

    # Boot 1: verify ASGI factories load exact persistent identities cleanly
    cp_app_1 = build_checkpoint_asgi()
    enf_app_1 = build_enforcer_asgi()
    gw_app_1 = build_tool_gateway_asgi()
    assert TestClient(cp_app_1).get("/health").json()["status"] == "ok"
    assert TestClient(enf_app_1).get("/health").json()["enforcer_id"] == "enforcer.prod"
    assert TestClient(gw_app_1).get("/health").json()["tool_name"] == "payment.wire"

    # Populate persistent ledger + capability token before simulated restart
    t0 = datetime.now(timezone.utc) - timedelta(seconds=10)
    prin_kp = PartyKeypair.generate("vivian")
    cust_kp = PartyKeypair.generate("custodian.restart")
    llm_kp = PartyKeypair.generate("llm.restart")

    from booked_delegation import CapabilityProtectedTool
    from cathedral_11e_adapter import ExternalCheckpointVerifier

    ver_1 = ExternalCheckpointVerifier(enf_pub_sha, pinned_gate_public_key_hex=enf_kp.public_key_hex, db_path=cp_db)
    cp_client_1 = TestClient(build_checkpoint_asgi())
    remote_cp_1 = RemoteCheckpointClient("http://testserver", caller_signer=enf_kp, http_client=cp_client_1)
    enf_1 = BookedDelegationEnforcer("enforcer.prod", enf_kp.public_key_hex, db_path=enf_db, checkpoint_verifier=remote_cp_1)
    enf_1.register_party_public(prin_kp, "human")
    enf_1.register_party_public(cust_kp, "custodian")
    enf_1.register_party_public(llm_kp, "llm")
    enf_1.register_party_public(tool_kp, "tool", bound_tool_name="payment.wire")

    m = BookedMandate(
        mandate_id="m-restart-1",
        parent_mandate_id=None,
        principal_id="vivian",
        delegator_id="vivian",
        delegate_id="llm.restart",
        delegate_type="llm",
        model_id="sofia-core",
        model_version="2026-12-18",
        configuration_hash=_sha("cfg-restart"),
        custodian_id="custodian.restart",
        accountable_party_id="vivian",
        reviewer_id="vivian",
        objective="Survive container restart",
        instructions_hash=_sha("inst-restart"),
        instructions_location="vault://restart",
        instructions_disclosure_rule="Reviewer only",
        allowed_actions=("wire_transfer",),
        forbidden_actions=(),
        allowed_tools=("payment.wire",),
        allowed_data_classes=("settlement",),
        allowed_counterparties=("vendor@example.org",),
        jurisdiction="CA-MB",
        budget_cap_minor=500,
        unit="CAD_CENTS",
        limits=RateCountLimits(5, 5, 60),
        valid_from=_utc_iso(t0 - timedelta(minutes=5)),
        valid_until=_utc_iso(t0 + timedelta(hours=1)),
        review_gates=(),
        require_inspection_evidence=True,
        require_external_receipt=True,
        allow_subdelegation=False,
        max_subdelegation_depth=0,
        in_flight_policy="halt",
        revocation_conditions="Halt",
        escalation_contact="vivian",
        required_evidence=("tool_receipt",),
        definition_version="bd-v1",
    ).with_signature(prin_kp)
    enf_1.issue_mandate(m, ledger_signer=enf_kp)
    enf_1.activate_mandate(
        ActivationReceipt(
            mandate_id=m.mandate_id,
            delegate_id=m.delegate_id,
            delegate_type=m.delegate_type,
            acceptance_mode="runtime_binding_non_consent",
            model_id=m.model_id,
            model_version=m.model_version,
            configuration_hash=m.configuration_hash,
            bound_tools=("payment.wire",),
            credential_set_hash=_sha("creds-restart"),
            enforcer_id=enf_1.enforcer_id,
            activated_at=_utc_iso(datetime.now(timezone.utc)),
            signer_id=enf_1.enforcer_id,
        ).with_signature(enf_kp),
        ledger_signer=enf_kp,
    )
    params = b'{"amt":50}'
    art = b"wire-restart"
    tok = enf_1.propose_and_mint_lease(
        ActionProposal(
            action_id="act-restart-1",
            mandate_id="m-restart-1",
            actor_id="llm.restart",
            proposed_action="wire_transfer",
            tool_name="payment.wire",
            data_class="settlement",
            counterparty="vendor@example.org",
            jurisdiction="CA-MB",
            parameters_hash=hashlib.sha256(params).hexdigest(),
            artifact_hash=hashlib.sha256(art).hexdigest(),
            expected_external_effect="Persist across restart",
            estimated_cost_minor=50,
            runtime_model_id=m.model_id,
            runtime_model_version=m.model_version,
            runtime_configuration_hash=m.configuration_hash,
            runtime_credential_set_hash=_sha("creds-restart"),
        ),
        enforcer_signer=enf_kp,
    )
    enf_1.close()
    ver_1._conn.close()

    # Boot 2 (cold restart): restore keypairs from encrypted keyfiles + reopen SQLite DBs!
    enf_kp_2 = load_service_keypair(
        keyfile_path=enf_keyfile,
        passphrase_file=enf_passfile,
        expected_party_id="enforcer.prod",
        expected_public_key_hex=enf_kp.public_key_hex,
    )
    tool_kp_2 = load_service_keypair(
        keyfile_path=tool_keyfile,
        passphrase_file=tool_passfile,
        expected_party_id="tool.gateway",
        expected_public_key_hex=tool_kp.public_key_hex,
    )
    cp_http_2 = TestClient(build_checkpoint_asgi())
    remote_cp_2 = RemoteCheckpointClient("http://testserver", caller_signer=enf_kp_2, http_client=cp_http_2)
    enf_2 = BookedDelegationEnforcer("enforcer.prod", enf_kp_2.public_key_hex, db_path=enf_db, checkpoint_verifier=remote_cp_2)
    enf_http_2 = TestClient(create_enforcer_app(enf_2, ledger_signer=enf_kp_2))

    rev_checker_2 = make_http_revocation_checker(
        "http://testserver",
        enforcer_public_key_hex=enf_kp_2.public_key_hex,
        expected_enforcer_id="enforcer.prod",
        caller_signer=tool_kp_2,
        http_client=enf_http_2,
    )
    tool_2 = CapabilityProtectedTool(
        "payment.wire",
        tool_kp_2,
        enf_kp_2.public_key_hex,
        db_path=tool_db,
        revocation_checker=rev_checker_2,
        require_parameters_bytes=True,
    )
    from infra.services.tool_gateway_service import create_tool_gateway_app
    gw_http_2 = TestClient(create_tool_gateway_app(tool_2))
    try:
        # Post-restart gateway accepts pre-restart token signed by persistent enforcer keypair!
        inv_resp = gw_http_2.post(
            "/invoke",
            json={
                "token": tok.payload_dict() | {"signature_hex": tok.signature_hex},
                "payload_b64": base64.b64encode(art).decode("ascii"),
                "parameters_b64": base64.b64encode(params).decode("ascii"),
                "actual_cost_minor": 50,
            },
        )
        assert inv_resp.status_code == 200
        # Record receipt using ExternalExecutionReceipt from persistent restarted tool identity!
        from booked_delegation import ExternalExecutionReceipt
        r_data = inv_resp.json()
        enf_2.record_execution_receipt(
            ExternalExecutionReceipt(
                lease_id=r_data["lease_id"],
                action_id=r_data["action_id"],
                mandate_id=r_data["mandate_id"],
                tool_name=r_data["tool_name"],
                tool_party_id=r_data["tool_party_id"],
                tool_tx_id=r_data["tool_tx_id"],
                parameters_hash=r_data["parameters_hash"],
                artifact_hash=r_data["artifact_hash"],
                counterparty=r_data["counterparty"],
                actual_cost_minor=r_data["actual_cost_minor"],
                result_hash=r_data["result_hash"],
                executed_at=r_data["executed_at"],
                signature_hex=r_data["signature_hex"],
            ),
            ledger_signer=enf_kp_2,
        )
        audit = enf_2.audit_book(protected_tools=(tool_2,))
        assert audit["ledger_integrity_ok"] is True
        assert audit["checkpoint_ok"] is True
        assert audit["sidecar_parity_ok"] is True
        assert audit["off_the_books_clean"] is True
        assert audit["all_ok"] is True
    finally:
        tool_2.close()
        enf_2.close()


# ---------------------------------------------------------------------------
# 4. Option 2 Hygiene & CFG Soundness Gate Across All 5 Services Modules
# ---------------------------------------------------------------------------


def test_key_custody_hygiene_compose_secrets_and_cfg_gate():
    infra_dir = _BOOK_DIR / "infra"
    entrypoints_src = (infra_dir / "services" / "asgi_entrypoints.py").read_text(encoding="utf-8")
    assert "PartyKeypair.generate" not in entrypoints_src

    compose = yaml.safe_load((infra_dir / "docker-compose.yml").read_text(encoding="utf-8"))
    enf_svc = compose["services"]["enforcer"]
    gw_svc = compose["services"]["tool-gateway"]
    assert enf_svc["environment"]["ENFORCER_KEYFILE_PATH"] == "/run/secrets/enforcer.key.json"
    assert enf_svc["environment"]["ENFORCER_KEY_PASSPHRASE_FILE"] == "/run/secrets/enforcer.passphrase"
    assert "enforcer_keys:/run/secrets:ro" in enf_svc["volumes"]
    assert gw_svc["environment"]["TOOL_KEYFILE_PATH"] == "/run/secrets/tool.key.json"
    assert gw_svc["environment"]["TOOL_KEY_PASSPHRASE_FILE"] == "/run/secrets/tool.passphrase"
    assert "tool_keys:/run/secrets:ro" in gw_svc["volumes"]

    if audit_source is not None:
        for svc_py in sorted((infra_dir / "services").glob("*.py")):
            diags = audit_source(svc_py.read_text(encoding="utf-8"), label=svc_py.name)
            assert [d.name for d in diags if d.has_k4_minor] == [], f"K4 minor in {svc_py.name}"
            assert [d.name for d in diags if d.ludics_class.startswith("OMEGA")] == [], f"OMEGA trap in {svc_py.name}"
