#!/usr/bin/env python3
"""
Hostile QA Suite for Persistent SQLite-WAL Causal Owned-Storage VASS HTTP Service.

Covers:
  1. Full lifecycle: reserve -> commit -> challenge (RED / PROVER) + WAL pragmas
  2. Crash-reload from SQLite WAL preserving state, receipts, slabs, and proofs
  3. Principal-only /vass/forgive (valid passes; owner self-forgive, forged, & replayed sigs -> 403)
  4. Append-only triggers block UPDATE/DELETE; tampered DB fails closed on reload (RuntimeError)
  5. Tampered challenge response, tampered chain, and HTTP errors yield CONFLICT / OPPONENT
  6. code_unfucker.audit_source CFG soundness gate (0 K4 minors, 0 OMEGA traps)
"""
from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
import sqlite3
import sys
from typing import Any, Dict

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

from booked_delegation import AuthorityViolationError  # noqa: E402
try:
    from code_unfucker import audit_source  # noqa: E402
except ImportError:
    audit_source = None  # type: ignore[assignment]
from infra.services.storage_vass_service import (  # noqa: E402
    PersistentCausalStorageVASS,
    RemoteStorageChallengeClient,
    create_storage_vass_app,
    sign_forgive_abort_request,
    sign_vass_request,
)
from ledger_v2 import PartyKeypair  # noqa: E402


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _signed_vass_get(
    client: TestClient,
    path: str,
    signer: PartyKeypair,
    *,
    audience: str = "storage-vass:storage.owner",
) -> Any:
    hdrs = sign_vass_request("GET", path, b"", signer=signer, audience=audience)
    return client.get(path, headers=hdrs)


def _signed_vass_post(
    client: TestClient,
    path: str,
    payload: Dict[str, Any],
    signer: PartyKeypair,
    *,
    audience: str = "storage-vass:storage.owner",
) -> Any:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    hdrs = sign_vass_request("POST", path, raw, signer=signer, audience=audience)
    hdrs["Content-Type"] = "application/json"
    return client.post(path, content=raw, headers=hdrs)


def _seed_store(db_path: Path, owner_kp: PartyKeypair, prin_kp: PartyKeypair) -> PersistentCausalStorageVASS:
    store = PersistentCausalStorageVASS(
        db_path,
        q_max=1000,
        b_max=10,
        owner_id=owner_kp.party_id,
        principal_id=prin_kp.party_id,
        owner_pub_hex=owner_kp.public_key_hex,
        principal_pub_hex=prin_kp.public_key_hex,
    )
    ts = "2026-12-18T02:00:00Z"
    store.reserve_storage(300, 5, actor_signer=owner_kp, timestamp_utc=ts)
    blocks = [f"wal-shard-{i}".encode("utf-8") for i in range(5)]
    store.commit_blocks(300, blocks, actor_signer=owner_kp, timestamp_utc=ts)
    return store


def test_1_full_lifecycle_reserve_commit_challenge_and_wal_pragmas(tmp_path: Path):
    db_path = tmp_path / "cos_lifecycle.db"
    owner_kp = PartyKeypair.generate("storage.owner")
    prin_kp = PartyKeypair.generate("vivian")
    ts = "2026-12-18T02:00:00Z"

    store = PersistentCausalStorageVASS(
        db_path,
        q_max=1000,
        b_max=10,
        owner_id=owner_kp.party_id,
        principal_id=prin_kp.party_id,
        owner_pub_hex=owner_kp.public_key_hex,
        principal_pub_hex=prin_kp.public_key_hex,
    )
    try:
        assert store._conn.execute("PRAGMA journal_mode;").fetchone()[0].lower() == "wal"
        assert store._conn.execute("PRAGMA synchronous;").fetchone()[0] == 2
        assert store._conn.execute("PRAGMA foreign_keys;").fetchone()[0] == 1

        app = create_storage_vass_app(store, owner_signer=owner_kp, principal_pub_hex=prin_kp.public_key_hex)
        client = TestClient(app)

        health = client.get("/health")
        assert health.status_code == 200
        h_json = health.json()
        assert h_json["status"] == "ok"
        assert h_json["owner_id"] == "storage.owner"
        assert h_json["principal_id"] == "vivian"
        assert h_json["owner_public_key_hex"] == owner_kp.public_key_hex
        assert h_json["step_count"] == 0

        assert client.post("/vass/reserve", json={"cost_minor": 300, "slots": 5, "timestamp_utc": ts}).status_code == 401
        res_resp = _signed_vass_post(client, "/vass/reserve", {"cost_minor": 300, "slots": 5, "timestamp_utc": ts}, owner_kp)
        assert res_resp.status_code == 200
        assert res_resp.json()["marking"]["p_owed"] == 300
        assert res_resp.json()["marking"]["p_blocks_owned"] == 5

        blocks = [f"owned-slab-block-{i}".encode("utf-8") for i in range(5)]
        assert client.post(
            "/vass/commit",
            json={"cost_minor": 300, "blocks_b64": [_b64(b) for b in blocks], "timestamp_utc": ts},
        ).status_code == 401
        com_resp = _signed_vass_post(
            client,
            "/vass/commit",
            {"cost_minor": 300, "blocks_b64": [_b64(b) for b in blocks], "timestamp_utc": ts},
            owner_kp,
        )
        assert com_resp.status_code == 200
        assert com_resp.json()["marking"]["p_committed"] == 300
        assert com_resp.json()["marking"]["p_owed"] == 0

        assert client.get("/vass/chain").status_code == 401
        assert (
            client.post(
                "/vass/challenge",
                json={"verifier_id": "a", "target_step_no": 2, "block_indices": [0], "nonce": "n1"},
            ).status_code
            == 401
        )
        chain_resp = _signed_vass_get(client, "/vass/chain", prin_kp)
        assert chain_resp.status_code == 200
        chain_data = chain_resp.json()
        assert chain_data["verify_report"]["ok"] is True
        assert len(chain_data["receipts"]) == 2
        assert chain_data["q_max"] == 1000
        assert chain_data["b_max"] == 10

        verifier_client = RemoteStorageChallengeClient(
            "http://testserver",
            expected_owner_pub_hex=owner_kp.public_key_hex,
            expected_principal_pub_hex=prin_kp.public_key_hex,
            caller_signer=prin_kp,
            http_client=client,
        )
        verdict = verifier_client.challenge_step("auditor.1", 2, [0, 2, 4])
        assert verdict.belnap_value == "RED"
        assert verdict.winner == "PROVER"
        assert verdict.reasons == ("verified_owned_storage_challenge",)
    finally:
        store.close()


def test_2_crash_reload_from_sqlite_wal_preserves_state_and_proofs(tmp_path: Path):
    db_path = tmp_path / "cos_reload.db"
    owner_kp = PartyKeypair.generate("storage.owner")
    prin_kp = PartyKeypair.generate("vivian")
    ts = "2026-12-18T02:05:00Z"

    store1 = _seed_store(db_path, owner_kp, prin_kp)
    head_before = store1.head_causal_hash
    marking_before = dict(store1.marking)
    receipts_before = list(store1.receipts)
    store1.close()

    store2 = PersistentCausalStorageVASS(db_path)
    try:
        assert store2.head_causal_hash == head_before
        assert store2.marking == marking_before
        assert store2.receipts == receipts_before

        app2 = create_storage_vass_app(store2, owner_signer=owner_kp, principal_pub_hex=prin_kp.public_key_hex)
        http2 = TestClient(app2)
        remote = RemoteStorageChallengeClient(
            "http://testserver",
            expected_owner_pub_hex=owner_kp.public_key_hex,
            expected_principal_pub_hex=prin_kp.public_key_hex,
            caller_signer=prin_kp,
            http_client=http2,
        )
        verdict = remote.challenge_step("auditor.reload", 2, [1, 3])
        assert verdict.belnap_value == "RED"
        assert verdict.winner == "PROVER"

        # Additional reserve + principal-signed forgive persists across a second reload
        assert _signed_vass_post(http2, "/vass/reserve", {"cost_minor": 100, "slots": 2, "timestamp_utc": ts}, owner_kp).status_code == 200
        chain = _signed_vass_get(http2, "/vass/chain", prin_kp).json()
        sig = sign_forgive_abort_request(
            step_no=len(chain["receipts"]) + 1,
            prev_causal_hash=chain["head_causal_hash"],
            current_marking=chain["marking"],
            cost_minor=100,
            slots=2,
            timestamp_utc=ts,
            principal_signer=prin_kp,
        )
        forg = http2.post(
            "/vass/forgive",
            json={
                "cost_minor": 100,
                "slots": 2,
                "timestamp_utc": ts,
                "principal_signature_hex": sig,
                "actor_id": prin_kp.party_id,
            },
        )
        assert forg.status_code == 200
        final_head = forg.json()["head_causal_hash"]
    finally:
        store2.close()

    store3 = PersistentCausalStorageVASS(
        db_path,
        q_max=1000,
        b_max=10,
        owner_id=owner_kp.party_id,
        principal_id=prin_kp.party_id,
        owner_pub_hex=owner_kp.public_key_hex,
        principal_pub_hex=prin_kp.public_key_hex,
    )
    try:
        assert len(store3.receipts) == 4
        assert store3.head_causal_hash == final_head
        assert store3.marking["p_forgiven"] == 100
        assert store3.marking["p_committed"] == 300
    finally:
        store3.close()


def test_3_principal_only_forgive_rejects_owner_forged_and_replayed_sigs_403(tmp_path: Path):
    db_path = tmp_path / "cos_forgive.db"
    owner_kp = PartyKeypair.generate("storage.owner")
    prin_kp = PartyKeypair.generate("vivian")
    rogue_kp = PartyKeypair.generate("rogue.actor")
    ts = "2026-12-18T02:10:00Z"

    store = PersistentCausalStorageVASS(
        db_path,
        q_max=500,
        b_max=6,
        owner_id=owner_kp.party_id,
        principal_id=prin_kp.party_id,
        owner_pub_hex=owner_kp.public_key_hex,
        principal_pub_hex=prin_kp.public_key_hex,
    )
    try:
        with pytest.raises(AuthorityViolationError):
            create_storage_vass_app(store, owner_signer=rogue_kp, principal_pub_hex=prin_kp.public_key_hex)
        with pytest.raises(AuthorityViolationError):
            create_storage_vass_app(store, owner_signer=owner_kp, principal_pub_hex=rogue_kp.public_key_hex)

        app = create_storage_vass_app(store, owner_signer=owner_kp, principal_pub_hex=prin_kp.public_key_hex)
        client = TestClient(app)
        assert _signed_vass_post(client, "/vass/reserve", {"cost_minor": 200, "slots": 3, "timestamp_utc": ts}, owner_kp).status_code == 200

        chain1 = _signed_vass_get(client, "/vass/chain", prin_kp).json()
        # Owner self-forgive (both actor_id=owner and forged actor_id=principal signed by owner) -> 403
        owner_sig = sign_forgive_abort_request(
            step_no=2,
            prev_causal_hash=chain1["head_causal_hash"],
            current_marking=chain1["marking"],
            cost_minor=200,
            slots=3,
            timestamp_utc=ts,
            principal_signer=owner_kp,
        )
        r_self = client.post(
            "/vass/forgive",
            json={
                "cost_minor": 200,
                "slots": 3,
                "timestamp_utc": ts,
                "principal_signature_hex": owner_sig,
                "actor_id": owner_kp.party_id,
            },
        )
        assert r_self.status_code == 403

        r_forged = client.post(
            "/vass/forgive",
            json={
                "cost_minor": 200,
                "slots": 3,
                "timestamp_utc": ts,
                "principal_signature_hex": owner_sig,
                "actor_id": prin_kp.party_id,
            },
        )
        assert r_forged.status_code == 403

        # Valid principal signature passes
        prin_sig = sign_forgive_abort_request(
            step_no=2,
            prev_causal_hash=chain1["head_causal_hash"],
            current_marking=chain1["marking"],
            cost_minor=200,
            slots=3,
            timestamp_utc=ts,
            principal_signer=prin_kp,
        )
        r_ok = client.post(
            "/vass/forgive",
            json={
                "cost_minor": 200,
                "slots": 3,
                "timestamp_utc": ts,
                "principal_signature_hex": prin_sig,
                "actor_id": prin_kp.party_id,
            },
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["marking"]["p_forgiven"] == 200
        assert r_ok.json()["marking"]["p_quota"] == 500

        # Replay of earlier principal signature on a fresh reservation -> 403
        assert _signed_vass_post(client, "/vass/reserve", {"cost_minor": 200, "slots": 3, "timestamp_utc": ts}, owner_kp).status_code == 200
        r_replay = client.post(
            "/vass/forgive",
            json={
                "cost_minor": 200,
                "slots": 3,
                "timestamp_utc": ts,
                "principal_signature_hex": prin_sig,
                "actor_id": prin_kp.party_id,
            },
        )
        assert r_replay.status_code == 403
    finally:
        store.close()


def _raw_tamper_sql(db_path: Path, sql_statements: tuple[str, ...]) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        for stmt in sql_statements:
            conn.execute(stmt)
        conn.commit()
    finally:
        conn.close()


def test_4_append_only_triggers_and_tampered_db_fail_closed_on_reload(tmp_path: Path):
    owner_kp = PartyKeypair.generate("storage.owner")
    prin_kp = PartyKeypair.generate("vivian")

    # A. Append-only triggers block direct UPDATE/DELETE, and receipt tamper fails reload
    db_rec = tmp_path / "tamper_receipt.db"
    s1 = _seed_store(db_rec, owner_kp, prin_kp)
    with pytest.raises(sqlite3.DatabaseError, match="append-only cos_receipts"):
        s1._conn.execute("UPDATE cos_receipts SET actor_id = 'evil' WHERE step_no = 1")
    with pytest.raises(sqlite3.DatabaseError, match="append-only cos_receipts"):
        s1._conn.execute("DELETE FROM cos_receipts WHERE step_no = 2")
    with pytest.raises(sqlite3.DatabaseError, match="append-only cos_slabs"):
        s1._conn.execute("UPDATE cos_slabs SET block_bytes = X'deadbeef' WHERE step_no = 2 AND block_index = 0")
    with pytest.raises(sqlite3.DatabaseError, match="append-only cos_slabs"):
        s1._conn.execute("DELETE FROM cos_slabs WHERE step_no = 2")
    s1.close()

    _raw_tamper_sql(
        db_rec,
        (
            "DROP TRIGGER cos_receipts_no_update;",
            "UPDATE cos_receipts SET slab_root_sha256 = '" + ("f" * 64) + "' WHERE step_no = 2;",
        ),
    )
    with pytest.raises(RuntimeError):
        PersistentCausalStorageVASS(db_rec)

    # B. Tampered cos_slabs block_bytes fails reload with RuntimeError
    db_slab = tmp_path / "tamper_slab.db"
    s2 = _seed_store(db_slab, owner_kp, prin_kp)
    s2.close()
    _raw_tamper_sql(
        db_slab,
        (
            "DROP TRIGGER cos_slabs_no_update;",
            "UPDATE cos_slabs SET block_bytes = X'00112233' WHERE step_no = 2 AND block_index = 1;",
        ),
    )
    with pytest.raises(RuntimeError):
        PersistentCausalStorageVASS(db_slab)

    # C. Tampered cos_meta fails reload with RuntimeError
    db_meta = tmp_path / "tamper_meta.db"
    s3 = _seed_store(db_meta, owner_kp, prin_kp)
    s3.close()
    with pytest.raises(RuntimeError):
        PersistentCausalStorageVASS(db_meta, q_max=9999)


def _mock_client_with_mutations(
    app: Any,
    *,
    signer: PartyKeypair,
    chain_mutator: Any = None,
    challenge_mutator: Any = None,
    force_status: int | None = None,
) -> httpx.Client:
    tc = TestClient(app)

    def _handler(request: httpx.Request) -> httpx.Response:
        if force_status is not None:
            return httpx.Response(force_status, json={"detail": "forced outage"})
        if request.method == "GET" and request.url.path == "/vass/chain":
            payload: Dict[str, Any] = copy.deepcopy(_signed_vass_get(tc, "/vass/chain", signer).json())
            if chain_mutator is not None:
                chain_mutator(payload)
            return httpx.Response(200, json=payload)
        if request.method == "POST" and request.url.path == "/vass/challenge":
            req_body = json.loads(request.content.decode("utf-8"))
            resp = _signed_vass_post(tc, "/vass/challenge", req_body, signer)
            payload = copy.deepcopy(resp.json())
            if challenge_mutator is not None:
                challenge_mutator(payload)
            return httpx.Response(resp.status_code, json=payload)
        return httpx.Response(404, json={"detail": "not found"})

    return httpx.Client(transport=httpx.MockTransport(_handler))


def test_5_tampered_challenge_response_and_http_errors_yield_conflict_opponent(tmp_path: Path):
    db_path = tmp_path / "cos_tamper_http.db"
    owner_kp = PartyKeypair.generate("storage.owner")
    prin_kp = PartyKeypair.generate("vivian")
    store = _seed_store(db_path, owner_kp, prin_kp)
    try:
        app = create_storage_vass_app(store, owner_signer=owner_kp, principal_pub_hex=prin_kp.public_key_hex)

        # Bad input HTTP status codes (409 over-quota, 400 bad base64)
        tc = TestClient(app)
        assert _signed_vass_post(tc, "/vass/reserve", {"cost_minor": 99999, "slots": 1, "timestamp_utc": "2026-12-18T02:00:00Z"}, owner_kp).status_code == 409
        assert _signed_vass_post(tc, "/vass/commit", {"cost_minor": 10, "blocks_b64": ["not-valid-b64!"], "timestamp_utc": "2026-12-18T02:00:00Z"}, owner_kp).status_code == 400

        # 5a. Tampered block_bytes_b64 in challenge response -> CONFLICT / OPPONENT
        def _tamper_block(p: Dict[str, Any]) -> None:
            p["proofs"][0]["block_bytes_b64"] = _b64(b"forged-block")

        c_blk = _mock_client_with_mutations(app, signer=prin_kp, challenge_mutator=_tamper_block)
        try:
            v_blk = RemoteStorageChallengeClient(
                "http://mock-vass",
                expected_owner_pub_hex=owner_kp.public_key_hex,
                caller_signer=prin_kp,
                http_client=c_blk,
            ).challenge_step("auditor.1", 2, [0])
            assert v_blk.belnap_value == "CONFLICT"
            assert v_blk.winner == "OPPONENT"
        finally:
            c_blk.close()

        # 5b. Tampered signature_hex -> CONFLICT / OPPONENT
        def _tamper_sig(p: Dict[str, Any]) -> None:
            p["signature_hex"] = "00" * 64

        c_sig = _mock_client_with_mutations(app, signer=prin_kp, challenge_mutator=_tamper_sig)
        try:
            v_sig = RemoteStorageChallengeClient(
                "http://mock-vass",
                expected_owner_pub_hex=owner_kp.public_key_hex,
                caller_signer=prin_kp,
                http_client=c_sig,
            ).challenge_step("auditor.1", 2, [0])
            assert v_sig.belnap_value == "CONFLICT"
            assert v_sig.winner == "OPPONENT"
            assert "invalid_owner_signature" in v_sig.reasons
        finally:
            c_sig.close()

        # 5c. Nonce mismatch -> CONFLICT / OPPONENT
        def _tamper_nonce(p: Dict[str, Any]) -> None:
            p["nonce"] = "stale-replayed-nonce"

        c_nonce = _mock_client_with_mutations(app, signer=prin_kp, challenge_mutator=_tamper_nonce)
        try:
            v_nonce = RemoteStorageChallengeClient(
                "http://mock-vass",
                expected_owner_pub_hex=owner_kp.public_key_hex,
                caller_signer=prin_kp,
                http_client=c_nonce,
            ).challenge_step("auditor.1", 2, [0])
            assert v_nonce.belnap_value == "CONFLICT"
            assert v_nonce.winner == "OPPONENT"
            assert "nonce_mismatch" in v_nonce.reasons
        finally:
            c_nonce.close()

        # 5d. Tampered /vass/chain receipt -> CONFLICT / OPPONENT
        def _tamper_chain(p: Dict[str, Any]) -> None:
            p["receipts"][1]["marking_after"]["p_committed"] = 999999

        c_chain = _mock_client_with_mutations(app, signer=prin_kp, chain_mutator=_tamper_chain)
        try:
            v_chain = RemoteStorageChallengeClient(
                "http://mock-vass",
                expected_owner_pub_hex=owner_kp.public_key_hex,
                caller_signer=prin_kp,
                http_client=c_chain,
            ).challenge_step("auditor.1", 2, [0])
            assert v_chain.belnap_value == "CONFLICT"
            assert v_chain.winner == "OPPONENT"
        finally:
            c_chain.close()

        # 5e. HTTP 503 outage -> CONFLICT / OPPONENT
        c_down = _mock_client_with_mutations(app, signer=prin_kp, force_status=503)
        try:
            v_down = RemoteStorageChallengeClient(
                "http://mock-vass",
                expected_owner_pub_hex=owner_kp.public_key_hex,
                caller_signer=prin_kp,
                http_client=c_down,
            ).challenge_step("auditor.1", 2, [0])
            assert v_down.belnap_value == "CONFLICT"
            assert v_down.winner == "OPPONENT"
        finally:
            c_down.close()
    finally:
        store.close()


def test_6_code_unfucker_cfg_soundness_gate():
    if audit_source is None:
        pytest.skip("optional sibling repo locus_solum/code_unfucker not present")
    svc_path = _BOOK_DIR / "infra" / "services" / "storage_vass_service.py"
    test_path = Path(__file__).resolve()
    for target in (svc_path, test_path):
        diags = audit_source(target.read_text(encoding="utf-8"), label=target.name)
        assert [d.name for d in diags if d.has_k4_minor] == [], f"K4 minor in {target.name}"
        assert [d.name for d in diags if d.ludics_class.startswith("OMEGA")] == [], f"OMEGA trap in {target.name}"
