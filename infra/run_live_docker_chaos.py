#!/usr/bin/env python3
"""
Live 5-Container Docker Build, Encrypted Key Provisioning, PostgreSQL 16 Trigger/Role +
pg_backend.py Live Verification, 4-Network Isolation Probe, Owned-Storage VASS HTTP +
SIGKILL Chaos Test.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from typing import Any, Dict, Mapping, Optional

_INFRA_DIR = Path(__file__).resolve().parent
_BOOK_DIR = _INFRA_DIR.parent
if str(_BOOK_DIR) not in sys.path:
    sys.path.insert(0, str(_BOOK_DIR))

from infra.services.key_custody import provision_service_keyfile  # noqa: E402
from infra.services.storage_vass_service import sign_forgive_abort_request  # noqa: E402
from ledger_v2 import PartyKeypair  # noqa: E402


_PROBE_BLOCKED_SCRIPT = """
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
try:
    s = socket.create_connection((host, port), timeout=1.5)
    s.close()
    sys.exit(2)
except OSError:
    sys.exit(0)
"""

_PG_BACKEND_LIVE_SCRIPT = """
from datetime import datetime, timezone
import sys
import psycopg

sys.path.insert(0, "/app")
from infra.pg_backend import (
    PostgresBookV2Store,
    PostgresCheckpointStore,
    PostgresRecursiveLimitChecker,
    PostgresToolStore,
    open_serializable_connection,
)

dsn = sys.argv[1]
tenant = sys.argv[2]
now_dt = datetime(2026, 12, 18, 2, 0, tzinfo=timezone.utc)
factory = lambda: open_serializable_connection(dsn)

book = PostgresBookV2Store(factory, tenant_id=tenant)
trig = book.verify_append_only_triggers()
assert trig["ok"] is True, f"Trigger check failed: {trig}"
assert trig["trigger_count"] >= 13

e1 = book.append_entry(
    f"e-{tenant}-1",
    "acct.cash",
    "acct.owed",
    1200,
    "CAD_CENTS",
    now_dt,
    "GENESIS",
    "{}",
    "a" * 64,
    "{}",
)
e2 = book.append_entry(
    f"e-{tenant}-2",
    "acct.cash",
    "acct.owed",
    300,
    "CAD_CENTS",
    now_dt,
    "GENESIS",
    "{}",
    "b" * 64,
    "{}",
)
entries = book.list_entries()
assert len(entries) == 2
assert [e["seq_no"] for e in entries] == [1, 2]
assert entries[1]["prev_chain_hash"] == entries[0]["chain_hash"]
assert type(entries[0]["amount_minor"]) is int

book.upsert_obligation(e1["entry_id"], 1200, 200, "PARTIAL", "[]")
obs = book.list_obligations()
assert len(obs) == 1 and obs[0]["discharged_minor"] == 200

cp = PostgresCheckpointStore(factory, tenant_id=tenant)
cp.record_anchor(
    seq_no=1,
    tip_entry_id=e1["entry_id"],
    tip_receipt_sha256="a" * 64,
    tip_chain_hash=e1["chain_hash"],
    open_obligations_count=1,
    open_obligations_minor=1000,
    gate_pubkey_sha256="c" * 64,
    anchored_at_utc=now_dt,
)
cp.record_anchor(
    seq_no=2,
    tip_entry_id=e2["entry_id"],
    tip_receipt_sha256="b" * 64,
    tip_chain_hash=e2["chain_hash"],
    open_obligations_count=1,
    open_obligations_minor=1000,
    gate_pubkey_sha256="c" * 64,
    anchored_at_utc=now_dt,
)
assert cp.latest_anchor()["seq_no"] == 2

for bad_seq in (1, 2):
    raised = False
    try:
        cp.record_anchor(
            seq_no=bad_seq,
            tip_entry_id=e2["entry_id"],
            tip_receipt_sha256="b" * 64,
            tip_chain_hash=e2["chain_hash"],
            open_obligations_count=1,
            open_obligations_minor=1000,
            gate_pubkey_sha256="c" * 64,
            anchored_at_utc=now_dt,
        )
    except ValueError:
        raised = True
    assert raised, f"Checkpoint rollback/equivocation seq_no={bad_seq} was not refused!"

m_root = f"m-root-{tenant}"
m_child = f"m-child-{tenant}"
with factory() as conn:
    with conn.cursor() as cur:
        cur.execute(
            \"\"\"
            INSERT INTO bd_mandates (
                tenant_id, mandate_id, parent_mandate_id, depth, payload_json,
                signatures_json, digest_sha256, issued_at, book_entry_id
            ) VALUES (%s, %s, NULL, 1, '{}', '{}', %s, %s, %s)
            \"\"\",
            (tenant, m_root, "d" * 64, now_dt, e1["entry_id"]),
        )
        cur.execute(
            \"\"\"
            INSERT INTO bd_mandates (
                tenant_id, mandate_id, parent_mandate_id, depth, payload_json,
                signatures_json, digest_sha256, issued_at, book_entry_id
            ) VALUES (%s, %s, %s, 0, '{}', '{}', %s, %s, %s)
            \"\"\",
            (tenant, m_child, m_root, "e" * 64, now_dt, e2["entry_id"]),
        )
        cur.execute(
            \"\"\"
            INSERT INTO bd_actions (
                tenant_id, action_id, mandate_id, semantic_fingerprint, idempotency_key,
                lease_id, tool_name, proposed_action, counterparty, parameters_hash,
                artifact_hash, estimated_cost_minor, actual_cost_minor, unit, leased_at,
                lease_expires_at, owed_entry_id, owed_amount_minor, status, token_json
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            \"\"\",
            (
                tenant, f"act-root-{tenant}", m_root, f"fp-r-{tenant}", f"ik-r-{tenant}",
                f"lease-r-{tenant}", "payment.wire", "wire_transfer", "vendor@example.org",
                "1" * 64, "2" * 64, 300, 250, "CAD_CENTS", now_dt, now_dt,
                e1["entry_id"], 300, "SETTLED", "{}",
            ),
        )
        cur.execute(
            \"\"\"
            INSERT INTO bd_actions (
                tenant_id, action_id, mandate_id, semantic_fingerprint, idempotency_key,
                lease_id, tool_name, proposed_action, counterparty, parameters_hash,
                artifact_hash, estimated_cost_minor, actual_cost_minor, unit, leased_at,
                lease_expires_at, owed_entry_id, owed_amount_minor, status, token_json
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            \"\"\",
            (
                tenant, f"act-child-{tenant}", m_child, f"fp-c-{tenant}", f"ik-c-{tenant}",
                f"lease-c-{tenant}", "payment.wire", "wire_transfer", "vendor@example.org",
                "3" * 64, "4" * 64, 450, None, "CAD_CENTS", now_dt, now_dt,
                e2["entry_id"], 450, "LEASED", "{}",
            ),
        )

checker = PostgresRecursiveLimitChecker(factory, tenant_id=tenant)
assert checker.descendant_mandate_ids(m_root) == sorted([m_root, m_child])
total = checker.subtree_committed_minor(m_root)
assert total == 700 and type(total) is int

tstore = PostgresToolStore(factory, tenant_id=tenant)
limbo_lease = f"lease-limbo-{tenant}"
ok_lease = f"lease-ok-{tenant}"
tstore.record_consumed_lease(limbo_lease, f"act-limbo-{tenant}", m_child, "payment.wire", now_dt)
tstore.record_consumed_lease(ok_lease, f"act-ok-{tenant}", m_child, "payment.wire", now_dt)

dup_raised = False
try:
    tstore.record_consumed_lease(limbo_lease, f"act-limbo-{tenant}", m_child, "payment.wire", now_dt)
except ValueError:
    dup_raised = True
assert dup_raised, "Duplicate lease_id was not refused!"

tstore.record_execution(
    ok_lease, f"act-ok-{tenant}", m_child, "payment.wire", f"tx-{tenant}",
    "5" * 64, "6" * 64, 100, now_dt,
)
with factory() as conn:
    with conn.cursor() as cur:
        cur.execute(
            \"\"\"
            INSERT INTO bd_receipts (
                tenant_id, action_id, lease_id, mandate_id, tool_tx_id,
                payload_json, signature_hex, recorded_at, book_entry_id
            ) VALUES (%s, %s, %s, %s, %s, '{}', %s, %s, %s)
            \"\"\",
            (tenant, f"act-ok-{tenant}", ok_lease, m_child, f"tx-{tenant}", "7" * 64, now_dt, e2["entry_id"]),
        )

limbo_ids = [r["lease_id"] for r in tstore.find_crash_limbo_leases(tenant)]
assert limbo_lease in limbo_ids, f"Missing limbo lease in {limbo_ids}"
assert ok_lease not in limbo_ids, f"Receipted lease unexpectedly flagged as limbo: {limbo_ids}"

with factory() as conn:
    with conn.cursor() as cur:
        cur.execute("SAVEPOINT sp_mut")
        mut_blocked = False
        try:
            cur.execute("UPDATE entries SET amount_minor = 999 WHERE tenant_id = %s", (tenant,))
        except psycopg.errors.CheckViolation:
            mut_blocked = True
            cur.execute("ROLLBACK TO SAVEPOINT sp_mut")
        assert mut_blocked, "fn_forbid_mutation did not block UPDATE!"
        cur.execute("SELECT COUNT(*) FROM entries WHERE tenant_id = %s", (tenant,))
        assert cur.fetchone()[0] == 2

print("PG_BACKEND_LIVE_OK")
"""

_VASS_PRE_KILL_SCRIPT = """
import base64
import json
import os
import sys
import httpx

sys.path.insert(0, "/app")
from infra.services.key_custody import load_service_keypair
from infra.services.storage_vass_service import (
    RemoteStorageChallengeClient,
    sign_forgive_abort_request,
    sign_vass_request,
)
from ledger_v2 import PartyKeypair

owner_pub = sys.argv[1]
prin_pub = sys.argv[2]
base_url = "http://storage-vass:8000"
ts = "2026-12-18T02:30:00Z"

enf_kp = load_service_keypair(
    keyfile_path=os.environ["ENFORCER_KEYFILE_PATH"],
    passphrase_file=os.environ.get("ENFORCER_KEY_PASSPHRASE_FILE"),
    expected_party_id=os.environ.get("ENFORCER_ID", "enforcer.prod"),
)

def _signed_post(path, payload):
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    hdrs = sign_vass_request("POST", path, raw, signer=enf_kp, audience="storage-vass:storage.owner")
    hdrs["Content-Type"] = "application/json"
    return httpx.post(f"{base_url}{path}", content=raw, headers=hdrs, timeout=5)

h = httpx.get(f"{base_url}/health", timeout=5)
assert h.status_code == 200
hj = h.json()
assert hj["status"] == "ok" and hj["owner_public_key_hex"] == owner_pub and hj["step_count"] == 0

# Unauthenticated reserve MUST fail closed (401)
assert httpx.post(f"{base_url}/vass/reserve", json={"cost_minor": 400, "slots": 4, "timestamp_utc": ts}, timeout=5).status_code == 401

r1 = _signed_post("/vass/reserve", {"cost_minor": 400, "slots": 4, "timestamp_utc": ts})
assert r1.status_code == 200, r1.text
assert r1.json()["marking"]["p_owed"] == 400

blocks = [base64.b64encode(f"chaos-block-{i}".encode("utf-8")).decode("ascii") for i in range(4)]
c1 = _signed_post("/vass/commit", {"cost_minor": 400, "blocks_b64": blocks, "timestamp_utc": ts})
assert c1.status_code == 200, c1.text
assert c1.json()["marking"]["p_committed"] == 400 and c1.json()["marking"]["p_owed"] == 0

r2 = _signed_post("/vass/reserve", {"cost_minor": 150, "slots": 2, "timestamp_utc": ts})
assert r2.status_code == 200, r2.text

# Unauthenticated /vass/chain MUST fail closed (401)
assert httpx.get(f"{base_url}/vass/chain", timeout=5).status_code == 401
chain_hdrs = sign_vass_request("GET", "/vass/chain", b"", signer=enf_kp, audience="storage-vass:storage.owner")
chain_resp = httpx.get(f"{base_url}/vass/chain", headers=chain_hdrs, timeout=5)
assert chain_resp.status_code == 200, chain_resp.text
chain_pre = chain_resp.json()
rogue_kp = PartyKeypair.generate("principal.root")
forged_sig = sign_forgive_abort_request(
    step_no=len(chain_pre["receipts"]) + 1,
    prev_causal_hash=chain_pre["head_causal_hash"],
    current_marking=chain_pre["marking"],
    cost_minor=150,
    slots=2,
    timestamp_utc=ts,
    principal_signer=rogue_kp,
)
bad_forgive = httpx.post(
    f"{base_url}/vass/forgive",
    json={
        "cost_minor": 150,
        "slots": 2,
        "timestamp_utc": ts,
        "principal_signature_hex": forged_sig,
        "actor_id": "principal.root",
    },
    timeout=5,
)
assert bad_forgive.status_code == 403, f"Forged forgive returned {bad_forgive.status_code}"

client = RemoteStorageChallengeClient(
    base_url,
    expected_owner_pub_hex=owner_pub,
    expected_principal_pub_hex=prin_pub,
    caller_signer=enf_kp,
)
verdict = client.challenge_step("enforcer.prod", 2, [0, 2, 3])
assert verdict.belnap_value == "RED" and verdict.winner == "PROVER", f"Unexpected verdict: {verdict}"
print(json.dumps(chain_pre))
"""

_VASS_POST_KILL_SCRIPT = """
import json
import os
import secrets
import sys
import httpx

sys.path.insert(0, "/app")
from infra.services.key_custody import load_service_keypair
from infra.services.storage_vass_service import RemoteStorageChallengeClient

owner_pub = sys.argv[1]
prin_pub = sys.argv[2]
expected_steps = int(sys.argv[3])
expected_head = sys.argv[4]
expected_marking = json.loads(sys.argv[5])
base_url = "http://storage-vass:8000"

enf_kp = load_service_keypair(
    keyfile_path=os.environ["ENFORCER_KEYFILE_PATH"],
    passphrase_file=os.environ.get("ENFORCER_KEY_PASSPHRASE_FILE"),
    expected_party_id=os.environ.get("ENFORCER_ID", "enforcer.prod"),
)

h = httpx.get(f"{base_url}/health", timeout=5)
assert h.status_code == 200
hj = h.json()
assert hj["owner_public_key_hex"] == owner_pub
assert hj["step_count"] == expected_steps
assert hj["head_causal_hash"] == expected_head
assert hj["marking"] == expected_marking

client = RemoteStorageChallengeClient(
    base_url,
    expected_owner_pub_hex=owner_pub,
    expected_principal_pub_hex=prin_pub,
    caller_signer=enf_kp,
)
verdict = client.challenge_step("enforcer.prod", 2, [0, 1, 3], nonce=secrets.token_hex(16))
assert verdict.belnap_value == "RED" and verdict.winner == "PROVER", f"Post-kill verdict failed: {verdict}"
print("POST_KILL_VASS_OK")
"""


def _run_cmd(
    args: list[str],
    *,
    env: Optional[Mapping[str, str]] = None,
    input_text: Optional[str] = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        args,
        cwd=str(_INFRA_DIR),
        env=merged_env,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=300,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(args)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def _populate_secret_volume(
    image_tag: str,
    volume_name: str,
    staging_dir: Path,
    file_names: list[str],
) -> None:
    cname = f"seed-{volume_name}-{secrets.token_hex(4)}"
    _run_cmd(["docker", "volume", "create", volume_name])
    _run_cmd(
        [
            "docker",
            "create",
            "--name",
            cname,
            "--user",
            "0:0",
            "-v",
            f"{volume_name}:/secrets",
            image_tag,
            "sh",
            "-c",
            "chown -R 10001:10001 /secrets && chmod 0400 /secrets/*",
        ]
    )
    try:
        for fn in file_names:
            _run_cmd(["docker", "cp", str(staging_dir / fn), f"{cname}:/secrets/{fn}"])
        _run_cmd(["docker", "start", "-a", cname])
    finally:
        _run_cmd(["docker", "rm", "-f", cname], check=False)


def _compose_container_id(project: str, service: str) -> str:
    res = _run_cmd(["docker", "compose", "-p", project, "ps", "-q", service])
    cid = res.stdout.strip()
    if not cid:
        raise RuntimeError(f"No container id found for {project}/{service}")
    return cid


def _verify_container_hardening(project: str) -> None:
    all_services = ("postgres", "checkpoint-verifier", "enforcer", "tool-gateway", "storage-vass")
    py_services = ("checkpoint-verifier", "enforcer", "tool-gateway", "storage-vass")
    for svc in all_services:
        cid = _compose_container_id(project, svc)
        status = _run_cmd(["docker", "inspect", "-f", "{{.State.Health.Status}}", cid]).stdout.strip()
        assert status == "healthy", f"{svc} health status is {status!r}"
    for py_svc in py_services:
        cid = _compose_container_id(project, py_svc)
        uid = _run_cmd(["docker", "exec", cid, "id", "-u"]).stdout.strip()
        assert uid == "10001", f"{py_svc} uid={uid}"
        ro_probe = _run_cmd(["docker", "exec", cid, "sh", "-c", "touch /app/hack.txt 2>&1"], check=False)
        assert ro_probe.returncode != 0, f"{py_svc} allowed write to /app!"


def _verify_postgres_triggers_and_roles(project: str, pg_password: str, enforcer_db_password: str) -> None:
    pg_cid = _compose_container_id(project, "postgres")
    sql = """
\\set ON_ERROR_STOP on
SELECT count(*) AS trig_cnt FROM pg_trigger t
JOIN pg_proc p ON t.tgfoid = p.oid
WHERE p.proname = 'fn_forbid_mutation' AND NOT t.tgisinternal;

INSERT INTO entries(
    tenant_id, seq_no, entry_id, debit_account, credit_account, amount_minor, unit,
    posted_at, provenance, canonical_json, receipt_sha256, signatures_json, prev_chain_hash, chain_hash
) VALUES (
    'chaos-t1', 1, 'e-1', 'acct.a', 'acct.b', 500, 'CAD_CENTS',
    NOW(), 'GENESIS', '{}', '00', '{}', '00', 'ch-1'
);

DO $$
BEGIN
    BEGIN
        UPDATE entries SET amount_minor = 999 WHERE entry_id = 'e-1';
        RAISE EXCEPTION 'UPDATE succeeded unexpectedly!';
    EXCEPTION WHEN check_violation THEN
        RAISE NOTICE 'OK: UPDATE blocked by fn_forbid_mutation';
    END;
    BEGIN
        DELETE FROM entries WHERE entry_id = 'e-1';
        RAISE EXCEPTION 'DELETE succeeded unexpectedly!';
    EXCEPTION WHEN check_violation THEN
        RAISE NOTICE 'OK: DELETE blocked by fn_forbid_mutation';
    END;
    BEGIN
        SET LOCAL ROLE tool_role;
        PERFORM count(*) FROM entries;
        RAISE EXCEPTION 'tool_role read entries unexpectedly!';
    EXCEPTION WHEN insufficient_privilege THEN
        RAISE NOTICE 'OK: tool_role denied entries';
    END;
    BEGIN
        SET LOCAL ROLE verifier_role;
        PERFORM count(*) FROM bd_parties;
        RAISE EXCEPTION 'verifier_role read bd_parties unexpectedly!';
    EXCEPTION WHEN insufficient_privilege THEN
        RAISE NOTICE 'OK: verifier_role denied bd_parties';
    END;
END
$$;
"""
    res = _run_cmd(["docker", "exec", "-i", pg_cid, "psql", "-U", "pgadmin", "-d", "bookkeeping_11d"], input_text=sql)
    combined = res.stdout + "\n" + res.stderr
    assert "OK: UPDATE blocked by fn_forbid_mutation" in combined
    assert "OK: DELETE blocked by fn_forbid_mutation" in combined
    assert "OK: tool_role denied entries" in combined
    assert "OK: verifier_role denied bd_parties" in combined

    enf_cid = _compose_container_id(project, "enforcer")
    # Verify enforcer_role LOGIN credential works directly against Postgres 16
    role_dsn = f"postgresql://enforcer_role:{enforcer_db_password}@postgres:5432/bookkeeping_11d"
    _run_cmd(
        [
            "docker",
            "exec",
            enf_cid,
            "python",
            "-c",
            "import psycopg, sys; conn = psycopg.connect(sys.argv[1]); cur = conn.cursor(); "
            "cur.execute('SELECT current_user'); assert cur.fetchone()[0] == 'enforcer_role'; conn.close()",
            role_dsn,
        ]
    )
    dsn = f"postgresql://pgadmin:{pg_password}@postgres:5432/bookkeeping_11d"
    tenant = f"pg-live-{secrets.token_hex(4)}"
    pg_live = _run_cmd(
        ["docker", "exec", "-i", enf_cid, "python", "-", dsn, tenant],
        input_text=_PG_BACKEND_LIVE_SCRIPT,
    )
    assert "PG_BACKEND_LIVE_OK" in pg_live.stdout


def _verify_network_isolation(project: str) -> None:
    gw_cid = _compose_container_id(project, "tool-gateway")
    cp_cid = _compose_container_id(project, "checkpoint-verifier")
    sv_cid = _compose_container_id(project, "storage-vass")
    enf_cid = _compose_container_id(project, "enforcer")

    for target_host, target_port in (("postgres", "5432"), ("checkpoint-verifier", "8000"), ("storage-vass", "8000")):
        _run_cmd(["docker", "exec", gw_cid, "python", "-c", _PROBE_BLOCKED_SCRIPT, target_host, target_port])
    for target_host, target_port in (("postgres", "5432"), ("tool-gateway", "8000"), ("storage-vass", "8000")):
        _run_cmd(["docker", "exec", cp_cid, "python", "-c", _PROBE_BLOCKED_SCRIPT, target_host, target_port])
    for target_host, target_port in (("postgres", "5432"), ("checkpoint-verifier", "8000"), ("tool-gateway", "8000")):
        _run_cmd(["docker", "exec", sv_cid, "python", "-c", _PROBE_BLOCKED_SCRIPT, target_host, target_port])

    enf_check = (
        "import httpx, socket; "
        "s = socket.create_connection(('postgres', 5432), timeout=2); s.close(); "
        "assert httpx.get('http://checkpoint-verifier:8000/health', timeout=2).status_code == 200; "
        "assert httpx.get('http://tool-gateway:8000/health', timeout=2).status_code == 200; "
        "assert httpx.get('http://storage-vass:8000/health', timeout=2).status_code == 200"
    )
    _run_cmd(["docker", "exec", enf_cid, "python", "-c", enf_check])

    gw_to_enf = (
        "import httpx; "
        "r = httpx.get('http://enforcer:8000/health', timeout=2); "
        "assert r.status_code == 200 and r.json()['enforcer_id'] == 'enforcer.prod'"
    )
    _run_cmd(["docker", "exec", gw_cid, "python", "-c", gw_to_enf])


def _verify_storage_vass_and_kill_chaos(
    project: str,
    env_vars: Dict[str, str],
    enf_pub_hex: str,
    storage_pub_hex: str,
    prin_kp: PartyKeypair,
) -> None:
    enf_cid = _compose_container_id(project, "enforcer")
    gw_cid = _compose_container_id(project, "tool-gateway")
    sv_cid = _compose_container_id(project, "storage-vass")

    sv_secrets = _run_cmd(["docker", "exec", sv_cid, "ls", "-1", "/run/secrets"]).stdout.split()
    assert set(sv_secrets) == {"storage.key.json", "storage.passphrase"}

    pre_audit = _run_cmd(
        [
            "docker",
            "exec",
            enf_cid,
            "python",
            "-c",
            "import httpx, json, os, sys; sys.path.insert(0, '/app'); "
            "from infra.services.key_custody import load_service_keypair; "
            "from infra.services.request_auth import sign_http_request; "
            "assert httpx.post('http://127.0.0.1:8000/audit', timeout=5).status_code == 401; "
            "kp = load_service_keypair(keyfile_path=os.environ['ENFORCER_KEYFILE_PATH'], passphrase_file=os.environ['ENFORCER_KEY_PASSPHRASE_FILE']); "
            "aud = f\"{os.environ.get('ENFORCER_ID', 'enforcer.prod')}:{os.environ.get('ENFORCER_TENANT_ID', 'booked-delegation-v1')}\"; "
            "h = sign_http_request('POST', '/audit', b'', signer=kp, audience=aud); "
            "r = httpx.post('http://127.0.0.1:8000/audit', headers=h, timeout=5); "
            "assert r.status_code==200, r.text; print(json.dumps(r.json()))",
        ]
    )
    assert json.loads(pre_audit.stdout)["checkpoint_ok"] is True

    pre_vass = _run_cmd(
        ["docker", "exec", "-i", enf_cid, "python", "-", storage_pub_hex, prin_kp.public_key_hex],
        input_text=_VASS_PRE_KILL_SCRIPT,
    )
    chain_pre = json.loads(pre_vass.stdout)

    ts_forgive = "2026-12-18T02:35:00Z"
    valid_sig = sign_forgive_abort_request(
        step_no=len(chain_pre["receipts"]) + 1,
        prev_causal_hash=chain_pre["head_causal_hash"],
        current_marking=chain_pre["marking"],
        cost_minor=150,
        slots=2,
        timestamp_utc=ts_forgive,
        principal_signer=prin_kp,
    )
    forgive_script = (
        "import json, sys, httpx; "
        "r = httpx.post('http://storage-vass:8000/vass/forgive', "
        "json={'cost_minor': 150, 'slots': 2, 'timestamp_utc': sys.argv[1], "
        "'principal_signature_hex': sys.argv[2], 'actor_id': 'principal.root'}, timeout=5); "
        "assert r.status_code == 200, r.text; "
        "print(json.dumps(r.json()))"
    )
    forgive_res = _run_cmd(["docker", "exec", enf_cid, "python", "-c", forgive_script, ts_forgive, valid_sig])
    forgive_json = json.loads(forgive_res.stdout)
    assert forgive_json["marking"]["p_forgiven"] == 150
    assert forgive_json["marking"]["p_owed"] == 0

    _run_cmd(["docker", "kill", "--signal=SIGKILL", enf_cid, sv_cid])
    _run_cmd(["docker", "compose", "-p", project, "up", "-d", "--wait"], env=env_vars)

    enf_cid_2 = _compose_container_id(project, "enforcer")
    sv_cid_2 = _compose_container_id(project, "storage-vass")

    post_audit = _run_cmd(
        [
            "docker",
            "exec",
            enf_cid_2,
            "python",
            "-c",
            "import httpx, json, os, sys; sys.path.insert(0, '/app'); "
            "from infra.services.key_custody import load_service_keypair; "
            "from infra.services.request_auth import sign_http_request; "
            "kp = load_service_keypair(keyfile_path=os.environ['ENFORCER_KEYFILE_PATH'], passphrase_file=os.environ['ENFORCER_KEY_PASSPHRASE_FILE']); "
            "aud = f\"{os.environ.get('ENFORCER_ID', 'enforcer.prod')}:{os.environ.get('ENFORCER_TENANT_ID', 'booked-delegation-v1')}\"; "
            "ha = sign_http_request('POST', '/audit', b'', signer=kp, audience=aud); "
            "hr = sign_http_request('POST', '/checkpoints/reconcile', b'', signer=kp, audience=aud); "
            "a=httpx.post('http://127.0.0.1:8000/audit', headers=ha, timeout=5); assert a.status_code==200, a.text; "
            "rc=httpx.post('http://127.0.0.1:8000/checkpoints/reconcile', headers=hr, timeout=5); assert rc.status_code==200, rc.text; "
            "print(json.dumps(a.json()))",
        ]
    )
    assert json.loads(post_audit.stdout)["checkpoint_ok"] is True

    verify_signed = (
        "import os, httpx, sys; "
        "sys.path.insert(0, '/app'); "
        "from infra.services.key_custody import load_service_keypair; "
        "from infra.services.request_auth import sign_http_request; "
        "r_unauth = httpx.get('http://enforcer:8000/mandates/missing-m/revoked?nonce=chaos123', timeout=3); "
        "assert r_unauth.status_code == 401, r_unauth.text; "
        "tkp = load_service_keypair(keyfile_path=os.environ['TOOL_KEYFILE_PATH'], passphrase_file=os.environ['TOOL_KEY_PASSPHRASE_FILE']); "
        "aud = f\"{os.environ.get('ENFORCER_ID', 'enforcer.prod')}:{os.environ.get('ENFORCER_TENANT_ID', 'booked-delegation-v1')}\"; "
        "hdrs = sign_http_request('GET', '/mandates/missing-m/revoked?nonce=chaos123', b'', signer=tkp, audience=aud); "
        "r = httpx.get('http://enforcer:8000/mandates/missing-m/revoked?nonce=chaos123', headers=hdrs, timeout=3); "
        "assert r.status_code == 404, r.text"
    )
    _run_cmd(["docker", "exec", gw_cid, "python", "-c", verify_signed])

    enf_pub_check = _run_cmd(
        ["docker", "exec", enf_cid_2, "python", "-c", "import os; print(os.environ['ENFORCER_PUBLIC_KEY_HEX'])"]
    ).stdout.strip()
    assert enf_pub_check == enf_pub_hex

    sv_pub_check = _run_cmd(
        ["docker", "exec", sv_cid_2, "python", "-c", "import os; print(os.environ['STORAGE_OWNER_PUBLIC_KEY_HEX'])"]
    ).stdout.strip()
    assert sv_pub_check == storage_pub_hex

    post_vass = _run_cmd(
        [
            "docker",
            "exec",
            "-i",
            enf_cid_2,
            "python",
            "-",
            storage_pub_hex,
            prin_kp.public_key_hex,
            "4",
            forgive_json["head_causal_hash"],
            json.dumps(forgive_json["marking"]),
        ],
        input_text=_VASS_POST_KILL_SCRIPT,
    )
    assert "POST_KILL_VASS_OK" in post_vass.stdout


def main() -> int:
    project = f"eleven_11d_chaos_{secrets.token_hex(3)}"
    pg_password = secrets.token_urlsafe(18)
    enforcer_db_password = secrets.token_urlsafe(18)
    tool_db_password = secrets.token_urlsafe(18)
    verifier_db_password = secrets.token_urlsafe(18)
    build_env: Dict[str, str] = {
        "ENFORCER_PUBLIC_KEY_HEX": "build-placeholder",
        "PINNED_GATE_PUBLIC_KEY_HEX": "build-placeholder",
        "PINNED_GATE_PUBKEY_SHA256": "build-placeholder",
        "TOOL_PUBLIC_KEY_HEX": "build-placeholder",
        "STORAGE_OWNER_PUBLIC_KEY_HEX": "build-placeholder",
        "STORAGE_PRINCIPAL_PUBLIC_KEY_HEX": "build-placeholder",
        "POSTGRES_PASSWORD": pg_password,
        "ENFORCER_DB_PASSWORD": enforcer_db_password,
        "TOOL_DB_PASSWORD": tool_db_password,
        "VERIFIER_DB_PASSWORD": verifier_db_password,
    }
    _run_cmd(["docker", "compose", "-p", project, "build"], env=build_env)

    enf_img = f"{project}-enforcer"
    with tempfile.TemporaryDirectory(prefix="eleven_11d_keys_") as td:
        tmp = Path(td)
        enf_pass = secrets.token_urlsafe(24)
        tool_pass = secrets.token_urlsafe(24)
        storage_pass = secrets.token_urlsafe(24)
        (tmp / "enforcer.passphrase").write_text(enf_pass, encoding="utf-8")
        (tmp / "tool.passphrase").write_text(tool_pass, encoding="utf-8")
        (tmp / "storage.passphrase").write_text(storage_pass, encoding="utf-8")
        enf_kp = provision_service_keyfile("enforcer.prod", tmp / "enforcer.key.json", enf_pass)
        tool_kp = provision_service_keyfile("tool.gateway", tmp / "tool.key.json", tool_pass)
        storage_kp = provision_service_keyfile("storage.owner", tmp / "storage.key.json", storage_pass)
        prin_kp = PartyKeypair.generate("principal.root")

        _populate_secret_volume(enf_img, f"{project}_enforcer_keys", tmp, ["enforcer.key.json", "enforcer.passphrase"])
        _populate_secret_volume(enf_img, f"{project}_tool_keys", tmp, ["tool.key.json", "tool.passphrase"])
        _populate_secret_volume(enf_img, f"{project}_storage_keys", tmp, ["storage.key.json", "storage.passphrase"])

    # Host staging tempdir is deleted before booting containers; principal private key stays on host only!
    pub_sha = hashlib.sha256(bytes.fromhex(enf_kp.public_key_hex)).hexdigest()
    compose_env: Dict[str, str] = {
        "ENFORCER_PUBLIC_KEY_HEX": enf_kp.public_key_hex,
        "PINNED_GATE_PUBLIC_KEY_HEX": enf_kp.public_key_hex,
        "PINNED_GATE_PUBKEY_SHA256": pub_sha,
        "TOOL_PUBLIC_KEY_HEX": tool_kp.public_key_hex,
        "STORAGE_OWNER_PUBLIC_KEY_HEX": storage_kp.public_key_hex,
        "STORAGE_PRINCIPAL_PUBLIC_KEY_HEX": prin_kp.public_key_hex,
        "POSTGRES_PASSWORD": pg_password,
        "ENFORCER_DB_PASSWORD": enforcer_db_password,
        "TOOL_DB_PASSWORD": tool_db_password,
        "VERIFIER_DB_PASSWORD": verifier_db_password,
    }

    try:
        _run_cmd(["docker", "compose", "-p", project, "up", "-d", "--wait"], env=compose_env)
        _verify_container_hardening(project)
        _verify_postgres_triggers_and_roles(project, pg_password, enforcer_db_password)
        _verify_network_isolation(project)
        _verify_storage_vass_and_kill_chaos(
            project,
            compose_env,
            enf_kp.public_key_hex,
            storage_kp.public_key_hex,
            prin_kp,
        )
        print("LIVE_DOCKER_CHAOS_ALL_GREEN")
    except Exception:
        ps_out = _run_cmd(["docker", "compose", "-p", project, "ps", "-a"], env=compose_env, check=False)
        logs_out = _run_cmd(["docker", "compose", "-p", project, "logs", "--tail=60"], env=compose_env, check=False)
        print("DOCKER_PS:\n", ps_out.stdout, ps_out.stderr, file=sys.stderr)
        print("DOCKER_LOGS:\n", logs_out.stdout, logs_out.stderr, file=sys.stderr)
        raise
    finally:
        _run_cmd(["docker", "compose", "-p", project, "down", "-v", "--remove-orphans"], env=compose_env, check=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
