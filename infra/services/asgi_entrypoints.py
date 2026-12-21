"""Container ASGI entrypoints using persistent encrypted Ed25519 keyfiles and Postgres 16 mirroring."""
from __future__ import annotations

import os
from pathlib import Path
import sys
from typing import List, Optional, Tuple

from fastapi import FastAPI

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from booked_delegation import BookedDelegationEnforcer, CapabilityProtectedTool  # noqa: E402
from cathedral_11e_adapter import ExternalCheckpointVerifier  # noqa: E402
from compiled_policy_gate import CompiledWasmPolicyGate  # noqa: E402

from infra.pg_backend import (  # noqa: E402
    PostgresCheckpointStore,
    PostgresDelegationMirror,
    PostgresToolStore,
    open_serializable_connection,
)
from infra.services.checkpoint_service import RemoteCheckpointClient, create_checkpoint_app  # noqa: E402
from infra.services.enforcer_service import create_enforcer_app, make_http_revocation_checker  # noqa: E402
from infra.services.key_custody import load_service_keypair  # noqa: E402
from infra.services.storage_vass_service import (  # noqa: E402
    PersistentCausalStorageVASS,
    create_storage_vass_app,
)
from infra.services.tool_gateway_service import create_tool_gateway_app  # noqa: E402


def _parse_csv_keys(raw: Optional[str]) -> List[str]:
    if not raw or not raw.strip():
        return []
    return [part.strip() for part in raw.split(",") if part.strip()]


def _load_policy_gate_from_env() -> Optional[CompiledWasmPolicyGate]:
    mode = os.environ.get("POLICY_GATE_MODE", "queue").strip().lower()
    if mode in ("none", "off", "disabled"):
        return None
    art_dir_raw = os.environ.get("POLICY_ARTIFACTS_DIR", "").strip()
    art_dir: Optional[Path] = Path(art_dir_raw) if art_dir_raw else None
    if mode == "queue":
        return CompiledWasmPolicyGate.load_default_queue_gate(artifacts_dir=art_dir)
    if mode == "bayes_1pl":
        return CompiledWasmPolicyGate.load_default_bayes_1pl_gate(artifacts_dir=art_dir)
    raise ValueError(f"Unsupported POLICY_GATE_MODE={mode!r}; expected 'queue', 'bayes_1pl', or 'none'")


def _parse_tool_gateways_from_env() -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    raw_multi = os.environ.get("TOOL_GATEWAY_URLS", "").strip()
    if raw_multi:
        for item in raw_multi.split(","):
            if "=" in item:
                tname, url = item.split("=", 1)
                if tname.strip() and url.strip():
                    out.append((tname.strip(), url.strip()))
    single_url = os.environ.get("TOOL_GATEWAY_URL", "").strip()
    if single_url and not out:
        tool_name = os.environ.get("TOOL_NAME", "payment.wire").strip() or "payment.wire"
        out.append((tool_name, single_url))
    return out


def build_checkpoint_asgi() -> FastAPI:
    db_path = os.environ.get("CHECKPOINT_DB_PATH", "/data/checkpoint/checkpoints.db")
    gate_pub = os.environ["PINNED_GATE_PUBLIC_KEY_HEX"]
    gate_sha = os.environ["PINNED_GATE_PUBKEY_SHA256"]
    tenant_id = os.environ.get("ENFORCER_TENANT_ID", "booked-delegation-v1")
    verifier = ExternalCheckpointVerifier(
        gate_sha,
        pinned_gate_public_key_hex=gate_pub,
        db_path=db_path,
    )
    cp_dsn = os.environ.get("CHECKPOINT_DATABASE_URL", "").strip()
    pg_store = (
        PostgresCheckpointStore(lambda: open_serializable_connection(cp_dsn), tenant_id=tenant_id)
        if cp_dsn
        else None
    )
    extra_readers = _parse_csv_keys(os.environ.get("CHECKPOINT_READER_PUBLIC_KEYS_HEX"))
    return create_checkpoint_app(
        verifier,
        pg_checkpoint_store=pg_store,
        tenant_id=tenant_id,
        reader_public_keys_hex=extra_readers,
        require_read_auth=True,
    )


def build_enforcer_asgi() -> FastAPI:
    enforcer_id = os.environ.get("ENFORCER_ID", "enforcer.prod")
    tenant_id = os.environ.get("ENFORCER_TENANT_ID", "booked-delegation-v1")
    db_path = os.environ.get("ENFORCER_DB_PATH", "/data/enforcer/delegation.db")
    checkpoint_url = os.environ.get("CHECKPOINT_VERIFIER_URL")
    kp = load_service_keypair(
        keyfile_path=os.environ["ENFORCER_KEYFILE_PATH"],
        passphrase_file=os.environ.get("ENFORCER_KEY_PASSPHRASE_FILE"),
        passphrase_env="ENFORCER_KEY_PASSPHRASE",
        expected_party_id=enforcer_id,
        expected_public_key_hex=os.environ.get("ENFORCER_PUBLIC_KEY_HEX"),
    )
    client = (
        RemoteCheckpointClient(
            checkpoint_url,
            tenant_id=tenant_id,
            caller_signer=kp,
            audience=f"checkpoint-verifier:{tenant_id}",
        )
        if checkpoint_url
        else None
    )
    policy_gate = _load_policy_gate_from_env()
    enforcer = BookedDelegationEnforcer(
        kp.party_id,
        kp.public_key_hex,
        db_path=db_path,
        tenant_id=tenant_id,
        checkpoint_verifier=client,
        policy_gate=policy_gate,
    )
    db_url = os.environ.get("DATABASE_URL", "").strip()
    pg_mirror = (
        PostgresDelegationMirror(lambda: open_serializable_connection(db_url), tenant_id=enforcer.tenant_id)
        if db_url
        else None
    )
    extra_admins = _parse_csv_keys(os.environ.get("ENFORCER_ADMIN_PUBLIC_KEYS_HEX"))
    extra_rev_callers = _parse_csv_keys(os.environ.get("TOOL_PUBLIC_KEY_HEX"))
    remote_gateways = _parse_tool_gateways_from_env()
    fail_closed_mirror = os.environ.get("PG_MIRROR_FAIL_CLOSED", "1").strip() != "0"
    return create_enforcer_app(
        enforcer,
        ledger_signer=kp,
        pg_mirror=pg_mirror,
        admin_public_keys_hex=extra_admins,
        revocation_caller_public_keys_hex=extra_rev_callers,
        remote_tool_gateways=remote_gateways,
        fail_closed_mirror=fail_closed_mirror,
        require_admin_auth=True,
        require_revocation_auth=True,
    )


def build_tool_gateway_asgi() -> FastAPI:
    db_path = os.environ.get("TOOL_DB_PATH", "/data/tool/tool.db")
    tool_name = os.environ.get("TOOL_NAME", "payment.wire")
    tool_party_id = os.environ.get("TOOL_PARTY_ID", "tool.gateway")
    enforcer_id = os.environ.get("ENFORCER_ID", "enforcer.prod")
    tenant_id = os.environ.get("ENFORCER_TENANT_ID", "booked-delegation-v1")
    enforcer_url = os.environ["ENFORCER_URL"]
    enforcer_pub = os.environ["ENFORCER_PUBLIC_KEY_HEX"]
    tool_kp = load_service_keypair(
        keyfile_path=os.environ["TOOL_KEYFILE_PATH"],
        passphrase_file=os.environ.get("TOOL_KEY_PASSPHRASE_FILE"),
        passphrase_env="TOOL_KEY_PASSPHRASE",
        expected_party_id=tool_party_id,
        expected_public_key_hex=os.environ.get("TOOL_PUBLIC_KEY_HEX"),
    )
    policy_gate = _load_policy_gate_from_env()
    tool = CapabilityProtectedTool(
        tool_name,
        tool_kp,
        enforcer_pub,
        db_path=db_path,
        revocation_checker=make_http_revocation_checker(
            enforcer_url,
            enforcer_public_key_hex=enforcer_pub,
            expected_enforcer_id=enforcer_id,
            expected_tenant_id=tenant_id,
            caller_signer=tool_kp,
        ),
        require_parameters_bytes=True,
        policy_gate=policy_gate,
    )
    tool_dsn = os.environ.get("TOOL_DATABASE_URL", "").strip()
    pg_tool_store = (
        PostgresToolStore(lambda: open_serializable_connection(tool_dsn), tenant_id=tenant_id)
        if tool_dsn
        else None
    )
    extra_auditors = _parse_csv_keys(os.environ.get("TOOL_AUDITOR_PUBLIC_KEYS_HEX"))
    return create_tool_gateway_app(
        tool,
        expected_enforcer_id=enforcer_id,
        auditor_public_keys_hex=extra_auditors,
        require_audit_auth=True,
        pg_tool_store=pg_tool_store,
    )


def build_storage_vass_asgi() -> FastAPI:
    owner_id = os.environ.get("STORAGE_OWNER_ID", "storage.owner")
    principal_id = os.environ.get("STORAGE_PRINCIPAL_ID", "principal.root")
    principal_pub_hex = os.environ["STORAGE_PRINCIPAL_PUBLIC_KEY_HEX"]
    db_path = os.environ.get("STORAGE_DB_PATH", "/data/storage/storage_vass.db")
    q_max = int(os.environ.get("STORAGE_Q_MAX", "100000"))
    b_max = int(os.environ.get("STORAGE_B_MAX", "64"))
    owner_kp = load_service_keypair(
        keyfile_path=os.environ["STORAGE_OWNER_KEYFILE_PATH"],
        passphrase_file=os.environ.get("STORAGE_OWNER_KEY_PASSPHRASE_FILE"),
        passphrase_env="STORAGE_OWNER_KEY_PASSPHRASE",
        expected_party_id=owner_id,
        expected_public_key_hex=os.environ.get("STORAGE_OWNER_PUBLIC_KEY_HEX"),
    )
    store = PersistentCausalStorageVASS(
        db_path,
        q_max=q_max,
        b_max=b_max,
        owner_id=owner_kp.party_id,
        principal_id=principal_id,
        owner_pub_hex=owner_kp.public_key_hex,
        principal_pub_hex=principal_pub_hex,
    )
    caller_keys = _parse_csv_keys(os.environ.get("STORAGE_AUTHORIZED_CALLER_PUBLIC_KEYS_HEX"))
    enf_pub = os.environ.get("ENFORCER_PUBLIC_KEY_HEX", "").strip()
    if enf_pub and enf_pub != "00":
        caller_keys.append(enf_pub)
    return create_storage_vass_app(
        store,
        owner_signer=owner_kp,
        principal_pub_hex=principal_pub_hex,
        authorized_caller_public_keys_hex=caller_keys,
        require_caller_auth=True,
    )
