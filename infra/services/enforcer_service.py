"""Isolated Enforcer HTTP control-plane service, Postgres mirror hook, and signed fail-closed revocation oracle."""
from __future__ import annotations

import base64
from dataclasses import asdict
from datetime import datetime, timezone
import inspect
import json
from pathlib import Path
import secrets
import sqlite3
import sys
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import quote

from fastapi import FastAPI, HTTPException, Query, Request
import httpx

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from booked_delegation import (  # noqa: E402
    ActionProposal,
    ActivationReceipt,
    AuthorityViolationError,
    BookedDelegationEnforcer,
    BookedMandate,
    DischargeRecord,
    DuplicateActionError,
    ExecutionCapabilityToken,
    ExternalExecutionReceipt,
    LimitExceededError,
    OffBooksBypassError,
    RateCountLimits,
    ReleaseApproval,
    ReviewRecord,
    RevocationNotice,
    TimingViolationError,
    _format_utc_iso,
    sign_domain_digest,
    verify_domain_digest,
)
from cathedral_11e_adapter import _parse_iso_utc  # noqa: E402
from infra.services.request_auth import (  # noqa: E402
    ServiceRequestAuthenticator,
    request_target_with_query,
    sign_http_request,
)
from ledger_v2 import PartyKeypair, Rejected, _canonical_json_dumps, _sha256_hex  # noqa: E402

DELEGATION_REVOCATION_STATUS_DOMAIN = b"11E_BOOKED_DELEGATION_REVOCATION_STATUS_V1|"


def _require_strict_int(val: Any, field_name: str, *, min_value: int = 0) -> int:
    if type(val) is not int or val < min_value:
        raise HTTPException(
            status_code=400,
            detail=f"{field_name} must be an exact integer >= {min_value}",
        )
    return val


def _require_strict_bool(val: Any, field_name: str) -> bool:
    if type(val) is not bool:
        raise HTTPException(status_code=400, detail=f"{field_name} must be a boolean")
    return val


def _decode_optional_base64_field(body: Mapping[str, Any], field_name: str) -> Optional[bytes]:
    raw_val = body.get(field_name)
    if raw_val is None:
        return None
    if not isinstance(raw_val, str):
        raise HTTPException(status_code=400, detail=f"{field_name} must be a base64 string")
    try:
        return base64.b64decode(raw_val, validate=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid {field_name}: {exc}") from exc


def _parse_json_object(body_bytes: bytes) -> Dict[str, Any]:
    try:
        parsed = json.loads(body_bytes.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON request body: {exc}") from exc
    if not isinstance(parsed, dict):
        raise HTTPException(status_code=400, detail="Request JSON body must be an object")
    return parsed


def _map_rejected_error(exc: Rejected) -> HTTPException:
    msg = str(exc)
    low = msg.lower()
    if "unreachable" in low:
        return HTTPException(status_code=503, detail=msg)
    if any(tok in low for tok in ("tamper", "rollback", "equivocation", "integrity", "sidecar")):
        return HTTPException(status_code=409, detail=msg)
    return HTTPException(status_code=400, detail=msg)


def _map_domain_error(exc: Exception) -> HTTPException:
    if isinstance(exc, HTTPException):
        return exc
    if isinstance(exc, (AuthorityViolationError, OffBooksBypassError)):
        return HTTPException(status_code=403, detail=str(exc))
    if isinstance(exc, (DuplicateActionError, LimitExceededError, TimingViolationError, sqlite3.IntegrityError)):
        return HTTPException(status_code=409, detail=str(exc))
    if isinstance(exc, Rejected):
        return _map_rejected_error(exc)
    if isinstance(exc, (ValueError, KeyError, TypeError)):
        return HTTPException(status_code=400, detail=str(exc))
    return HTTPException(status_code=500, detail=f"Enforcer internal error: {type(exc).__name__}")


def _parse_rate_limits(limits_raw: Any) -> RateCountLimits:
    if not isinstance(limits_raw, Mapping):
        raise HTTPException(status_code=400, detail="limits must be a mapping")
    try:
        return RateCountLimits(
            max_total_actions=_require_strict_int(limits_raw["max_total_actions"], "max_total_actions", min_value=1),
            max_actions_per_window=_require_strict_int(
                limits_raw["max_actions_per_window"], "max_actions_per_window", min_value=1
            ),
            window_seconds=_require_strict_int(limits_raw["window_seconds"], "window_seconds", min_value=1),
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise _map_domain_error(exc) from exc


def _parse_mandate_signatures(sigs_raw: Any) -> Tuple[Tuple[str, str], ...]:
    if isinstance(sigs_raw, Mapping):
        return tuple(sorted((str(k), str(v)) for k, v in sigs_raw.items()))
    if isinstance(sigs_raw, list):
        return tuple(sorted((str(item[0]), str(item[1])) for item in sigs_raw))
    raise HTTPException(status_code=400, detail="signatures must be a mapping or pair list")


def _mandate_from_dict(raw: Mapping[str, Any]) -> BookedMandate:
    limits = _parse_rate_limits(raw.get("limits"))
    sigs_tuple = _parse_mandate_signatures(raw.get("signatures", {}))
    budget_cap = _require_strict_int(raw.get("budget_cap_minor"), "budget_cap_minor", min_value=0)
    req_insp = _require_strict_bool(raw.get("require_inspection_evidence"), "require_inspection_evidence")
    req_ext = _require_strict_bool(raw.get("require_external_receipt"), "require_external_receipt")
    allow_sub = _require_strict_bool(raw.get("allow_subdelegation"), "allow_subdelegation")
    max_depth = _require_strict_int(raw.get("max_subdelegation_depth"), "max_subdelegation_depth", min_value=0)
    try:
        return BookedMandate(
            mandate_id=str(raw["mandate_id"]),
            parent_mandate_id=raw.get("parent_mandate_id"),
            principal_id=str(raw["principal_id"]),
            delegator_id=str(raw["delegator_id"]),
            delegate_id=str(raw["delegate_id"]),
            delegate_type=str(raw["delegate_type"]),
            model_id=raw.get("model_id"),
            model_version=raw.get("model_version"),
            configuration_hash=raw.get("configuration_hash"),
            custodian_id=str(raw["custodian_id"]),
            accountable_party_id=str(raw["accountable_party_id"]),
            reviewer_id=str(raw["reviewer_id"]),
            objective=str(raw["objective"]),
            instructions_hash=str(raw["instructions_hash"]),
            instructions_location=str(raw["instructions_location"]),
            instructions_disclosure_rule=str(raw["instructions_disclosure_rule"]),
            allowed_actions=tuple(raw["allowed_actions"]),
            forbidden_actions=tuple(raw.get("forbidden_actions", ())),
            allowed_tools=tuple(raw["allowed_tools"]),
            allowed_data_classes=tuple(raw["allowed_data_classes"]),
            allowed_counterparties=tuple(raw["allowed_counterparties"]),
            jurisdiction=str(raw["jurisdiction"]),
            budget_cap_minor=budget_cap,
            unit=str(raw["unit"]),
            limits=limits,
            valid_from=str(raw["valid_from"]),
            valid_until=str(raw["valid_until"]),
            review_gates=tuple(raw.get("review_gates", ())),
            require_inspection_evidence=req_insp,
            require_external_receipt=req_ext,
            allow_subdelegation=allow_sub,
            max_subdelegation_depth=max_depth,
            in_flight_policy=str(raw["in_flight_policy"]),
            revocation_conditions=str(raw["revocation_conditions"]),
            escalation_contact=str(raw["escalation_contact"]),
            required_evidence=tuple(raw.get("required_evidence", ())),
            definition_version=str(raw["definition_version"]),
            signatures=sigs_tuple,
            instructions_version=str(raw.get("instructions_version", "1.0")),
            instructions_custodian=raw.get("instructions_custodian"),
        )
    except Exception as exc:
        raise _map_domain_error(exc) from exc


def _activation_from_dict(raw: Mapping[str, Any]) -> ActivationReceipt:
    try:
        return ActivationReceipt(
            mandate_id=str(raw["mandate_id"]),
            delegate_id=str(raw["delegate_id"]),
            delegate_type=str(raw["delegate_type"]),
            acceptance_mode=str(raw["acceptance_mode"]),
            model_id=raw.get("model_id"),
            model_version=raw.get("model_version"),
            configuration_hash=raw.get("configuration_hash"),
            bound_tools=tuple(raw["bound_tools"]),
            credential_set_hash=str(raw["credential_set_hash"]),
            enforcer_id=str(raw["enforcer_id"]),
            activated_at=str(raw["activated_at"]),
            signer_id=str(raw["signer_id"]),
            signature_hex=str(raw.get("signature_hex", "")),
        )
    except Exception as exc:
        raise _map_domain_error(exc) from exc


def _proposal_from_dict(raw: Mapping[str, Any]) -> ActionProposal:
    try:
        return ActionProposal(
            action_id=str(raw["action_id"]),
            mandate_id=str(raw["mandate_id"]),
            actor_id=str(raw["actor_id"]),
            proposed_action=str(raw["proposed_action"]),
            tool_name=str(raw["tool_name"]),
            data_class=str(raw["data_class"]),
            counterparty=str(raw["counterparty"]),
            jurisdiction=str(raw["jurisdiction"]),
            parameters_hash=str(raw["parameters_hash"]),
            artifact_hash=str(raw["artifact_hash"]),
            expected_external_effect=str(raw["expected_external_effect"]),
            estimated_cost_minor=_require_strict_int(raw["estimated_cost_minor"], "estimated_cost_minor", min_value=0),
            idempotency_key=raw.get("idempotency_key"),
            runtime_model_id=raw.get("runtime_model_id"),
            runtime_model_version=raw.get("runtime_model_version"),
            runtime_configuration_hash=raw.get("runtime_configuration_hash"),
            runtime_credential_set_hash=raw.get("runtime_credential_set_hash"),
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise _map_domain_error(exc) from exc


def _approval_from_dict(raw: Mapping[str, Any]) -> ReleaseApproval:
    try:
        return ReleaseApproval(
            action_id=str(raw["action_id"]),
            mandate_id=str(raw["mandate_id"]),
            reviewer_id=str(raw["reviewer_id"]),
            proposed_action=str(raw["proposed_action"]),
            tool_name=str(raw["tool_name"]),
            counterparty=str(raw["counterparty"]),
            parameters_hash=str(raw["parameters_hash"]),
            artifact_hash=str(raw["artifact_hash"]),
            estimated_cost_minor=_require_strict_int(raw["estimated_cost_minor"], "estimated_cost_minor", min_value=0),
            gate_decision=str(raw["gate_decision"]),
            approved_at=str(raw["approved_at"]),
            signature_hex=str(raw.get("signature_hex", "")),
            data_class=raw.get("data_class"),
            expected_external_effect=raw.get("expected_external_effect"),
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise _map_domain_error(exc) from exc


def _receipt_from_dict(raw: Mapping[str, Any]) -> ExternalExecutionReceipt:
    try:
        return ExternalExecutionReceipt(
            lease_id=str(raw["lease_id"]),
            action_id=str(raw["action_id"]),
            mandate_id=str(raw["mandate_id"]),
            tool_name=str(raw["tool_name"]),
            tool_party_id=str(raw["tool_party_id"]),
            tool_tx_id=str(raw["tool_tx_id"]),
            parameters_hash=str(raw["parameters_hash"]),
            artifact_hash=str(raw["artifact_hash"]),
            counterparty=str(raw["counterparty"]),
            actual_cost_minor=_require_strict_int(raw["actual_cost_minor"], "actual_cost_minor", min_value=0),
            result_hash=str(raw["result_hash"]),
            executed_at=str(raw["executed_at"]),
            signature_hex=str(raw.get("signature_hex", "")),
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise _map_domain_error(exc) from exc


def _parse_evidence_hashes(raw_val: Any) -> Tuple[Tuple[str, str], ...]:
    if not raw_val:
        return ()
    if isinstance(raw_val, Mapping):
        return tuple(sorted((str(k), str(v)) for k, v in raw_val.items()))
    return tuple(sorted((str(k), str(v)) for k, v in raw_val))


def _review_from_dict(raw: Mapping[str, Any]) -> ReviewRecord:
    try:
        return ReviewRecord(
            review_id=str(raw["review_id"]),
            action_id=str(raw["action_id"]),
            mandate_id=str(raw["mandate_id"]),
            reviewer_id=str(raw["reviewer_id"]),
            outcome=str(raw["outcome"]),
            inspection_performed=_require_strict_bool(raw["inspection_performed"], "inspection_performed"),
            inspection_evidence_hash=raw.get("inspection_evidence_hash"),
            notes=str(raw["notes"]),
            reviewed_at=str(raw["reviewed_at"]),
            signature_hex=str(raw.get("signature_hex", "")),
            evidence_hashes=_parse_evidence_hashes(raw.get("evidence_hashes")),
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise _map_domain_error(exc) from exc


def _revocation_from_dict(raw: Mapping[str, Any]) -> RevocationNotice:
    try:
        return RevocationNotice(
            revocation_id=str(raw["revocation_id"]),
            mandate_id=str(raw["mandate_id"]),
            revoker_id=str(raw["revoker_id"]),
            kind=str(raw["kind"]),
            reason=str(raw["reason"]),
            effective_at=str(raw["effective_at"]),
            signature_hex=str(raw.get("signature_hex", "")),
        )
    except Exception as exc:
        raise _map_domain_error(exc) from exc


def _discharge_from_dict(raw: Mapping[str, Any]) -> DischargeRecord:
    try:
        return DischargeRecord(
            discharge_id=str(raw["discharge_id"]),
            action_id=str(raw["action_id"]),
            mandate_id=str(raw["mandate_id"]),
            discharger_id=str(raw["discharger_id"]),
            mode=str(raw["mode"]),
            reason=str(raw["reason"]),
            discharged_at=str(raw["discharged_at"]),
            signature_hex=str(raw.get("signature_hex", "")),
            evidence_hashes=_parse_evidence_hashes(raw.get("evidence_hashes")),
        )
    except Exception as exc:
        raise _map_domain_error(exc) from exc


def _lookup_registered_party_pub(enforcer: BookedDelegationEnforcer, party_id: str) -> Optional[str]:
    with enforcer.book._lock:
        row = enforcer.book._conn.execute(
            "SELECT public_key_hex FROM bd_parties WHERE tenant_id=? AND party_id=?",
            (enforcer.tenant_id, party_id),
        ).fetchone()
    return None if row is None else str(row["public_key_hex"]).lower()


def _lookup_registered_party_info(enforcer: BookedDelegationEnforcer, party_id: str) -> Optional[Tuple[str, str]]:
    with enforcer.book._lock:
        row = enforcer.book._conn.execute(
            "SELECT party_kind, public_key_hex FROM bd_parties WHERE tenant_id=? AND party_id=?",
            (enforcer.tenant_id, party_id),
        ).fetchone()
    return None if row is None else (str(row["party_kind"]), str(row["public_key_hex"]).lower())


def _list_registered_tool_pubs(enforcer: BookedDelegationEnforcer) -> List[str]:
    with enforcer.book._lock:
        rows = enforcer.book._conn.execute(
            "SELECT public_key_hex FROM bd_parties WHERE tenant_id=? AND party_kind='tool'",
            (enforcer.tenant_id,),
        ).fetchall()
    return [str(r["public_key_hex"]).lower() for r in rows]


class _RemoteToolAuditProxy:
    """Lightweight read-only view over a remote tool gateway's authenticated /audit/leases response."""

    def __init__(self, tool_name: str, data: Mapping[str, Any]) -> None:
        self.tool_name = tool_name
        self.execution_log = list(data.get("execution_log", ()))
        self.consumed_leases = list(data.get("consumed_leases", ()))
        self.policy_attestations = list(data.get("policy_attestations", ()))


def _fetch_single_remote_tool_proxy(
    tool_name: str,
    base_url: str,
    ledger_signer: PartyKeypair,
    clock: Callable[[], datetime],
    http_client: Optional[httpx.Client],
) -> Tuple[Optional[_RemoteToolAuditProxy], Optional[str]]:
    path = "/audit/leases"
    hdrs = sign_http_request(
        "GET",
        path,
        b"",
        signer=ledger_signer,
        timestamp_utc=_format_utc_iso(clock()),
        audience=f"tool-gateway:{tool_name}",
    )
    url = f"{base_url.rstrip('/')}{path}"
    proxy: Optional[_RemoteToolAuditProxy] = None
    err: Optional[str] = None
    try:
        if http_client is not None:
            resp = http_client.get(url, headers=hdrs)
        else:
            with httpx.Client(timeout=5.0) as client:
                resp = client.get(url, headers=hdrs)
        if resp.status_code != 200:
            err = f"Remote tool gateway '{tool_name}' /audit/leases HTTP {resp.status_code}"
        else:
            proxy = _RemoteToolAuditProxy(tool_name, resp.json())
    except Exception as exc:
        err = f"Remote tool gateway '{tool_name}' unreachable: {type(exc).__name__}"
    return proxy, err


def _fetch_remote_tool_proxies(
    remote_tool_gateways: Sequence[Tuple[str, str]],
    ledger_signer: PartyKeypair,
    clock: Callable[[], datetime],
    http_client: Optional[httpx.Client] = None,
) -> Tuple[List[_RemoteToolAuditProxy], List[str]]:
    proxies: List[_RemoteToolAuditProxy] = []
    errors: List[str] = []
    for tool_name, base_url in remote_tool_gateways:
        proxy, err = _fetch_single_remote_tool_proxy(tool_name, base_url, ledger_signer, clock, http_client)
        if proxy is not None:
            proxies.append(proxy)
        if err is not None:
            errors.append(err)
    return proxies, errors


def _probe_checkpoint_reachable(enforcer: BookedDelegationEnforcer) -> None:
    if enforcer.checkpoint_verifier is None:
        return
    try:
        _ = enforcer._get_checkpoint_latest()
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Checkpoint verifier unreachable (fail-closed): {exc}",
        ) from exc


def _sync_pg_mirror(pg_mirror: Any, enforcer: BookedDelegationEnforcer, fail_closed: bool) -> Optional[Dict[str, Any]]:
    if pg_mirror is None:
        return None
    try:
        return dict(pg_mirror.sync_from_enforcer(enforcer))
    except Exception as exc:
        if fail_closed:
            raise HTTPException(
                status_code=503,
                detail=f"PostgreSQL mirror sync failed (fail-closed): {exc}",
            ) from exc
        return {"synced": False, "error": str(exc)}


def _restore_sqlite_snapshot(backup_conn: sqlite3.Connection, target_conn: sqlite3.Connection) -> None:
    try:
        backup_conn.backup(target_conn)
    finally:
        backup_conn.close()


def _mirror_supports_before_commit(pg_mirror: Any) -> bool:
    try:
        params = inspect.signature(pg_mirror.sync_from_enforcer).parameters
    except (TypeError, ValueError):
        return False
    return "before_commit" in params


def _sync_pg_and_anchor_deferred(
    enforcer: BookedDelegationEnforcer,
    pg_mirror: Any,
    ledger_signer: PartyKeypair,
) -> Dict[str, Any]:
    def _anchor_now() -> None:
        if enforcer.checkpoint_verifier is not None:
            enforcer._anchor_checkpoint_after_commit(ledger_signer, _format_utc_iso(enforcer._clock()))

    if _mirror_supports_before_commit(pg_mirror):
        return dict(pg_mirror.sync_from_enforcer(enforcer, before_commit=_anchor_now))
    res = dict(pg_mirror.sync_from_enforcer(enforcer))
    _anchor_now()
    return res


def _run_atomic_mirrored_mutation(
    enforcer: BookedDelegationEnforcer,
    pg_mirror: Any,
    ledger_signer: PartyKeypair,
    mutate_fn: Callable[[], Any],
) -> Tuple[Any, Dict[str, Any]]:
    _probe_checkpoint_reachable(enforcer)
    backup_conn = sqlite3.connect(":memory:")
    enforcer.book._conn.backup(backup_conn)
    enforcer._defer_checkpoint = True
    try:
        result = mutate_fn()
    except Exception as exc:
        backup_conn.close()
        raise _map_domain_error(exc) from exc
    finally:
        enforcer._defer_checkpoint = False
    try:
        mirror_res = _sync_pg_and_anchor_deferred(enforcer, pg_mirror, ledger_signer)
    except Exception as exc:
        _restore_sqlite_snapshot(backup_conn, enforcer.book._conn)
        raise HTTPException(
            status_code=503,
            detail=f"PostgreSQL mirror or external checkpoint failed (fail-closed; SQLite restored): {exc}",
        ) from exc
    backup_conn.close()
    return result, mirror_res


def _execute_mirrored_mutation(
    enforcer: BookedDelegationEnforcer,
    pg_mirror: Any,
    fail_closed_mirror: bool,
    ledger_signer: PartyKeypair,
    mutate_fn: Callable[[], Any],
) -> Tuple[Any, Optional[Dict[str, Any]]]:
    """Run an enforcer mutation + Postgres mirror + deferred checkpoint atomically without split-brain deadlock."""
    if pg_mirror is None or not fail_closed_mirror:
        try:
            result = mutate_fn()
        except Exception as exc:
            raise _map_domain_error(exc) from exc
        return result, _sync_pg_mirror(pg_mirror, enforcer, fail_closed_mirror)
    with enforcer.book._lock:
        result, mirror_res = _run_atomic_mirrored_mutation(enforcer, pg_mirror, ledger_signer, mutate_fn)
    return result, mirror_res


def _register_core_routes(
    app: FastAPI,
    enforcer: BookedDelegationEnforcer,
    ledger_signer: PartyKeypair,
    authenticator: ServiceRequestAuthenticator,
    pg_mirror: Any,
    require_admin_auth: bool,
    require_revocation_auth: bool,
    extra_revocation_pubs: Tuple[str, ...],
    remote_tool_gateways: Tuple[Tuple[str, str], ...],
    remote_audit_http_client: Optional[httpx.Client],
) -> None:
    @app.get("/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "enforcer_id": enforcer.enforcer_id,
            "tenant_id": enforcer.tenant_id,
            "pg_mirror": pg_mirror.status() if pg_mirror is not None else {"enabled": False},
            "policy_gate": enforcer.policy_gate.summary() if enforcer.policy_gate is not None else None,
        }

    @app.get("/mandates/{mandate_id}/revoked")
    async def check_mandate_revoked(
        mandate_id: str,
        request: Request,
        nonce: Optional[str] = Query(default=None),
    ) -> Dict[str, Any]:
        if require_revocation_auth:
            oracle_keys = set(extra_revocation_pubs) | set(_list_registered_tool_pubs(enforcer))
            await authenticator.verify_request(request, extra_allowed_keys=oracle_keys, bucket="oracle")
        if nonce is not None and (not nonce.strip() or len(nonce) > 128):
            raise HTTPException(status_code=400, detail="Invalid revocation query nonce")
        _probe_checkpoint_reachable(enforcer)
        req_nonce = nonce.strip() if nonce is not None else secrets.token_hex(16)
        try:
            revoked = enforcer.is_mandate_revoked(mandate_id)
        except AuthorityViolationError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        payload = {
            "enforcer_id": enforcer.enforcer_id,
            "tenant_id": enforcer.tenant_id,
            "mandate_id": mandate_id,
            "revoked": bool(revoked),
            "nonce": req_nonce,
            "checked_at_utc": _format_utc_iso(enforcer._clock()),
        }
        digest = _sha256_hex(_canonical_json_dumps(payload))
        sig_hex = sign_domain_digest(ledger_signer, DELEGATION_REVOCATION_STATUS_DOMAIN, digest)
        return {**payload, "signature_hex": sig_hex}

    @app.post("/audit")
    async def run_audit(request: Request) -> Dict[str, Any]:
        if require_admin_auth:
            await authenticator.verify_request(request, bucket="admin")
        proxies, remote_errors = _fetch_remote_tool_proxies(
            remote_tool_gateways, ledger_signer, enforcer._clock, remote_audit_http_client
        )
        try:
            report = enforcer.audit_book(protected_tools=proxies)
        except Exception as exc:
            raise _map_domain_error(exc) from exc
        if remote_errors:
            report["remote_audit_errors"] = remote_errors
            report["off_the_books_clean"] = False
            report["all_ok"] = False
        if pg_mirror is not None:
            report["pg_mirror"] = pg_mirror.status()
        return report

    @app.post("/checkpoints/reconcile")
    async def reconcile(request: Request) -> Dict[str, Any]:
        if require_admin_auth:
            await authenticator.verify_request(request, bucket="admin")
        try:
            res = enforcer.reconcile_checkpoints(ledger_signer=ledger_signer)
        except Exception as exc:
            raise _map_domain_error(exc) from exc
        return {"reconciled": res is not None, "checkpoint": res}

    @app.get("/mandates/{mandate_id}/authority")
    async def authority_at(
        mandate_id: str,
        request: Request,
        at_iso: Optional[str] = Query(default=None),
    ) -> Dict[str, Any]:
        if require_admin_auth:
            await authenticator.verify_request(request, bucket="admin")
        try:
            snap = enforcer.authority_at(mandate_id, at_iso=at_iso)
        except Exception as exc:
            raise _map_domain_error(exc) from exc
        return asdict(snap)


def _check_parent_subdelegation_in_tx(
    enforcer: BookedDelegationEnforcer, cur: sqlite3.Cursor, mandate: BookedMandate
) -> bool:
    assert mandate.parent_mandate_id is not None
    try:
        parent, _ = enforcer._load_mandate_in_tx(cur, mandate.parent_mandate_id)
        parent_chain = enforcer._get_chain_mandates_in_tx(cur, parent.mandate_id)
    except Exception:
        return False
    if not parent.allow_subdelegation or parent.delegate_id != mandate.delegator_id:
        return False
    act_row = cur.execute(
        "SELECT 1 FROM bd_activations WHERE tenant_id=? AND mandate_id=?",
        (enforcer.tenant_id, parent.mandate_id),
    ).fetchone()
    if act_row is None:
        return False
    now_utc = _parse_iso_utc(_format_utc_iso(enforcer._clock()))
    if enforcer._active_chain_revocations_in_tx(cur, parent_chain, now_utc):
        return False
    return all(now_utc < _parse_iso_utc(m.valid_until) for m in parent_chain)


def _is_active_subdelegating_parent(enforcer: BookedDelegationEnforcer, mandate: BookedMandate) -> bool:
    if mandate.parent_mandate_id is None:
        return False
    allowed = False
    with enforcer.book._lock:
        allowed = _check_parent_subdelegation_in_tx(enforcer, enforcer.book._conn.cursor(), mandate)
    return allowed


def _allowed_propose_mandate_pubs(enforcer: BookedDelegationEnforcer, mandate: BookedMandate) -> List[str]:
    if mandate.delegate_id == mandate.delegator_id:
        raise HTTPException(status_code=403, detail="Delegator cannot self-delegate mandate proposal")
    extra_pubs: List[str] = []
    prin_info = _lookup_registered_party_info(enforcer, mandate.principal_id)
    if prin_info is not None and prin_info[0] in ("human", "office"):
        extra_pubs.append(prin_info[1])
    del_info = _lookup_registered_party_info(enforcer, mandate.delegator_id)
    if del_info is not None:
        if del_info[0] in ("human", "office") or _is_active_subdelegating_parent(enforcer, mandate):
            extra_pubs.append(del_info[1])
    return extra_pubs


def _register_mandate_routes(
    app: FastAPI,
    enforcer: BookedDelegationEnforcer,
    ledger_signer: PartyKeypair,
    authenticator: ServiceRequestAuthenticator,
    pg_mirror: Any,
    fail_closed_mirror: bool,
) -> None:
    @app.post("/parties/register")
    async def register_party(request: Request) -> Dict[str, Any]:
        body_bytes, _ = await authenticator.verify_request(request, bucket="admin")
        body = _parse_json_object(body_bytes)

        def _do_register() -> Dict[str, Any]:
            jwk = enforcer.register_party(
                str(body["party_id"]),
                str(body["public_key_hex"]),
                str(body["party_kind"]),
            )
            bound_tool = body.get("bound_tool_name")
            if bound_tool is not None:
                enforcer.bind_tool_party(str(bound_tool), str(body["party_id"]))
            return jwk

        jwk, mirror_res = _execute_mirrored_mutation(
            enforcer, pg_mirror, fail_closed_mirror, ledger_signer, _do_register
        )
        return {"registered": True, "party_id": str(body["party_id"]), "jwk": jwk, "pg_mirror": mirror_res}

    @app.post("/mandates/propose")
    async def propose_mandate(request: Request) -> Dict[str, Any]:
        body_bytes = await request.body()
        body = _parse_json_object(body_bytes)
        mandate = _mandate_from_dict(body.get("mandate", body))
        extra_pubs = _allowed_propose_mandate_pubs(enforcer, mandate)
        authenticator.verify_headers(
            method=request.method,
            path=request_target_with_query(request),
            body_bytes=body_bytes,
            headers=request.headers,
            extra_allowed_keys=extra_pubs,
            bucket="auto",
        )
        res, mirror_res = _execute_mirrored_mutation(
            enforcer, pg_mirror, fail_closed_mirror, ledger_signer, lambda: enforcer.propose_mandate(mandate)
        )
        res["pg_mirror"] = mirror_res
        return res

    @app.post("/mandates/issue")
    async def issue_mandate(request: Request) -> Dict[str, Any]:
        body = _parse_json_object(await request.body())
        mandate = _mandate_from_dict(body.get("mandate", body))
        res, mirror_res = _execute_mirrored_mutation(
            enforcer,
            pg_mirror,
            fail_closed_mirror,
            ledger_signer,
            lambda: enforcer.issue_mandate(mandate, ledger_signer=ledger_signer),
        )
        res["pg_mirror"] = mirror_res
        return res

    @app.post("/mandates/activate")
    async def activate_mandate(request: Request) -> Dict[str, Any]:
        body_bytes = await request.body()
        body = _parse_json_object(body_bytes)
        sign_as_enforcer = bool(body.get("sign_as_enforcer", False))
        if sign_as_enforcer:
            authenticator.verify_headers(
                method=request.method,
                path=request_target_with_query(request),
                body_bytes=body_bytes,
                headers=request.headers,
                bucket="admin",
            )
        activation = _activation_from_dict(body.get("activation", body))
        if sign_as_enforcer:
            activation = activation.with_signature(ledger_signer)
        res, mirror_res = _execute_mirrored_mutation(
            enforcer,
            pg_mirror,
            fail_closed_mirror,
            ledger_signer,
            lambda: enforcer.activate_mandate(activation, ledger_signer=ledger_signer),
        )
        res["pg_mirror"] = mirror_res
        return res


def _register_action_routes(
    app: FastAPI,
    enforcer: BookedDelegationEnforcer,
    ledger_signer: PartyKeypair,
    authenticator: ServiceRequestAuthenticator,
    pg_mirror: Any,
    fail_closed_mirror: bool,
) -> None:
    @app.post("/actions/propose-lease")
    async def propose_lease(request: Request) -> Dict[str, Any]:
        body_bytes = await request.body()
        body = _parse_json_object(body_bytes)
        proposal_raw = body.get("proposal")
        if not isinstance(proposal_raw, Mapping):
            raise HTTPException(status_code=400, detail="proposal mapping is required")
        proposal = _proposal_from_dict(proposal_raw)
        actor_pub = _lookup_registered_party_pub(enforcer, proposal.actor_id)
        extra_keys = (actor_pub,) if actor_pub is not None else ()
        authenticator.verify_headers(
            method=request.method,
            path=request_target_with_query(request),
            body_bytes=body_bytes,
            headers=request.headers,
            extra_allowed_keys=extra_keys,
            bucket="auto",
        )
        approval_raw = body.get("approval")
        approval = _approval_from_dict(approval_raw) if isinstance(approval_raw, Mapping) else None
        raw_ttl = body.get("lease_ttl_seconds")
        ttl = None if raw_ttl is None else _require_strict_int(raw_ttl, "lease_ttl_seconds", min_value=1)
        params_bytes = _decode_optional_base64_field(body, "parameters_b64")
        token, mirror_res = _execute_mirrored_mutation(
            enforcer,
            pg_mirror,
            fail_closed_mirror,
            ledger_signer,
            lambda: enforcer.propose_and_mint_lease(
                proposal,
                approval=approval,
                enforcer_signer=ledger_signer,
                lease_ttl_seconds=ttl,
                parameters_bytes=params_bytes,
            ),
        )
        tok_dict = token.payload_dict() | {"signature_hex": token.signature_hex}
        return {"token": tok_dict, "pg_mirror": mirror_res}

    @app.post("/actions/receipt")
    async def record_receipt(request: Request) -> Dict[str, Any]:
        body = _parse_json_object(await request.body())
        receipt = _receipt_from_dict(body.get("receipt", body))
        esc_raw = body.get("escalation_approval")
        esc = _approval_from_dict(esc_raw) if isinstance(esc_raw, Mapping) else None
        res, mirror_res = _execute_mirrored_mutation(
            enforcer,
            pg_mirror,
            fail_closed_mirror,
            ledger_signer,
            lambda: enforcer.record_execution_receipt(
                receipt,
                escalation_approval=esc,
                ledger_signer=ledger_signer,
            ),
        )
        res["pg_mirror"] = mirror_res
        return res

    @app.post("/actions/review")
    async def record_review(request: Request) -> Dict[str, Any]:
        body = _parse_json_object(await request.body())
        review = _review_from_dict(body.get("review", body))
        res, mirror_res = _execute_mirrored_mutation(
            enforcer,
            pg_mirror,
            fail_closed_mirror,
            ledger_signer,
            lambda: enforcer.record_review(review, ledger_signer=ledger_signer),
        )
        res["pg_mirror"] = mirror_res
        return res

    @app.post("/mandates/revoke")
    async def revoke_mandate(request: Request) -> Dict[str, Any]:
        body = _parse_json_object(await request.body())
        notice = _revocation_from_dict(body.get("notice", body))
        res, mirror_res = _execute_mirrored_mutation(
            enforcer,
            pg_mirror,
            fail_closed_mirror,
            ledger_signer,
            lambda: enforcer.revoke_or_suspend(notice, ledger_signer=ledger_signer),
        )
        res["pg_mirror"] = mirror_res
        return res

    @app.post("/actions/discharge")
    async def discharge_action(request: Request) -> Dict[str, Any]:
        body = _parse_json_object(await request.body())
        discharge = _discharge_from_dict(body.get("discharge", body))
        res, mirror_res = _execute_mirrored_mutation(
            enforcer,
            pg_mirror,
            fail_closed_mirror,
            ledger_signer,
            lambda: enforcer.discharge_action(discharge, ledger_signer=ledger_signer),
        )
        res["pg_mirror"] = mirror_res
        return res


def _derive_enforcer_nonce_db(enforcer: BookedDelegationEnforcer, nonce_db_path: Optional[Union[str, Path]]) -> Optional[Path]:
    if nonce_db_path is not None:
        return None if str(nonce_db_path) == ":memory:" else Path(nonce_db_path)
    if enforcer.book.db_path != ":memory:":
        return Path(enforcer.book.db_path).with_suffix(".nonces.db")
    return None


def create_enforcer_app(
    enforcer: BookedDelegationEnforcer,
    *,
    ledger_signer: PartyKeypair,
    pg_mirror: Any = None,
    admin_public_keys_hex: Optional[Iterable[str]] = None,
    revocation_caller_public_keys_hex: Optional[Iterable[str]] = None,
    remote_tool_gateways: Optional[Sequence[Tuple[str, str]]] = None,
    remote_audit_http_client: Optional[httpx.Client] = None,
    fail_closed_mirror: bool = True,
    require_admin_auth: bool = True,
    require_revocation_auth: bool = True,
    nonce_db_path: Optional[Union[str, Path]] = None,
) -> FastAPI:
    """Create FastAPI app hosting BookedDelegationEnforcer control plane, Postgres mirror & signed oracle."""
    allowed_admins = {ledger_signer.public_key_hex.lower()}
    if admin_public_keys_hex is not None:
        allowed_admins.update(k.strip().lower() for k in admin_public_keys_hex if k and k.strip())
    extra_rev_pubs = tuple(
        sorted({k.strip().lower() for k in (revocation_caller_public_keys_hex or ()) if k and k.strip()})
    )
    gw_tuples = tuple((str(t).strip(), str(u).strip()) for t, u in (remote_tool_gateways or ()) if t and u)
    authenticator = ServiceRequestAuthenticator(
        allowed_admins,
        clock=enforcer._clock,
        expected_audience=f"{enforcer.enforcer_id}:{enforcer.tenant_id}",
        require_audience=True,
        nonce_db_path=_derive_enforcer_nonce_db(enforcer, nonce_db_path),
    )
    app = FastAPI(title="11D Booked Delegation Enforcer", version="2.1.0")
    _register_core_routes(
        app,
        enforcer,
        ledger_signer,
        authenticator,
        pg_mirror,
        require_admin_auth,
        require_revocation_auth,
        extra_rev_pubs,
        gw_tuples,
        remote_audit_http_client,
    )
    _register_mandate_routes(app, enforcer, ledger_signer, authenticator, pg_mirror, fail_closed_mirror)
    _register_action_routes(app, enforcer, ledger_signer, authenticator, pg_mirror, fail_closed_mirror)
    return app


def _is_safe_mandate_id(mandate_id: Any) -> bool:
    if not isinstance(mandate_id, str):
        return False
    clean = mandate_id.strip()
    if not clean or clean != mandate_id or len(clean) > 256:
        return False
    bad_tokens = ("/", "\\", "..", "?", "#", "%")
    return not any(tok in clean for tok in bad_tokens) and all(ord(ch) >= 32 for ch in clean)


def _is_fresh_timestamp(checked_at: Any, now_utc: datetime, max_age_seconds: int) -> bool:
    if not isinstance(checked_at, str) or not checked_at.strip():
        return False
    try:
        ts_dt = _parse_iso_utc(checked_at)
    except Exception:
        return False
    if ts_dt.tzinfo is None:
        return False
    return abs((now_utc - ts_dt.astimezone(timezone.utc)).total_seconds()) <= float(max_age_seconds)


def _verify_revocation_signature(body: Dict[str, Any], enforcer_public_key_hex: str) -> bool:
    required_keys = ("enforcer_id", "tenant_id", "mandate_id", "revoked", "nonce", "checked_at_utc")
    if any(k not in body for k in required_keys):
        return False
    payload = {k: body[k] for k in required_keys}
    try:
        digest = _sha256_hex(_canonical_json_dumps(payload))
    except Exception:
        return False
    return verify_domain_digest(
        enforcer_public_key_hex,
        DELEGATION_REVOCATION_STATUS_DOMAIN,
        digest,
        str(body.get("signature_hex", "")),
    )


def _verify_signed_revocation_body(
    body: Any,
    *,
    mandate_id: str,
    req_nonce: str,
    enforcer_public_key_hex: Optional[str],
    expected_enforcer_id: Optional[str],
    expected_tenant_id: Optional[str] = None,
    max_response_age_seconds: int,
    now_utc: datetime,
) -> bool:
    has_pubkey = isinstance(enforcer_public_key_hex, str) and bool(enforcer_public_key_hex.strip())
    valid = (
        has_pubkey
        and isinstance(body, dict)
        and type(body.get("revoked")) is bool
        and isinstance(body.get("tenant_id"), str)
        and bool(str(body.get("tenant_id", "")).strip())
        and body.get("mandate_id") == mandate_id
        and body.get("nonce") == req_nonce
        and _is_fresh_timestamp(body.get("checked_at_utc"), now_utc, max_response_age_seconds)
    )
    if valid and expected_enforcer_id is not None:
        valid = body.get("enforcer_id") == expected_enforcer_id
    if valid and expected_tenant_id is not None:
        valid = body.get("tenant_id") == expected_tenant_id
    if valid:
        assert enforcer_public_key_hex is not None
        valid = _verify_revocation_signature(body, enforcer_public_key_hex)
    return bool(body["revoked"]) if valid else True


def make_http_revocation_checker(
    base_url: str,
    *,
    enforcer_public_key_hex: Optional[str] = None,
    expected_enforcer_id: Optional[str] = None,
    expected_tenant_id: Optional[str] = None,
    caller_signer: Optional[PartyKeypair] = None,
    max_response_age_seconds: int = 30,
    clock: Optional[Callable[[], datetime]] = None,
    http_client: Optional[httpx.Client] = None,
    timeout_seconds: float = 2.0,
) -> Callable[[str], bool]:
    """Build a fail-closed, nonce-bound Ed25519-verified remote revocation checker."""
    root = base_url.rstrip("/")
    clk = clock or (lambda: datetime.now(timezone.utc))
    aud_enforcer = expected_enforcer_id or "enforcer.prod"
    aud_tenant = expected_tenant_id or "booked-delegation-v1"
    oracle_audience = f"{aud_enforcer}:{aud_tenant}"

    def _query(mandate_id: str, req_nonce: str) -> httpx.Response:
        safe_id = quote(mandate_id, safe="")
        rel_path = f"/mandates/{safe_id}/revoked?nonce={req_nonce}"
        headers: Dict[str, str] = {}
        if caller_signer is not None:
            headers = sign_http_request(
                "GET",
                rel_path,
                b"",
                signer=caller_signer,
                timestamp_utc=_format_utc_iso(clk()),
                audience=oracle_audience,
            )
        url = f"{root}{rel_path}"
        if http_client is not None:
            resp = http_client.get(url, headers=headers)
        else:
            with httpx.Client(timeout=timeout_seconds) as client:
                resp = client.get(url, headers=headers)
        return resp

    def _check(mandate_id: str) -> bool:
        if not _is_safe_mandate_id(mandate_id):
            return True
        req_nonce = secrets.token_hex(16)
        revoked = True
        try:
            resp = _query(mandate_id, req_nonce)
            if resp.status_code == 200:
                now_dt = clk()
                now_utc = (
                    now_dt.astimezone(timezone.utc)
                    if now_dt.tzinfo is not None
                    else now_dt.replace(tzinfo=timezone.utc)
                )
                revoked = _verify_signed_revocation_body(
                    resp.json(),
                    mandate_id=mandate_id,
                    req_nonce=req_nonce,
                    enforcer_public_key_hex=enforcer_public_key_hex,
                    expected_enforcer_id=expected_enforcer_id,
                    expected_tenant_id=expected_tenant_id,
                    max_response_age_seconds=max_response_age_seconds,
                    now_utc=now_utc,
                )
        except Exception:
            revoked = True
        return revoked

    return _check


class RemoteEnforcerClient:
    """Split-process Ed25519-authenticated HTTP client for the 11D Enforcer Service."""

    def __init__(
        self,
        base_url: str,
        *,
        signer: PartyKeypair,
        audience: str = "enforcer.prod:booked-delegation-v1",
        clock: Optional[Callable[[], datetime]] = None,
        http_client: Optional[httpx.Client] = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.signer = signer
        self.audience = audience.strip()
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._client = http_client
        self.timeout_seconds = float(timeout_seconds)

    def _signed_request(
        self,
        method: str,
        path: str,
        *,
        payload: Optional[Dict[str, Any]] = None,
        signer: Optional[PartyKeypair] = None,
    ) -> httpx.Response:
        active_signer = signer if signer is not None else self.signer
        body_bytes = (
            _canonical_json_dumps(payload).encode("utf-8") if payload is not None else b""
        )
        now_iso = _format_utc_iso(self._clock())
        headers = sign_http_request(
            method,
            path,
            body_bytes,
            signer=active_signer,
            timestamp_utc=now_iso,
            audience=self.audience,
        )
        if payload is not None:
            headers["Content-Type"] = "application/json"
        url = f"{self.base_url}{path}"
        if self._client is not None:
            resp = self._client.request(method, url, content=body_bytes, headers=headers)
        else:
            with httpx.Client(timeout=self.timeout_seconds) as client:
                resp = client.request(method, url, content=body_bytes, headers=headers)
        return resp

    def register_party(
        self,
        party_id: str,
        public_key_hex: str,
        party_kind: str,
        *,
        bound_tool_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "party_id": party_id,
            "public_key_hex": public_key_hex,
            "party_kind": party_kind,
        }
        if bound_tool_name is not None:
            payload["bound_tool_name"] = bound_tool_name
        resp = self._signed_request("POST", "/parties/register", payload=payload)
        resp.raise_for_status()
        return dict(resp.json())

    def issue_mandate(self, mandate: BookedMandate) -> Dict[str, Any]:
        payload = {"mandate": mandate.payload_dict() | {"signatures": mandate.signatures_dict()}}
        resp = self._signed_request("POST", "/mandates/issue", payload=payload)
        resp.raise_for_status()
        return dict(resp.json())

    def activate_mandate(
        self,
        activation: ActivationReceipt,
        *,
        sign_as_enforcer: bool = False,
    ) -> Dict[str, Any]:
        payload = {
            "activation": activation.payload_dict() | {"signature_hex": activation.signature_hex},
            "sign_as_enforcer": bool(sign_as_enforcer),
        }
        resp = self._signed_request("POST", "/mandates/activate", payload=payload)
        resp.raise_for_status()
        return dict(resp.json())

    def propose_and_mint_lease(
        self,
        proposal: ActionProposal,
        *,
        actor_signer: Optional[PartyKeypair] = None,
        approval: Optional[ReleaseApproval] = None,
        lease_ttl_seconds: Optional[int] = None,
        parameters_bytes: Optional[bytes] = None,
    ) -> ExecutionCapabilityToken:
        payload: Dict[str, Any] = {"proposal": asdict(proposal)}
        if approval is not None:
            payload["approval"] = approval.payload_dict() | {"signature_hex": approval.signature_hex}
        if lease_ttl_seconds is not None:
            payload["lease_ttl_seconds"] = int(lease_ttl_seconds)
        if parameters_bytes is not None:
            payload["parameters_b64"] = base64.b64encode(parameters_bytes).decode("ascii")
        resp = self._signed_request(
            "POST",
            "/actions/propose-lease",
            payload=payload,
            signer=actor_signer if actor_signer is not None else self.signer,
        )
        resp.raise_for_status()
        tok = resp.json()["token"]
        return ExecutionCapabilityToken(**tok)

    def record_execution_receipt(
        self,
        receipt: ExternalExecutionReceipt,
        *,
        escalation_approval: Optional[ReleaseApproval] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "receipt": receipt.payload_dict() | {"signature_hex": receipt.signature_hex},
        }
        if escalation_approval is not None:
            payload["escalation_approval"] = escalation_approval.payload_dict() | {
                "signature_hex": escalation_approval.signature_hex
            }
        resp = self._signed_request("POST", "/actions/receipt", payload=payload)
        resp.raise_for_status()
        return dict(resp.json())

    def revoke_or_suspend(self, notice: RevocationNotice) -> Dict[str, Any]:
        payload = {"notice": notice.payload_dict() | {"signature_hex": notice.signature_hex}}
        resp = self._signed_request("POST", "/mandates/revoke", payload=payload)
        resp.raise_for_status()
        return dict(resp.json())

    def audit_book(self) -> Dict[str, Any]:
        resp = self._signed_request("POST", "/audit")
        resp.raise_for_status()
        return dict(resp.json())

    def reconcile_checkpoints(self) -> Dict[str, Any]:
        resp = self._signed_request("POST", "/checkpoints/reconcile")
        resp.raise_for_status()
        return dict(resp.json())
