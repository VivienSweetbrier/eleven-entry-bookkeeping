"""Isolated Tool Gateway HTTP boundary hosting CapabilityProtectedTool."""
from __future__ import annotations

import base64
from dataclasses import asdict
from pathlib import Path
import sys
from typing import Any, Dict, Iterable, Optional

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, StrictInt

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from booked_delegation import (  # noqa: E402
    CapabilityProtectedTool,
    ExecutionCapabilityToken,
    OffBooksBypassError,
)
from infra.services.request_auth import ServiceRequestAuthenticator  # noqa: E402
from ledger_v2 import Rejected  # noqa: E402


class ToolInvokeRequest(BaseModel):
    token: Dict[str, Any]
    payload_b64: str
    parameters_b64: Optional[str] = None
    actual_cost_minor: StrictInt = 0


def _require_strict_int(val: Any, field_name: str, *, min_value: int = 0) -> int:
    if type(val) is not int or val < min_value:
        raise HTTPException(
            status_code=400,
            detail=f"Malformed ExecutionCapabilityToken: {field_name} must be exact int >= {min_value}",
        )
    return val


def _token_from_dict(data: Dict[str, Any]) -> ExecutionCapabilityToken:
    try:
        return ExecutionCapabilityToken(
            lease_id=str(data["lease_id"]),
            action_id=str(data["action_id"]),
            mandate_id=str(data["mandate_id"]),
            actor_id=str(data["actor_id"]),
            tool_name=str(data["tool_name"]),
            proposed_action=str(data["proposed_action"]),
            counterparty=str(data["counterparty"]),
            parameters_hash=str(data["parameters_hash"]),
            artifact_hash=str(data["artifact_hash"]),
            max_cost_minor=_require_strict_int(data["max_cost_minor"], "max_cost_minor", min_value=0),
            issued_at=str(data["issued_at"]),
            expires_at=str(data["expires_at"]),
            ledger_seq_no=_require_strict_int(data["ledger_seq_no"], "ledger_seq_no", min_value=1),
            enforcer_id=str(data["enforcer_id"]),
            signature_hex=str(data.get("signature_hex", "")),
        )
    except HTTPException:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"Malformed ExecutionCapabilityToken: {exc}") from exc


def _mirror_tool_receipt(pg_tool_store: Any, receipt_dict: Dict[str, Any]) -> None:
    if pg_tool_store is None:
        return
    pg_tool_store.record_consumed_lease(
        receipt_dict["lease_id"],
        receipt_dict["action_id"],
        receipt_dict["mandate_id"],
        receipt_dict["tool_name"],
        receipt_dict["executed_at"],
    )
    pg_tool_store.record_execution(
        receipt_dict["lease_id"],
        receipt_dict["action_id"],
        receipt_dict["mandate_id"],
        receipt_dict["tool_name"],
        receipt_dict["tool_tx_id"],
        receipt_dict["artifact_hash"],
        receipt_dict["result_hash"],
        int(receipt_dict["actual_cost_minor"]),
        receipt_dict["executed_at"],
    )


def create_tool_gateway_app(
    tool: CapabilityProtectedTool,
    *,
    expected_enforcer_id: Optional[str] = None,
    auditor_public_keys_hex: Optional[Iterable[str]] = None,
    require_audit_auth: bool = True,
    pg_tool_store: Any = None,
) -> FastAPI:
    """Create FastAPI gateway enforcing capability tokens and authenticated lease audits."""
    allowed_auditors = {
        tool.trusted_enforcer_public_key_hex.lower(),
        tool._tool_keypair.public_key_hex.lower(),
    }
    if auditor_public_keys_hex is not None:
        allowed_auditors.update(k.strip().lower() for k in auditor_public_keys_hex if k and k.strip())
    authenticator = ServiceRequestAuthenticator(
        allowed_auditors,
        clock=tool._clock,
        expected_audience=f"tool-gateway:{tool.tool_name}",
        require_audience=True,
    )
    app = FastAPI(title="11D Tool Gateway", version="2.0.0")

    @app.get("/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "tool_name": tool.tool_name,
            "policy_gate": tool.policy_gate.summary() if tool.policy_gate is not None else None,
        }

    @app.get("/audit/leases")
    async def audit_leases(request: Request) -> Dict[str, Any]:
        if require_audit_auth:
            await authenticator.verify_request(request)
        return {
            "tool_name": tool.tool_name,
            "execution_log": list(tool.execution_log),
            "consumed_leases": list(tool.consumed_leases),
            "policy_attestations": list(tool.policy_attestations),
        }

    @app.post("/invoke")
    def invoke_tool(req: ToolInvokeRequest) -> Dict[str, Any]:
        tok = _token_from_dict(req.token)
        if expected_enforcer_id is not None and tok.enforcer_id != expected_enforcer_id:
            raise HTTPException(
                status_code=403,
                detail=f"Capability token enforcer_id '{tok.enforcer_id}' does not match pinned '{expected_enforcer_id}'",
            )
        if req.actual_cost_minor < 0:
            raise HTTPException(status_code=400, detail="actual_cost_minor must be >= 0")
        try:
            payload = base64.b64decode(req.payload_b64, validate=True)
            params_bytes = (
                base64.b64decode(req.parameters_b64, validate=True)
                if req.parameters_b64 is not None
                else None
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid base64 input: {exc}") from exc
        try:
            receipt = tool.invoke(
                tok,
                payload,
                actual_cost_minor=req.actual_cost_minor,
                parameters_bytes=params_bytes,
            )
        except (OffBooksBypassError, Rejected) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        receipt_dict = asdict(receipt)
        _mirror_tool_receipt(pg_tool_store, receipt_dict)
        return receipt_dict

    return app
