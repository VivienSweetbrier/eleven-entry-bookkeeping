"""Isolated Checkpoint Verifier HTTP service and fail-closed client adapter."""
from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
import httpx
from pydantic import BaseModel

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from cathedral_11e_adapter import CheckpointAnchor, ExternalCheckpointVerifier  # noqa: E402
from ledger_v2 import Rejected  # noqa: E402


class CheckpointSubmitRequest(BaseModel):
    anchor: Dict[str, Any]
    entry_chain_proof: Optional[List[Dict[str, Any]]] = None


def _require_strict_int(val: Any, field_name: str, *, min_value: int = 0) -> int:
    if type(val) is not int or val < min_value:
        raise HTTPException(
            status_code=400,
            detail=f"Malformed CheckpointAnchor payload: {field_name} must be exact int >= {min_value}",
        )
    return val


def _anchor_from_dict(data: Dict[str, Any]) -> CheckpointAnchor:
    try:
        return CheckpointAnchor(
            tenant_id=str(data["tenant_id"]),
            seq_no=_require_strict_int(data["seq_no"], "seq_no", min_value=1),
            tip_entry_id=str(data["tip_entry_id"]),
            tip_receipt_sha256=str(data["tip_receipt_sha256"]),
            tip_chain_hash=str(data["tip_chain_hash"]),
            open_obligations_count=_require_strict_int(
                data["open_obligations_count"], "open_obligations_count", min_value=0
            ),
            open_obligations_minor=_require_strict_int(
                data["open_obligations_minor"], "open_obligations_minor", min_value=0
            ),
            gate_pubkey_sha256=str(data["gate_pubkey_sha256"]),
            anchored_at_utc=str(data["anchored_at_utc"]),
            gate_signature_hex=str(data.get("gate_signature_hex", "")),
        )
    except HTTPException:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"Malformed CheckpointAnchor payload: {exc}") from exc


def _mirror_checkpoint_anchor(pg_checkpoint_store: Any, anchor: CheckpointAnchor) -> None:
    if pg_checkpoint_store is None:
        return
    try:
        pg_checkpoint_store.record_anchor(anchor)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Postgres checkpoint mirror failed: {exc}") from exc


def create_checkpoint_app(
    verifier: ExternalCheckpointVerifier,
    *,
    pg_checkpoint_store: Any = None,
) -> FastAPI:
    """Create FastAPI app hosting an isolated ExternalCheckpointVerifier boundary."""
    app = FastAPI(title="11D Checkpoint Verifier", version="1.1.0")

    @app.get("/health")
    def health() -> Dict[str, Any]:
        latest = verifier.latest
        return {
            "status": "ok",
            "latest_seq_no": latest.seq_no if latest is not None else 0,
        }

    @app.get("/checkpoint/latest")
    def get_latest() -> Dict[str, Any]:
        latest = verifier.latest
        return {"latest": asdict(latest) if latest is not None else None}

    @app.post("/checkpoint/anchor")
    def submit_anchor(req: CheckpointSubmitRequest) -> Dict[str, Any]:
        anchor = _anchor_from_dict(req.anchor)
        try:
            res = verifier.submit_checkpoint(anchor, entry_chain_proof=req.entry_chain_proof)
        except Rejected as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        _mirror_checkpoint_anchor(pg_checkpoint_store, anchor)
        return res

    return app


class RemoteCheckpointClient:
    """Drop-in fail-closed HTTP client matching ExternalCheckpointVerifier interface."""

    def __init__(
        self,
        base_url: str,
        *,
        http_client: Optional[httpx.Client] = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = float(timeout_seconds)
        self._client = http_client

    def _request(self, method: str, path: str, *, json_body: Optional[Dict[str, Any]] = None) -> httpx.Response:
        if self._client is not None:
            resp = self._client.request(method, f"{self.base_url}{path}", json=json_body)
        else:
            with httpx.Client(timeout=self.timeout_seconds) as client:
                resp = client.request(method, f"{self.base_url}{path}", json=json_body)
        return resp

    @property
    def latest(self) -> Optional[CheckpointAnchor]:
        try:
            resp = self._request("GET", "/checkpoint/latest")
        except Exception as exc:
            raise Rejected(f"Checkpoint verifier unreachable (fail-closed): {exc}") from exc
        if resp.status_code != 200:
            raise Rejected(f"Checkpoint verifier latest failed HTTP {resp.status_code}")
        raw = resp.json().get("latest")
        if raw is None:
            return None
        return CheckpointAnchor(
            tenant_id=str(raw["tenant_id"]),
            seq_no=int(raw["seq_no"]),
            tip_entry_id=str(raw["tip_entry_id"]),
            tip_receipt_sha256=str(raw["tip_receipt_sha256"]),
            tip_chain_hash=str(raw["tip_chain_hash"]),
            open_obligations_count=int(raw["open_obligations_count"]),
            open_obligations_minor=int(raw["open_obligations_minor"]),
            gate_pubkey_sha256=str(raw["gate_pubkey_sha256"]),
            anchored_at_utc=str(raw["anchored_at_utc"]),
            gate_signature_hex=str(raw.get("gate_signature_hex", "")),
        )

    def submit_checkpoint(
        self,
        anchor: CheckpointAnchor,
        *,
        entry_chain_proof: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        payload = {"anchor": asdict(anchor), "entry_chain_proof": entry_chain_proof}
        try:
            resp = self._request("POST", "/checkpoint/anchor", json_body=payload)
        except Exception as exc:
            raise Rejected(f"Checkpoint submit unreachable (fail-closed): {exc}") from exc
        if resp.status_code != 200:
            raise Rejected(f"Checkpoint submit rejected HTTP {resp.status_code}: {resp.text}")
        return dict(resp.json())
