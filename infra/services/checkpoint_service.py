"""Isolated Checkpoint Verifier HTTP service and fail-closed client adapter."""
from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
import sys
from typing import Any, Callable, Dict, Iterable, List, Optional, Union
from urllib.parse import quote

from fastapi import FastAPI, HTTPException, Query, Request
import httpx
from pydantic import BaseModel

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from booked_delegation import _format_utc_iso  # noqa: E402
from cathedral_11e_adapter import CheckpointAnchor, ExternalCheckpointVerifier  # noqa: E402
from infra.services.request_auth import ServiceRequestAuthenticator, sign_http_request  # noqa: E402
from ledger_v2 import PartyKeypair, Rejected  # noqa: E402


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


def _derive_checkpoint_nonce_db(verifier: ExternalCheckpointVerifier, nonce_db_path: Optional[Union[str, Path]]) -> Optional[Path]:
    if nonce_db_path is not None:
        return None if str(nonce_db_path) == ":memory:" else Path(nonce_db_path)
    if verifier.db_path != ":memory:":
        return Path(verifier.db_path).with_suffix(".nonces.db")
    return None


def create_checkpoint_app(
    verifier: ExternalCheckpointVerifier,
    *,
    pg_checkpoint_store: Any = None,
    tenant_id: str = "booked-delegation-v1",
    reader_public_keys_hex: Optional[Iterable[str]] = None,
    require_read_auth: Optional[bool] = None,
    nonce_db_path: Optional[Union[str, Path]] = None,
    clock: Optional[Callable[[], datetime]] = None,
) -> FastAPI:
    """Create FastAPI app hosting an isolated ExternalCheckpointVerifier boundary."""
    allowed_readers = set()
    if verifier.pinned_gate_public_key_hex:
        allowed_readers.add(verifier.pinned_gate_public_key_hex.lower())
    if reader_public_keys_hex is not None:
        allowed_readers.update(k.strip().lower() for k in reader_public_keys_hex if k and k.strip())
    auth_enabled = bool(allowed_readers) if require_read_auth is None else bool(require_read_auth)
    authenticator = ServiceRequestAuthenticator(
        allowed_readers,
        clock=clock,
        expected_audience=f"checkpoint-verifier:{tenant_id}",
        require_audience=True,
        nonce_db_path=_derive_checkpoint_nonce_db(verifier, nonce_db_path),
    )
    app = FastAPI(title="11D Checkpoint Verifier", version="1.2.0")

    @app.get("/health")
    def health() -> Dict[str, Any]:
        latest = verifier.latest
        return {
            "status": "ok",
            "latest_seq_no": latest.seq_no if latest is not None else 0,
        }

    @app.get("/checkpoint/latest")
    async def get_latest(request: Request, tenant: Optional[str] = Query(default=None)) -> Dict[str, Any]:
        if auth_enabled:
            await authenticator.verify_request(request, bucket="reader")
        latest = verifier.latest_for_tenant(tenant) if tenant else verifier.latest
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
        tenant_id: Optional[str] = None,
        caller_signer: Optional[PartyKeypair] = None,
        audience: str = "checkpoint-verifier:booked-delegation-v1",
        clock: Optional[Callable[[], datetime]] = None,
        http_client: Optional[httpx.Client] = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._tenant_id: Optional[str] = tenant_id.strip() if isinstance(tenant_id, str) and tenant_id.strip() else None
        self._caller_signer = caller_signer
        self._audience = audience.strip()
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.timeout_seconds = float(timeout_seconds)
        self._client = http_client

    def bind_tenant(self, tenant_id: str) -> None:
        """Bind default tenant scope when not explicitly configured at construction."""
        if self._tenant_id is None and tenant_id.strip():
            self._tenant_id = tenant_id.strip()

    def _signed_get_headers(self, path: str) -> Dict[str, str]:
        if self._caller_signer is None:
            return {}
        return sign_http_request(
            "GET",
            path,
            b"",
            signer=self._caller_signer,
            timestamp_utc=_format_utc_iso(self._clock()),
            audience=self._audience,
        )

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> httpx.Response:
        if self._client is not None:
            resp = self._client.request(method, f"{self.base_url}{path}", json=json_body, headers=headers)
        else:
            with httpx.Client(timeout=self.timeout_seconds) as client:
                resp = client.request(method, f"{self.base_url}{path}", json=json_body, headers=headers)
        return resp

    def latest_for_tenant(self, tenant_id: Optional[str] = None) -> Optional[CheckpointAnchor]:
        eff_tenant = tenant_id.strip() if isinstance(tenant_id, str) and tenant_id.strip() else self._tenant_id
        target = f"/checkpoint/latest?tenant={quote(eff_tenant, safe='')}" if eff_tenant else "/checkpoint/latest"
        try:
            headers = self._signed_get_headers(target)
            resp = self._request("GET", target, headers=headers)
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

    @property
    def latest(self) -> Optional[CheckpointAnchor]:
        return self.latest_for_tenant(self._tenant_id)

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
