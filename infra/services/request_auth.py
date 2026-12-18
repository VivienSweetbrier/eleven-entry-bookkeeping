"""Domain-separated Ed25519 HTTP request signing, query/audience binding, and anti-replay verification."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import secrets
import sys
import threading
from typing import Callable, Dict, Iterable, Mapping, Optional, Set, Tuple

from fastapi import HTTPException, Request

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from booked_delegation import _format_utc_iso, sign_domain_digest, verify_domain_digest  # noqa: E402
from cathedral_11e_adapter import _parse_iso_utc  # noqa: E402
from ledger_v2 import PartyKeypair, _canonical_json_dumps, _sha256_hex  # noqa: E402

SERVICE_HTTP_AUTH_DOMAIN = b"11E_SERVICE_HTTP_AUTH_V1|"
HEADER_KEY = "X-Sweetbrier-Key"
HEADER_TIMESTAMP = "X-Sweetbrier-Timestamp"
HEADER_NONCE = "X-Sweetbrier-Nonce"
HEADER_SIGNATURE = "X-Sweetbrier-Signature"
HEADER_AUDIENCE = "X-Sweetbrier-Audience"

_GLOBAL_NONCE_LOCK = threading.Lock()
_GLOBAL_SEEN_NONCES: Dict[Tuple[str, str], float] = {}
_DEFAULT_MAX_NONCE_ENTRIES = 10000
_MAX_GLOBAL_NONCES = 50000


def _normalize_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def request_target_with_query(request: Request) -> str:
    """Return canonical path + raw query string so query parameters are cryptographically bound."""
    query = request.url.query
    return f"{request.url.path}?{query}" if query else request.url.path


def compute_http_request_digest(
    method: str,
    path: str,
    body_bytes: bytes,
    timestamp_utc: str,
    nonce: str,
    *,
    audience: str = "",
) -> str:
    """Compute canonical SHA-256 digest binding method, path+query, body, timestamp, nonce, and optional audience."""
    payload: Dict[str, str] = {
        "method": method.strip().upper(),
        "path": path.strip(),
        "body_sha256": hashlib.sha256(body_bytes).hexdigest(),
        "timestamp_utc": timestamp_utc.strip(),
        "nonce": nonce.strip(),
    }
    clean_aud = audience.strip()
    if clean_aud:
        payload["audience"] = clean_aud
    return _sha256_hex(_canonical_json_dumps(payload))


def sign_http_request(
    method: str,
    path: str,
    body_bytes: bytes = b"",
    *,
    signer: PartyKeypair,
    domain: bytes = SERVICE_HTTP_AUTH_DOMAIN,
    timestamp_utc: Optional[str] = None,
    nonce: Optional[str] = None,
    audience: str = "",
) -> Dict[str, str]:
    """Produce Ed25519 authentication headers for an internal service HTTP request."""
    ts = timestamp_utc if timestamp_utc is not None else _format_utc_iso(datetime.now(timezone.utc))
    req_nonce = nonce if nonce is not None else secrets.token_hex(16)
    clean_aud = audience.strip()
    digest = compute_http_request_digest(method, path, body_bytes, ts, req_nonce, audience=clean_aud)
    sig_hex = sign_domain_digest(signer, domain, digest)
    headers = {
        HEADER_KEY: signer.public_key_hex.lower(),
        HEADER_TIMESTAMP: ts,
        HEADER_NONCE: req_nonce,
        HEADER_SIGNATURE: sig_hex,
    }
    if clean_aud:
        headers[HEADER_AUDIENCE] = clean_aud
    return headers


def _header_ci(headers: Mapping[str, str], target: str) -> str:
    target_low = target.lower()
    for k, v in headers.items():
        if k.lower() == target_low:
            return str(v).strip()
    return ""


def _validate_nonce_format(nonce: str) -> None:
    if len(nonce) < 8 or len(nonce) > 128 or any(ch.isspace() for ch in nonce):
        raise HTTPException(status_code=401, detail="Invalid or malformed request nonce")


def _validate_fresh_timestamp(ts_str: str, now_utc: datetime, max_skew_seconds: int) -> datetime:
    try:
        ts_dt = _parse_iso_utc(ts_str)
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Malformed request timestamp") from exc
    if ts_dt.tzinfo is None:
        raise HTTPException(status_code=401, detail="Timezone-aware UTC timestamp required")
    skew = abs((now_utc - ts_dt.astimezone(timezone.utc)).total_seconds())
    if skew > float(max_skew_seconds):
        raise HTTPException(status_code=401, detail="Request timestamp outside freshness window")
    return ts_dt.astimezone(timezone.utc)


def _prune_nonce_map(store: Dict[Tuple[str, str], float], cutoff: float) -> None:
    stale = [key for key, seen_ts in store.items() if seen_ts < cutoff]
    for key in stale:
        del store[key]


def _enforce_nonce_capacity(store: Dict[Tuple[str, str], float], max_entries: int) -> None:
    if len(store) >= max_entries:
        raise HTTPException(status_code=429, detail="Signed request nonce anti-replay cache saturated")


class ServiceRequestAuthenticator:
    """Fail-closed Ed25519 HTTP request verifier with query, audience, and cross-service anti-replay protection."""

    def __init__(
        self,
        allowed_public_keys_hex: Iterable[str],
        *,
        domain: bytes = SERVICE_HTTP_AUTH_DOMAIN,
        max_skew_seconds: int = 60,
        clock: Optional[Callable[[], datetime]] = None,
        expected_audience: str = "",
        require_audience: Optional[bool] = None,
        max_nonce_entries: int = _DEFAULT_MAX_NONCE_ENTRIES,
    ) -> None:
        self._allowed: Set[str] = {k.strip().lower() for k in allowed_public_keys_hex if k and k.strip()}
        self._domain = domain
        self._max_skew_seconds = int(max_skew_seconds)
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._expected_audience = expected_audience.strip()
        self._require_audience = bool(self._expected_audience) if require_audience is None else bool(require_audience)
        self._max_nonce_entries = max(1, int(max_nonce_entries))
        self._lock = threading.Lock()
        self._seen_nonces: Dict[Tuple[str, str], float] = {}

    def _record_nonce_once(self, pubkey_hex: str, nonce: str, now_utc: datetime) -> None:
        now_epoch = now_utc.timestamp()
        cutoff = now_epoch - float(self._max_skew_seconds * 2)
        nonce_key = (pubkey_hex, nonce)
        with self._lock, _GLOBAL_NONCE_LOCK:
            _prune_nonce_map(self._seen_nonces, cutoff)
            _prune_nonce_map(_GLOBAL_SEEN_NONCES, cutoff)
            if nonce_key in self._seen_nonces or nonce_key in _GLOBAL_SEEN_NONCES:
                raise HTTPException(status_code=403, detail="Replayed signed request nonce refused")
            _enforce_nonce_capacity(self._seen_nonces, self._max_nonce_entries)
            _enforce_nonce_capacity(_GLOBAL_SEEN_NONCES, _MAX_GLOBAL_NONCES)
            self._seen_nonces[nonce_key] = now_epoch
            _GLOBAL_SEEN_NONCES[nonce_key] = now_epoch

    def _validate_audience_header(self, audience: str) -> None:
        if (self._require_audience or self._expected_audience) and not audience:
            raise HTTPException(status_code=401, detail="Missing required X-Sweetbrier-Audience header")
        if audience and self._expected_audience and audience != self._expected_audience:
            raise HTTPException(status_code=403, detail="Signed request audience mismatch (cross-service blocked)")

    def verify_headers(
        self,
        *,
        method: str,
        path: str,
        body_bytes: bytes,
        headers: Mapping[str, str],
        extra_allowed_keys: Iterable[str] = (),
    ) -> str:
        """Verify Ed25519 request headers (method, path+query, audience, body, freshness, nonce)."""
        pubkey = _header_ci(headers, HEADER_KEY).lower()
        ts_str = _header_ci(headers, HEADER_TIMESTAMP)
        nonce = _header_ci(headers, HEADER_NONCE)
        sig_hex = _header_ci(headers, HEADER_SIGNATURE).lower()
        audience = _header_ci(headers, HEADER_AUDIENCE)
        if not pubkey or not ts_str or not nonce or not sig_hex:
            raise HTTPException(status_code=401, detail="Missing required Ed25519 authentication headers")

        allowed = self._allowed | {k.strip().lower() for k in extra_allowed_keys if k and k.strip()}
        if pubkey not in allowed:
            raise HTTPException(status_code=403, detail="Caller public key is not authorized")

        self._validate_audience_header(audience)
        _validate_nonce_format(nonce)
        now_utc = _normalize_utc(self._clock())
        _validate_fresh_timestamp(ts_str, now_utc, self._max_skew_seconds)

        digest = compute_http_request_digest(method, path, body_bytes, ts_str, nonce, audience=audience)
        if not verify_domain_digest(pubkey, self._domain, digest, sig_hex):
            raise HTTPException(status_code=403, detail="Invalid Ed25519 request signature")

        self._record_nonce_once(pubkey, nonce, now_utc)
        return pubkey

    async def verify_request(
        self,
        request: Request,
        *,
        extra_allowed_keys: Iterable[str] = (),
    ) -> Tuple[bytes, str]:
        """Read FastAPI request body and enforce Ed25519 authentication over path+query."""
        body_bytes = await request.body()
        signer_pub = self.verify_headers(
            method=request.method,
            path=request_target_with_query(request),
            body_bytes=body_bytes,
            headers=request.headers,
            extra_allowed_keys=extra_allowed_keys,
        )
        return body_bytes, signer_pub
