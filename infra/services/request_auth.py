"""Domain-separated Ed25519 HTTP request signing, query/audience binding, and anti-replay verification."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import secrets
import sqlite3
import sys
import threading
from typing import Callable, Dict, Iterable, Mapping, Optional, Set, Tuple, Union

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
_GLOBAL_SEEN_NONCES_BY_BUCKET: Dict[str, Dict[Tuple[str, str], float]] = {}
_DEFAULT_MAX_NONCE_ENTRIES = 10000
_MAX_GLOBAL_NONCES_PER_BUCKET = 50000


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


class _PersistentNonceStore:
    """SQLite-WAL persistent nonce store shared across process restarts and multi-worker processes."""

    def __init__(self, db_path: Union[str, Path]) -> None:
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(
            self.db_path, check_same_thread=False, isolation_level=None, timeout=10.0
        )
        self._init_schema()

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        cur.execute("PRAGMA busy_timeout=5000;")
        cur.execute("PRAGMA journal_mode=WAL;")
        cur.execute("PRAGMA synchronous=FULL;")
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS auth_nonces (
                bucket TEXT NOT NULL,
                pubkey_hex TEXT NOT NULL,
                nonce TEXT NOT NULL,
                seen_epoch REAL NOT NULL,
                PRIMARY KEY (pubkey_hex, nonce)
            );
            CREATE INDEX IF NOT EXISTS idx_auth_nonces_bucket_seen
                ON auth_nonces(bucket, seen_epoch);
            """
        )

    def _rollback_quietly(self) -> None:
        try:
            self._conn.execute("ROLLBACK;")
        except sqlite3.Error:
            pass

    def record_once(
        self,
        *,
        bucket: str,
        pubkey_hex: str,
        nonce: str,
        now_epoch: float,
        cutoff: float,
        max_entries: int,
    ) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = self._conn.cursor()
                cur.execute(
                    "DELETE FROM auth_nonces WHERE bucket=? AND seen_epoch < ?",
                    (bucket, cutoff),
                )
                dup = cur.execute(
                    "SELECT 1 FROM auth_nonces WHERE pubkey_hex=? AND nonce=?",
                    (pubkey_hex, nonce),
                ).fetchone()
                if dup is not None:
                    raise HTTPException(status_code=403, detail="Replayed signed request nonce refused")
                cnt = int(
                    cur.execute(
                        "SELECT COUNT(*) FROM auth_nonces WHERE bucket=?",
                        (bucket,),
                    ).fetchone()[0]
                )
                if cnt >= max_entries:
                    raise HTTPException(
                        status_code=429,
                        detail="Signed request nonce anti-replay cache saturated",
                    )
                cur.execute(
                    "INSERT INTO auth_nonces(bucket, pubkey_hex, nonce, seen_epoch) VALUES (?, ?, ?, ?)",
                    (bucket, pubkey_hex, nonce, now_epoch),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._rollback_quietly()
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class ServiceRequestAuthenticator:
    """Fail-closed Ed25519 HTTP request verifier with query, audience, persistent, and bucket-isolated anti-replay."""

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
        nonce_db_path: Optional[Union[str, Path]] = None,
    ) -> None:
        self._allowed: Set[str] = {k.strip().lower() for k in allowed_public_keys_hex if k and k.strip()}
        self._domain = domain
        self._max_skew_seconds = int(max_skew_seconds)
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._expected_audience = expected_audience.strip()
        self._require_audience = bool(self._expected_audience) if require_audience is None else bool(require_audience)
        self._max_nonce_entries = max(1, int(max_nonce_entries))
        self._lock = threading.Lock()
        self._seen_by_bucket: Dict[str, Dict[Tuple[str, str], float]] = {}
        self._persistent_store: Optional[_PersistentNonceStore] = (
            _PersistentNonceStore(nonce_db_path)
            if nonce_db_path is not None and str(nonce_db_path) != ":memory:"
            else None
        )

    def _record_memory_nonce(self, bucket: str, nonce_key: Tuple[str, str], now_epoch: float, cutoff: float) -> None:
        with self._lock, _GLOBAL_NONCE_LOCK:
            local_bucket = self._seen_by_bucket.setdefault(bucket, {})
            global_bucket = _GLOBAL_SEEN_NONCES_BY_BUCKET.setdefault(bucket, {})
            _prune_nonce_map(local_bucket, cutoff)
            _prune_nonce_map(global_bucket, cutoff)
            if any(nonce_key in bmap for bmap in self._seen_by_bucket.values()) or any(
                nonce_key in bmap for bmap in _GLOBAL_SEEN_NONCES_BY_BUCKET.values()
            ):
                raise HTTPException(status_code=403, detail="Replayed signed request nonce refused")
            _enforce_nonce_capacity(local_bucket, self._max_nonce_entries)
            _enforce_nonce_capacity(global_bucket, _MAX_GLOBAL_NONCES_PER_BUCKET)
            local_bucket[nonce_key] = now_epoch
            global_bucket[nonce_key] = now_epoch

    def _record_nonce_once(self, pubkey_hex: str, nonce: str, now_utc: datetime, *, bucket: str = "default") -> None:
        now_epoch = now_utc.timestamp()
        cutoff = now_epoch - float(self._max_skew_seconds * 2)
        if self._persistent_store is not None:
            self._persistent_store.record_once(
                bucket=bucket,
                pubkey_hex=pubkey_hex,
                nonce=nonce,
                now_epoch=now_epoch,
                cutoff=cutoff,
                max_entries=self._max_nonce_entries,
            )
            return
        self._record_memory_nonce(bucket, (pubkey_hex, nonce), now_epoch, cutoff)

    def _validate_audience_header(self, audience: str) -> None:
        if (self._require_audience or self._expected_audience) and not audience:
            raise HTTPException(status_code=401, detail="Missing required X-Sweetbrier-Audience header")
        if audience and self._expected_audience and audience != self._expected_audience:
            raise HTTPException(status_code=403, detail="Signed request audience mismatch (cross-service blocked)")

    def _resolve_bucket(self, bucket: str, pubkey: str) -> str:
        if bucket == "auto":
            return "admin" if pubkey in self._allowed else "actor"
        if bucket == "oracle":
            return f"oracle:{pubkey}"
        return bucket

    def verify_headers(
        self,
        *,
        method: str,
        path: str,
        body_bytes: bytes,
        headers: Mapping[str, str],
        extra_allowed_keys: Iterable[str] = (),
        bucket: str = "default",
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

        self._record_nonce_once(pubkey, nonce, now_utc, bucket=self._resolve_bucket(bucket, pubkey))
        return pubkey

    async def verify_request(
        self,
        request: Request,
        *,
        extra_allowed_keys: Iterable[str] = (),
        bucket: str = "default",
    ) -> Tuple[bytes, str]:
        """Read FastAPI request body and enforce Ed25519 authentication over path+query."""
        body_bytes = await request.body()
        signer_pub = self.verify_headers(
            method=request.method,
            path=request_target_with_query(request),
            body_bytes=body_bytes,
            headers=request.headers,
            extra_allowed_keys=extra_allowed_keys,
            bucket=bucket,
        )
        return body_bytes, signer_pub
