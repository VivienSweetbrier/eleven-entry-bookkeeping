"""PostgreSQL 16 Production Storage Backend (`infra/pg_backend.py`).

Targets the exact schema in `infra/postgres/init.sql` via `psycopg` 3 under
`autocommit=False` + `SERIALIZABLE` isolation:
  - `open_serializable_connection(dsn)`
  - `PostgresBookV2Store`
  - `PostgresCheckpointStore`
  - `PostgresToolStore`
  - `PostgresRecursiveLimitChecker`
  - `PostgresDelegationMirror`
"""
from __future__ import annotations

from datetime import datetime
from decimal import Decimal
import hashlib
import json
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

try:
    import psycopg
except ImportError:  # pragma: no cover - optional runtime dependency
    psycopg = None  # type: ignore[assignment]

_PG_INTEGRITY_ERROR = (psycopg.IntegrityError,) if psycopg is not None else ()


DEFAULT_TENANT_ID = "booked-delegation-v1"
GENESIS_CHAIN_HASH = "0" * 64
MAX_RECURSION_DEPTH = 64

VALID_OBLIGATION_STATUSES = frozenset({"OPEN", "PARTIAL", "SETTLED", "FORGIVEN"})

IMMUTABLE_TABLES: Tuple[str, ...] = (
    "entries",
    "bd_parties",
    "bd_proposed_mandates",
    "bd_mandates",
    "bd_activations",
    "bd_revocations",
    "bd_receipts",
    "bd_reviews",
    "bd_discharges",
    "bd_incidents",
    "bd_gate_decisions",
    "bd_tool_bindings",
    "tool_consumed_leases",
    "tool_executions",
    "tool_policy_attestations",
    "checkpoint_anchors",
)

ENTRY_COLUMNS: Tuple[str, ...] = (
    "tenant_id",
    "seq_no",
    "entry_id",
    "debit_account",
    "credit_account",
    "amount_minor",
    "unit",
    "posted_at",
    "provenance",
    "canonical_json",
    "receipt_sha256",
    "signatures_json",
    "prev_chain_hash",
    "chain_hash",
    "created_at",
)

OBLIGATION_COLUMNS: Tuple[str, ...] = (
    "tenant_id",
    "obligation_entry_id",
    "principal_minor",
    "discharged_minor",
    "status",
    "history_json",
    "updated_at",
)

ANCHOR_COLUMNS: Tuple[str, ...] = (
    "tenant_id",
    "seq_no",
    "tip_entry_id",
    "tip_receipt_sha256",
    "tip_chain_hash",
    "open_obligations_count",
    "open_obligations_minor",
    "gate_pubkey_sha256",
    "anchored_at_utc",
    "gate_signature_hex",
    "recorded_at",
)

CONSUMED_LEASE_COLUMNS: Tuple[str, ...] = (
    "tenant_id",
    "lease_id",
    "action_id",
    "mandate_id",
    "tool_name",
    "consumed_at",
)

POLICY_ATTESTATION_COLUMNS: Tuple[str, ...] = (
    "attest_seq",
    "tenant_id",
    "lease_id",
    "action_id",
    "mandate_id",
    "tool_name",
    "module_name",
    "gate_code",
    "gate_name",
    "margin_q16",
    "wasm_sha256",
    "bundle_sha256",
    "rea_evidence_id",
    "graphify_source",
    "decision_sha256",
    "attested_at",
)

TRIGGER_COLUMNS: Tuple[str, ...] = (
    "table_name",
    "trigger_name",
    "function_name",
)


def _require_non_empty_str(val: Any, field_name: str) -> str:
    """Validate and return a stripped non-empty string."""
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return val.strip()


def _require_exact_int(val: Any, field_name: str, *, min_value: int = 0) -> int:
    """Require an exact Python int >= min_value, rejecting bool, float, and Decimal."""
    if isinstance(val, bool) or not isinstance(val, int) or val < min_value:
        raise ValueError(
            f"{field_name} must be an exact int >= {min_value} (got {type(val).__name__}: {val!r})"
        )
    return val


def _coerce_pg_sum_int(val: Any, field_name: str) -> int:
    """Coerce a PostgreSQL BIGINT/SUM(BIGINT) result (int or integral Decimal) to exact int."""
    if val is None:
        return 0
    if isinstance(val, bool) or isinstance(val, float):
        raise ValueError(f"{field_name} cannot be {type(val).__name__}: {val!r}")
    if isinstance(val, Decimal):
        if not val.is_finite() or val != val.to_integral_value():
            raise ValueError(f"{field_name} must be an exact integer Decimal, got {val!r}")
        return int(val)
    if isinstance(val, int):
        return int(val)
    raise ValueError(f"{field_name} must be int or integral Decimal, got {type(val).__name__}")


def _validate_timestamp(val: Any, field_name: str) -> Any:
    """Validate an ISO-8601 timestamp string or timezone-aware datetime."""
    if isinstance(val, datetime):
        if val.tzinfo is None or val.utcoffset() is None:
            raise ValueError(f"{field_name} datetime must be timezone-aware")
        return val
    return _require_non_empty_str(val, field_name)


def _compute_chain_hash(
    prev_chain_hash: str, seq_no: int, receipt_sha256: str, signatures_json: str
) -> str:
    """Compute the deterministic BookV2 SHA-256 chain hash."""
    preimage = f"{prev_chain_hash}|{seq_no}|{receipt_sha256}|{signatures_json}"
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


def _row_to_dict(row: Any, columns: Tuple[str, ...]) -> Dict[str, Any]:
    """Convert a tuple or mapping database row into a dictionary keyed by columns."""
    if isinstance(row, Mapping):
        return dict(row)
    return dict(zip(columns, row))


def _row_col(row: Any, idx: int, key: str) -> Any:
    """Extract a single field from either a tuple row or mapping row."""
    if isinstance(row, Mapping):
        return row[key]
    return row[idx]


def open_serializable_connection(dsn: str) -> Any:
    """Open a psycopg 3 connection with autocommit=False and SERIALIZABLE isolation."""
    if psycopg is None:
        raise RuntimeError("psycopg[binary] is required for live PostgreSQL connections")
    clean_dsn = _require_non_empty_str(dsn, "dsn")
    conn = psycopg.connect(clean_dsn, autocommit=False)
    conn.isolation_level = psycopg.IsolationLevel.SERIALIZABLE
    return conn


def _resolve_anchor_fields(
    tenant_id: str,
    anchor: Any,
    seq_no: Optional[int],
    tip_entry_id: Optional[str],
    tip_receipt_sha256: Optional[str],
    tip_chain_hash: Optional[str],
    open_obligations_count: Optional[int],
    open_obligations_minor: Optional[int],
    gate_pubkey_sha256: Optional[str],
    anchored_at_utc: Any,
    gate_signature_hex: str,
) -> Dict[str, Any]:
    """Normalize CheckpointAnchor-like objects or keyword arguments into validated fields."""
    if anchor is not None:
        anchor_tenant = _require_non_empty_str(getattr(anchor, "tenant_id", tenant_id), "tenant_id")
        if anchor_tenant != tenant_id:
            raise ValueError(f"Anchor tenant_id {anchor_tenant!r} does not match store {tenant_id!r}")
        raw_seq = getattr(anchor, "seq_no")
        raw_tip_entry = getattr(anchor, "tip_entry_id")
        raw_tip_receipt = getattr(anchor, "tip_receipt_sha256")
        raw_tip_chain = getattr(anchor, "tip_chain_hash")
        raw_open_cnt = getattr(anchor, "open_obligations_count")
        raw_open_minor = getattr(anchor, "open_obligations_minor")
        raw_pubkey = getattr(anchor, "gate_pubkey_sha256")
        raw_anchored_at = getattr(anchor, "anchored_at_utc")
        raw_sig = getattr(anchor, "gate_signature_hex", "")
    else:
        raw_seq = seq_no
        raw_tip_entry = tip_entry_id
        raw_tip_receipt = tip_receipt_sha256
        raw_tip_chain = tip_chain_hash
        raw_open_cnt = open_obligations_count
        raw_open_minor = open_obligations_minor
        raw_pubkey = gate_pubkey_sha256
        raw_anchored_at = anchored_at_utc
        raw_sig = gate_signature_hex

    return {
        "tenant_id": tenant_id,
        "seq_no": _require_exact_int(raw_seq, "seq_no", min_value=1),
        "tip_entry_id": _require_non_empty_str(raw_tip_entry, "tip_entry_id"),
        "tip_receipt_sha256": _require_non_empty_str(raw_tip_receipt, "tip_receipt_sha256"),
        "tip_chain_hash": _require_non_empty_str(raw_tip_chain, "tip_chain_hash"),
        "open_obligations_count": _require_exact_int(
            raw_open_cnt, "open_obligations_count", min_value=0
        ),
        "open_obligations_minor": _require_exact_int(
            raw_open_minor, "open_obligations_minor", min_value=0
        ),
        "gate_pubkey_sha256": _require_non_empty_str(raw_pubkey, "gate_pubkey_sha256"),
        "anchored_at_utc": _validate_timestamp(raw_anchored_at, "anchored_at_utc"),
        "gate_signature_hex": str(raw_sig),
    }


def _decode_entry_row(row: Any) -> Dict[str, Any]:
    """Decode an `entries` row with exact Python ints for numeric columns."""
    item = _row_to_dict(row, ENTRY_COLUMNS)
    item["seq_no"] = _require_exact_int(item["seq_no"], "seq_no", min_value=1)
    item["amount_minor"] = _require_exact_int(item["amount_minor"], "amount_minor", min_value=1)
    return item


def _decode_obligation_row(row: Any) -> Dict[str, Any]:
    """Decode an `obligations` row with exact Python ints for numeric columns."""
    item = _row_to_dict(row, OBLIGATION_COLUMNS)
    item["principal_minor"] = _require_exact_int(
        item["principal_minor"], "principal_minor", min_value=1
    )
    item["discharged_minor"] = _require_exact_int(
        item["discharged_minor"], "discharged_minor", min_value=0
    )
    return item


def _decode_anchor_row(row: Any) -> Dict[str, Any]:
    """Decode a `checkpoint_anchors` row with exact Python ints for numeric columns."""
    item = _row_to_dict(row, ANCHOR_COLUMNS)
    item["seq_no"] = _require_exact_int(item["seq_no"], "seq_no", min_value=1)
    item["open_obligations_count"] = _require_exact_int(
        item["open_obligations_count"], "open_obligations_count", min_value=0
    )
    item["open_obligations_minor"] = _require_exact_int(
        item["open_obligations_minor"], "open_obligations_minor", min_value=0
    )
    return item


class PostgresBookV2Store:
    """PostgreSQL store for `entries`, `obligations`, and append-only trigger verification."""

    def __init__(
        self,
        conn_factory: Callable[[], Any],
        tenant_id: str = DEFAULT_TENANT_ID,
    ) -> None:
        self._conn_factory = conn_factory
        self.tenant_id = _require_non_empty_str(tenant_id, "tenant_id")

    def append_entry(
        self,
        entry_id: str,
        debit_account: str,
        credit_account: str,
        amount_minor: int,
        unit: str,
        posted_at: Any,
        provenance: str,
        canonical_json: str,
        receipt_sha256: str,
        signatures_json: str,
        *,
        seq_no: Optional[int] = None,
        prev_chain_hash: Optional[str] = None,
        chain_hash: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Append an immutable entry enforcing integer minor units, monotonic seq_no, and hash linking."""
        clean_entry_id = _require_non_empty_str(entry_id, "entry_id")
        clean_debit = _require_non_empty_str(debit_account, "debit_account")
        clean_credit = _require_non_empty_str(credit_account, "credit_account")
        clean_amount = _require_exact_int(amount_minor, "amount_minor", min_value=1)
        clean_unit = _require_non_empty_str(unit, "unit")
        clean_posted = _validate_timestamp(posted_at, "posted_at")
        clean_prov = _require_non_empty_str(provenance, "provenance")
        clean_canon = _require_non_empty_str(canonical_json, "canonical_json")
        clean_receipt = _require_non_empty_str(receipt_sha256, "receipt_sha256")
        clean_sigs = _require_non_empty_str(signatures_json, "signatures_json")

        with self._conn_factory() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT seq_no, chain_hash FROM entries WHERE tenant_id = %s ORDER BY seq_no DESC LIMIT 1",
                    (self.tenant_id,),
                )
                tail = cur.fetchone()
                expected_seq = 1 if tail is None else int(_row_col(tail, 0, "seq_no")) + 1
                expected_prev = (
                    GENESIS_CHAIN_HASH if tail is None else str(_row_col(tail, 1, "chain_hash"))
                )
                actual_seq = (
                    expected_seq
                    if seq_no is None
                    else _require_exact_int(seq_no, "seq_no", min_value=1)
                )
                if actual_seq != expected_seq:
                    raise ValueError(
                        f"Non-monotonic seq_no: expected {expected_seq}, got {actual_seq}"
                    )
                actual_prev = (
                    expected_prev
                    if prev_chain_hash is None
                    else _require_non_empty_str(prev_chain_hash, "prev_chain_hash")
                )
                if actual_prev != expected_prev:
                    raise ValueError(
                        f"prev_chain_hash mismatch: expected {expected_prev}, got {actual_prev}"
                    )
                expected_chain = _compute_chain_hash(actual_prev, actual_seq, clean_receipt, clean_sigs)
                if chain_hash is not None:
                    provided_chain = _require_non_empty_str(chain_hash, "chain_hash")
                    if provided_chain != expected_chain:
                        raise ValueError(
                            f"chain_hash mismatch: expected {expected_chain}, got {provided_chain}"
                        )
                actual_chain = expected_chain
                cur.execute(
                    """
                    INSERT INTO entries (
                        tenant_id, seq_no, entry_id, debit_account, credit_account,
                        amount_minor, unit, posted_at, provenance, canonical_json,
                        receipt_sha256, signatures_json, prev_chain_hash, chain_hash
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        self.tenant_id,
                        actual_seq,
                        clean_entry_id,
                        clean_debit,
                        clean_credit,
                        clean_amount,
                        clean_unit,
                        clean_posted,
                        clean_prov,
                        clean_canon,
                        clean_receipt,
                        clean_sigs,
                        actual_prev,
                        actual_chain,
                    ),
                )
        return {
            "tenant_id": self.tenant_id,
            "seq_no": actual_seq,
            "entry_id": clean_entry_id,
            "debit_account": clean_debit,
            "credit_account": clean_credit,
            "amount_minor": clean_amount,
            "unit": clean_unit,
            "posted_at": clean_posted,
            "provenance": clean_prov,
            "canonical_json": clean_canon,
            "receipt_sha256": clean_receipt,
            "signatures_json": clean_sigs,
            "prev_chain_hash": actual_prev,
            "chain_hash": actual_chain,
        }

    def list_entries(self) -> List[Dict[str, Any]]:
        """List all ledger entries for this tenant ordered by ascending seq_no."""
        with self._conn_factory() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT tenant_id, seq_no, entry_id, debit_account, credit_account,
                           amount_minor, unit, posted_at, provenance, canonical_json,
                           receipt_sha256, signatures_json, prev_chain_hash, chain_hash, created_at
                    FROM entries
                    WHERE tenant_id = %s
                    ORDER BY seq_no ASC
                    """,
                    (self.tenant_id,),
                )
                rows = cur.fetchall()
        return [_decode_entry_row(r) for r in rows]

    def upsert_obligation(
        self,
        obligation_entry_id: str,
        principal_minor: int,
        discharged_minor: int,
        status: str,
        history_json: str = "[]",
    ) -> Dict[str, Any]:
        """Insert or update an obligation record with strict integer minor-unit invariants."""
        clean_id = _require_non_empty_str(obligation_entry_id, "obligation_entry_id")
        clean_principal = _require_exact_int(principal_minor, "principal_minor", min_value=1)
        clean_discharged = _require_exact_int(discharged_minor, "discharged_minor", min_value=0)
        if clean_discharged > clean_principal:
            raise ValueError(
                f"discharged_minor ({clean_discharged}) cannot exceed principal_minor ({clean_principal})"
            )
        clean_status = _require_non_empty_str(status, "status")
        if clean_status not in VALID_OBLIGATION_STATUSES:
            raise ValueError(
                f"status must be one of {sorted(VALID_OBLIGATION_STATUSES)}, got {clean_status!r}"
            )
        clean_history = _require_non_empty_str(history_json, "history_json")

        with self._conn_factory() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT principal_minor, discharged_minor, status
                    FROM obligations
                    WHERE tenant_id = %s AND obligation_entry_id = %s
                    """,
                    (self.tenant_id, clean_id),
                )
                existing = cur.fetchone()
                if existing is not None:
                    self._validate_obligation_transition(
                        existing,
                        clean_id=clean_id,
                        clean_principal=clean_principal,
                        clean_discharged=clean_discharged,
                    )
                cur.execute(
                    """
                    INSERT INTO obligations (
                        tenant_id, obligation_entry_id, principal_minor,
                        discharged_minor, status, history_json, updated_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, NOW())
                    ON CONFLICT (tenant_id, obligation_entry_id) DO UPDATE SET
                        discharged_minor = EXCLUDED.discharged_minor,
                        status = EXCLUDED.status,
                        history_json = EXCLUDED.history_json,
                        updated_at = NOW()
                    WHERE obligations.status NOT IN ('SETTLED', 'FORGIVEN')
                      AND EXCLUDED.principal_minor = obligations.principal_minor
                      AND EXCLUDED.discharged_minor >= obligations.discharged_minor
                    """,
                    (
                        self.tenant_id,
                        clean_id,
                        clean_principal,
                        clean_discharged,
                        clean_status,
                        clean_history,
                    ),
                )
        return {
            "tenant_id": self.tenant_id,
            "obligation_entry_id": clean_id,
            "principal_minor": clean_principal,
            "discharged_minor": clean_discharged,
            "status": clean_status,
            "history_json": clean_history,
        }

    @staticmethod
    def _validate_obligation_transition(
        existing: Any,
        *,
        clean_id: str,
        clean_principal: int,
        clean_discharged: int,
    ) -> None:
        old_principal = _require_exact_int(_row_col(existing, 0, "principal_minor"), "principal_minor", min_value=1)
        old_discharged = _require_exact_int(_row_col(existing, 1, "discharged_minor"), "discharged_minor", min_value=0)
        old_status = str(_row_col(existing, 2, "status"))
        if old_status in ("SETTLED", "FORGIVEN"):
            raise ValueError(f"Obligation {clean_id!r} is terminal ({old_status}) and cannot be modified")
        if old_principal != clean_principal:
            raise ValueError(
                f"Obligation {clean_id!r} principal_minor is immutable ({old_principal} != {clean_principal})"
            )
        if clean_discharged < old_discharged:
            raise ValueError(
                f"Obligation {clean_id!r} discharged_minor cannot regress ({clean_discharged} < {old_discharged})"
            )

    def list_obligations(self) -> List[Dict[str, Any]]:
        """List all obligations for this tenant ordered by obligation_entry_id."""
        with self._conn_factory() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT tenant_id, obligation_entry_id, principal_minor,
                           discharged_minor, status, history_json, updated_at
                    FROM obligations
                    WHERE tenant_id = %s
                    ORDER BY obligation_entry_id ASC
                    """,
                    (self.tenant_id,),
                )
                rows = cur.fetchall()
        return [_decode_obligation_row(r) for r in rows]

    def verify_append_only_triggers(
        self, required_tables: Optional[Iterable[str]] = None
    ) -> Dict[str, Any]:
        """Query pg_trigger + pg_proc for non-internal fn_forbid_mutation triggers."""
        expected = tuple(IMMUTABLE_TABLES if required_tables is None else required_tables)
        with self._conn_factory() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT c.relname AS table_name,
                           t.tgname AS trigger_name,
                           p.proname AS function_name
                    FROM pg_trigger t
                    JOIN pg_class c ON t.tgrelid = c.oid
                    JOIN pg_proc p ON t.tgfoid = p.oid
                    WHERE p.proname = 'fn_forbid_mutation'
                      AND NOT t.tgisinternal
                    ORDER BY c.relname ASC, t.tgname ASC
                    """
                )
                rows = cur.fetchall()
        triggers = [_row_to_dict(r, TRIGGER_COLUMNS) for r in rows]
        found_tables = {str(item["table_name"]) for item in triggers}
        missing = [tbl for tbl in expected if tbl not in found_tables]
        return {
            "ok": len(missing) == 0 and len(triggers) > 0,
            "trigger_count": len(triggers),
            "tables": sorted(found_tables),
            "missing_tables": missing,
            "triggers": triggers,
        }


class PostgresCheckpointStore:
    """PostgreSQL anti-rollback store for `checkpoint_anchors`."""

    def __init__(
        self,
        conn_factory: Callable[[], Any],
        tenant_id: str = DEFAULT_TENANT_ID,
    ) -> None:
        self._conn_factory = conn_factory
        self.tenant_id = _require_non_empty_str(tenant_id, "tenant_id")

    def record_anchor(
        self,
        anchor: Any = None,
        *,
        seq_no: Optional[int] = None,
        tip_entry_id: Optional[str] = None,
        tip_receipt_sha256: Optional[str] = None,
        tip_chain_hash: Optional[str] = None,
        open_obligations_count: Optional[int] = None,
        open_obligations_minor: Optional[int] = None,
        gate_pubkey_sha256: Optional[str] = None,
        anchored_at_utc: Any = None,
        gate_signature_hex: str = "",
    ) -> Dict[str, Any]:
        """Persist a new CheckpointAnchor after strict monotonic seq_no anti-rollback check."""
        fields = _resolve_anchor_fields(
            self.tenant_id,
            anchor,
            seq_no,
            tip_entry_id,
            tip_receipt_sha256,
            tip_chain_hash,
            open_obligations_count,
            open_obligations_minor,
            gate_pubkey_sha256,
            anchored_at_utc,
            gate_signature_hex,
        )
        new_seq = fields["seq_no"]
        with self._conn_factory() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT COALESCE(MAX(seq_no), 0) AS max_seq FROM checkpoint_anchors WHERE tenant_id = %s",
                    (self.tenant_id,),
                )
                row = cur.fetchone()
                max_seq = 0 if row is None else int(_row_col(row, 0, "max_seq"))
                if new_seq < max_seq:
                    raise ValueError(
                        f"Checkpoint rollback detected: seq_no={new_seq} < max stored seq_no={max_seq}"
                    )
                if new_seq == max_seq:
                    raise ValueError(
                        f"Checkpoint equivocation detected: seq_no={new_seq} already anchored"
                    )
                cur.execute(
                    """
                    INSERT INTO checkpoint_anchors (
                        tenant_id, seq_no, tip_entry_id, tip_receipt_sha256, tip_chain_hash,
                        open_obligations_count, open_obligations_minor, gate_pubkey_sha256,
                        anchored_at_utc, gate_signature_hex
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        fields["tenant_id"],
                        fields["seq_no"],
                        fields["tip_entry_id"],
                        fields["tip_receipt_sha256"],
                        fields["tip_chain_hash"],
                        fields["open_obligations_count"],
                        fields["open_obligations_minor"],
                        fields["gate_pubkey_sha256"],
                        fields["anchored_at_utc"],
                        fields["gate_signature_hex"],
                    ),
                )
        return fields

    def latest_anchor(self) -> Optional[Dict[str, Any]]:
        """Return the latest anchored checkpoint for this tenant, or None if empty."""
        with self._conn_factory() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT tenant_id, seq_no, tip_entry_id, tip_receipt_sha256, tip_chain_hash,
                           open_obligations_count, open_obligations_minor, gate_pubkey_sha256,
                           anchored_at_utc, gate_signature_hex, recorded_at
                    FROM checkpoint_anchors
                    WHERE tenant_id = %s
                    ORDER BY seq_no DESC
                    LIMIT 1
                    """,
                    (self.tenant_id,),
                )
                row = cur.fetchone()
        return None if row is None else _decode_anchor_row(row)

    def list_anchors(self) -> List[Dict[str, Any]]:
        """List all checkpoint anchors for this tenant ordered by ascending seq_no."""
        with self._conn_factory() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT tenant_id, seq_no, tip_entry_id, tip_receipt_sha256, tip_chain_hash,
                           open_obligations_count, open_obligations_minor, gate_pubkey_sha256,
                           anchored_at_utc, gate_signature_hex, recorded_at
                    FROM checkpoint_anchors
                    WHERE tenant_id = %s
                    ORDER BY seq_no ASC
                    """,
                    (self.tenant_id,),
                )
                rows = cur.fetchall()
        return [_decode_anchor_row(r) for r in rows]


class PostgresToolStore:
    """PostgreSQL store for `tool_consumed_leases`, `tool_executions`, and crash-limbo detection."""

    def __init__(
        self,
        conn_factory: Callable[[], Any],
        tenant_id: str = DEFAULT_TENANT_ID,
    ) -> None:
        self._conn_factory = conn_factory
        self.tenant_id = _require_non_empty_str(tenant_id, "tenant_id")

    def record_consumed_lease(
        self,
        lease_id: str,
        action_id: str,
        mandate_id: str,
        tool_name: str,
        consumed_at: Any,
        *,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Burn a capability lease atomically, failing closed on duplicate lease_id."""
        clean_tenant = self.tenant_id if tenant_id is None else _require_non_empty_str(tenant_id, "tenant_id")
        clean_lease = _require_non_empty_str(lease_id, "lease_id")
        clean_action = _require_non_empty_str(action_id, "action_id")
        clean_mandate = _require_non_empty_str(mandate_id, "mandate_id")
        clean_tool = _require_non_empty_str(tool_name, "tool_name")
        clean_consumed = _validate_timestamp(consumed_at, "consumed_at")

        with self._conn_factory() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT 1 FROM tool_consumed_leases WHERE lease_id = %s",
                    (clean_lease,),
                )
                if cur.fetchone() is not None:
                    raise ValueError(f"Duplicate lease_id rejected (fail-closed): {clean_lease}")
                try:
                    cur.execute(
                        """
                        INSERT INTO tool_consumed_leases (
                            tenant_id, lease_id, action_id, mandate_id, tool_name, consumed_at
                        ) VALUES (%s, %s, %s, %s, %s, %s)
                        """,
                        (clean_tenant, clean_lease, clean_action, clean_mandate, clean_tool, clean_consumed),
                    )
                except _PG_INTEGRITY_ERROR as exc:
                    raise ValueError(
                        f"Duplicate lease_id rejected by PRIMARY KEY: {clean_lease}"
                    ) from exc
        return {
            "tenant_id": clean_tenant,
            "lease_id": clean_lease,
            "action_id": clean_action,
            "mandate_id": clean_mandate,
            "tool_name": clean_tool,
            "consumed_at": clean_consumed,
        }

    def record_execution(
        self,
        lease_id: str,
        action_id: str,
        mandate_id: str,
        tool_name: str,
        tool_tx_id: str,
        artifact_hash: str,
        result_hash: str,
        actual_cost_minor: int,
        executed_at: Any,
        *,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Record a completed tool execution in `tool_executions` with exact int cost."""
        clean_tenant = self.tenant_id if tenant_id is None else _require_non_empty_str(tenant_id, "tenant_id")
        clean_lease = _require_non_empty_str(lease_id, "lease_id")
        clean_action = _require_non_empty_str(action_id, "action_id")
        clean_mandate = _require_non_empty_str(mandate_id, "mandate_id")
        clean_tool = _require_non_empty_str(tool_name, "tool_name")
        clean_tx_id = _require_non_empty_str(tool_tx_id, "tool_tx_id")
        clean_artifact = _require_non_empty_str(artifact_hash, "artifact_hash")
        clean_result = _require_non_empty_str(result_hash, "result_hash")
        clean_cost = _require_exact_int(actual_cost_minor, "actual_cost_minor", min_value=0)
        clean_executed = _validate_timestamp(executed_at, "executed_at")

        with self._conn_factory() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO tool_executions (
                        tenant_id, lease_id, action_id, mandate_id, tool_name, tool_tx_id,
                        artifact_hash, result_hash, actual_cost_minor, executed_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING exec_seq
                    """,
                    (
                        clean_tenant,
                        clean_lease,
                        clean_action,
                        clean_mandate,
                        clean_tool,
                        clean_tx_id,
                        clean_artifact,
                        clean_result,
                        clean_cost,
                        clean_executed,
                    ),
                )
                row = cur.fetchone()
                exec_seq = None if row is None else int(_row_col(row, 0, "exec_seq"))
        return {
            "exec_seq": exec_seq,
            "tenant_id": clean_tenant,
            "lease_id": clean_lease,
            "action_id": clean_action,
            "mandate_id": clean_mandate,
            "tool_name": clean_tool,
            "tool_tx_id": clean_tx_id,
            "artifact_hash": clean_artifact,
            "result_hash": clean_result,
            "actual_cost_minor": clean_cost,
            "executed_at": clean_executed,
        }

    def list_consumed_leases(self, tenant_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """List all burned leases for a tenant ordered by consumed_at and lease_id."""
        clean_tenant = self.tenant_id if tenant_id is None else _require_non_empty_str(tenant_id, "tenant_id")
        with self._conn_factory() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT tenant_id, lease_id, action_id, mandate_id, tool_name, consumed_at
                    FROM tool_consumed_leases
                    WHERE tenant_id = %s
                    ORDER BY consumed_at ASC, lease_id ASC
                    """,
                    (clean_tenant,),
                )
                rows = cur.fetchall()
        return [_row_to_dict(r, CONSUMED_LEASE_COLUMNS) for r in rows]

    def find_crash_limbo_leases(
        self, tenant_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Detect consumed leases lacking a matching bd_receipts row scoped strictly by tenant_id."""
        clean_tenant = self.tenant_id if tenant_id is None else _require_non_empty_str(tenant_id, "tenant_id")
        with self._conn_factory() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT tcl.tenant_id, tcl.lease_id, tcl.action_id, tcl.mandate_id, tcl.tool_name, tcl.consumed_at
                    FROM tool_consumed_leases tcl
                    LEFT JOIN bd_receipts r ON r.tenant_id = tcl.tenant_id AND r.lease_id = tcl.lease_id
                    WHERE tcl.tenant_id = %s AND r.lease_id IS NULL
                    ORDER BY tcl.consumed_at ASC, tcl.lease_id ASC
                    """,
                    (clean_tenant,),
                )
                rows = cur.fetchall()
        return [_row_to_dict(r, CONSUMED_LEASE_COLUMNS) for r in rows]

    def record_policy_attestation(
        self,
        lease_id: str,
        action_id: str,
        mandate_id: str,
        tool_name: str,
        module_name: str,
        gate_code: int,
        gate_name: str,
        margin_q16: int,
        wasm_sha256: str,
        bundle_sha256: str,
        rea_evidence_id: str,
        graphify_source: str,
        decision_sha256: str,
        attested_at: Any,
        *,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Record an append-only compiled Wasm policy attestation in `tool_policy_attestations`."""
        clean_tenant = self.tenant_id if tenant_id is None else _require_non_empty_str(tenant_id, "tenant_id")
        clean_gate = _require_exact_int(gate_code, "gate_code", min_value=0)
        if isinstance(margin_q16, bool) or not isinstance(margin_q16, int):
            raise ValueError(f"margin_q16 must be exact int (got {type(margin_q16).__name__})")
        clean_attested = _validate_timestamp(attested_at, "attested_at")
        vals = (
            clean_tenant,
            _require_non_empty_str(lease_id, "lease_id"),
            _require_non_empty_str(action_id, "action_id"),
            _require_non_empty_str(mandate_id, "mandate_id"),
            _require_non_empty_str(tool_name, "tool_name"),
            _require_non_empty_str(module_name, "module_name"),
            clean_gate,
            _require_non_empty_str(gate_name, "gate_name"),
            margin_q16,
            _require_non_empty_str(wasm_sha256, "wasm_sha256"),
            _require_non_empty_str(bundle_sha256, "bundle_sha256"),
            _require_non_empty_str(rea_evidence_id, "rea_evidence_id"),
            _require_non_empty_str(graphify_source, "graphify_source"),
            _require_non_empty_str(decision_sha256, "decision_sha256"),
            clean_attested,
        )
        with self._conn_factory() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO tool_policy_attestations (
                        tenant_id, lease_id, action_id, mandate_id, tool_name, module_name,
                        gate_code, gate_name, margin_q16, wasm_sha256, bundle_sha256,
                        rea_evidence_id, graphify_source, decision_sha256, attested_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING attest_seq
                    """,
                    vals,
                )
                row = cur.fetchone()
                attest_seq = None if row is None else int(_row_col(row, 0, "attest_seq"))
        return dict(zip(POLICY_ATTESTATION_COLUMNS, (attest_seq,) + vals))

    def list_policy_attestations(self, tenant_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """List all compiled Wasm policy attestations for a tenant."""
        clean_tenant = self.tenant_id if tenant_id is None else _require_non_empty_str(tenant_id, "tenant_id")
        with self._conn_factory() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT attest_seq, tenant_id, lease_id, action_id, mandate_id, tool_name,
                           module_name, gate_code, gate_name, margin_q16, wasm_sha256,
                           bundle_sha256, rea_evidence_id, graphify_source, decision_sha256, attested_at
                    FROM tool_policy_attestations
                    WHERE tenant_id = %s
                    ORDER BY attest_seq ASC
                    """,
                    (clean_tenant,),
                )
                rows = cur.fetchall()
        return [_row_to_dict(r, POLICY_ATTESTATION_COLUMNS) for r in rows]


class PostgresRecursiveLimitChecker:
    """Recursive CTE checker over `bd_mandates` and `bd_actions` with depth < 64 guard."""

    def __init__(
        self,
        conn_factory: Callable[[], Any],
        tenant_id: str = DEFAULT_TENANT_ID,
    ) -> None:
        self._conn_factory = conn_factory
        self.tenant_id = _require_non_empty_str(tenant_id, "tenant_id")

    def descendant_mandate_ids(self, root_mandate_id: str) -> List[str]:
        """Return root_mandate_id and all descendant mandate IDs guarded by depth < 64."""
        clean_root = _require_non_empty_str(root_mandate_id, "root_mandate_id")
        with self._conn_factory() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    WITH RECURSIVE desc_m(mandate_id, depth) AS (
                        SELECT CAST(%s AS TEXT), 0
                        UNION ALL
                        SELECT bm.mandate_id, d.depth + 1
                        FROM bd_mandates bm
                        JOIN desc_m d ON bm.parent_mandate_id = d.mandate_id
                        WHERE bm.tenant_id = %s AND d.depth < 64
                    )
                    SELECT DISTINCT mandate_id
                    FROM desc_m
                    ORDER BY mandate_id ASC
                    """,
                    (clean_root, self.tenant_id),
                )
                rows = cur.fetchall()
        return [str(_row_col(r, 0, "mandate_id")) for r in rows]

    def subtree_committed_minor(
        self,
        root_mandate_id: str,
        *,
        since_utc: Any = None,
    ) -> int:
        """Sum committed minor units across root_mandate_id subtree as an exact Python int."""
        clean_root = _require_non_empty_str(root_mandate_id, "root_mandate_id")
        base_cte = """
            WITH RECURSIVE desc_m(mandate_id, depth) AS (
                SELECT CAST(%s AS TEXT), 0
                UNION ALL
                SELECT bm.mandate_id, d.depth + 1
                FROM bd_mandates bm
                JOIN desc_m d ON bm.parent_mandate_id = d.mandate_id
                WHERE bm.tenant_id = %s AND d.depth < 64
            ),
            uniq_m AS (
                SELECT DISTINCT mandate_id FROM desc_m
            )
            SELECT COALESCE(SUM(COALESCE(a.actual_cost_minor, a.estimated_cost_minor)), 0) AS total_minor
            FROM bd_actions a
            JOIN uniq_m u ON a.mandate_id = u.mandate_id
            WHERE a.tenant_id = %s
        """
        if since_utc is None:
            sql = base_cte
            params: Tuple[Any, ...] = (clean_root, self.tenant_id, self.tenant_id)
        else:
            clean_since = _validate_timestamp(since_utc, "since_utc")
            sql = base_cte + " AND a.leased_at >= %s"
            params = (clean_root, self.tenant_id, self.tenant_id, clean_since)

        with self._conn_factory() as conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                row = cur.fetchone()
        raw_total = 0 if row is None else _row_col(row, 0, "total_minor")
        return _coerce_pg_sum_int(raw_total, "subtree_committed_minor")


def _extract_entry_mirror_tuple(tenant_id: str, row: Mapping[str, Any]) -> Tuple[Any, ...]:
    """Extract a validated PostgreSQL `entries` row tuple from a SQLite BookV2 row."""
    canon = json.loads(str(row["canonical_json"]))
    seq_no = _require_exact_int(int(row["seq_no"]), "seq_no", min_value=1)
    amount_minor = _require_exact_int(canon["amount_minor"], "amount_minor", min_value=1)
    prev_chain = _require_non_empty_str(str(row["prev_chain_hash"]), "prev_chain_hash")
    receipt_hex = _require_non_empty_str(str(row["receipt_sha256"]), "receipt_sha256")
    sigs_json = _require_non_empty_str(str(row["signatures_json"]), "signatures_json")
    chain_hash = _require_non_empty_str(str(row["chain_hash"]), "chain_hash")
    expected_chain = _compute_chain_hash(prev_chain, seq_no, receipt_hex, sigs_json)
    if chain_hash != expected_chain:
        raise ValueError(f"SQLite entry seq_no={seq_no} chain_hash mismatch during Postgres mirror")
    return (
        tenant_id,
        seq_no,
        _require_non_empty_str(str(row["entry_id"]), "entry_id"),
        _require_non_empty_str(str(canon["debit_account"]), "debit_account"),
        _require_non_empty_str(str(canon["credit_account"]), "credit_account"),
        amount_minor,
        _require_non_empty_str(str(canon["unit"]), "unit"),
        _validate_timestamp(str(canon["posted_at"]), "posted_at"),
        _require_non_empty_str(str(canon["provenance"]), "provenance"),
        str(row["canonical_json"]),
        receipt_hex,
        sigs_json,
        prev_chain,
        chain_hash,
    )


def _mirror_entries_in_tx(cur: Any, tenant_id: str, rows: Sequence[Mapping[str, Any]]) -> int:
    max_seq = 0
    for row in rows:
        tup = _extract_entry_mirror_tuple(tenant_id, row)
        max_seq = max(max_seq, int(tup[1]))
        cur.execute(
            """
            INSERT INTO entries (
                tenant_id, seq_no, entry_id, debit_account, credit_account,
                amount_minor, unit, posted_at, provenance, canonical_json,
                receipt_sha256, signatures_json, prev_chain_hash, chain_hash
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, seq_no) DO NOTHING
            """,
            tup,
        )
    return max_seq


def _mirror_obligations_in_tx(cur: Any, tenant_id: str, rows: Sequence[Mapping[str, Any]]) -> None:
    for r in rows:
        principal = _require_exact_int(int(r["principal_minor"]), "principal_minor", min_value=1)
        discharged = _require_exact_int(int(r["discharged_minor"]), "discharged_minor", min_value=0)
        status = _require_non_empty_str(str(r["status"]), "status")
        cur.execute(
            """
            INSERT INTO obligations (
                tenant_id, obligation_entry_id, principal_minor,
                discharged_minor, status, history_json, updated_at
            ) VALUES (%s, %s, %s, %s, %s, %s, NOW())
            ON CONFLICT (tenant_id, obligation_entry_id) DO UPDATE SET
                discharged_minor = EXCLUDED.discharged_minor,
                status = EXCLUDED.status,
                history_json = EXCLUDED.history_json,
                updated_at = NOW()
            WHERE obligations.status NOT IN ('SETTLED', 'FORGIVEN')
              AND EXCLUDED.principal_minor = obligations.principal_minor
              AND EXCLUDED.discharged_minor >= obligations.discharged_minor
            """,
            (tenant_id, str(r["obligation_entry_id"]), principal, discharged, status, str(r["discharge_history_json"])),
        )


def _mirror_core_delegation_tables_in_tx(
    cur: Any,
    tenant_id: str,
    snap: Mapping[str, Sequence[Mapping[str, Any]]],
) -> None:
    for r in snap["bd_meta"]:
        cur.execute(
            """
            INSERT INTO bd_meta (tenant_id, meta_key, meta_val, updated_at)
            VALUES (%s, %s, %s, NOW())
            ON CONFLICT (tenant_id, meta_key) DO UPDATE SET
                meta_val = EXCLUDED.meta_val,
                updated_at = NOW()
            """,
            (tenant_id, str(r["meta_key"]), str(r["meta_val"])),
        )
    for r in snap["bd_parties"]:
        cur.execute(
            """
            INSERT INTO bd_parties (tenant_id, party_id, party_kind, public_key_hex, registered_at)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, party_id) DO NOTHING
            """,
            (tenant_id, str(r["party_id"]), str(r["party_kind"]), str(r["public_key_hex"]), str(r["registered_at"])),
        )
    for r in snap["bd_tool_bindings"]:
        cur.execute(
            """
            INSERT INTO bd_tool_bindings (tenant_id, tool_name, tool_party_id, bound_at)
            VALUES (%s, %s, %s, %s)
            ON CONFLICT (tenant_id, tool_name) DO NOTHING
            """,
            (tenant_id, str(r["tool_name"]), str(r["tool_party_id"]), str(r["bound_at"])),
        )
    for r in snap["bd_proposed_mandates"]:
        cur.execute(
            """
            INSERT INTO bd_proposed_mandates (tenant_id, mandate_id, payload_json, digest_sha256, proposed_at)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, mandate_id) DO NOTHING
            """,
            (tenant_id, str(r["mandate_id"]), str(r["payload_json"]), str(r["digest_sha256"]), str(r["proposed_at"])),
        )
    for r in snap["bd_mandates"]:
        cur.execute(
            """
            INSERT INTO bd_mandates (
                tenant_id, mandate_id, parent_mandate_id, depth, payload_json,
                signatures_json, digest_sha256, issued_at, book_entry_id
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, mandate_id) DO NOTHING
            """,
            (
                tenant_id,
                str(r["mandate_id"]),
                r["parent_mandate_id"],
                _require_exact_int(int(r["depth"]), "depth", min_value=0),
                str(r["payload_json"]),
                str(r["signatures_json"]),
                str(r["digest_sha256"]),
                str(r["issued_at"]),
                str(r["book_entry_id"]),
            ),
        )


def _mirror_lifecycle_tables_in_tx(
    cur: Any,
    tenant_id: str,
    snap: Mapping[str, Sequence[Mapping[str, Any]]],
) -> None:
    for r in snap["bd_activations"]:
        cur.execute(
            """
            INSERT INTO bd_activations (
                tenant_id, mandate_id, payload_json, signature_hex, activated_at, book_entry_id
            ) VALUES (%s, %s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, mandate_id) DO NOTHING
            """,
            (
                tenant_id,
                str(r["mandate_id"]),
                str(r["payload_json"]),
                str(r["signature_hex"]),
                str(r["activated_at"]),
                str(r["book_entry_id"]),
            ),
        )
    for r in snap["bd_revocations"]:
        cur.execute(
            """
            INSERT INTO bd_revocations (
                tenant_id, revocation_id, mandate_id, kind, payload_json,
                signature_hex, effective_at, recorded_at, book_entry_id
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, revocation_id) DO NOTHING
            """,
            (
                tenant_id,
                str(r["revocation_id"]),
                str(r["mandate_id"]),
                str(r["kind"]),
                str(r["payload_json"]),
                str(r["signature_hex"]),
                str(r["effective_at"]),
                str(r["recorded_at"]),
                str(r["book_entry_id"]),
            ),
        )
    for r in snap["bd_actions"]:
        est = _require_exact_int(int(r["estimated_cost_minor"]), "estimated_cost_minor", min_value=0)
        act_cost = None if r["actual_cost_minor"] is None else _require_exact_int(int(r["actual_cost_minor"]), "actual_cost_minor", min_value=0)
        owed = _require_exact_int(int(r["owed_amount_minor"]), "owed_amount_minor", min_value=1)
        cur.execute(
            """
            INSERT INTO bd_actions (
                tenant_id, action_id, mandate_id, semantic_fingerprint, idempotency_key,
                lease_id, tool_name, proposed_action, counterparty, parameters_hash,
                artifact_hash, estimated_cost_minor, actual_cost_minor, unit, leased_at,
                lease_expires_at, owed_entry_id, owed_amount_minor, status, token_json, approval_json
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, action_id) DO UPDATE SET
                actual_cost_minor = COALESCE(EXCLUDED.actual_cost_minor, bd_actions.actual_cost_minor),
                status = EXCLUDED.status,
                approval_json = COALESCE(EXCLUDED.approval_json, bd_actions.approval_json)
            WHERE bd_actions.status NOT IN ('DISCHARGED', 'DISCHARGED_BREACH')
            """,
            (
                tenant_id,
                str(r["action_id"]),
                str(r["mandate_id"]),
                str(r["semantic_fingerprint"]),
                r["idempotency_key"],
                str(r["lease_id"]),
                str(r["tool_name"]),
                str(r["proposed_action"]),
                str(r["counterparty"]),
                str(r["parameters_hash"]),
                str(r["artifact_hash"]),
                est,
                act_cost,
                str(r["unit"]),
                str(r["leased_at"]),
                str(r["lease_expires_at"]),
                str(r["owed_entry_id"]),
                owed,
                str(r["status"]),
                str(r["token_json"]),
                r["approval_json"],
            ),
        )


def _mirror_outcome_tables_in_tx(
    cur: Any,
    tenant_id: str,
    snap: Mapping[str, Sequence[Mapping[str, Any]]],
) -> None:
    for r in snap["bd_receipts"]:
        cur.execute(
            """
            INSERT INTO bd_receipts (
                tenant_id, action_id, lease_id, mandate_id, tool_tx_id,
                payload_json, signature_hex, recorded_at, book_entry_id
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, action_id) DO NOTHING
            """,
            (
                tenant_id,
                str(r["action_id"]),
                str(r["lease_id"]),
                str(r["mandate_id"]),
                str(r["tool_tx_id"]),
                str(r["payload_json"]),
                str(r["signature_hex"]),
                str(r["recorded_at"]),
                str(r["book_entry_id"]),
            ),
        )
    for r in snap["bd_reviews"]:
        cur.execute(
            """
            INSERT INTO bd_reviews (
                tenant_id, review_id, action_id, mandate_id, outcome,
                approval_without_inspection, payload_json, signature_hex, recorded_at, book_entry_id
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, review_id) DO NOTHING
            """,
            (
                tenant_id,
                str(r["review_id"]),
                str(r["action_id"]),
                str(r["mandate_id"]),
                str(r["outcome"]),
                bool(r["approval_without_inspection"]),
                str(r["payload_json"]),
                str(r["signature_hex"]),
                str(r["recorded_at"]),
                str(r["book_entry_id"]),
            ),
        )
    for r in snap["bd_discharges"]:
        cur.execute(
            """
            INSERT INTO bd_discharges (
                tenant_id, discharge_id, action_id, mandate_id, mode,
                breach_preserved, retroactive_authority_granted,
                payload_json, signature_hex, recorded_at, book_entry_id
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, discharge_id) DO NOTHING
            """,
            (
                tenant_id,
                str(r["discharge_id"]),
                str(r["action_id"]),
                str(r["mandate_id"]),
                str(r["mode"]),
                bool(r["breach_preserved"]),
                bool(r["retroactive_authority_granted"]),
                str(r["payload_json"]),
                str(r["signature_hex"]),
                str(r["recorded_at"]),
                str(r["book_entry_id"]),
            ),
        )
    for r in snap["bd_incidents"]:
        owed = _require_exact_int(int(r["owed_amount_minor"]), "owed_amount_minor", min_value=1)
        cur.execute(
            """
            INSERT INTO bd_incidents (
                tenant_id, incident_id, action_id, mandate_id, reason,
                payload_json, recorded_at, owed_entry_id, owed_amount_minor
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, incident_id) DO NOTHING
            """,
            (
                tenant_id,
                str(r["incident_id"]),
                str(r["action_id"]),
                str(r["mandate_id"]),
                str(r["reason"]),
                str(r["payload_json"]),
                str(r["recorded_at"]),
                str(r["owed_entry_id"]),
                owed,
            ),
        )
    for r in snap.get("bd_gate_decisions", ()):
        cur.execute(
            """
            INSERT INTO bd_gate_decisions (
                tenant_id, decision_id, action_id, mandate_id, reviewer_id,
                gate_decision, payload_json, signature_hex, recorded_at, book_entry_id
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, decision_id) DO NOTHING
            """,
            (
                tenant_id,
                str(r["decision_id"]),
                str(r["action_id"]),
                str(r["mandate_id"]),
                str(r["reviewer_id"]),
                str(r["gate_decision"]),
                str(r["payload_json"]),
                str(r["signature_hex"]),
                str(r["recorded_at"]),
                str(r["book_entry_id"]),
            ),
        )


def _snapshot_enforcer_sqlite(enforcer: Any) -> Dict[str, List[Dict[str, Any]]]:
    """Capture a consistent locked snapshot of all BookedDelegationEnforcer SQLite tables."""
    tid = enforcer.tenant_id
    queries = (
        ("entries", "SELECT * FROM entries WHERE tenant_id=? ORDER BY seq_no ASC"),
        ("obligations", "SELECT * FROM obligations WHERE tenant_id=? ORDER BY obligation_entry_id ASC"),
        ("bd_meta", "SELECT * FROM bd_meta WHERE tenant_id=? ORDER BY meta_key ASC"),
        ("bd_parties", "SELECT * FROM bd_parties WHERE tenant_id=? ORDER BY party_id ASC"),
        ("bd_tool_bindings", "SELECT * FROM bd_tool_bindings WHERE tenant_id=? ORDER BY tool_name ASC"),
        ("bd_proposed_mandates", "SELECT * FROM bd_proposed_mandates WHERE tenant_id=? ORDER BY mandate_id ASC"),
        ("bd_mandates", "SELECT * FROM bd_mandates WHERE tenant_id=? ORDER BY depth ASC, mandate_id ASC"),
        ("bd_activations", "SELECT * FROM bd_activations WHERE tenant_id=? ORDER BY mandate_id ASC"),
        ("bd_revocations", "SELECT * FROM bd_revocations WHERE tenant_id=? ORDER BY revocation_id ASC"),
        ("bd_actions", "SELECT * FROM bd_actions WHERE tenant_id=? ORDER BY leased_at ASC, action_id ASC"),
        ("bd_receipts", "SELECT * FROM bd_receipts WHERE tenant_id=? ORDER BY action_id ASC"),
        ("bd_reviews", "SELECT * FROM bd_reviews WHERE tenant_id=? ORDER BY review_id ASC"),
        ("bd_discharges", "SELECT * FROM bd_discharges WHERE tenant_id=? ORDER BY discharge_id ASC"),
        ("bd_incidents", "SELECT * FROM bd_incidents WHERE tenant_id=? ORDER BY incident_id ASC"),
        ("bd_gate_decisions", "SELECT * FROM bd_gate_decisions WHERE tenant_id=? ORDER BY decision_id ASC"),
    )
    out: Dict[str, List[Dict[str, Any]]] = {}
    with enforcer.book._lock:
        cur = enforcer.book._conn.cursor()
        for name, sql in queries:
            out[name] = [dict(r) for r in cur.execute(sql, (tid,)).fetchall()]
    return out


class PostgresDelegationMirror:
    """SERIALIZABLE + ON CONFLICT PostgreSQL 16 mirror for BookedDelegationEnforcer."""

    def __init__(
        self,
        conn_factory: Callable[[], Any],
        tenant_id: str = DEFAULT_TENANT_ID,
    ) -> None:
        self._conn_factory = conn_factory
        self.tenant_id = _require_non_empty_str(tenant_id, "tenant_id")
        self.last_synced_seq_no: int = 0
        self.sync_count: int = 0

    def sync_from_enforcer(
        self,
        enforcer: Any,
        *,
        before_commit: Optional[Callable[[], None]] = None,
    ) -> Dict[str, Any]:
        """Atomically mirror all BookV2 and Booked Delegation tables into PostgreSQL 16.

        When `before_commit` is supplied (e.g. external checkpoint anchoring), it executes
        BEFORE the PostgreSQL transaction commits so any failure rolls back PG cleanly.
        """
        if enforcer.tenant_id != self.tenant_id:
            raise ValueError(
                f"Tenant mismatch: mirror tenant {self.tenant_id!r} != enforcer tenant {enforcer.tenant_id!r}"
            )
        snap = _snapshot_enforcer_sqlite(enforcer)
        with self._conn_factory() as conn:
            with conn.cursor() as cur:
                max_seq = _mirror_entries_in_tx(cur, self.tenant_id, snap["entries"])
                _mirror_obligations_in_tx(cur, self.tenant_id, snap["obligations"])
                _mirror_core_delegation_tables_in_tx(cur, self.tenant_id, snap)
                _mirror_lifecycle_tables_in_tx(cur, self.tenant_id, snap)
                _mirror_outcome_tables_in_tx(cur, self.tenant_id, snap)
            if before_commit is not None:
                before_commit()
        self.last_synced_seq_no = max(self.last_synced_seq_no, max_seq)
        self.sync_count += 1
        return {
            "synced": True,
            "tenant_id": self.tenant_id,
            "last_synced_seq_no": self.last_synced_seq_no,
            "entry_count": len(snap["entries"]),
            "mandate_count": len(snap["bd_mandates"]),
            "action_count": len(snap["bd_actions"]),
            "sync_count": self.sync_count,
        }

    def verify_triggers(self) -> Dict[str, Any]:
        """Verify append-only mutation triggers on the target PostgreSQL database."""
        return PostgresBookV2Store(self._conn_factory, tenant_id=self.tenant_id).verify_append_only_triggers()

    def status(self) -> Dict[str, Any]:
        """Return non-secret mirror status summary."""
        return {
            "enabled": True,
            "tenant_id": self.tenant_id,
            "last_synced_seq_no": self.last_synced_seq_no,
            "sync_count": self.sync_count,
        }
