"""Unit and gated live integration tests for `infra/pg_backend.py`."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
import os
from pathlib import Path
import sys
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
import uuid

import pytest

psycopg = pytest.importorskip("psycopg")

_TESTS_DIR = Path(__file__).resolve().parent
_BOOK_DIR = _TESTS_DIR.parent
_DREAM_ROOT = _BOOK_DIR.parent
_LUDICS_DIR = _DREAM_ROOT / "locus_solum"

for _p in (str(_BOOK_DIR), str(_LUDICS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from code_unfucker import audit_source  # noqa: E402
except ImportError:
    audit_source = None  # type: ignore[assignment]
from infra.pg_backend import (  # noqa: E402
    GENESIS_CHAIN_HASH,
    IMMUTABLE_TABLES,
    PostgresBookV2Store,
    PostgresCheckpointStore,
    PostgresRecursiveLimitChecker,
    PostgresToolStore,
    open_serializable_connection,
)


@dataclass
class _DummyAnchor:
    tenant_id: str
    seq_no: int
    tip_entry_id: str
    tip_receipt_sha256: str
    tip_chain_hash: str
    open_obligations_count: int
    open_obligations_minor: int
    gate_pubkey_sha256: str
    anchored_at_utc: str
    gate_signature_hex: str = ""


class _FakePgState:
    """In-memory relational state backing fake psycopg cursors for unit tests."""

    def __init__(self) -> None:
        self.entries: List[Dict[str, Any]] = []
        self.obligations: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.checkpoint_anchors: List[Dict[str, Any]] = []
        self.tool_consumed_leases: Dict[str, Dict[str, Any]] = {}
        self.tool_executions: List[Dict[str, Any]] = []
        self.bd_receipts: List[Dict[str, Any]] = []
        self.bd_mandates: List[Dict[str, Any]] = []
        self.bd_actions: List[Dict[str, Any]] = []
        self.triggers: List[Tuple[str, str, str]] = [
            (tbl, f"{tbl}_no_mut", "fn_forbid_mutation") for tbl in IMMUTABLE_TABLES
        ]
        self.executed_sql: List[Tuple[str, Tuple[Any, ...]]] = []
        self.force_lease_pk_race: bool = False
        self.return_decimal_sum: bool = True


class _FakeCursor:
    """Fake psycopg3 cursor dispatching exact schema queries against `_FakePgState`."""

    def __init__(self, state: _FakePgState) -> None:
        self._state = state
        self._rows: List[Any] = []
        self._idx = 0

    def __enter__(self) -> "_FakeCursor":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    def execute(self, sql: str, params: Sequence[Any] = ()) -> "_FakeCursor":
        norm = " ".join(sql.split())
        self._state.executed_sql.append((norm, tuple(params)))
        self._rows = self._dispatch(norm, tuple(params))
        self._idx = 0
        return self

    def fetchone(self) -> Any:
        if self._idx >= len(self._rows):
            return None
        row = self._rows[self._idx]
        self._idx += 1
        return row

    def fetchall(self) -> List[Any]:
        rest = self._rows[self._idx :]
        self._idx = len(self._rows)
        return list(rest)

    def _dispatch(self, norm: str, params: Tuple[Any, ...]) -> List[Any]:
        if norm.startswith("SELECT seq_no, chain_hash FROM entries"):
            return self._q_entries_tail(params[0])
        if norm.startswith("INSERT INTO entries"):
            return self._q_insert_entry(params)
        if "FROM entries WHERE tenant_id = %s ORDER BY seq_no ASC" in norm:
            return self._q_list_entries(params[0])
        if norm.startswith("SELECT principal_minor, discharged_minor, status FROM obligations"):
            return self._q_get_obligation(params[0], params[1])
        if norm.startswith("INSERT INTO obligations"):
            return self._q_upsert_obligation(params)
        if "FROM obligations WHERE tenant_id = %s ORDER BY obligation_entry_id ASC" in norm:
            return self._q_list_obligations(params[0])
        if "FROM pg_trigger t" in norm and "fn_forbid_mutation" in norm:
            return list(self._state.triggers)
        if "COALESCE(MAX(seq_no), 0)" in norm and "FROM checkpoint_anchors" in norm:
            return self._q_max_anchor_seq(params[0])
        if norm.startswith("INSERT INTO checkpoint_anchors"):
            return self._q_insert_anchor(params)
        if "FROM checkpoint_anchors WHERE tenant_id = %s ORDER BY seq_no DESC LIMIT 1" in norm:
            return self._q_latest_anchor(params[0])
        if "FROM checkpoint_anchors WHERE tenant_id = %s ORDER BY seq_no ASC" in norm:
            return self._q_list_anchors(params[0])
        return self._dispatch_tool_and_cte(norm, params)

    def _dispatch_tool_and_cte(self, norm: str, params: Tuple[Any, ...]) -> List[Any]:
        if norm.startswith("SELECT 1 FROM tool_consumed_leases WHERE lease_id = %s"):
            exists = params[0] in self._state.tool_consumed_leases
            return [(1,)] if (exists and not self._state.force_lease_pk_race) else []
        if norm.startswith("INSERT INTO tool_consumed_leases"):
            return self._q_insert_consumed_lease(params)
        if norm.startswith("INSERT INTO tool_executions"):
            return self._q_insert_execution(params)
        if "FROM tool_consumed_leases WHERE tenant_id = %s ORDER BY consumed_at ASC" in norm:
            return self._q_list_consumed_leases(params[0])
        if "FROM tool_consumed_leases tcl LEFT JOIN bd_receipts r" in norm:
            return self._q_crash_limbo_leases(params[0])
        if "WITH RECURSIVE desc_m(mandate_id, depth)" in norm and "FROM bd_actions a" in norm:
            return self._q_subtree_sum(params)
        if "WITH RECURSIVE desc_m(mandate_id, depth)" in norm and "SELECT DISTINCT mandate_id FROM desc_m" in norm:
            return self._q_descendant_ids(params[0], params[1])
        raise AssertionError(f"Unexpected SQL in fake cursor: {norm}")

    def _q_entries_tail(self, tenant_id: str) -> List[Tuple[Any, ...]]:
        matching = [e for e in self._state.entries if e["tenant_id"] == tenant_id]
        if not matching:
            return []
        top = max(matching, key=lambda r: int(r["seq_no"]))
        return [(top["seq_no"], top["chain_hash"])]

    def _q_insert_entry(self, params: Tuple[Any, ...]) -> List[Any]:
        row = {
            "tenant_id": params[0],
            "seq_no": params[1],
            "entry_id": params[2],
            "debit_account": params[3],
            "credit_account": params[4],
            "amount_minor": params[5],
            "unit": params[6],
            "posted_at": params[7],
            "provenance": params[8],
            "canonical_json": params[9],
            "receipt_sha256": params[10],
            "signatures_json": params[11],
            "prev_chain_hash": params[12],
            "chain_hash": params[13],
            "created_at": "2026-12-18T00:00:00Z",
        }
        self._state.entries.append(row)
        return []

    def _q_list_entries(self, tenant_id: str) -> List[Tuple[Any, ...]]:
        rows = sorted(
            [e for e in self._state.entries if e["tenant_id"] == tenant_id],
            key=lambda r: int(r["seq_no"]),
        )
        return [
            (
                r["tenant_id"],
                r["seq_no"],
                r["entry_id"],
                r["debit_account"],
                r["credit_account"],
                r["amount_minor"],
                r["unit"],
                r["posted_at"],
                r["provenance"],
                r["canonical_json"],
                r["receipt_sha256"],
                r["signatures_json"],
                r["prev_chain_hash"],
                r["chain_hash"],
                r["created_at"],
            )
            for r in rows
        ]

    def _q_get_obligation(self, tenant_id: str, entry_id: str) -> List[Tuple[Any, ...]]:
        row = self._state.obligations.get((tenant_id, entry_id))
        if row is None:
            return []
        return [(row["principal_minor"], row["discharged_minor"], row["status"])]

    def _q_upsert_obligation(self, params: Tuple[Any, ...]) -> List[Any]:
        key = (params[0], params[1])
        self._state.obligations[key] = {
            "tenant_id": params[0],
            "obligation_entry_id": params[1],
            "principal_minor": params[2],
            "discharged_minor": params[3],
            "status": params[4],
            "history_json": params[5],
            "updated_at": "2026-12-18T00:00:00Z",
        }
        return []

    def _q_list_obligations(self, tenant_id: str) -> List[Tuple[Any, ...]]:
        rows = sorted(
            [v for (t, _), v in self._state.obligations.items() if t == tenant_id],
            key=lambda r: str(r["obligation_entry_id"]),
        )
        return [
            (
                r["tenant_id"],
                r["obligation_entry_id"],
                r["principal_minor"],
                r["discharged_minor"],
                r["status"],
                r["history_json"],
                r["updated_at"],
            )
            for r in rows
        ]

    def _q_max_anchor_seq(self, tenant_id: str) -> List[Tuple[int]]:
        seqs = [int(a["seq_no"]) for a in self._state.checkpoint_anchors if a["tenant_id"] == tenant_id]
        return [(max(seqs) if seqs else 0,)]

    def _q_insert_anchor(self, params: Tuple[Any, ...]) -> List[Any]:
        self._state.checkpoint_anchors.append(
            {
                "tenant_id": params[0],
                "seq_no": params[1],
                "tip_entry_id": params[2],
                "tip_receipt_sha256": params[3],
                "tip_chain_hash": params[4],
                "open_obligations_count": params[5],
                "open_obligations_minor": params[6],
                "gate_pubkey_sha256": params[7],
                "anchored_at_utc": params[8],
                "gate_signature_hex": params[9],
                "recorded_at": "2026-12-18T00:00:00Z",
            }
        )
        return []

    def _anchor_tuple(self, r: Dict[str, Any]) -> Tuple[Any, ...]:
        return (
            r["tenant_id"],
            r["seq_no"],
            r["tip_entry_id"],
            r["tip_receipt_sha256"],
            r["tip_chain_hash"],
            r["open_obligations_count"],
            r["open_obligations_minor"],
            r["gate_pubkey_sha256"],
            r["anchored_at_utc"],
            r["gate_signature_hex"],
            r["recorded_at"],
        )

    def _q_latest_anchor(self, tenant_id: str) -> List[Tuple[Any, ...]]:
        rows = [a for a in self._state.checkpoint_anchors if a["tenant_id"] == tenant_id]
        if not rows:
            return []
        top = max(rows, key=lambda r: int(r["seq_no"]))
        return [self._anchor_tuple(top)]

    def _q_list_anchors(self, tenant_id: str) -> List[Tuple[Any, ...]]:
        rows = sorted(
            [a for a in self._state.checkpoint_anchors if a["tenant_id"] == tenant_id],
            key=lambda r: int(r["seq_no"]),
        )
        return [self._anchor_tuple(r) for r in rows]

    def _q_insert_consumed_lease(self, params: Tuple[Any, ...]) -> List[Any]:
        tenant_id, lease_id = params[0], params[1]
        if lease_id in self._state.tool_consumed_leases:
            raise psycopg.IntegrityError(f"duplicate key value violates unique constraint {lease_id}")
        self._state.tool_consumed_leases[lease_id] = {
            "tenant_id": tenant_id,
            "lease_id": lease_id,
            "action_id": params[2],
            "mandate_id": params[3],
            "tool_name": params[4],
            "consumed_at": params[5],
        }
        return []

    def _q_insert_execution(self, params: Tuple[Any, ...]) -> List[Tuple[int]]:
        exec_seq = len(self._state.tool_executions) + 1
        self._state.tool_executions.append(
            {
                "exec_seq": exec_seq,
                "tenant_id": params[0],
                "lease_id": params[1],
                "action_id": params[2],
                "mandate_id": params[3],
                "tool_name": params[4],
                "tool_tx_id": params[5],
                "artifact_hash": params[6],
                "result_hash": params[7],
                "actual_cost_minor": params[8],
                "executed_at": params[9],
            }
        )
        return [(exec_seq,)]

    def _q_list_consumed_leases(self, tenant_id: str) -> List[Tuple[Any, ...]]:
        rows = sorted(
            [r for r in self._state.tool_consumed_leases.values() if r["tenant_id"] == tenant_id],
            key=lambda r: (str(r["consumed_at"]), str(r["lease_id"])),
        )
        return [
            (r["tenant_id"], r["lease_id"], r["action_id"], r["mandate_id"], r["tool_name"], r["consumed_at"])
            for r in rows
        ]

    def _q_crash_limbo_leases(self, tenant_id: str) -> List[Tuple[Any, ...]]:
        receipted = {
            r["lease_id"] for r in self._state.bd_receipts if r["tenant_id"] == tenant_id
        }
        limbo = sorted(
            [
                tcl
                for tcl in self._state.tool_consumed_leases.values()
                if tcl["tenant_id"] == tenant_id and tcl["lease_id"] not in receipted
            ],
            key=lambda r: (str(r["consumed_at"]), str(r["lease_id"])),
        )
        return [
            (r["tenant_id"], r["lease_id"], r["action_id"], r["mandate_id"], r["tool_name"], r["consumed_at"])
            for r in limbo
        ]

    def _compute_descendants(self, root_id: str, tenant_id: str) -> List[str]:
        frontier: List[Tuple[str, int]] = [(root_id, 0)]
        seen = {root_id}
        while frontier:
            cur_id, depth = frontier.pop(0)
            if depth < 64:
                children = [
                    m["mandate_id"]
                    for m in self._state.bd_mandates
                    if m["tenant_id"] == tenant_id and m["parent_mandate_id"] == cur_id
                ]
                for cid in children:
                    if cid not in seen:
                        seen.add(cid)
                        frontier.append((cid, depth + 1))
        return sorted(seen)

    def _q_descendant_ids(self, root_id: str, tenant_id: str) -> List[Tuple[str]]:
        return [(mid,) for mid in self._compute_descendants(root_id, tenant_id)]

    def _q_subtree_sum(self, params: Tuple[Any, ...]) -> List[Tuple[Any]]:
        root_id, tenant_id, action_tenant = params[0], params[1], params[2]
        since_val = params[3] if len(params) > 3 else None
        desc_ids = set(self._compute_descendants(root_id, tenant_id))
        total = 0
        for act in self._state.bd_actions:
            matches = act["tenant_id"] == action_tenant and act["mandate_id"] in desc_ids
            if matches and (since_val is None or str(act["leased_at"]) >= str(since_val)):
                cost = (
                    act["actual_cost_minor"]
                    if act["actual_cost_minor"] is not None
                    else act["estimated_cost_minor"]
                )
                total += int(cost)
        out = Decimal(total) if self._state.return_decimal_sum else total
        return [(out,)]


class _FakeConnection:
    """Fake psycopg3 connection supporting context management and rollback tracking."""

    def __init__(self, state: _FakePgState) -> None:
        self._state = state
        self.commits = 0
        self.rollbacks = 0

    def __enter__(self) -> "_FakeConnection":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            self.rollbacks += 1
        else:
            self.commits += 1

    def cursor(self) -> _FakeCursor:
        return _FakeCursor(self._state)


def _make_conn_factory(state: _FakePgState) -> Callable[[], _FakeConnection]:
    return lambda: _FakeConnection(state)


def test_open_serializable_connection_config(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: Dict[str, Any] = {}

    class _MockConn:
        def __init__(self) -> None:
            self.isolation_level: Any = None

    def _fake_connect(dsn: str, *, autocommit: bool = True) -> _MockConn:
        captured["dsn"] = dsn
        captured["autocommit"] = autocommit
        return _MockConn()

    monkeypatch.setattr(psycopg, "connect", _fake_connect)
    conn = open_serializable_connection("postgresql://enforcer_role:pw@localhost:5432/bookkeeping_11d")
    assert captured["autocommit"] is False
    assert conn.isolation_level == psycopg.IsolationLevel.SERIALIZABLE
    with pytest.raises(ValueError):
        open_serializable_connection("   ")


def test_book_v2_store_append_chain_and_money_validation() -> None:
    state = _FakePgState()
    store = PostgresBookV2Store(_make_conn_factory(state), tenant_id="t-pg")

    e1 = store.append_entry(
        "e-1",
        "acct.cash",
        "acct.owed",
        1500,
        "CAD_CENTS",
        "2026-12-18T00:00:00Z",
        "GENESIS",
        '{"id":"e-1"}',
        "a" * 64,
        "{}",
    )
    assert e1["seq_no"] == 1
    assert e1["prev_chain_hash"] == GENESIS_CHAIN_HASH

    e2 = store.append_entry(
        "e-2",
        "acct.owed",
        "acct.expense",
        500,
        "CAD_CENTS",
        "2026-12-18T00:01:00Z",
        "e-1",
        '{"id":"e-2"}',
        "b" * 64,
        "{}",
        seq_no=2,
        prev_chain_hash=e1["chain_hash"],
    )
    assert e2["seq_no"] == 2
    entries = store.list_entries()
    assert [r["entry_id"] for r in entries] == ["e-1", "e-2"]
    assert type(entries[0]["amount_minor"]) is int

    for bad_amt in (True, False, 100.0, 12.5, 0, -1):
        with pytest.raises(ValueError):
            store.append_entry(
                "e-bad",
                "acct.a",
                "acct.b",
                bad_amt,  # type: ignore[arg-type]
                "CAD_CENTS",
                "2026-12-18T00:02:00Z",
                "GENESIS",
                "{}",
                "c" * 64,
                "{}",
            )

    with pytest.raises(ValueError, match="Non-monotonic seq_no"):
        store.append_entry(
            "e-3",
            "acct.a",
            "acct.b",
            100,
            "CAD_CENTS",
            "2026-12-18T00:02:00Z",
            "e-2",
            "{}",
            "c" * 64,
            "{}",
            seq_no=2,
        )

    with pytest.raises(ValueError, match="prev_chain_hash mismatch"):
        store.append_entry(
            "e-3",
            "acct.a",
            "acct.b",
            100,
            "CAD_CENTS",
            "2026-12-18T00:02:00Z",
            "e-2",
            "{}",
            "c" * 64,
            "{}",
            seq_no=3,
            prev_chain_hash="f" * 64,
        )


    with pytest.raises(ValueError, match="chain_hash mismatch"):
        store.append_entry(
            "e-3",
            "acct.a",
            "acct.b",
            100,
            "CAD_CENTS",
            "2026-12-18T00:02:00Z",
            "e-2",
            "{}",
            "c" * 64,
            "{}",
            seq_no=3,
            prev_chain_hash=e2["chain_hash"],
            chain_hash="0" * 64,
        )


def test_book_v2_store_obligations_and_trigger_verification() -> None:
    state = _FakePgState()
    store = PostgresBookV2Store(_make_conn_factory(state))

    store.upsert_obligation("e-1", 1000, 0, "OPEN", "[]")
    store.upsert_obligation("e-1", 1000, 400, "PARTIAL", '[{"amt":400}]')
    obs = store.list_obligations()
    assert len(obs) == 1
    assert obs[0]["status"] == "PARTIAL"
    assert type(obs[0]["discharged_minor"]) is int and obs[0]["discharged_minor"] == 400

    with pytest.raises(ValueError, match="principal_minor is immutable"):
        store.upsert_obligation("e-1", 2000, 400, "PARTIAL", "[]")
    with pytest.raises(ValueError, match="cannot regress"):
        store.upsert_obligation("e-1", 1000, 200, "PARTIAL", "[]")
    store.upsert_obligation("e-1", 1000, 1000, "SETTLED", '[{"amt":1000}]')
    with pytest.raises(ValueError, match="terminal"):
        store.upsert_obligation("e-1", 1000, 0, "OPEN", "[]")

    with pytest.raises(ValueError):
        store.upsert_obligation("e-2", True, 0, "OPEN")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        store.upsert_obligation("e-2", 500, 50.0, "OPEN")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        store.upsert_obligation("e-2", 500, 600, "PARTIAL")
    with pytest.raises(ValueError):
        store.upsert_obligation("e-2", 500, 0, "INVALID")

    ok_report = store.verify_append_only_triggers()
    assert ok_report["ok"] is True
    assert ok_report["missing_tables"] == []
    assert any("pg_trigger" in sql and "pg_proc" in sql for sql, _ in state.executed_sql)

    state.triggers = [t for t in state.triggers if t[0] != "entries"]
    fail_report = store.verify_append_only_triggers()
    assert fail_report["ok"] is False
    assert fail_report["missing_tables"] == ["entries"]


def test_checkpoint_store_anti_rollback_and_equivocation() -> None:
    state = _FakePgState()
    store = PostgresCheckpointStore(_make_conn_factory(state), tenant_id="t-cp")
    assert store.latest_anchor() is None

    a1 = _DummyAnchor(
        tenant_id="t-cp",
        seq_no=1,
        tip_entry_id="e-1",
        tip_receipt_sha256="a" * 64,
        tip_chain_hash="b" * 64,
        open_obligations_count=1,
        open_obligations_minor=500,
        gate_pubkey_sha256="c" * 64,
        anchored_at_utc="2026-12-18T00:00:00Z",
        gate_signature_hex="d" * 128,
    )
    store.record_anchor(a1)
    store.record_anchor(
        seq_no=3,
        tip_entry_id="e-3",
        tip_receipt_sha256="1" * 64,
        tip_chain_hash="2" * 64,
        open_obligations_count=0,
        open_obligations_minor=0,
        gate_pubkey_sha256="c" * 64,
        anchored_at_utc="2026-12-18T00:05:00Z",
    )

    latest = store.latest_anchor()
    assert latest is not None and latest["seq_no"] == 3
    assert [a["seq_no"] for a in store.list_anchors()] == [1, 3]

    with pytest.raises(ValueError, match="rollback"):
        store.record_anchor(
            seq_no=2,
            tip_entry_id="e-2",
            tip_receipt_sha256="3" * 64,
            tip_chain_hash="4" * 64,
            open_obligations_count=0,
            open_obligations_minor=0,
            gate_pubkey_sha256="c" * 64,
            anchored_at_utc="2026-12-18T00:06:00Z",
        )

    with pytest.raises(ValueError, match="equivocation"):
        store.record_anchor(
            seq_no=3,
            tip_entry_id="e-3-fork",
            tip_receipt_sha256="5" * 64,
            tip_chain_hash="6" * 64,
            open_obligations_count=0,
            open_obligations_minor=0,
            gate_pubkey_sha256="c" * 64,
            anchored_at_utc="2026-12-18T00:06:00Z",
        )


def test_tool_store_duplicate_lease_and_left_join_crash_limbo() -> None:
    state = _FakePgState()
    store = PostgresToolStore(_make_conn_factory(state), tenant_id="t-main")

    store.record_consumed_lease("lease-1", "act-1", "m-1", "mailer", "2026-12-18T00:00:00Z")
    store.record_consumed_lease("lease-2", "act-2", "m-1", "mailer", "2026-12-18T00:01:00Z")
    store.record_consumed_lease(
        "lease-other-tenant", "act-9", "m-9", "mailer", "2026-12-18T00:01:30Z", tenant_id="other-tenant"
    )
    assert [r["lease_id"] for r in store.list_consumed_leases()] == ["lease-1", "lease-2"]

    with pytest.raises(ValueError, match="Duplicate lease_id"):
        store.record_consumed_lease("lease-1", "act-1", "m-1", "mailer", "2026-12-18T00:02:00Z")

    state.force_lease_pk_race = True
    with pytest.raises(ValueError, match="PRIMARY KEY"):
        store.record_consumed_lease("lease-1", "act-1", "m-1", "mailer", "2026-12-18T00:02:00Z")
    state.force_lease_pk_race = False

    exec_row = store.record_execution(
        "lease-1",
        "act-1",
        "m-1",
        "mailer",
        "tx-1",
        "a" * 64,
        "b" * 64,
        250,
        "2026-12-18T00:00:10Z",
    )
    assert exec_row["exec_seq"] == 1
    assert type(exec_row["actual_cost_minor"]) is int

    with pytest.raises(ValueError):
        store.record_execution(
            "lease-2",
            "act-2",
            "m-1",
            "mailer",
            "tx-2",
            "a" * 64,
            "b" * 64,
            True,  # type: ignore[arg-type]
            "2026-12-18T00:01:10Z",
        )

    state.bd_receipts.append({"tenant_id": "t-main", "lease_id": "lease-1"})
    state.bd_receipts.append({"tenant_id": "other-tenant", "lease_id": "lease-2"})
    limbo = store.find_crash_limbo_leases(tenant_id="t-main")
    assert [r["lease_id"] for r in limbo] == ["lease-2"]
    assert any(
        "LEFT JOIN bd_receipts r ON r.tenant_id = tcl.tenant_id AND r.lease_id = tcl.lease_id WHERE tcl.tenant_id = %s AND r.lease_id IS NULL"
        in sql
        for sql, _ in state.executed_sql
    )


def test_recursive_limit_checker_cte_cycle_guard_and_exact_int_coercion() -> None:
    state = _FakePgState()
    state.bd_mandates.extend(
        [
            {"tenant_id": "t-rec", "mandate_id": "m-root", "parent_mandate_id": None},
            {"tenant_id": "t-rec", "mandate_id": "m-child", "parent_mandate_id": "m-root"},
            {"tenant_id": "t-rec", "mandate_id": "m-leaf", "parent_mandate_id": "m-child"},
            {"tenant_id": "t-rec", "mandate_id": "m-root", "parent_mandate_id": "m-leaf"},
            {"tenant_id": "other", "mandate_id": "m-foreign", "parent_mandate_id": "m-root"},
        ]
    )
    state.bd_actions.extend(
        [
            {
                "tenant_id": "t-rec",
                "mandate_id": "m-root",
                "estimated_cost_minor": 300,
                "actual_cost_minor": 250,
                "leased_at": "2026-12-18T00:00:00Z",
            },
            {
                "tenant_id": "t-rec",
                "mandate_id": "m-leaf",
                "estimated_cost_minor": 700,
                "actual_cost_minor": None,
                "leased_at": "2026-12-18T00:05:00Z",
            },
            {
                "tenant_id": "other",
                "mandate_id": "m-leaf",
                "estimated_cost_minor": 9999,
                "actual_cost_minor": 9999,
                "leased_at": "2026-12-18T00:05:00Z",
            },
        ]
    )
    checker = PostgresRecursiveLimitChecker(_make_conn_factory(state), tenant_id="t-rec")

    ids = checker.descendant_mandate_ids("m-root")
    assert ids == ["m-child", "m-leaf", "m-root"]

    total = checker.subtree_committed_minor("m-root")
    assert total == 950
    assert type(total) is int

    recent = checker.subtree_committed_minor("m-root", since_utc="2026-12-18T00:02:00Z")
    assert recent == 700
    assert type(recent) is int

    assert any(
        "WITH RECURSIVE desc_m(mandate_id, depth)" in sql and "d.depth < 64" in sql
        for sql, _ in state.executed_sql
    )
    with pytest.raises(ValueError, match="timezone-aware"):
        checker.subtree_committed_minor("m-root", since_utc=datetime(2026, 12, 18, 0, 2, 0))

    class _FloatSumCursor(_FakeCursor):
        def fetchone(self) -> Any:
            return (12.5,)

    class _FloatSumConn(_FakeConnection):
        def cursor(self) -> _FloatSumCursor:
            return _FloatSumCursor(self._state)

    bad_checker = PostgresRecursiveLimitChecker(lambda: _FloatSumConn(state), tenant_id="t-rec")
    with pytest.raises(ValueError, match="float"):
        bad_checker.subtree_committed_minor("m-root")


def test_code_unfucker_audit_clean() -> None:
    if audit_source is None:
        pytest.skip("optional sibling repo locus_solum/code_unfucker not present")
    targets = (
        _BOOK_DIR / "infra" / "pg_backend.py",
        _BOOK_DIR / "tests" / "test_pg_backend.py",
    )
    for path in targets:
        diags = audit_source(path.read_text(encoding="utf-8"), label=path.name)
        assert diags, f"No functions audited in {path}"
        k4 = [d.name for d in diags if d.has_k4_minor]
        omegas = [d.name for d in diags if d.ludics_class.startswith("OMEGA")]
        assert not k4, f"K4 minor detected in {path.name}: {k4}"
        assert not omegas, f"OMEGA trap detected in {path.name}: {omegas}"


@pytest.mark.skipif(not os.environ.get("PG_TEST_DSN"), reason="PG_TEST_DSN unset")
def test_live_postgres_integration() -> None:
    dsn = os.environ["PG_TEST_DSN"]
    init_sql = (_BOOK_DIR / "infra" / "postgres" / "init.sql").read_text(encoding="utf-8")
    tenant = f"pg-live-{uuid.uuid4().hex[:10]}"
    now_dt = datetime.now(timezone.utc)

    with open_serializable_connection(dsn) as conn:
        with conn.cursor() as cur:
            cur.execute(init_sql)

    factory = lambda: open_serializable_connection(dsn)
    book = PostgresBookV2Store(factory, tenant_id=tenant)
    triggers = book.verify_append_only_triggers()
    assert triggers["ok"] is True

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
    assert e1["seq_no"] == 1

    book.upsert_obligation(e1["entry_id"], 1200, 200, "PARTIAL", "[]")
    assert book.list_obligations()[0]["discharged_minor"] == 200

    cp = PostgresCheckpointStore(factory, tenant_id=tenant)
    cp.record_anchor(
        seq_no=1,
        tip_entry_id=e1["entry_id"],
        tip_receipt_sha256="a" * 64,
        tip_chain_hash=e1["chain_hash"],
        open_obligations_count=1,
        open_obligations_minor=1000,
        gate_pubkey_sha256="b" * 64,
        anchored_at_utc=now_dt,
    )
    with pytest.raises(ValueError):
        cp.record_anchor(
            seq_no=1,
            tip_entry_id=e1["entry_id"],
            tip_receipt_sha256="a" * 64,
            tip_chain_hash=e1["chain_hash"],
            open_obligations_count=1,
            open_obligations_minor=1000,
            gate_pubkey_sha256="b" * 64,
            anchored_at_utc=now_dt,
        )

    checker = PostgresRecursiveLimitChecker(factory, tenant_id=tenant)
    total = checker.subtree_committed_minor(f"m-{tenant}-missing")
    assert total == 0 and type(total) is int
