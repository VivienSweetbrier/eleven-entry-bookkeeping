"""Persistent SQLite-WAL Causal Owned-Storage VASS HTTP Service & Fail-Closed Client."""
from __future__ import annotations

import base64
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
import sys
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI, HTTPException, Request
import httpx
from pydantic import BaseModel, StrictInt, StrictStr

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from booked_delegation import (  # noqa: E402
    AuthorityViolationError,
    LimitExceededError,
    _format_utc_iso,
    sign_domain_digest,
    verify_domain_digest,
)
from cathedral_11e_adapter import _parse_iso_utc  # noqa: E402
from ed25519_strict import validate_ed25519_public_key_bytes  # noqa: E402
from infra.services.request_auth import ServiceRequestAuthenticator, sign_http_request  # noqa: E402
from causal_owned_storage_vass import (  # noqa: E402
    COS_PLACES,
    COS_VASS_CHALLENGE_DOMAIN,
    COS_VASS_STEP_DOMAIN,
    GENESIS_CAUSAL_HASH,
    CausalVassReceipt,
    ChallengeVerdict,
    MerkleInclusionProof,
    MerkleStorageSlab,
    StorageChallenge,
    StorageChallengeResponse,
    _check_conservation_invariants,
    _compute_step_payload,
    _require_exact_nonneg_int,
    _require_exact_pos_int,
    _require_hex64,
    issue_storage_challenge,
    respond_storage_challenge,
    verify_causal_chain,
    verify_storage_challenge,
)
from ledger_v2 import (  # noqa: E402
    PartyKeypair,
    Rejected,
    _canonical_json_dumps,
    _require_non_empty_str,
    _sha256_hex,
    _validate_iso8601_aware,
)


class ReserveRequest(BaseModel):
    cost_minor: StrictInt
    slots: StrictInt
    timestamp_utc: StrictStr


class CommitRequest(BaseModel):
    cost_minor: StrictInt
    blocks_b64: List[StrictStr]
    timestamp_utc: StrictStr


class ForgiveRequest(BaseModel):
    cost_minor: StrictInt
    slots: StrictInt
    timestamp_utc: StrictStr
    principal_signature_hex: StrictStr
    actor_id: StrictStr


class ChallengeRequest(BaseModel):
    verifier_id: StrictStr
    target_step_no: StrictInt
    block_indices: List[StrictInt]
    nonce: StrictStr


def _validate_ed25519_pub_hex(val: Any, field_name: str) -> str:
    raw_str = _require_non_empty_str(val, field_name).lower()
    hex_val = _require_hex64(raw_str, field_name)
    try:
        validate_ed25519_public_key_bytes(bytes.fromhex(hex_val))
    except Exception as exc:
        raise Rejected(f"{field_name} is not a valid Ed25519 public key") from exc
    return hex_val


def _parse_place_map(raw: Any, field_name: str) -> Dict[str, int]:
    if not isinstance(raw, Mapping) or set(raw.keys()) != set(COS_PLACES):
        raise Rejected(f"{field_name} must contain exact COS_PLACES keys")
    out: Dict[str, int] = {}
    for place in COS_PLACES:
        val = raw[place]
        if type(val) is not int:
            raise Rejected(f"{field_name}.{place} must be an exact int")
        out[place] = val
    return out


def receipt_to_dict(rec: CausalVassReceipt) -> Dict[str, Any]:
    """Serialize a CausalVassReceipt into a JSON-safe dictionary."""
    return {
        "step_no": rec.step_no,
        "transition_kind": rec.transition_kind,
        "actor_id": rec.actor_id,
        "delta": rec.delta_dict(),
        "marking_after": rec.marking_dict(),
        "slab_root_sha256": rec.slab_root_sha256,
        "block_count": rec.block_count,
        "prev_causal_hash": rec.prev_causal_hash,
        "causal_hash": rec.causal_hash,
        "timestamp_utc": rec.timestamp_utc,
        "signature_hex": rec.signature_hex,
    }


def receipt_from_dict(raw: Mapping[str, Any]) -> CausalVassReceipt:
    """Deserialize and strictly validate a CausalVassReceipt dictionary."""
    if not isinstance(raw, Mapping):
        raise Rejected("Receipt payload must be a mapping")
    step_no = _require_exact_pos_int(raw.get("step_no"), "step_no")
    t_kind = _require_non_empty_str(raw.get("transition_kind"), "transition_kind")
    actor_id = _require_non_empty_str(raw.get("actor_id"), "actor_id")
    delta_map = _parse_place_map(raw.get("delta"), "delta")
    marking_map = _parse_place_map(raw.get("marking_after"), "marking_after")
    raw_root = raw.get("slab_root_sha256")
    slab_root = _require_hex64(raw_root, "slab_root_sha256") if raw_root is not None else None
    raw_count = raw.get("block_count")
    blk_count = _require_exact_pos_int(raw_count, "block_count") if raw_count is not None else None
    prev_hash = _require_hex64(raw.get("prev_causal_hash"), "prev_causal_hash")
    causal_hash = _require_hex64(raw.get("causal_hash"), "causal_hash")
    ts_utc = _validate_iso8601_aware(raw.get("timestamp_utc"), "timestamp_utc")
    sig_hex = _require_non_empty_str(raw.get("signature_hex"), "signature_hex")
    return CausalVassReceipt(
        step_no=step_no,
        transition_kind=t_kind,
        actor_id=actor_id,
        delta=tuple((p, delta_map[p]) for p in COS_PLACES),
        marking_after=tuple((p, marking_map[p]) for p in COS_PLACES),
        slab_root_sha256=slab_root,
        block_count=blk_count,
        prev_causal_hash=prev_hash,
        causal_hash=causal_hash,
        timestamp_utc=ts_utc,
        signature_hex=sig_hex,
    )


def _decode_single_b64_block(item: Any) -> bytes:
    if not isinstance(item, str):
        raise Rejected("Each base64 block entry must be a string")
    try:
        return base64.b64decode(item, validate=True)
    except Exception as exc:
        raise Rejected(f"Invalid base64 block payload: {exc}") from exc


def _decode_b64_blocks(blocks_b64: Sequence[str]) -> List[bytes]:
    if not blocks_b64:
        raise Rejected("Commit requires at least one base64 block")
    return [_decode_single_b64_block(item) for item in blocks_b64]


def challenge_response_to_dict(resp: StorageChallengeResponse) -> Dict[str, Any]:
    """Serialize StorageChallengeResponse with base64 block_bytes and siblings."""
    proofs_out: List[Dict[str, Any]] = []
    for pr in resp.proofs:
        proofs_out.append(
            {
                "block_index": pr.block_index,
                "block_bytes_b64": base64.b64encode(pr.block_bytes).decode("ascii"),
                "siblings": [[side, h] for side, h in pr.siblings],
            }
        )
    return {
        "responder_id": resp.responder_id,
        "nonce": resp.nonce,
        "target_step_no": resp.target_step_no,
        "target_causal_hash": resp.target_causal_hash,
        "slab_root_sha256": resp.slab_root_sha256,
        "proofs": proofs_out,
        "signature_hex": resp.signature_hex,
    }


def _parse_sibling_pair(pair: Any) -> Tuple[str, str]:
    if not isinstance(pair, (list, tuple)) or len(pair) != 2:
        raise Rejected("Each sibling must be a 2-element [side, hash] pair")
    side, sib_hex = pair[0], pair[1]
    if not isinstance(side, str) or not isinstance(sib_hex, str):
        raise Rejected("Sibling pair entries must be strings")
    return (side, sib_hex)


def _parse_single_proof(raw: Any) -> MerkleInclusionProof:
    if not isinstance(raw, Mapping):
        raise Rejected("Proof entry must be a mapping")
    idx = _require_exact_nonneg_int(raw.get("block_index"), "block_index")
    b64_val = raw.get("block_bytes_b64")
    if b64_val is None:
        b64_val = raw.get("block_bytes")
    if not isinstance(b64_val, str):
        raise Rejected("Proof block_bytes_b64 must be a base64 string")
    try:
        blk_bytes = base64.b64decode(b64_val, validate=True)
    except Exception as exc:
        raise Rejected(f"Invalid proof base64 bytes: {exc}") from exc
    raw_sibs = raw.get("siblings")
    if not isinstance(raw_sibs, list):
        raise Rejected("Proof siblings must be a list")
    sibs = tuple(_parse_sibling_pair(pair) for pair in raw_sibs)
    return MerkleInclusionProof(block_index=idx, block_bytes=blk_bytes, siblings=sibs)


def challenge_response_from_dict(raw: Mapping[str, Any]) -> StorageChallengeResponse:
    """Deserialize and validate a StorageChallengeResponse payload."""
    if not isinstance(raw, Mapping):
        raise Rejected("Challenge response must be a mapping")
    responder_id = _require_non_empty_str(raw.get("responder_id"), "responder_id")
    nonce = _require_non_empty_str(raw.get("nonce"), "nonce")
    target_step_no = _require_exact_pos_int(raw.get("target_step_no"), "target_step_no")
    target_causal_hash = _require_hex64(raw.get("target_causal_hash"), "target_causal_hash")
    slab_root = _require_hex64(raw.get("slab_root_sha256"), "slab_root_sha256")
    raw_proofs = raw.get("proofs")
    if not isinstance(raw_proofs, list) or not raw_proofs:
        raise Rejected("Challenge response requires a non-empty proofs list")
    proofs = tuple(_parse_single_proof(p) for p in raw_proofs)
    sig_hex = _require_non_empty_str(raw.get("signature_hex"), "signature_hex")
    return StorageChallengeResponse(
        responder_id=responder_id,
        nonce=nonce,
        target_step_no=target_step_no,
        target_causal_hash=target_causal_hash,
        slab_root_sha256=slab_root,
        proofs=proofs,
        signature_hex=sig_hex,
    )


def sign_forgive_abort_request(
    *,
    step_no: int,
    prev_causal_hash: str,
    current_marking: Mapping[str, int],
    cost_minor: int,
    slots: int,
    timestamp_utc: str,
    principal_signer: PartyKeypair,
) -> str:
    """Client-side helper for the principal to sign a FORGIVE_ABORT transition out-of-process."""
    s_no = _require_exact_pos_int(step_no, "step_no")
    prev_h = _require_hex64(prev_causal_hash, "prev_causal_hash")
    cost = _require_exact_pos_int(cost_minor, "cost_minor")
    sl = _require_exact_pos_int(slots, "slots")
    ts_clean = _validate_iso8601_aware(timestamp_utc, "timestamp_utc")
    cur_m = _parse_place_map(current_marking, "current_marking")
    delta = {
        "p_quota": cost,
        "p_owed": -cost,
        "p_committed": 0,
        "p_forgiven": cost,
        "p_blocks_free": sl,
        "p_blocks_owned": -sl,
    }
    nxt = {p: cur_m[p] + delta[p] for p in COS_PLACES}
    payload = _compute_step_payload(
        step_no=s_no,
        transition_kind="FORGIVE_ABORT",
        actor_id=principal_signer.party_id,
        delta=delta,
        marking_after=nxt,
        slab_root_sha256=None,
        block_count=None,
        prev_causal_hash=prev_h,
        timestamp_utc=ts_clean,
    )
    c_hash = _sha256_hex(_canonical_json_dumps(payload))
    return sign_domain_digest(principal_signer, COS_VASS_STEP_DOMAIN, c_hash)


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS cos_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    q_max INTEGER NOT NULL,
    b_max INTEGER NOT NULL,
    owner_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    owner_pub_hex TEXT NOT NULL,
    principal_pub_hex TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cos_receipts (
    step_no INTEGER PRIMARY KEY,
    transition_kind TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    delta_json TEXT NOT NULL,
    marking_after_json TEXT NOT NULL,
    slab_root_sha256 TEXT,
    block_count INTEGER,
    prev_causal_hash TEXT NOT NULL,
    causal_hash TEXT NOT NULL UNIQUE,
    timestamp_utc TEXT NOT NULL,
    signature_hex TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cos_slabs (
    step_no INTEGER NOT NULL REFERENCES cos_receipts(step_no),
    block_index INTEGER NOT NULL,
    block_bytes BLOB NOT NULL,
    block_sha256 TEXT NOT NULL,
    PRIMARY KEY (step_no, block_index)
);

CREATE TRIGGER IF NOT EXISTS cos_meta_no_update
BEFORE UPDATE ON cos_meta
BEGIN
    SELECT RAISE(ABORT, 'append-only cos_meta: UPDATE forbidden');
END;

CREATE TRIGGER IF NOT EXISTS cos_meta_no_delete
BEFORE DELETE ON cos_meta
BEGIN
    SELECT RAISE(ABORT, 'append-only cos_meta: DELETE forbidden');
END;

CREATE TRIGGER IF NOT EXISTS cos_receipts_no_update
BEFORE UPDATE ON cos_receipts
BEGIN
    SELECT RAISE(ABORT, 'append-only cos_receipts: UPDATE forbidden');
END;

CREATE TRIGGER IF NOT EXISTS cos_receipts_no_delete
BEFORE DELETE ON cos_receipts
BEGIN
    SELECT RAISE(ABORT, 'append-only cos_receipts: DELETE forbidden');
END;

CREATE TRIGGER IF NOT EXISTS cos_slabs_no_update
BEFORE UPDATE ON cos_slabs
BEGIN
    SELECT RAISE(ABORT, 'append-only cos_slabs: UPDATE forbidden');
END;

CREATE TRIGGER IF NOT EXISTS cos_slabs_no_delete
BEFORE DELETE ON cos_slabs
BEGIN
    SELECT RAISE(ABORT, 'append-only cos_slabs: DELETE forbidden');
END;
"""


class PersistentCausalStorageVASS:
    """SQLite-WAL persisted Causal Owned-Storage VASS ledger with fail-closed reload."""

    def __init__(
        self,
        db_path: Union[str, Path] = ":memory:",
        *,
        q_max: Optional[int] = None,
        b_max: Optional[int] = None,
        owner_id: Optional[str] = None,
        principal_id: Optional[str] = None,
        owner_pub_hex: Optional[str] = None,
        principal_pub_hex: Optional[str] = None,
    ) -> None:
        self._lock = threading.RLock()
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            self.db_path, check_same_thread=False, isolation_level=None, timeout=10.0
        )
        self._conn.row_factory = sqlite3.Row
        self._closed = False
        self.q_max = 0
        self.b_max = 0
        self.owner_id = ""
        self.principal_id = ""
        self.owner_pub_hex = ""
        self.principal_pub_hex = ""
        self.marking: Dict[str, int] = {}
        self.receipts: List[CausalVassReceipt] = []
        self.head_causal_hash = GENESIS_CAUSAL_HASH
        self._slabs_by_step: Dict[int, MerkleStorageSlab] = {}
        self._committed_slots: int = 0
        self._last_ts_dt: Optional[datetime] = None
        try:
            self._init_schema()
            self._bootstrap_or_reload(
                q_max=q_max,
                b_max=b_max,
                owner_id=owner_id,
                principal_id=principal_id,
                owner_pub_hex=owner_pub_hex,
                principal_pub_hex=principal_pub_hex,
            )
        except Exception:
            self.close()
            raise

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._conn.close()

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        try:
            cur.execute("PRAGMA busy_timeout=5000;")
            if self.db_path != ":memory:":
                cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=FULL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.executescript(_SCHEMA_SQL)
        except sqlite3.Error as exc:
            raise RuntimeError(f"SQLite schema initialization failed: {exc}") from exc

    def _validate_meta_matches_args(
        self,
        *,
        q_max: Optional[int],
        b_max: Optional[int],
        owner_id: Optional[str],
        principal_id: Optional[str],
        owner_pub_hex: Optional[str],
        principal_pub_hex: Optional[str],
    ) -> None:
        mismatches: List[str] = []
        if q_max is not None and q_max != self.q_max:
            mismatches.append("q_max")
        if b_max is not None and b_max != self.b_max:
            mismatches.append("b_max")
        if owner_id is not None and owner_id != self.owner_id:
            mismatches.append("owner_id")
        if principal_id is not None and principal_id != self.principal_id:
            mismatches.append("principal_id")
        if owner_pub_hex is not None and owner_pub_hex.lower() != self.owner_pub_hex:
            mismatches.append("owner_pub_hex")
        if principal_pub_hex is not None and principal_pub_hex.lower() != self.principal_pub_hex:
            mismatches.append("principal_pub_hex")
        if mismatches:
            raise RuntimeError(f"Persisted cos_meta mismatch on fields: {mismatches}")

    def _load_meta_row(self, row: sqlite3.Row) -> None:
        try:
            self.q_max = _require_exact_pos_int(row["q_max"], "cos_meta.q_max")
            self.b_max = _require_exact_pos_int(row["b_max"], "cos_meta.b_max")
            self.owner_id = _require_non_empty_str(row["owner_id"], "cos_meta.owner_id")
            self.principal_id = _require_non_empty_str(row["principal_id"], "cos_meta.principal_id")
            self.owner_pub_hex = _validate_ed25519_pub_hex(row["owner_pub_hex"], "cos_meta.owner_pub_hex")
            self.principal_pub_hex = _validate_ed25519_pub_hex(
                row["principal_pub_hex"], "cos_meta.principal_pub_hex"
            )
        except Exception as exc:
            raise RuntimeError(f"Corrupt cos_meta row: {exc}") from exc

    def _init_fresh_meta(
        self,
        *,
        q_max: Optional[int],
        b_max: Optional[int],
        owner_id: Optional[str],
        principal_id: Optional[str],
        owner_pub_hex: Optional[str],
        principal_pub_hex: Optional[str],
    ) -> None:
        rc = self._conn.execute("SELECT COUNT(*) FROM cos_receipts").fetchone()[0]
        sc = self._conn.execute("SELECT COUNT(*) FROM cos_slabs").fetchone()[0]
        if rc > 0 or sc > 0:
            raise RuntimeError("Corrupt DB: receipts or slabs exist without cos_meta")
        self.q_max = _require_exact_pos_int(q_max, "q_max")
        self.b_max = _require_exact_pos_int(b_max, "b_max")
        self.owner_id = _require_non_empty_str(owner_id, "owner_id")
        self.principal_id = _require_non_empty_str(principal_id, "principal_id")
        self.owner_pub_hex = _validate_ed25519_pub_hex(owner_pub_hex, "owner_pub_hex")
        self.principal_pub_hex = _validate_ed25519_pub_hex(principal_pub_hex, "principal_pub_hex")
        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            self._conn.execute(
                """
                INSERT INTO cos_meta(id, q_max, b_max, owner_id, principal_id, owner_pub_hex, principal_pub_hex)
                VALUES (1, ?, ?, ?, ?, ?, ?)
                """,
                (
                    self.q_max,
                    self.b_max,
                    self.owner_id,
                    self.principal_id,
                    self.owner_pub_hex,
                    self.principal_pub_hex,
                ),
            )
            self._conn.execute("COMMIT;")
        except Exception:
            self._rollback_quietly()
            raise

    def _rollback_quietly(self) -> None:
        try:
            self._conn.execute("ROLLBACK;")
        except sqlite3.Error:
            pass

    def _row_to_receipt(self, row: sqlite3.Row) -> CausalVassReceipt:
        try:
            delta_obj = json.loads(row["delta_json"])
            marking_obj = json.loads(row["marking_after_json"])
            payload: Dict[str, Any] = {
                "step_no": row["step_no"],
                "transition_kind": row["transition_kind"],
                "actor_id": row["actor_id"],
                "delta": delta_obj,
                "marking_after": marking_obj,
                "slab_root_sha256": row["slab_root_sha256"],
                "block_count": row["block_count"],
                "prev_causal_hash": row["prev_causal_hash"],
                "causal_hash": row["causal_hash"],
                "timestamp_utc": row["timestamp_utc"],
                "signature_hex": row["signature_hex"],
            }
            return receipt_from_dict(payload)
        except Exception as exc:
            raise RuntimeError(f"Corrupt cos_receipts row: {exc}") from exc

    def _verify_slab_block_row(self, step_no: int, expected_idx: int, row: sqlite3.Row) -> bytes:
        if row["block_index"] != expected_idx:
            raise RuntimeError(
                f"Slab block index gap at step {step_no}: {row['block_index']} != {expected_idx}"
            )
        blk = bytes(row["block_bytes"])
        if hashlib.sha256(blk).hexdigest() != row["block_sha256"]:
            raise RuntimeError(f"Slab block SHA-256 mismatch at step {step_no} idx {expected_idx}")
        return blk

    def _load_slab_for_receipt(self, rec: CausalVassReceipt) -> MerkleStorageSlab:
        if rec.slab_root_sha256 is None or rec.block_count is None:
            raise RuntimeError(f"COMMIT_OWNED_SLAB step {rec.step_no} missing slab metadata")
        rows = self._conn.execute(
            """
            SELECT block_index, block_bytes, block_sha256
            FROM cos_slabs
            WHERE step_no = ?
            ORDER BY block_index ASC
            """,
            (rec.step_no,),
        ).fetchall()
        if len(rows) != rec.block_count:
            raise RuntimeError(
                f"Slab block count mismatch at step {rec.step_no}: {len(rows)} != {rec.block_count}"
            )
        blocks = [self._verify_slab_block_row(rec.step_no, idx, row) for idx, row in enumerate(rows)]
        slab = MerkleStorageSlab.from_blocks(blocks)
        if slab.root_sha256 != rec.slab_root_sha256:
            raise RuntimeError(
                f"Reconstructed slab root mismatch at step {rec.step_no}: "
                f"{slab.root_sha256} != {rec.slab_root_sha256}"
            )
        return slab

    def _replay_and_restore(self) -> None:
        try:
            r_rows = self._conn.execute(
                "SELECT * FROM cos_receipts ORDER BY step_no ASC"
            ).fetchall()
        except sqlite3.Error as exc:
            raise RuntimeError(f"Failed reading cos_receipts: {exc}") from exc
        receipts = [self._row_to_receipt(r) for r in r_rows]
        report = verify_causal_chain(
            receipts,
            q_max=self.q_max,
            b_max=self.b_max,
            owner_pub_hex=self.owner_pub_hex,
            principal_pub_hex=self.principal_pub_hex,
            owner_id=self.owner_id,
            principal_id=self.principal_id,
        )
        if not report["ok"]:
            raise RuntimeError(f"Persisted causal chain invalid on reload: {report['errors']}")

        commit_steps = {r.step_no for r in receipts if r.transition_kind == "COMMIT_OWNED_SLAB"}
        slab_steps = {
            r["step_no"]
            for r in self._conn.execute("SELECT DISTINCT step_no FROM cos_slabs").fetchall()
        }
        if not slab_steps.issubset(commit_steps):
            raise RuntimeError("Orphan slab rows found in cos_slabs without matching commit receipt")

        slabs: Dict[int, MerkleStorageSlab] = {}
        for rec in receipts:
            if rec.transition_kind == "COMMIT_OWNED_SLAB":
                slabs[rec.step_no] = self._load_slab_for_receipt(rec)

        self.receipts = receipts
        self.head_causal_hash = str(report["head_causal_hash"])
        self.marking = dict(report["final_marking"])
        self._slabs_by_step = slabs
        self._committed_slots = sum(
            int(r.block_count or 0) for r in receipts if r.transition_kind == "COMMIT_OWNED_SLAB"
        )
        self._last_ts_dt = _parse_iso_utc(receipts[-1].timestamp_utc) if receipts else None

    def _bootstrap_or_reload(
        self,
        *,
        q_max: Optional[int],
        b_max: Optional[int],
        owner_id: Optional[str],
        principal_id: Optional[str],
        owner_pub_hex: Optional[str],
        principal_pub_hex: Optional[str],
    ) -> None:
        meta_rows = self._conn.execute("SELECT * FROM cos_meta").fetchall()
        if len(meta_rows) > 1:
            raise RuntimeError("Corrupt DB: multiple cos_meta rows")
        if len(meta_rows) == 0:
            self._init_fresh_meta(
                q_max=q_max,
                b_max=b_max,
                owner_id=owner_id,
                principal_id=principal_id,
                owner_pub_hex=owner_pub_hex,
                principal_pub_hex=principal_pub_hex,
            )
        else:
            self._load_meta_row(meta_rows[0])
            self._validate_meta_matches_args(
                q_max=q_max,
                b_max=b_max,
                owner_id=owner_id,
                principal_id=principal_id,
                owner_pub_hex=owner_pub_hex,
                principal_pub_hex=principal_pub_hex,
            )
        self._replay_and_restore()

    def _persist_step(
        self,
        rec: CausalVassReceipt,
        nxt_marking: Dict[str, int],
        blocks: Optional[Sequence[bytes]] = None,
        slab: Optional[MerkleStorageSlab] = None,
    ) -> CausalVassReceipt:
        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            self._conn.execute(
                """
                INSERT INTO cos_receipts(
                    step_no, transition_kind, actor_id, delta_json, marking_after_json,
                    slab_root_sha256, block_count, prev_causal_hash, causal_hash,
                    timestamp_utc, signature_hex
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.step_no,
                    rec.transition_kind,
                    rec.actor_id,
                    _canonical_json_dumps(rec.delta_dict()),
                    _canonical_json_dumps(rec.marking_dict()),
                    rec.slab_root_sha256,
                    rec.block_count,
                    rec.prev_causal_hash,
                    rec.causal_hash,
                    rec.timestamp_utc,
                    rec.signature_hex,
                ),
            )
            if blocks is not None:
                for idx, blk in enumerate(blocks):
                    self._conn.execute(
                        """
                        INSERT INTO cos_slabs(step_no, block_index, block_bytes, block_sha256)
                        VALUES (?, ?, ?, ?)
                        """,
                        (rec.step_no, idx, blk, hashlib.sha256(blk).hexdigest()),
                    )
            self._conn.execute("COMMIT;")
        except Exception:
            self._rollback_quietly()
            raise

        self.marking = nxt_marking
        self.head_causal_hash = rec.causal_hash
        self.receipts.append(rec)
        self._last_ts_dt = _parse_iso_utc(rec.timestamp_utc)
        if rec.transition_kind == "COMMIT_OWNED_SLAB" and rec.block_count is not None:
            self._committed_slots += rec.block_count
        if slab is not None:
            self._slabs_by_step[rec.step_no] = slab
        return rec

    def _check_monotonic_ts(self, ts_clean: str, transition_kind: str) -> None:
        ts_dt = _parse_iso_utc(ts_clean)
        if self._last_ts_dt is not None and ts_dt < self._last_ts_dt:
            raise Rejected(f"Non-monotonic VASS timestamp on {transition_kind}: {ts_clean}")

    def _build_owner_receipt(
        self,
        *,
        transition_kind: str,
        delta: Dict[str, int],
        actor_signer: PartyKeypair,
        timestamp_utc: str,
        slab_root_sha256: Optional[str] = None,
        block_count: Optional[int] = None,
    ) -> Tuple[CausalVassReceipt, Dict[str, int]]:
        ts_clean = _validate_iso8601_aware(timestamp_utc, "timestamp_utc")
        self._check_monotonic_ts(ts_clean, transition_kind)
        if actor_signer.party_id != self.owner_id or actor_signer.public_key_hex.lower() != self.owner_pub_hex:
            raise AuthorityViolationError(f"Only owner '{self.owner_id}' with pinned key may execute {transition_kind}")
        nxt = {p: self.marking[p] + delta[p] for p in COS_PLACES}
        if not _check_conservation_invariants(nxt, self.q_max, self.b_max):
            raise LimitExceededError(f"VASS marking or invariant violation on {transition_kind}: {nxt}")
        step_no = len(self.receipts) + 1
        payload = _compute_step_payload(
            step_no=step_no,
            transition_kind=transition_kind,
            actor_id=actor_signer.party_id,
            delta=delta,
            marking_after=nxt,
            slab_root_sha256=slab_root_sha256,
            block_count=block_count,
            prev_causal_hash=self.head_causal_hash,
            timestamp_utc=ts_clean,
        )
        c_hash = _sha256_hex(_canonical_json_dumps(payload))
        sig = sign_domain_digest(actor_signer, COS_VASS_STEP_DOMAIN, c_hash)
        rec = CausalVassReceipt(
            step_no=step_no,
            transition_kind=transition_kind,
            actor_id=actor_signer.party_id,
            delta=tuple((p, delta[p]) for p in COS_PLACES),
            marking_after=tuple((p, nxt[p]) for p in COS_PLACES),
            slab_root_sha256=slab_root_sha256,
            block_count=block_count,
            prev_causal_hash=self.head_causal_hash,
            causal_hash=c_hash,
            timestamp_utc=ts_clean,
            signature_hex=sig,
        )
        return rec, nxt

    def reserve_storage(
        self,
        cost_minor: int,
        slots: int,
        *,
        actor_signer: PartyKeypair,
        timestamp_utc: str,
    ) -> CausalVassReceipt:
        """Reserve quota and storage slots atomically in SQLite WAL."""
        cost = _require_exact_pos_int(cost_minor, "cost_minor")
        sl = _require_exact_pos_int(slots, "slots")
        delta = {
            "p_quota": -cost,
            "p_owed": cost,
            "p_committed": 0,
            "p_forgiven": 0,
            "p_blocks_free": -sl,
            "p_blocks_owned": sl,
        }
        with self._lock:
            rec, nxt = self._build_owner_receipt(
                transition_kind="RESERVE_STORAGE",
                delta=delta,
                actor_signer=actor_signer,
                timestamp_utc=timestamp_utc,
            )
            return self._persist_step(rec, nxt)

    def commit_blocks(
        self,
        cost_minor: int,
        blocks: Sequence[bytes],
        *,
        actor_signer: PartyKeypair,
        timestamp_utc: str,
    ) -> CausalVassReceipt:
        """Commit raw owned blocks, persist Merkle slab in cos_slabs, and settle owed quota."""
        cost = _require_exact_pos_int(cost_minor, "cost_minor")
        slab = MerkleStorageSlab.from_blocks(blocks)
        delta = {
            "p_quota": 0,
            "p_owed": -cost,
            "p_committed": cost,
            "p_forgiven": 0,
            "p_blocks_free": 0,
            "p_blocks_owned": 0,
        }
        with self._lock:
            uncommitted_slots = self.marking["p_blocks_owned"] - self._committed_slots
            if slab.block_count > self.b_max or slab.block_count > uncommitted_slots:
                raise LimitExceededError(
                    f"Committed block_count ({slab.block_count}) exceeds uncommitted slots ({uncommitted_slots}) or b_max ({self.b_max})"
                )
            rec, nxt = self._build_owner_receipt(
                transition_kind="COMMIT_OWNED_SLAB",
                delta=delta,
                actor_signer=actor_signer,
                timestamp_utc=timestamp_utc,
                slab_root_sha256=slab.root_sha256,
                block_count=slab.block_count,
            )
            return self._persist_step(rec, nxt, blocks=tuple(blocks), slab=slab)

    def forgive_abort_signed(
        self,
        cost_minor: int,
        slots: int,
        *,
        actor_id: str,
        principal_signature_hex: str,
        timestamp_utc: str,
        principal_pub_hex: Optional[str] = None,
    ) -> CausalVassReceipt:
        """Verify out-of-process principal Ed25519 signature and record FORGIVE_ABORT."""
        cost = _require_exact_pos_int(cost_minor, "cost_minor")
        sl = _require_exact_pos_int(slots, "slots")
        aid = _require_non_empty_str(actor_id, "actor_id")
        sig = _require_non_empty_str(principal_signature_hex, "principal_signature_hex")
        ts_clean = _validate_iso8601_aware(timestamp_utc, "timestamp_utc")
        pub_hex = (
            _validate_ed25519_pub_hex(principal_pub_hex, "principal_pub_hex")
            if principal_pub_hex is not None
            else self.principal_pub_hex
        )
        if pub_hex != self.principal_pub_hex:
            raise AuthorityViolationError("Principal public key does not match persisted store metadata")
        if aid != self.principal_id:
            raise AuthorityViolationError(f"Only principal '{self.principal_id}' may forgive abort; '{aid}' refused")

        delta = {
            "p_quota": cost,
            "p_owed": -cost,
            "p_committed": 0,
            "p_forgiven": cost,
            "p_blocks_free": sl,
            "p_blocks_owned": -sl,
        }
        with self._lock:
            self._check_monotonic_ts(ts_clean, "FORGIVE_ABORT")
            uncommitted_slots = self.marking["p_blocks_owned"] - self._committed_slots
            if sl > uncommitted_slots:
                raise LimitExceededError(
                    f"FORGIVE_ABORT cannot release {sl} slots when only {uncommitted_slots} uncommitted slots exist"
                )
            nxt = {p: self.marking[p] + delta[p] for p in COS_PLACES}
            step_no = len(self.receipts) + 1
            payload = _compute_step_payload(
                step_no=step_no,
                transition_kind="FORGIVE_ABORT",
                actor_id=aid,
                delta=delta,
                marking_after=nxt,
                slab_root_sha256=None,
                block_count=None,
                prev_causal_hash=self.head_causal_hash,
                timestamp_utc=ts_clean,
            )
            c_hash = _sha256_hex(_canonical_json_dumps(payload))
            if not verify_domain_digest(pub_hex, COS_VASS_STEP_DOMAIN, c_hash, sig):
                raise AuthorityViolationError("Invalid or replayed principal Ed25519 signature on FORGIVE_ABORT")
            if not _check_conservation_invariants(nxt, self.q_max, self.b_max):
                raise LimitExceededError(f"VASS marking or invariant violation on FORGIVE_ABORT: {nxt}")
            rec = CausalVassReceipt(
                step_no=step_no,
                transition_kind="FORGIVE_ABORT",
                actor_id=aid,
                delta=tuple((p, delta[p]) for p in COS_PLACES),
                marking_after=tuple((p, nxt[p]) for p in COS_PLACES),
                slab_root_sha256=None,
                block_count=None,
                prev_causal_hash=self.head_causal_hash,
                causal_hash=c_hash,
                timestamp_utc=ts_clean,
                signature_hex=sig,
            )
            return self._persist_step(rec, nxt)

    def answer_challenge(
        self,
        *,
        verifier_id: str,
        target_step_no: int,
        block_indices: Sequence[int],
        nonce: str,
        owner_signer: PartyKeypair,
    ) -> StorageChallengeResponse:
        """Sign and return Merkle inclusion proofs for a committed slab step."""
        step_no = _require_exact_pos_int(target_step_no, "target_step_no")
        req_nonce = _require_non_empty_str(nonce, "nonce")
        if owner_signer.party_id != self.owner_id or owner_signer.public_key_hex.lower() != self.owner_pub_hex:
            raise AuthorityViolationError("Challenge responder keypair does not match store owner")
        with self._lock:
            if step_no > len(self.receipts):
                raise Rejected(f"Unknown target_step_no {step_no}")
            rec = self.receipts[step_no - 1]
            slab = self._slabs_by_step.get(step_no)
            if slab is None:
                raise Rejected(f"No MerkleStorageSlab persisted for step {step_no}")
            challenge = issue_storage_challenge(verifier_id, rec, block_indices, nonce=req_nonce)
            return respond_storage_challenge(challenge, slab, owner_signer)

    def chain_snapshot(self) -> Dict[str, Any]:
        """Return serialized receipts, local verify_causal_chain report, and current marking."""
        with self._lock:
            report = verify_causal_chain(
                self.receipts,
                q_max=self.q_max,
                b_max=self.b_max,
                owner_pub_hex=self.owner_pub_hex,
                principal_pub_hex=self.principal_pub_hex,
                owner_id=self.owner_id,
                principal_id=self.principal_id,
            )
            return {
                "receipts": [receipt_to_dict(r) for r in self.receipts],
                "verify_report": report,
                "marking": dict(self.marking),
                "head_causal_hash": self.head_causal_hash,
                "q_max": self.q_max,
                "b_max": self.b_max,
                "owner_id": self.owner_id,
                "principal_id": self.principal_id,
            }

    def health_snapshot(self) -> Dict[str, Any]:
        """Return service health metadata and current VASS marking."""
        with self._lock:
            return {
                "status": "ok",
                "owner_id": self.owner_id,
                "principal_id": self.principal_id,
                "owner_public_key_hex": self.owner_pub_hex,
                "head_causal_hash": self.head_causal_hash,
                "step_count": len(self.receipts),
                "marking": dict(self.marking),
            }


def _http_reserve(store: PersistentCausalStorageVASS, req: ReserveRequest, owner_signer: PartyKeypair) -> Dict[str, Any]:
    try:
        rec = store.reserve_storage(req.cost_minor, req.slots, actor_signer=owner_signer, timestamp_utc=req.timestamp_utc)
    except AuthorityViolationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except LimitExceededError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except Rejected as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"receipt": receipt_to_dict(rec), "marking": dict(store.marking), "head_causal_hash": store.head_causal_hash}


def _http_commit(store: PersistentCausalStorageVASS, req: CommitRequest, owner_signer: PartyKeypair) -> Dict[str, Any]:
    try:
        blocks = _decode_b64_blocks(req.blocks_b64)
        rec = store.commit_blocks(req.cost_minor, blocks, actor_signer=owner_signer, timestamp_utc=req.timestamp_utc)
    except AuthorityViolationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except LimitExceededError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except Rejected as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"receipt": receipt_to_dict(rec), "marking": dict(store.marking), "head_causal_hash": store.head_causal_hash}


def _http_forgive(
    store: PersistentCausalStorageVASS,
    req: ForgiveRequest,
    principal_pub_hex: str,
) -> Dict[str, Any]:
    try:
        rec = store.forgive_abort_signed(
            req.cost_minor,
            req.slots,
            actor_id=req.actor_id,
            principal_signature_hex=req.principal_signature_hex,
            timestamp_utc=req.timestamp_utc,
            principal_pub_hex=principal_pub_hex,
        )
    except AuthorityViolationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except LimitExceededError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except Rejected as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"receipt": receipt_to_dict(rec), "marking": dict(store.marking), "head_causal_hash": store.head_causal_hash}


def _http_challenge(
    store: PersistentCausalStorageVASS,
    req: ChallengeRequest,
    owner_signer: PartyKeypair,
) -> Dict[str, Any]:
    try:
        resp = store.answer_challenge(
            verifier_id=req.verifier_id,
            target_step_no=req.target_step_no,
            block_indices=req.block_indices,
            nonce=req.nonce,
            owner_signer=owner_signer,
        )
    except AuthorityViolationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Rejected as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return challenge_response_to_dict(resp)


def sign_vass_request(
    method: str,
    path: str,
    body_bytes: bytes,
    *,
    signer: PartyKeypair,
    audience: str = "storage-vass:storage.owner",
    timestamp_utc: Optional[str] = None,
    nonce: Optional[str] = None,
) -> Dict[str, str]:
    """Produce Ed25519 caller authentication headers bound to a specific storage-vass audience."""
    return sign_http_request(
        method,
        path,
        body_bytes,
        signer=signer,
        timestamp_utc=timestamp_utc,
        nonce=nonce,
        audience=audience,
    )


def _derive_vass_nonce_db(store: PersistentCausalStorageVASS, nonce_db_path: Optional[Union[str, Path]]) -> Optional[Path]:
    if nonce_db_path is not None:
        return None if str(nonce_db_path) == ":memory:" else Path(nonce_db_path)
    if store.db_path != ":memory:":
        return Path(store.db_path).with_suffix(".nonces.db")
    return None


def create_storage_vass_app(
    store: PersistentCausalStorageVASS,
    *,
    owner_signer: PartyKeypair,
    principal_pub_hex: str,
    authorized_caller_public_keys_hex: Optional[Sequence[str]] = None,
    require_caller_auth: bool = True,
    nonce_db_path: Optional[Union[str, Path]] = None,
) -> FastAPI:
    """Create FastAPI app hosting PersistentCausalStorageVASS with Ed25519 caller auth."""
    clean_prin_pub = _validate_ed25519_pub_hex(principal_pub_hex, "principal_pub_hex")
    if owner_signer.party_id != store.owner_id or owner_signer.public_key_hex.lower() != store.owner_pub_hex:
        raise AuthorityViolationError("owner_signer does not match PersistentCausalStorageVASS owner")
    if clean_prin_pub != store.principal_pub_hex:
        raise AuthorityViolationError("principal_pub_hex does not match PersistentCausalStorageVASS principal")

    allowed_callers = {owner_signer.public_key_hex.lower(), clean_prin_pub}
    if authorized_caller_public_keys_hex is not None:
        allowed_callers.update(
            _validate_ed25519_pub_hex(k, "authorized_caller_public_keys_hex")
            for k in authorized_caller_public_keys_hex
            if k and k.strip()
        )
    authenticator = ServiceRequestAuthenticator(
        allowed_callers,
        expected_audience=f"storage-vass:{store.owner_id}",
        require_audience=True,
        nonce_db_path=_derive_vass_nonce_db(store, nonce_db_path),
    )
    app = FastAPI(title="Causal Owned-Storage VASS Service", version="2.1.0")

    @app.get("/health")
    def health() -> Dict[str, Any]:
        return store.health_snapshot()

    @app.post("/vass/reserve")
    async def reserve(req: ReserveRequest, request: Request) -> Dict[str, Any]:
        if require_caller_auth:
            await authenticator.verify_request(request)
        return _http_reserve(store, req, owner_signer)

    @app.post("/vass/commit")
    async def commit(req: CommitRequest, request: Request) -> Dict[str, Any]:
        if require_caller_auth:
            await authenticator.verify_request(request)
        return _http_commit(store, req, owner_signer)

    @app.post("/vass/forgive")
    def forgive(req: ForgiveRequest) -> Dict[str, Any]:
        return _http_forgive(store, req, clean_prin_pub)

    @app.get("/vass/chain")
    async def get_chain(request: Request) -> Dict[str, Any]:
        if require_caller_auth:
            await authenticator.verify_request(request)
        return store.chain_snapshot()

    @app.post("/vass/challenge")
    async def challenge(req: ChallengeRequest, request: Request) -> Dict[str, Any]:
        if require_caller_auth:
            await authenticator.verify_request(request)
        return _http_challenge(store, req, owner_signer)

    return app


def _conflict_verdict(reason: str) -> ChallengeVerdict:
    return ChallengeVerdict(belnap_value="CONFLICT", winner="OPPONENT", reasons=(reason,))


class RemoteStorageChallengeClient:
    """Fail-closed remote verifier client for the Causal Owned-Storage VASS HTTP service."""

    def __init__(
        self,
        base_url: str,
        *,
        expected_owner_pub_hex: str,
        expected_principal_pub_hex: Optional[str] = None,
        caller_signer: Optional[PartyKeypair] = None,
        audience: str = "storage-vass:storage.owner",
        clock: Optional[Callable[[], datetime]] = None,
        http_client: Optional[httpx.Client] = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.expected_owner_pub_hex = _validate_ed25519_pub_hex(
            expected_owner_pub_hex, "expected_owner_pub_hex"
        )
        self.expected_principal_pub_hex = (
            _validate_ed25519_pub_hex(expected_principal_pub_hex, "expected_principal_pub_hex")
            if expected_principal_pub_hex is not None
            else None
        )
        self._caller_signer = caller_signer
        self._audience = audience.strip()
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._client = http_client
        self.timeout_seconds = float(timeout_seconds)

    def _build_signed_headers(self, method: str, path: str, body_bytes: bytes, has_json: bool) -> Dict[str, str]:
        hdrs: Dict[str, str] = {}
        if self._caller_signer is not None:
            hdrs = sign_vass_request(
                method,
                path,
                body_bytes,
                signer=self._caller_signer,
                audience=self._audience,
                timestamp_utc=_format_utc_iso(self._clock()),
            )
        if has_json:
            hdrs["Content-Type"] = "application/json"
        return hdrs

    def _request(self, method: str, path: str, *, json_body: Optional[Dict[str, Any]] = None) -> httpx.Response:
        body_bytes = json.dumps(json_body, separators=(",", ":")).encode("utf-8") if json_body is not None else b""
        hdrs = self._build_signed_headers(method, path, body_bytes, json_body is not None)
        url = f"{self.base_url}{path}"
        if self._client is not None:
            resp = self._client.request(method, url, content=body_bytes, headers=hdrs)
        else:
            with httpx.Client(timeout=self.timeout_seconds) as client:
                resp = client.request(method, url, content=body_bytes, headers=hdrs)
        return resp

    def _safe_json_request(
        self, method: str, path: str, *, json_body: Optional[Dict[str, Any]] = None
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        data: Optional[Dict[str, Any]] = None
        err: Optional[str] = None
        try:
            resp = self._request(method, path, json_body=json_body)
            if resp.status_code != 200:
                err = f"http_status_{resp.status_code}"
            else:
                parsed = resp.json()
                if isinstance(parsed, dict):
                    data = parsed
                else:
                    err = "non_dict_json_response"
        except Exception as exc:
            err = f"http_transport_error:{type(exc).__name__}"
        return data, err

    def _fetch_and_verify_chain(
        self,
    ) -> Tuple[Optional[List[CausalVassReceipt]], Optional[str]]:
        data, err = self._safe_json_request("GET", "/vass/chain")
        if err is not None or data is None:
            return None, err or "chain_fetch_failed"
        try:
            q_max = _require_exact_pos_int(data.get("q_max"), "q_max")
            b_max = _require_exact_pos_int(data.get("b_max"), "b_max")
            owner_id = _require_non_empty_str(data.get("owner_id"), "owner_id")
            principal_id = _require_non_empty_str(data.get("principal_id"), "principal_id")
            raw_receipts = data.get("receipts")
            if not isinstance(raw_receipts, list):
                raise Rejected("receipts must be a list")
            receipts = [receipt_from_dict(r) for r in raw_receipts]
            prin_pub = self.expected_principal_pub_hex if self.expected_principal_pub_hex is not None else GENESIS_CAUSAL_HASH
            report = verify_causal_chain(
                receipts,
                q_max=q_max,
                b_max=b_max,
                owner_pub_hex=self.expected_owner_pub_hex,
                principal_pub_hex=prin_pub,
                owner_id=owner_id,
                principal_id=principal_id,
            )
            if not report["ok"]:
                return None, f"chain_verification_failed:{report['errors'][0]}"
            if data.get("head_causal_hash") != report["head_causal_hash"]:
                return None, "head_causal_hash_mismatch"
            if data.get("marking") != report["final_marking"]:
                return None, "marking_mismatch"
            return receipts, None
        except Exception as exc:
            return None, f"chain_parse_error:{exc}"

    def challenge_step(
        self,
        verifier_id: str,
        target_step_no: int,
        block_indices: Sequence[int],
        *,
        nonce: Optional[str] = None,
    ) -> ChallengeVerdict:
        """Verify remote chain locally, issue fresh challenge, and verify Merkle + Ed25519 proofs."""
        receipts, chain_err = self._fetch_and_verify_chain()
        if chain_err is not None or receipts is None:
            return _conflict_verdict(chain_err or "chain_verification_failed")

        step_idx = target_step_no if type(target_step_no) is int else -1
        if step_idx <= 0 or step_idx > len(receipts):
            return _conflict_verdict("target_step_not_found")
        target_rec = receipts[step_idx - 1]

        try:
            req_nonce = _require_non_empty_str(nonce, "nonce") if nonce is not None else secrets.token_hex(16)
            challenge = issue_storage_challenge(verifier_id, target_rec, block_indices, nonce=req_nonce)
        except Exception as exc:
            return _conflict_verdict(f"invalid_challenge_request:{exc}")

        body, post_err = self._safe_json_request(
            "POST",
            "/vass/challenge",
            json_body={
                "verifier_id": challenge.verifier_id,
                "target_step_no": challenge.target_step_no,
                "block_indices": list(challenge.block_indices),
                "nonce": challenge.nonce,
            },
        )
        if post_err is not None or body is None:
            return _conflict_verdict(post_err or "challenge_http_error")

        try:
            resp_obj = challenge_response_from_dict(body)
        except Exception as exc:
            return _conflict_verdict(f"malformed_challenge_response:{exc}")

        return verify_storage_challenge(
            challenge,
            resp_obj,
            expected_receipt=target_rec,
            owner_pub_hex=self.expected_owner_pub_hex,
        )
