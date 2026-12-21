#!/usr/bin/env python3
"""
Causal Owned-Storage VASS (N_cos) & 2-Player Interactive Ludics Challenge Prototype.

Combines:
  - Public VASS 6-place conservation invariants (w_quota^T M = Q_max, w_slots^T M = B_max)
  - Causal SHA-256 hash chaining + Ed25519 domain-separated transition receipts
  - Domain-separated MerkleStorageSlab (COS_VASS_LEAF_V1| vs COS_VASS_NODE_V1|)
  - 2-Player Interactive Storage Challenge Game returning Belnap RED / CONFLICT
  - Explicit O(1) negative control (solve_public_vass_structure_aware) showing plain
    public VASS topology alone is not a trapdoor without cryptographic custody
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
from pathlib import Path
import re
import secrets
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from booked_delegation import AuthorityViolationError, LimitExceededError, sign_domain_digest, verify_domain_digest  # noqa: E402
from ledger_v2 import PartyKeypair, Rejected, _canonical_json_dumps, _require_non_empty_str, _sha256_hex, _validate_iso8601_aware  # noqa: E402

GENESIS_CAUSAL_HASH = "0" * 64
COS_LEAF_DOMAIN = b"COS_VASS_LEAF_V1|"
COS_NODE_DOMAIN = b"COS_VASS_NODE_V1|"
COS_VASS_STEP_DOMAIN = b"COS_VASS_STEP_V1|"
COS_VASS_CHALLENGE_DOMAIN = b"COS_VASS_CHALLENGE_V1|"

COS_PLACES = (
    "p_quota",
    "p_owed",
    "p_committed",
    "p_forgiven",
    "p_blocks_free",
    "p_blocks_owned",
)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _require_exact_nonneg_int(val: Any, field_name: str) -> int:
    if type(val) is not int or val < 0:
        raise Rejected(f"{field_name} must be an exact non-negative int (got {val!r})")
    return val


def _require_exact_pos_int(val: Any, field_name: str) -> int:
    if type(val) is not int or val <= 0:
        raise Rejected(f"{field_name} must be an exact positive int (got {val!r})")
    return val


def _require_hex64(val: Any, field_name: str) -> str:
    if not isinstance(val, str) or not _HEX64_RE.fullmatch(val):
        raise Rejected(f"{field_name} must be 64 lowercase hex characters")
    return val


def _parse_iso_utc(ts: str) -> datetime:
    norm = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    return datetime.fromisoformat(norm)


def _hash_merkle_leaf(index: int, block_bytes: bytes) -> bytes:
    if type(block_bytes) is not bytes:
        raise Rejected("Merkle block payload must be exact bytes")
    _require_exact_nonneg_int(index, "index")
    return hashlib.sha256(COS_LEAF_DOMAIN + index.to_bytes(8, "big") + block_bytes).digest()


def _hash_merkle_node(left_hash: bytes, right_hash: bytes) -> bytes:
    return hashlib.sha256(COS_NODE_DOMAIN + left_hash + right_hash).digest()


@dataclass(frozen=True, slots=True)
class MerkleInclusionProof:
    """Domain-separated Merkle inclusion proof for a single block."""

    block_index: int
    block_bytes: bytes
    siblings: Tuple[Tuple[str, str], ...]

    def digest_sha256(self) -> str:
        payload = {
            "block_index": self.block_index,
            "block_sha256": hashlib.sha256(self.block_bytes).hexdigest(),
            "siblings": [[side, h] for side, h in self.siblings],
        }
        return _sha256_hex(_canonical_json_dumps(payload))


def verify_merkle_proof(root_sha256: str, proof: MerkleInclusionProof) -> bool:
    """Verify domain-separated Merkle inclusion proof against expected 64-hex root."""
    valid = isinstance(root_sha256, str) and bool(_HEX64_RE.fullmatch(root_sha256))
    cur = b""
    if valid:
        try:
            cur = _hash_merkle_leaf(proof.block_index, proof.block_bytes)
            for side, sib_hex in proof.siblings:
                sib = bytes.fromhex(sib_hex)
                if len(sib) != 32 or side not in ("L", "R"):
                    valid = False
                elif side == "L":
                    cur = _hash_merkle_node(sib, cur)
                else:
                    cur = _hash_merkle_node(cur, sib)
        except Exception:
            valid = False
    return valid and cur.hex() == root_sha256


class MerkleStorageSlab:
    """Deterministic domain-separated Merkle slab representing physically owned blocks."""

    def __init__(self, blocks: Sequence[bytes]) -> None:
        if not blocks:
            raise Rejected("Owned storage slab requires at least 1 block")
        self._blocks = tuple(blocks)
        self._levels: List[List[bytes]] = []
        self._build_tree()

    @classmethod
    def from_blocks(cls, blocks: Sequence[bytes]) -> "MerkleStorageSlab":
        return cls(blocks)

    def _build_tree(self) -> None:
        cur = [_hash_merkle_leaf(i, blk) for i, blk in enumerate(self._blocks)]
        self._levels.append(cur)
        while len(cur) > 1:
            padded = list(cur)
            if len(padded) % 2 == 1:
                padded.append(padded[-1])
            nxt = [_hash_merkle_node(padded[j], padded[j + 1]) for j in range(0, len(padded), 2)]
            self._levels.append(nxt)
            cur = nxt

    @property
    def root_sha256(self) -> str:
        return self._levels[-1][0].hex()

    @property
    def block_count(self) -> int:
        return len(self._blocks)

    def prove_block(self, index: int) -> MerkleInclusionProof:
        idx = _require_exact_nonneg_int(index, "block_index")
        if idx >= len(self._blocks):
            raise Rejected(f"Block index {idx} out of range [0, {len(self._blocks)})")
        sibs: List[Tuple[str, str]] = []
        pos = idx
        for level in self._levels[:-1]:
            padded = list(level)
            if len(padded) % 2 == 1:
                padded.append(padded[-1])
            if pos % 2 == 0:
                sibs.append(("R", padded[pos + 1].hex()))
            else:
                sibs.append(("L", padded[pos - 1].hex()))
            pos //= 2
        return MerkleInclusionProof(block_index=idx, block_bytes=self._blocks[idx], siblings=tuple(sibs))


@dataclass(frozen=True, slots=True)
class CausalVassReceipt:
    """Signed causal VASS state transition receipt anchored from GENESIS_CAUSAL_HASH."""

    step_no: int
    transition_kind: str
    actor_id: str
    delta: Tuple[Tuple[str, int], ...]
    marking_after: Tuple[Tuple[str, int], ...]
    slab_root_sha256: Optional[str]
    block_count: Optional[int]
    prev_causal_hash: str
    causal_hash: str
    timestamp_utc: str
    signature_hex: str = ""

    def delta_dict(self) -> Dict[str, int]:
        return dict(self.delta)

    def marking_dict(self) -> Dict[str, int]:
        return dict(self.marking_after)


def _compute_step_payload(
    *,
    step_no: int,
    transition_kind: str,
    actor_id: str,
    delta: Dict[str, int],
    marking_after: Dict[str, int],
    slab_root_sha256: Optional[str],
    block_count: Optional[int],
    prev_causal_hash: str,
    timestamp_utc: str,
) -> Dict[str, Any]:
    return {
        "step_no": step_no,
        "transition_kind": transition_kind,
        "actor_id": actor_id,
        "delta": {p: delta[p] for p in COS_PLACES},
        "marking_after": {p: marking_after[p] for p in COS_PLACES},
        "slab_root_sha256": slab_root_sha256,
        "block_count": block_count,
        "prev_causal_hash": prev_causal_hash,
        "timestamp_utc": timestamp_utc,
    }


def _check_conservation_invariants(marking: Dict[str, int], q_max: int, b_max: int) -> bool:
    nonneg = all(type(marking.get(p)) is int and marking[p] >= 0 for p in COS_PLACES)
    quota_ok = (marking["p_quota"] + marking["p_owed"] + marking["p_committed"]) == q_max
    slots_ok = (marking["p_blocks_free"] + marking["p_blocks_owned"]) == b_max
    return bool(nonneg and quota_ok and slots_ok)


class CausalOwnedStorageVASS:
    """
    6-place Causal Owned-Storage VASS ledger:
      p_quota + p_owed + p_committed == Q_max
      p_blocks_free + p_blocks_owned == B_max
    """

    def __init__(self, *, q_max: int, b_max: int, owner_id: str, principal_id: str) -> None:
        self.q_max = _require_exact_pos_int(q_max, "q_max")
        self.b_max = _require_exact_pos_int(b_max, "b_max")
        self.owner_id = _require_non_empty_str(owner_id, "owner_id")
        self.principal_id = _require_non_empty_str(principal_id, "principal_id")
        self.marking: Dict[str, int] = {
            "p_quota": self.q_max,
            "p_owed": 0,
            "p_committed": 0,
            "p_forgiven": 0,
            "p_blocks_free": self.b_max,
            "p_blocks_owned": 0,
        }
        self.receipts: List[CausalVassReceipt] = []
        self.head_causal_hash: str = GENESIS_CAUSAL_HASH
        self._last_timestamp_dt: Optional[datetime] = None
        self._committed_slots: int = 0

    def _apply_and_sign_step(
        self,
        *,
        transition_kind: str,
        delta: Dict[str, int],
        signer: PartyKeypair,
        timestamp_utc: str,
        slab_root_sha256: Optional[str] = None,
        block_count: Optional[int] = None,
    ) -> CausalVassReceipt:
        ts_clean = _validate_iso8601_aware(timestamp_utc, "timestamp_utc")
        ts_dt = _parse_iso_utc(ts_clean)
        if self._last_timestamp_dt is not None and ts_dt < self._last_timestamp_dt:
            raise Rejected(
                f"Non-monotonic VASS timestamp on {transition_kind}: {ts_clean} < {self.receipts[-1].timestamp_utc}"
            )
        nxt = {p: self.marking[p] + delta[p] for p in COS_PLACES}
        if not _check_conservation_invariants(nxt, self.q_max, self.b_max):
            raise LimitExceededError(f"VASS marking or invariant violation on {transition_kind}: {nxt}")
        step_no = len(self.receipts) + 1
        payload = _compute_step_payload(
            step_no=step_no,
            transition_kind=transition_kind,
            actor_id=signer.party_id,
            delta=delta,
            marking_after=nxt,
            slab_root_sha256=slab_root_sha256,
            block_count=block_count,
            prev_causal_hash=self.head_causal_hash,
            timestamp_utc=ts_clean,
        )
        c_hash = _sha256_hex(_canonical_json_dumps(payload))
        sig = sign_domain_digest(signer, COS_VASS_STEP_DOMAIN, c_hash)
        rec = CausalVassReceipt(
            step_no=step_no,
            transition_kind=transition_kind,
            actor_id=signer.party_id,
            delta=tuple((p, delta[p]) for p in COS_PLACES),
            marking_after=tuple((p, nxt[p]) for p in COS_PLACES),
            slab_root_sha256=slab_root_sha256,
            block_count=block_count,
            prev_causal_hash=self.head_causal_hash,
            causal_hash=c_hash,
            timestamp_utc=ts_clean,
            signature_hex=sig,
        )
        self.marking = nxt
        self.head_causal_hash = c_hash
        self._last_timestamp_dt = ts_dt
        if transition_kind == "COMMIT_OWNED_SLAB" and block_count is not None:
            self._committed_slots += block_count
        self.receipts.append(rec)
        return rec

    def reserve_storage(
        self,
        cost_minor: int,
        slots: int,
        *,
        actor_signer: PartyKeypair,
        timestamp_utc: str,
    ) -> CausalVassReceipt:
        cost = _require_exact_pos_int(cost_minor, "cost_minor")
        sl = _require_exact_pos_int(slots, "slots")
        if actor_signer.party_id != self.owner_id:
            raise AuthorityViolationError(f"Only owner '{self.owner_id}' may reserve storage")
        delta = {
            "p_quota": -cost,
            "p_owed": cost,
            "p_committed": 0,
            "p_forgiven": 0,
            "p_blocks_free": -sl,
            "p_blocks_owned": sl,
        }
        return self._apply_and_sign_step(
            transition_kind="RESERVE_STORAGE",
            delta=delta,
            signer=actor_signer,
            timestamp_utc=timestamp_utc,
        )

    def commit_owned_slab(
        self,
        cost_minor: int,
        slab_root_sha256: str,
        block_count: int,
        *,
        actor_signer: PartyKeypair,
        timestamp_utc: str,
    ) -> CausalVassReceipt:
        cost = _require_exact_pos_int(cost_minor, "cost_minor")
        root_hex = _require_hex64(slab_root_sha256, "slab_root_sha256")
        cnt = _require_exact_pos_int(block_count, "block_count")
        if actor_signer.party_id != self.owner_id:
            raise AuthorityViolationError(f"Only owner '{self.owner_id}' may commit owned slab")
        uncommitted_slots = self.marking["p_blocks_owned"] - self._committed_slots
        if cnt > self.b_max or cnt > uncommitted_slots:
            raise LimitExceededError(
                f"Committed block_count ({cnt}) exceeds uncommitted owned slots ({uncommitted_slots}) or b_max ({self.b_max})"
            )
        delta = {
            "p_quota": 0,
            "p_owed": -cost,
            "p_committed": cost,
            "p_forgiven": 0,
            "p_blocks_free": 0,
            "p_blocks_owned": 0,
        }
        return self._apply_and_sign_step(
            transition_kind="COMMIT_OWNED_SLAB",
            delta=delta,
            signer=actor_signer,
            timestamp_utc=timestamp_utc,
            slab_root_sha256=root_hex,
            block_count=cnt,
        )

    def forgive_abort(
        self,
        cost_minor: int,
        slots: int,
        *,
        principal_signer: PartyKeypair,
        timestamp_utc: str,
    ) -> CausalVassReceipt:
        cost = _require_exact_pos_int(cost_minor, "cost_minor")
        sl = _require_exact_pos_int(slots, "slots")
        if principal_signer.party_id != self.principal_id:
            raise AuthorityViolationError(
                f"Only principal '{self.principal_id}' may forgive abort; '{principal_signer.party_id}' refused"
            )
        uncommitted_slots = self.marking["p_blocks_owned"] - self._committed_slots
        if sl > uncommitted_slots:
            raise LimitExceededError(
                f"forgive_abort cannot release {sl} slots when only {uncommitted_slots} uncommitted slots exist "
                f"({self._committed_slots} committed slots protected)"
            )
        delta = {
            "p_quota": cost,
            "p_owed": -cost,
            "p_committed": 0,
            "p_forgiven": cost,
            "p_blocks_free": sl,
            "p_blocks_owned": -sl,
        }
        return self._apply_and_sign_step(
            transition_kind="FORGIVE_ABORT",
            delta=delta,
            signer=principal_signer,
            timestamp_utc=timestamp_utc,
        )


def _select_step_pubkey(
    rec: CausalVassReceipt,
    *,
    owner_id: Optional[str],
    principal_id: Optional[str],
    owner_pub_hex: str,
    principal_pub_hex: str,
) -> Optional[str]:
    pub: Optional[str] = None
    if rec.transition_kind in ("RESERVE_STORAGE", "COMMIT_OWNED_SLAB"):
        if owner_id is None or rec.actor_id == owner_id:
            pub = owner_pub_hex
    elif rec.transition_kind == "FORGIVE_ABORT":
        if principal_id is None or rec.actor_id == principal_id:
            pub = principal_pub_hex
    return pub


def _validate_reserve_delta(rec: CausalVassReceipt, d_map: Dict[str, int]) -> Optional[str]:
    cost = -d_map.get("p_quota", 0)
    slots = d_map.get("p_blocks_owned", 0)
    expected = {
        "p_quota": -cost,
        "p_owed": cost,
        "p_committed": 0,
        "p_forgiven": 0,
        "p_blocks_free": -slots,
        "p_blocks_owned": slots,
    }
    if cost <= 0 or slots <= 0 or d_map != expected or rec.slab_root_sha256 is not None or rec.block_count is not None:
        return f"invalid RESERVE_STORAGE transition delta at step {rec.step_no}"
    return None


def _validate_commit_delta(
    rec: CausalVassReceipt,
    d_map: Dict[str, int],
    cur_marking: Dict[str, int],
    committed_slots: int,
    b_max: int,
) -> Tuple[Optional[str], int]:
    cost = d_map.get("p_committed", 0)
    expected = {
        "p_quota": 0,
        "p_owed": -cost,
        "p_committed": cost,
        "p_forgiven": 0,
        "p_blocks_free": 0,
        "p_blocks_owned": 0,
    }
    uncommitted = cur_marking["p_blocks_owned"] - committed_slots
    valid_meta = (
        isinstance(rec.slab_root_sha256, str)
        and bool(_HEX64_RE.fullmatch(rec.slab_root_sha256))
        and type(rec.block_count) is int
        and 1 <= rec.block_count <= min(b_max, uncommitted)
    )
    if cost <= 0 or d_map != expected or not valid_meta:
        return f"invalid COMMIT_OWNED_SLAB transition delta or block_count at step {rec.step_no}", committed_slots
    assert rec.block_count is not None
    return None, committed_slots + rec.block_count


def _validate_forgive_delta(
    rec: CausalVassReceipt,
    d_map: Dict[str, int],
    cur_marking: Dict[str, int],
    committed_slots: int,
) -> Optional[str]:
    cost = d_map.get("p_quota", 0)
    slots = d_map.get("p_blocks_free", 0)
    expected = {
        "p_quota": cost,
        "p_owed": -cost,
        "p_committed": 0,
        "p_forgiven": cost,
        "p_blocks_free": slots,
        "p_blocks_owned": -slots,
    }
    uncommitted = cur_marking["p_blocks_owned"] - committed_slots
    if (
        cost <= 0
        or slots <= 0
        or slots > uncommitted
        or d_map != expected
        or rec.slab_root_sha256 is not None
        or rec.block_count is not None
    ):
        return f"invalid FORGIVE_ABORT transition delta or committed-slot wipe at step {rec.step_no}"
    return None


def _validate_transition_semantics(
    rec: CausalVassReceipt,
    d_map: Dict[str, int],
    cur_marking: Dict[str, int],
    committed_slots: int,
    b_max: int,
) -> Tuple[Optional[str], int]:
    if rec.transition_kind == "RESERVE_STORAGE":
        return _validate_reserve_delta(rec, d_map), committed_slots
    if rec.transition_kind == "COMMIT_OWNED_SLAB":
        return _validate_commit_delta(rec, d_map, cur_marking, committed_slots, b_max)
    if rec.transition_kind == "FORGIVE_ABORT":
        return _validate_forgive_delta(rec, d_map, cur_marking, committed_slots), committed_slots
    return f"unknown transition_kind {rec.transition_kind!r} at step {rec.step_no}", committed_slots


def _check_step_monotonic_ts(ts_str: str, last_ts_dt: Optional[datetime], step_no: int) -> Tuple[Optional[str], Optional[datetime]]:
    try:
        ts_clean = _validate_iso8601_aware(ts_str, "timestamp_utc")
        ts_dt = _parse_iso_utc(ts_clean)
    except Exception:
        return f"invalid timestamp_utc at step {step_no}", last_ts_dt
    if last_ts_dt is not None and ts_dt < last_ts_dt:
        return f"non-monotonic timestamp_utc regression at step {step_no}", ts_dt
    return None, ts_dt


def _verify_single_receipt_step(
    rec: CausalVassReceipt,
    *,
    expected_step: int,
    expected_prev_hash: str,
    cur_marking: Dict[str, int],
    committed_slots: int,
    last_ts_dt: Optional[datetime],
    q_max: int,
    b_max: int,
    owner_id: Optional[str],
    principal_id: Optional[str],
    owner_pub_hex: str,
    principal_pub_hex: str,
) -> Tuple[Optional[str], Dict[str, int], int, Optional[datetime]]:
    d_map = rec.delta_dict()
    m_map = rec.marking_dict()
    nxt_expected = {p: cur_marking[p] + int(d_map.get(p, 0)) for p in COS_PLACES}
    payload = _compute_step_payload(
        step_no=rec.step_no,
        transition_kind=rec.transition_kind,
        actor_id=rec.actor_id,
        delta=d_map,
        marking_after=m_map,
        slab_root_sha256=rec.slab_root_sha256,
        block_count=rec.block_count,
        prev_causal_hash=rec.prev_causal_hash,
        timestamp_utc=rec.timestamp_utc,
    )
    recomp_hash = _sha256_hex(_canonical_json_dumps(payload))
    pub = _select_step_pubkey(
        rec,
        owner_id=owner_id,
        principal_id=principal_id,
        owner_pub_hex=owner_pub_hex,
        principal_pub_hex=principal_pub_hex,
    )
    ts_err, nxt_ts_dt = _check_step_monotonic_ts(rec.timestamp_utc, last_ts_dt, rec.step_no)
    sem_err, nxt_committed_slots = _validate_transition_semantics(rec, d_map, cur_marking, committed_slots, b_max)
    err: Optional[str] = None
    if rec.step_no != expected_step:
        err = f"step_no mismatch at {rec.step_no} != {expected_step}"
    elif rec.prev_causal_hash != expected_prev_hash:
        err = f"causal link broken at step {rec.step_no}"
    elif recomp_hash != rec.causal_hash:
        err = f"causal_hash mismatch at step {rec.step_no}"
    elif ts_err is not None:
        err = ts_err
    elif sem_err is not None:
        err = sem_err
    elif m_map != nxt_expected or not _check_conservation_invariants(m_map, q_max, b_max):
        err = f"VASS invariant failure at step {rec.step_no}"
    elif pub is None or not verify_domain_digest(pub, COS_VASS_STEP_DOMAIN, rec.causal_hash, rec.signature_hex):
        err = f"invalid Ed25519 transition signature at step {rec.step_no}"
    return err, nxt_expected, nxt_committed_slots, nxt_ts_dt


def verify_causal_chain(
    receipts: Sequence[CausalVassReceipt],
    *,
    q_max: int,
    b_max: int,
    owner_pub_hex: str,
    principal_pub_hex: str,
    owner_id: Optional[str] = None,
    principal_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Deterministically replay a CausalOwnedStorageVASS receipt chain from GENESIS."""
    cur_marking: Dict[str, int] = {
        "p_quota": q_max,
        "p_owed": 0,
        "p_committed": 0,
        "p_forgiven": 0,
        "p_blocks_free": b_max,
        "p_blocks_owned": 0,
    }
    prev_hash = GENESIS_CAUSAL_HASH
    committed_slots = 0
    last_ts_dt: Optional[datetime] = None
    errors: List[str] = []
    for idx, rec in enumerate(receipts, 1):
        err, nxt, committed_slots, last_ts_dt = _verify_single_receipt_step(
            rec,
            expected_step=idx,
            expected_prev_hash=prev_hash,
            cur_marking=cur_marking,
            committed_slots=committed_slots,
            last_ts_dt=last_ts_dt,
            q_max=q_max,
            b_max=b_max,
            owner_id=owner_id,
            principal_id=principal_id,
            owner_pub_hex=owner_pub_hex,
            principal_pub_hex=principal_pub_hex,
        )
        if err is not None:
            errors.append(err)
        cur_marking = nxt
        prev_hash = rec.causal_hash
    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "steps_verified": len(receipts),
        "head_causal_hash": prev_hash,
        "final_marking": cur_marking,
    }


@dataclass(frozen=True, slots=True)
class StorageChallenge:
    """Opponent challenge in the 2-player owned-storage interaction game."""

    verifier_id: str
    target_step_no: int
    target_causal_hash: str
    slab_root_sha256: str
    block_indices: Tuple[int, ...]
    nonce: str


@dataclass(frozen=True, slots=True)
class StorageChallengeResponse:
    """Prover signed response containing Merkle inclusion proofs for challenged blocks."""

    responder_id: str
    nonce: str
    target_step_no: int
    target_causal_hash: str
    slab_root_sha256: str
    proofs: Tuple[MerkleInclusionProof, ...]
    signature_hex: str = ""

    def payload_dict(self) -> Dict[str, Any]:
        return {
            "responder_id": self.responder_id,
            "nonce": self.nonce,
            "target_step_no": self.target_step_no,
            "target_causal_hash": self.target_causal_hash,
            "slab_root_sha256": self.slab_root_sha256,
            "proof_digests": [p.digest_sha256() for p in self.proofs],
        }

    def digest_sha256(self) -> str:
        return _sha256_hex(_canonical_json_dumps(self.payload_dict()))


@dataclass(frozen=True, slots=True)
class ChallengeVerdict:
    """4-valued Belnap outcome for the 2-player owned-storage game."""

    belnap_value: str
    winner: str
    reasons: Tuple[str, ...]


def issue_storage_challenge(
    verifier_id: str,
    receipt: CausalVassReceipt,
    block_indices: Sequence[int],
    *,
    nonce: Optional[str] = None,
) -> StorageChallenge:
    vid = _require_non_empty_str(verifier_id, "verifier_id")
    if receipt.transition_kind != "COMMIT_OWNED_SLAB" or receipt.slab_root_sha256 is None or receipt.block_count is None:
        raise Rejected("Storage challenge requires a COMMIT_OWNED_SLAB receipt")
    if not block_indices:
        raise Rejected("Storage challenge requires at least 1 block index")
    cleaned = tuple(_require_exact_nonneg_int(i, "block_index") for i in block_indices)
    if any(i >= receipt.block_count for i in cleaned):
        raise Rejected("Challenge block index exceeds committed block_count")
    req_nonce = _require_non_empty_str(nonce, "nonce") if nonce is not None else secrets.token_hex(16)
    return StorageChallenge(
        verifier_id=vid,
        target_step_no=receipt.step_no,
        target_causal_hash=receipt.causal_hash,
        slab_root_sha256=receipt.slab_root_sha256,
        block_indices=cleaned,
        nonce=req_nonce,
    )


def respond_storage_challenge(
    challenge: StorageChallenge,
    slab: MerkleStorageSlab,
    owner_signer: PartyKeypair,
) -> StorageChallengeResponse:
    proofs = tuple(slab.prove_block(i) for i in challenge.block_indices)
    unsigned = StorageChallengeResponse(
        responder_id=owner_signer.party_id,
        nonce=challenge.nonce,
        target_step_no=challenge.target_step_no,
        target_causal_hash=challenge.target_causal_hash,
        slab_root_sha256=slab.root_sha256,
        proofs=proofs,
    )
    sig = sign_domain_digest(owner_signer, COS_VASS_CHALLENGE_DOMAIN, unsigned.digest_sha256())
    return StorageChallengeResponse(
        responder_id=unsigned.responder_id,
        nonce=unsigned.nonce,
        target_step_no=unsigned.target_step_no,
        target_causal_hash=unsigned.target_causal_hash,
        slab_root_sha256=unsigned.slab_root_sha256,
        proofs=unsigned.proofs,
        signature_hex=sig,
    )


def _check_challenge_bindings(
    challenge: StorageChallenge,
    response: StorageChallengeResponse,
    expected_receipt: CausalVassReceipt,
) -> List[str]:
    reasons: List[str] = []
    if response.nonce != challenge.nonce:
        reasons.append("nonce_mismatch")
    if response.target_step_no != challenge.target_step_no or response.target_step_no != expected_receipt.step_no:
        reasons.append("step_no_mismatch")
    if response.target_causal_hash != challenge.target_causal_hash or response.target_causal_hash != expected_receipt.causal_hash:
        reasons.append("causal_hash_mismatch")
    if response.slab_root_sha256 != challenge.slab_root_sha256 or response.slab_root_sha256 != expected_receipt.slab_root_sha256:
        reasons.append("slab_root_mismatch")
    if tuple(p.block_index for p in response.proofs) != challenge.block_indices:
        reasons.append("challenged_indices_mismatch")
    return reasons


def verify_storage_challenge(
    challenge: StorageChallenge,
    response: StorageChallengeResponse,
    *,
    expected_receipt: CausalVassReceipt,
    owner_pub_hex: str,
) -> ChallengeVerdict:
    reasons = _check_challenge_bindings(challenge, response, expected_receipt)
    if not verify_domain_digest(owner_pub_hex, COS_VASS_CHALLENGE_DOMAIN, response.digest_sha256(), response.signature_hex):
        reasons.append("invalid_owner_signature")
    if any(not verify_merkle_proof(challenge.slab_root_sha256, proof) for proof in response.proofs):
        reasons.append("invalid_merkle_inclusion_proof")
    if reasons:
        return ChallengeVerdict(belnap_value="CONFLICT", winner="OPPONENT", reasons=tuple(reasons))
    return ChallengeVerdict(belnap_value="RED", winner="PROVER", reasons=("verified_owned_storage_challenge",))


def solve_public_vass_structure_aware(
    q_max: int,
    b_max: int,
    target_committed: int,
    target_slots: int,
) -> Dict[str, Any]:
    """
    Negative control: without cryptographic custody, a structure-aware adversary
    solves public VASS reachability for (target_committed, target_slots) in O(1).
    """
    q = _require_exact_pos_int(q_max, "q_max")
    b = _require_exact_pos_int(b_max, "b_max")
    tc = _require_exact_nonneg_int(target_committed, "target_committed")
    ts = _require_exact_nonneg_int(target_slots, "target_slots")
    solvable = (tc <= q) and (ts <= b)
    marking = {
        "p_quota": q - tc if solvable else q,
        "p_owed": 0,
        "p_committed": tc if solvable else 0,
        "p_forgiven": 0,
        "p_blocks_free": b - ts if solvable else b,
        "p_blocks_owned": ts if solvable else 0,
    }
    return {
        "solvable": solvable,
        "firing_vector": {"reserve": 1 if (tc > 0 or ts > 0) and solvable else 0, "commit": 1 if tc > 0 and solvable else 0},
        "final_marking": marking,
    }
