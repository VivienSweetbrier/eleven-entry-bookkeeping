#!/usr/bin/env python3
"""
Hostile Red-Team Suite for Causal Owned-Storage VASS (N_cos) & 2-Player Interactive Challenge.

Covers:
  1. Full honest lifecycle + Belnap RED/PROVER challenge + principal-signed forgiveness
  2. Negative control: structure-aware plain-VASS O(1) collapse
  3. Rogue structure-aware attacker key forgery blocked -> CONFLICT / OPPONENT
  4. Amnesiac/cheating owner (1-byte mutated block post-commit) -> Merkle fail CONFLICT / OPPONENT
  5. Leaf-vs-internal-node second-preimage confusion blocked by domain separation
  6. Challenge nonce replay & cross-step receipt swap -> CONFLICT / OPPONENT
  7. Quota/slot over-allocation, post-hoc marking tamper, and owner self-forgiveness blocked
  8. Causal chain fork / tampered historical slab root detected by verify_causal_chain
  9. Strict int poisoning (bool/float/NaN) + 0 K4 / 0 OMEGA CFG soundness gate
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
from pathlib import Path
import sys

import pytest

_TESTS_DIR = Path(__file__).resolve().parent
_BOOK_DIR = _TESTS_DIR.parent
_LUDICS_DIR = _BOOK_DIR.parent / "locus_solum"

for _p in (str(_BOOK_DIR), str(_LUDICS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from booked_delegation import AuthorityViolationError, LimitExceededError  # noqa: E402
from causal_owned_storage_vass import (  # noqa: E402
    COS_LEAF_DOMAIN,
    COS_NODE_DOMAIN,
    CausalOwnedStorageVASS,
    MerkleInclusionProof,
    MerkleStorageSlab,
    issue_storage_challenge,
    respond_storage_challenge,
    solve_public_vass_structure_aware,
    verify_causal_chain,
    verify_merkle_proof,
    verify_storage_challenge,
)
try:
    from code_unfucker import audit_source  # noqa: E402
except ImportError:
    audit_source = None  # type: ignore[assignment]
from ledger_v2 import PartyKeypair, Rejected  # noqa: E402


def test_1_honest_lifecycle_challenge_and_principal_forgiveness():
    owner_kp = PartyKeypair.generate("storage.owner")
    prin_kp = PartyKeypair.generate("vivian")
    ts = "2026-12-18T01:30:00Z"

    blocks = [f"owned-datacenter-shard-{i:02d}".encode("utf-8") for i in range(5)]
    slab = MerkleStorageSlab.from_blocks(blocks)

    vass = CausalOwnedStorageVASS(q_max=1000, b_max=10, owner_id="storage.owner", principal_id="vivian")
    r1 = vass.reserve_storage(300, 5, actor_signer=owner_kp, timestamp_utc=ts)
    r2 = vass.commit_owned_slab(300, slab.root_sha256, slab.block_count, actor_signer=owner_kp, timestamp_utc=ts)

    ch = issue_storage_challenge("auditor.1", r2, [0, 4])
    resp = respond_storage_challenge(ch, slab, owner_kp)
    verdict = verify_storage_challenge(ch, resp, expected_receipt=r2, owner_pub_hex=owner_kp.public_key_hex)
    assert verdict.belnap_value == "RED"
    assert verdict.winner == "PROVER"

    # Separate second reservation aborted & forgiven ONLY by principal
    vass.reserve_storage(200, 3, actor_signer=owner_kp, timestamp_utc=ts)
    vass.forgive_abort(200, 3, principal_signer=prin_kp, timestamp_utc=ts)

    replay = verify_causal_chain(
        vass.receipts,
        q_max=1000,
        b_max=10,
        owner_pub_hex=owner_kp.public_key_hex,
        principal_pub_hex=prin_kp.public_key_hex,
        owner_id="storage.owner",
        principal_id="vivian",
    )
    assert replay["ok"] is True
    assert replay["final_marking"] == {
        "p_quota": 700,
        "p_owed": 0,
        "p_committed": 300,
        "p_forgiven": 200,
        "p_blocks_free": 5,
        "p_blocks_owned": 5,
    }


def test_2_negative_control_public_vass_collapses_to_structure_aware_attacker():
    solved = solve_public_vass_structure_aware(q_max=1000, b_max=10, target_committed=300, target_slots=5)
    assert solved["solvable"] is True
    assert solved["final_marking"]["p_committed"] == 300
    assert solved["final_marking"]["p_blocks_owned"] == 5
    impossible = solve_public_vass_structure_aware(q_max=1000, b_max=10, target_committed=1001, target_slots=5)
    assert impossible["solvable"] is False


def test_3_rogue_attacker_knowing_topology_cannot_forge_step_or_challenge():
    owner_kp = PartyKeypair.generate("storage.owner")
    prin_kp = PartyKeypair.generate("vivian")
    rogue_kp = PartyKeypair.generate("rogue.attacker")
    ts = "2026-12-18T01:30:00Z"

    blocks = [b"shard-a", b"shard-b", b"shard-c"]
    slab = MerkleStorageSlab.from_blocks(blocks)
    vass = CausalOwnedStorageVASS(q_max=500, b_max=6, owner_id="storage.owner", principal_id="vivian")

    with pytest.raises(AuthorityViolationError):
        vass.reserve_storage(100, 3, actor_signer=rogue_kp, timestamp_utc=ts)

    vass.reserve_storage(100, 3, actor_signer=owner_kp, timestamp_utc=ts)
    r2 = vass.commit_owned_slab(100, slab.root_sha256, slab.block_count, actor_signer=owner_kp, timestamp_utc=ts)
    ch = issue_storage_challenge("auditor.1", r2, [1])
    forged_resp = respond_storage_challenge(ch, slab, rogue_kp)
    verdict = verify_storage_challenge(ch, forged_resp, expected_receipt=r2, owner_pub_hex=owner_kp.public_key_hex)
    assert verdict.belnap_value == "CONFLICT"
    assert verdict.winner == "OPPONENT"
    assert "invalid_owner_signature" in verdict.reasons


def test_4_amnesiac_cheating_owner_one_byte_drop_fails_merkle_challenge():
    owner_kp = PartyKeypair.generate("storage.owner")
    ts = "2026-12-18T01:30:00Z"
    real_blocks = [b"block-0", b"block-1-secret", b"block-2", b"block-3"]
    real_slab = MerkleStorageSlab.from_blocks(real_blocks)
    tampered_slab = MerkleStorageSlab.from_blocks([b"block-0", b"block-1-tamper", b"block-2", b"block-3"])

    vass = CausalOwnedStorageVASS(q_max=500, b_max=4, owner_id="storage.owner", principal_id="vivian")
    vass.reserve_storage(100, 4, actor_signer=owner_kp, timestamp_utc=ts)
    r2 = vass.commit_owned_slab(100, real_slab.root_sha256, real_slab.block_count, actor_signer=owner_kp, timestamp_utc=ts)

    ch = issue_storage_challenge("auditor.1", r2, [1])
    cheating_resp = respond_storage_challenge(ch, tampered_slab, owner_kp)
    verdict = verify_storage_challenge(ch, cheating_resp, expected_receipt=r2, owner_pub_hex=owner_kp.public_key_hex)
    assert verdict.belnap_value == "CONFLICT"
    assert verdict.winner == "OPPONENT"
    assert "slab_root_mismatch" in verdict.reasons
    assert "invalid_merkle_inclusion_proof" in verdict.reasons


def test_5_second_preimage_leaf_vs_internal_node_domain_separation():
    # Craft two 32-byte halves; try passing their concatenation (a synthetic internal node)
    # as if it were leaf index 0. Must fail because COS_LEAF_DOMAIN != COS_NODE_DOMAIN!
    b0 = b"left-shard"
    b1 = b"right-shard"
    slab = MerkleStorageSlab.from_blocks([b0, b1])
    h0 = hashlib.sha256(COS_LEAF_DOMAIN + (0).to_bytes(8, "big") + b0).digest()
    h1 = hashlib.sha256(COS_LEAF_DOMAIN + (1).to_bytes(8, "big") + b1).digest()
    assert slab.root_sha256 == hashlib.sha256(COS_NODE_DOMAIN + h0 + h1).hexdigest()

    fake_single_leaf_slab = MerkleStorageSlab.from_blocks([h0 + h1])
    assert fake_single_leaf_slab.root_sha256 != slab.root_sha256
    forged_proof = MerkleInclusionProof(block_index=0, block_bytes=h0 + h1, siblings=())
    assert verify_merkle_proof(slab.root_sha256, forged_proof) is False


def test_6_nonce_replay_and_cross_step_swap_fail_closed():
    owner_kp = PartyKeypair.generate("storage.owner")
    ts = "2026-12-18T01:30:00Z"
    slab_a = MerkleStorageSlab.from_blocks([b"a0", b"a1"])
    slab_b = MerkleStorageSlab.from_blocks([b"b0", b"b1"])

    vass = CausalOwnedStorageVASS(q_max=500, b_max=4, owner_id="storage.owner", principal_id="vivian")
    vass.reserve_storage(200, 4, actor_signer=owner_kp, timestamp_utc=ts)
    r_a = vass.commit_owned_slab(100, slab_a.root_sha256, slab_a.block_count, actor_signer=owner_kp, timestamp_utc=ts)
    r_b = vass.commit_owned_slab(100, slab_b.root_sha256, slab_b.block_count, actor_signer=owner_kp, timestamp_utc=ts)

    ch_1 = issue_storage_challenge("auditor.1", r_a, [0], nonce="nonce-1")
    ch_2 = issue_storage_challenge("auditor.1", r_a, [0], nonce="nonce-2")
    resp_1 = respond_storage_challenge(ch_1, slab_a, owner_kp)

    # Replay response from nonce-1 against nonce-2 -> CONFLICT
    v_replay = verify_storage_challenge(ch_2, resp_1, expected_receipt=r_a, owner_pub_hex=owner_kp.public_key_hex)
    assert v_replay.belnap_value == "CONFLICT"
    assert "nonce_mismatch" in v_replay.reasons

    # Cross-step receipt swap (r_a challenge checked against expected_receipt=r_b) -> CONFLICT
    v_swap = verify_storage_challenge(ch_1, resp_1, expected_receipt=r_b, owner_pub_hex=owner_kp.public_key_hex)
    assert v_swap.belnap_value == "CONFLICT"
    assert "step_no_mismatch" in v_swap.reasons
    assert "causal_hash_mismatch" in v_swap.reasons


def test_7_over_allocation_marking_tamper_and_self_forgiveness_blocked():
    owner_kp = PartyKeypair.generate("storage.owner")
    prin_kp = PartyKeypair.generate("vivian")
    ts = "2026-12-18T01:30:00Z"

    vass = CausalOwnedStorageVASS(q_max=100, b_max=2, owner_id="storage.owner", principal_id="vivian")
    with pytest.raises(LimitExceededError):
        vass.reserve_storage(101, 1, actor_signer=owner_kp, timestamp_utc=ts)
    with pytest.raises(LimitExceededError):
        vass.reserve_storage(50, 3, actor_signer=owner_kp, timestamp_utc=ts)

    r1 = vass.reserve_storage(50, 1, actor_signer=owner_kp, timestamp_utc=ts)
    # Owner cannot self-forgive
    with pytest.raises(AuthorityViolationError, match="Only principal"):
        vass.forgive_abort(50, 1, principal_signer=owner_kp, timestamp_utc=ts)

    # Tampered post-hoc marking violates conservation & signature
    bad_marking = tuple((p, 9999 if p == "p_committed" else v) for p, v in r1.marking_after)
    tampered_rec = replace(r1, marking_after=bad_marking)
    res = verify_causal_chain(
        [tampered_rec],
        q_max=100,
        b_max=2,
        owner_pub_hex=owner_kp.public_key_hex,
        principal_pub_hex=prin_kp.public_key_hex,
    )
    assert res["ok"] is False


def test_8_causal_history_fork_or_tampered_slab_root_detected():
    owner_kp = PartyKeypair.generate("storage.owner")
    prin_kp = PartyKeypair.generate("vivian")
    ts = "2026-12-18T01:30:00Z"
    slab = MerkleStorageSlab.from_blocks([b"s0", b"s1"])

    vass = CausalOwnedStorageVASS(q_max=500, b_max=4, owner_id="storage.owner", principal_id="vivian")
    r1 = vass.reserve_storage(100, 2, actor_signer=owner_kp, timestamp_utc=ts)
    r2 = vass.commit_owned_slab(100, slab.root_sha256, slab.block_count, actor_signer=owner_kp, timestamp_utc=ts)

    # Mutate earlier slab_root_sha256 in step 2
    r2_mut = replace(r2, slab_root_sha256="f" * 64)
    res = verify_causal_chain(
        [r1, r2_mut],
        q_max=500,
        b_max=4,
        owner_pub_hex=owner_kp.public_key_hex,
        principal_pub_hex=prin_kp.public_key_hex,
    )
    assert res["ok"] is False
    assert any("causal_hash mismatch" in err for err in res["errors"])

    # Break chain order / prev_causal_hash fork
    r2_fork = replace(r2, prev_causal_hash="e" * 64)
    res_fork = verify_causal_chain(
        [r1, r2_fork],
        q_max=500,
        b_max=4,
        owner_pub_hex=owner_kp.public_key_hex,
        principal_pub_hex=prin_kp.public_key_hex,
    )
    assert res_fork["ok"] is False
    assert any("causal link broken" in err for err in res_fork["errors"])


def test_9_strict_type_poisoning_and_cfg_soundness_gate():
    owner_kp = PartyKeypair.generate("storage.owner")
    ts = "2026-12-18T01:30:00Z"
    vass = CausalOwnedStorageVASS(q_max=100, b_max=2, owner_id="storage.owner", principal_id="vivian")

    for bad_num in (True, 1.5, float("nan"), 0, -5):
        with pytest.raises(Rejected):
            vass.reserve_storage(bad_num, 1, actor_signer=owner_kp, timestamp_utc=ts)  # type: ignore[arg-type]

    if audit_source is not None:
        diags = audit_source((_BOOK_DIR / "causal_owned_storage_vass.py").read_text(encoding="utf-8"), label="causal_owned_storage_vass.py")
        assert [d.name for d in diags if d.has_k4_minor] == []
        assert [d.name for d in diags if d.ludics_class.startswith("OMEGA")] == []
