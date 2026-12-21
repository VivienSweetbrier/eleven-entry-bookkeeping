#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Joint Cathedral v0.2 x Eleven-Entry Bookkeeping (11D) x VASS Verification-Priced Hardness Test Suite.

Attestation: probabilistic_structural (Box Verified under Sweetbrier Master DAG)

Covers:
  1. VASS Duality Suite (`V1-V3` — matching PARHDM Dossier #014 `compile_vass_hardness_witnesses.py`):
       - V1: Live Cathedral x 11E session -> Petri-net N_C11 projection & O(T*d) replay parity
       - V2: Depth-bounded search (one-sided) vs. O(|Tr|*d) horizon-free linear place-invariants
             (w_quota, w_nonce, w_life, w_val, u_escrow, w_mand) + Karp-Miller omega-tree
       - V3: Negative-control mutation dropping conservation -> immediate omega-acceleration blowup
  2. Seam Hazard Regression Suite (`H1-H5`):
       - H1: Single-transaction crash rollback + proposal-vs-draft binding + 8-thread concurrency race
       - H2: Variable-cost settlement (`C < B`) + exact quota conservation after partial-settle forgiveness
       - H3: Persistent SQLite fail-closed ExternalCheckpointVerifier + Gate Ed25519 signature + crash limbo
       - H4: Server-clock revocation anti-backdating + signed tool-scope attenuation + frozen quota + nonce parity
       - H5: Canonical JSON Axis-7 metadata (delimiter-injection immunity) + premise-evidence quarantine
  3. 5-Shot Split-Key Joint Handshake Protocol ("1 Green + 4 Red"):
       - Simulates Process A (Cathedral Gate: holds ONLY gate_kp) <-> Process B (11D Ledger + Principal/Agent)
         communicating exclusively via serialized JSON envelopes and reproducing an identical 64-hex digest.
"""
from __future__ import annotations

import concurrent.futures
import dataclasses
import hashlib
import json
import sys
from collections import deque
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cathedral_11e_adapter import (  # noqa: E402
    ActionOpProposal,
    CathedralElevenEntryLedger,
    CheckpointAnchor,
    ExternalCheckpointVerifier,
    sign_francotrope_draft,
    sign_quota_update,
)
from ledger_v2 import (  # noqa: E402
    EntryV2,
    PartyKeypair,
    Rejected,
    _canonical_json_dumps,
    _sha256_hex,
)
from nf11_francotrope import DelegationMandate, FrancotropeEntry  # noqa: E402


# ===========================================================================
# Self-Contained Pure-Python VASS / Petri-Net Verifier Kernel (Dossier #014)
# ===========================================================================


@dataclass(frozen=True)
class Transition:
    name: str
    pre: Tuple[int, ...]
    post: Tuple[int, ...]

    @property
    def pre_nz(self) -> Tuple[Tuple[int, int], ...]:
        return tuple((i, v) for i, v in enumerate(self.pre) if v != 0)

    @property
    def delta_nz(self) -> Tuple[Tuple[int, int], ...]:
        return tuple(
            (i, post_v - pre_v)
            for i, (pre_v, post_v) in enumerate(zip(self.pre, self.post))
            if post_v != pre_v
        )


@dataclass(frozen=True)
class PetriNet:
    name: str
    places: Tuple[str, ...]
    transitions: Tuple[Transition, ...]
    initial: Tuple[int, ...]

    def transition_map(self) -> Dict[str, Transition]:
        return {tr.name: tr for tr in self.transitions}


def _covers(marking: Sequence[int], target: Sequence[int]) -> bool:
    return all(m >= t for m, t in zip(marking, target))


def verify_firing_trace(
    net: PetriNet,
    target: Tuple[int, ...],
    trace: Sequence[str],
    mode: str = "reachability",
) -> Dict[str, Any]:
    """Deterministic O(T * d) trace replay verifier."""
    tmap = net.transition_map()
    d = len(net.places)
    curr = list(net.initial)
    for step_idx, tname in enumerate(trace):
        if tname not in tmap:
            return {"valid": False, "reason": f"unknown:{tname}@{step_idx}", "vector_ops": step_idx * d}
        tr = tmap[tname]
        if not all(curr[i] >= v for i, v in tr.pre_nz):
            return {"valid": False, "reason": f"disabled:{tname}@{step_idx}", "vector_ops": (step_idx + 1) * d}
        for idx, dv in tr.delta_nz:
            curr[idx] += dv
    curr_tup = tuple(curr)
    ok = (curr_tup == target) if mode == "reachability" else _covers(curr_tup, target)
    return {
        "valid": ok,
        "terminal_marking": curr_tup,
        "steps_checked": len(trace),
        "vector_ops": (len(trace) + 1) * d,
    }


def verify_linear_place_invariant(
    net: PetriNet,
    target: Tuple[int, ...],
    weights: Sequence[int],
    mode: str = "coverability",
) -> Dict[str, Any]:
    """Deterministic O(|Tr| * d) horizon-free negative certifier using w^T Delta <= 0."""
    d = len(net.places)
    if mode == "coverability" and any(w < 0 for w in weights):
        return {"certified_impossible": False, "reason": "negative_weight_for_coverability"}
    deltas = [
        sum(w * (post - pre) for w, pre, post in zip(weights, tr.pre, tr.post))
        for tr in net.transitions
    ]
    w_init = sum(w * m for w, m in zip(weights, net.initial))
    w_targ = sum(w * m for w, m in zip(weights, target))
    ops = (len(net.transitions) + 2) * d
    all_zero = all(delta == 0 for delta in deltas)
    all_nonpos = all(delta <= 0 for delta in deltas)
    if mode == "coverability":
        ok = all_nonpos and w_targ > w_init
    else:
        ok = (all_zero and w_targ != w_init) or (all_nonpos and w_targ > w_init)
    return {
        "certified_impossible": ok,
        "w_initial": w_init,
        "w_target": w_targ,
        "all_zero": all_zero,
        "all_nonpos": all_nonpos,
        "vector_ops": ops,
    }


def bfs_unassisted_search(
    net: PetriNet,
    target: Tuple[int, ...],
    *,
    mode: str = "coverability",
    max_states: int = 10_000,
    max_depth: Optional[int] = None,
) -> Dict[str, Any]:
    """Unassisted BFS state-space explorer demonstrating one-sidedness of finite search depth."""
    goal_fn = (lambda m: m == target) if mode == "reachability" else (lambda m: _covers(m, target))
    if goal_fn(net.initial):
        return {"decided": True, "answer": True, "visited_states": 1, "truncated": False}
    visited = {net.initial}
    queue: deque[Tuple[Tuple[int, ...], int]] = deque([(net.initial, 0)])
    while queue:
        curr, depth = queue.popleft()
        if max_depth is not None and depth >= max_depth:
            continue
        for tr in net.transitions:
            if not all(curr[i] >= v for i, v in tr.pre_nz):
                continue
            nxt_list = list(curr)
            for idx, dv in tr.delta_nz:
                nxt_list[idx] += dv
            nxt = tuple(nxt_list)
            if nxt in visited:
                continue
            visited.add(nxt)
            if goal_fn(nxt):
                return {"decided": True, "answer": True, "visited_states": len(visited), "truncated": False}
            if len(visited) >= max_states:
                return {"decided": False, "answer": None, "visited_states": len(visited), "truncated": True}
            queue.append((nxt, depth + 1))
    exhausted_unbounded = max_depth is None
    return {
        "decided": exhausted_unbounded,
        "answer": False if exhausted_unbounded else None,
        "visited_states": len(visited),
        "truncated": not exhausted_unbounded,
    }


OmegaMarking = Tuple[Optional[int], ...]


def build_karp_miller_tree(
    net: PetriNet,
    target: Optional[Tuple[int, ...]] = None,
    max_nodes: int = 5_000,
) -> Dict[str, Any]:
    """Karp-Miller (1969) omega-tree over (Z>=0 U {omega})^d."""

    def _geq(a: OmegaMarking, b: OmegaMarking) -> bool:
        return all(ai is None or (bi is not None and ai >= bi) for ai, bi in zip(a, b))

    def _enabled(m: OmegaMarking, tr: Transition) -> bool:
        return all(mi is None or mi >= pi for mi, pi in zip(m, tr.pre))

    def _fire(m: OmegaMarking, tr: Transition) -> OmegaMarking:
        return tuple(
            None if mi is None else (mi - pi + qi) for mi, pi, qi in zip(m, tr.pre, tr.post)
        )

    def _covers_fin(m: OmegaMarking, targ: Tuple[int, ...]) -> bool:
        return all(mi is None or mi >= ti for mi, ti in zip(m, targ))

    root: OmegaMarking = tuple(int(x) for x in net.initial)
    nodes: List[Dict[str, Any]] = [{"marking": root, "ancestors": ()}]
    queue: deque[int] = deque([0])
    truncated = False

    while queue:
        uid = queue.popleft()
        um = nodes[uid]["marking"]
        ancs: Tuple[OmegaMarking, ...] = nodes[uid]["ancestors"]
        for tr in net.transitions:
            if not _enabled(um, tr):
                continue
            raw_nxt = _fire(um, tr)
            path_ancs = ancs + (um,)
            # Duplicate check along root-to-node path
            if raw_nxt in path_ancs:
                continue
            acc = list(raw_nxt)
            for anc in path_ancs:
                if _geq(tuple(acc), anc) and tuple(acc) != anc:
                    for idx, (nv, av) in enumerate(zip(acc, anc)):
                        if nv is not None and (av is not None and nv > av):
                            acc[idx] = None
            nxt = tuple(acc)
            if len(nodes) >= max_nodes:
                truncated = True
                break
            nodes.append({"marking": nxt, "ancestors": path_ancs})
            queue.append(len(nodes) - 1)
        if truncated:
            break

    omega_nodes = sum(1 for n in nodes if any(v is None for v in n["marking"]))
    coverable = None
    if target is not None:
        coverable = any(_covers_fin(n["marking"], target) for n in nodes)
    return {
        "tree_nodes": len(nodes),
        "omega_nodes": omega_nodes,
        "is_bounded": omega_nodes == 0 and not truncated,
        "target_coverable": coverable,
        "truncated": truncated,
    }


def build_cathedral_vass_net(
    quota_max: int,
    action_budgets: Sequence[Tuple[str, int, Optional[int]]],
    *,
    include_unbounded_seq_log: bool = False,
    inject_h2_quota_leak_bug: bool = False,
    drop_nonce_guard: bool = False,
) -> PetriNet:
    """
    Construct the exact N_C11 Petri-net projection of CathedralElevenEntryLedger:
      Shared places: p_quota, p_owed, p_settled, p_forgiven [, p_seq_log]
      Per-action i:  p_nonce_i, p_burned_i, p_rem_i, p_open_i, p_closed_i
      Mandate m0:    p_mand_0, p_rev_0
    `action_budgets` entries are `(action_id, budget_minor, optional_partial_settle_minor)`.
    """
    places: List[str] = ["p_quota", "p_owed", "p_settled", "p_forgiven"]
    if include_unbounded_seq_log:
        places.append("p_seq_log")
    for aid, _, _ in action_budgets:
        places.extend([f"p_nonce_{aid}", f"p_burned_{aid}", f"p_rem_{aid}", f"p_open_{aid}", f"p_closed_{aid}"])
    places.extend(["p_mand_0", "p_rev_0"])

    idx = {name: i for i, name in enumerate(places)}
    d = len(places)
    init = [0] * d
    init[idx["p_quota"]] = quota_max
    for aid, _, _ in action_budgets:
        init[idx[f"p_nonce_{aid}"]] = 1
    init[idx["p_mand_0"]] = 1

    def _tr(name: str, pre_map: Dict[str, int], post_map: Dict[str, int]) -> Transition:
        pre = [0] * d
        post = [0] * d
        for k, v in pre_map.items():
            pre[idx[k]] = v
        for k, v in post_map.items():
            post[idx[k]] = v
        if include_unbounded_seq_log:
            post[idx["p_seq_log"]] += 1
        return Transition(name=name, pre=tuple(pre), post=tuple(post))

    trs: List[Transition] = []
    for aid, b, partial_s in action_budgets:
        pre_res = {"p_quota": b, "p_mand_0": 1}
        post_res = {"p_owed": b, f"p_burned_{aid}": 1, f"p_rem_{aid}": b, f"p_open_{aid}": 1, "p_mand_0": 1}
        if not drop_nonce_guard:
            pre_res[f"p_nonce_{aid}"] = 1
        trs.append(_tr(f"t_res_{aid}", pre_res, post_res))

        # Full exact settlement
        trs.append(
            _tr(
                f"t_set_{aid}",
                {"p_owed": b, f"p_rem_{aid}": b, f"p_open_{aid}": 1, "p_mand_0": 1},
                {"p_settled": b, f"p_closed_{aid}": 1, "p_mand_0": 1},
            )
        )
        # Full Principal-signed abort forgiveness
        trs.append(
            _tr(
                f"t_forg_{aid}",
                {"p_owed": b, f"p_rem_{aid}": b, f"p_open_{aid}": 1},
                {"p_quota": b, "p_forgiven": b, f"p_closed_{aid}": 1},
            )
        )
        # Optional variable-cost partial settlement s + slack forgiveness r = b - s
        if partial_s is not None and 0 < partial_s < b:
            slack = b - partial_s
            trs.append(
                _tr(
                    f"t_part_{aid}",
                    {"p_owed": partial_s, f"p_rem_{aid}": partial_s, f"p_open_{aid}": 1, "p_mand_0": 1},
                    {"p_settled": partial_s, f"p_open_{aid}": 1, "p_mand_0": 1},
                )
            )
            if inject_h2_quota_leak_bug:
                # Reproduces the pre-fix H2 bug: forgiving slack restores FULL principal b to p_quota!
                trs.append(
                    _tr(
                        f"t_forg_slack_{aid}",
                        {"p_owed": slack, f"p_rem_{aid}": slack, f"p_open_{aid}": 1},
                        {"p_quota": b, "p_forgiven": slack, f"p_closed_{aid}": 1},
                    )
                )
            else:
                trs.append(
                    _tr(
                        f"t_forg_slack_{aid}",
                        {"p_owed": slack, f"p_rem_{aid}": slack, f"p_open_{aid}": 1},
                        {"p_quota": slack, "p_forgiven": slack, f"p_closed_{aid}": 1},
                    )
                )

    trs.append(_tr("t_rev_0", {"p_mand_0": 1}, {"p_rev_0": 1}))
    return PetriNet(name="N_C11", places=tuple(places), transitions=tuple(trs), initial=tuple(init))


# ===========================================================================
# Shared Test Fixture Helpers
# ===========================================================================


def _make_joint_fixture(
    *,
    db_path: Any = ":memory:",
    quota: int = 1_000,
    enforce_policy_tool_keys: bool = False,
    require_premise_evidence: bool = False,
    freeze_quotas_after_genesis: bool = False,
    max_clock_skew_seconds: Optional[int] = None,
):
    principal = PartyKeypair.generate("principal.treasury")
    service = PartyKeypair.generate("service.orchestrator")
    agent = PartyKeypair.generate("agent.worker")
    gate = PartyKeypair.generate("cathedral.gate")

    led = CathedralElevenEntryLedger(
        gate_party_id=gate.party_id,
        gate_public_key_hex=gate.public_key_hex,
        db_path=db_path,
        enforce_policy_tool_keys=enforce_policy_tool_keys,
        require_premise_evidence=require_premise_evidence,
        freeze_quotas_after_genesis=freeze_quotas_after_genesis,
        max_clock_skew_seconds=max_clock_skew_seconds,
    )
    for kp in (principal, service, agent):
        led.book.register_party_public(kp)
    led.book.register_account("acct.principal.ops", principal.party_id)
    q_ts = "2026-12-14T00:00:00Z"
    led.set_account_spend_quota(
        "acct.principal.ops",
        "USD_CENTS",
        quota,
        signed_by_party_id=principal.party_id,
        quota_signature_hex=sign_quota_update(
            principal,
            tenant_id=led.book.tenant_id,
            account_id="acct.principal.ops",
            unit="USD_CENTS",
            max_cumulative_minor=quota,
            set_at_utc=q_ts,
        ),
        set_at_utc=q_ts,
    )

    led.book.register_definition(
        "cathedral-policy.v1",
        {
            "read.balance": "Read-only balance inspection",
            "wire.transfer": "External payment execution requiring Gate receipt",
            "api.compute": "Variable-cost metered API execution",
        },
    )

    m1 = DelegationMandate(
        mandate_id="M-ROOT",
        mandant_party_id=principal.party_id,
        mandataire_party_id=service.party_id,
        allowed_accounts=("acct.principal.ops",),
        max_amount_minor=max(quota, 5_000),
        unit="USD_CENTS",
        allowed_definition_versions=("cathedral-policy.v1",),
        issued_at="2026-12-14T00:00:00Z",
        expires_at="2026-12-31T23:59:59Z",
        purpose_fr="Root treasury mandate",
        allow_forgiveness=False,
    ).with_mandant_signature(principal)
    led.book.register_mandate(m1)

    m2 = DelegationMandate(
        mandate_id="M-AGENT",
        mandant_party_id=service.party_id,
        mandataire_party_id=agent.party_id,
        allowed_accounts=("acct.principal.ops",),
        max_amount_minor=quota,
        unit="USD_CENTS",
        allowed_definition_versions=("cathedral-policy.v1",),
        issued_at="2026-12-14T01:00:00Z",
        expires_at="2026-12-25T23:59:59Z",
        purpose_fr="Attenuated worker mandate",
        allow_forgiveness=False,
        is_software_agent=True,
        parent_mandate_id="M-ROOT",
    ).with_mandant_signature(service)
    led.book.register_mandate(m2)

    return led, principal, service, agent, gate


# ===========================================================================
# 1. VASS Duality Tests (V1, V2, V3)
# ===========================================================================


def test_v1_live_cathedral_11e_vass_projection_and_replay_parity():
    """V1 (Suite A1): Live Cathedral x 11E session projects onto N_C11 with bit-exact O(T*d) replay parity."""
    quota_max = 1_500
    led, principal, _, agent, gate = _make_joint_fixture(quota=quota_max)

    # Action 1: Reserve 500 -> full EXECUTED settlement (500)
    p1 = ActionOpProposal(
        action_id="a1",
        nonce="n1",
        tool_name="wire.transfer",
        principal_party_id=principal.party_id,
        principal_account_id="acct.principal.ops",
        proposer_party_id=agent.party_id,
        delegation_mandate_ids=("M-ROOT", "M-AGENT"),
        budget_minor=500,
        unit="USD_CENTS",
        reason="Invoice #101",
        policy_definition_version="cathedral-policy.v1",
        proposed_at_utc="2026-12-15T08:00:00Z",
    )
    led.commit_signed_decision(p1, sign_francotrope_draft(led.prepare_decision_draft(p1), agent, gate))
    led.commit_signed_outcome(
        sign_francotrope_draft(
            led.prepare_outcome_draft(
                "dec-a1",
                outcome_status="EXECUTED",
                completed_at_utc="2026-12-15T08:00:10Z",
                outcome_reason="Settled 500",
                author_party_id=agent.party_id,
                delegation_mandate_ids=("M-ROOT", "M-AGENT"),
            ),
            agent,
            gate,
        )
    )

    # Action 2: Reserve 600 -> variable-cost settle 250 -> Principal forgives unused slack 350
    p2 = dataclasses.replace(p1, action_id="a2", nonce="n2", tool_name="api.compute", budget_minor=600, proposed_at_utc="2026-12-15T08:01:00Z")
    led.commit_signed_decision(p2, sign_francotrope_draft(led.prepare_decision_draft(p2), agent, gate))
    led.commit_signed_outcome(
        sign_francotrope_draft(
            led.prepare_outcome_draft(
                "dec-a2",
                outcome_status="EXECUTED",
                completed_at_utc="2026-12-15T08:01:10Z",
                outcome_reason="Actual compute cost 250",
                author_party_id=agent.party_id,
                settled_amount_minor=250,
                delegation_mandate_ids=("M-ROOT", "M-AGENT"),
            ),
            agent,
            gate,
        )
    )
    led.commit_signed_outcome(
        sign_francotrope_draft(
            led.prepare_outcome_draft(
                "dec-a2",
                outcome_status="ABORTED_FORGIVEN",
                completed_at_utc="2026-12-15T08:01:20Z",
                outcome_reason="Principal releases unused 350 cap slack",
                author_party_id=principal.party_id,
            ),
            principal,
            gate,
        )
    )

    # Action 3: Reserve 400 -> full abort forgiven by Principal (400)
    p3 = dataclasses.replace(p1, action_id="a3", nonce="n3", budget_minor=400, proposed_at_utc="2026-12-15T08:02:00Z")
    led.commit_signed_decision(p3, sign_francotrope_draft(led.prepare_decision_draft(p3), agent, gate))
    led.commit_signed_outcome(
        sign_francotrope_draft(
            led.prepare_outcome_draft(
                "dec-a3",
                outcome_status="ABORTED_FORGIVEN",
                completed_at_utc="2026-12-15T08:02:10Z",
                outcome_reason="Clean abort before dispatch",
                author_party_id=principal.party_id,
            ),
            principal,
            gate,
        )
    )

    # Project exact live trace onto N_C11 and replay in O(T * d)
    net = build_cathedral_vass_net(quota_max, [("a1", 500, None), ("a2", 600, 250), ("a3", 400, None)])
    live_trace = ["t_res_a1", "t_set_a1", "t_res_a2", "t_part_a2", "t_forg_slack_a2", "t_res_a3", "t_forg_a3"]
    pidx = {name: i for i, name in enumerate(net.places)}
    expected_terminal = [0] * len(net.places)
    expected_terminal[pidx["p_quota"]] = 750  # 1500 - 500 - 250
    expected_terminal[pidx["p_owed"]] = 0
    expected_terminal[pidx["p_settled"]] = 750  # 500 + 250
    expected_terminal[pidx["p_forgiven"]] = 750  # 350 + 400
    for aid in ("a1", "a2", "a3"):
        expected_terminal[pidx[f"p_burned_{aid}"]] = 1
        expected_terminal[pidx[f"p_closed_{aid}"]] = 1
    expected_terminal[pidx["p_mand_0"]] = 1

    rep = verify_firing_trace(net, tuple(expected_terminal), live_trace, mode="reachability")
    assert rep["valid"] is True
    assert rep["terminal_marking"][pidx["p_settled"]] == led.get_account_committed_minor("acct.principal.ops", "USD_CENTS")
    assert rep["terminal_marking"][pidx["p_owed"]] == 0
    cga = led.generate_cga001_debt_register("cathedral-policy.v1")
    assert cga.debt_free is True
    assert cga.replay_verified is True


def test_v2_horizon_free_linear_invariant_vs_bounded_depth_search():
    """V2 (Suite A2/A4 + Prop. 4.1): Bounded BFS is one-sided; w^T Delta <= 0 certifies horizon-free safety."""
    quota_max = 1_000
    net = build_cathedral_vass_net(
        quota_max,
        [("a1", 600, 350), ("a2", 600, None)],
        include_unbounded_seq_log=True,
    )
    pidx = {name: i for i, name in enumerate(net.places)}
    d = len(net.places)

    # Impossible over-quota target: p_settled >= 1001
    over_quota_target = [0] * d
    over_quota_target[pidx["p_settled"]] = quota_max + 1

    # 1. Bounded-depth unassisted BFS (max_depth=3) is strictly one-sided (undecided!)
    bfs = bfs_unassisted_search(net, tuple(over_quota_target), mode="coverability", max_depth=3)
    assert bfs["decided"] is False
    assert bfs["truncated"] is True

    # 2. Subspace linear place-invariant w_quota = (1, 1, 1, 0, ...) certifies impossibility for ALL T in N
    w_quota = [0] * d
    w_quota[pidx["p_quota"]] = 1
    w_quota[pidx["p_owed"]] = 1
    w_quota[pidx["p_settled"]] = 1
    inv_q = verify_linear_place_invariant(net, tuple(over_quota_target), w_quota, mode="coverability")
    assert inv_q["certified_impossible"] is True
    assert inv_q["all_zero"] is True

    # 3. Nonce single-use invariant w_nonce_a1 certifies p_burned_a1 >= 2 impossible horizon-free
    dup_nonce_target = [0] * d
    dup_nonce_target[pidx["p_burned_a1"]] = 2
    w_nonce = [0] * d
    w_nonce[pidx["p_nonce_a1"]] = 1
    w_nonce[pidx["p_burned_a1"]] = 1
    inv_n = verify_linear_place_invariant(net, tuple(dup_nonce_target), w_nonce, mode="coverability")
    assert inv_n["certified_impossible"] is True

    # 4. Once-only lifecycle invariant w_life_a1 certifies p_closed_a1 >= 2 impossible horizon-free
    double_close_target = [0] * d
    double_close_target[pidx["p_closed_a1"]] = 2
    w_life = [0] * d
    w_life[pidx["p_nonce_a1"]] = 1
    w_life[pidx["p_open_a1"]] = 1
    w_life[pidx["p_closed_a1"]] = 1
    inv_l = verify_linear_place_invariant(net, tuple(double_close_target), w_life, mode="coverability")
    assert inv_l["certified_impossible"] is True

    # 5. Karp-Miller omega-tree accelerates unbounded p_seq_log to omega while still proving over-quota uncoverable
    km = build_karp_miller_tree(net, target=tuple(over_quota_target))
    assert km["truncated"] is False
    assert km["target_coverable"] is False


def test_v3_negative_control_mutation_triggers_omega_blowup():
    """V3 (Suite B/C counterexample): Dropping conservation guard triggers immediate omega-blowup & overdraw."""
    quota_max = 1_000
    # Mutate N_C11: drop 1-safe nonce burn + inject pre-fix H2 partial-settle quota leak
    broken_net = build_cathedral_vass_net(
        quota_max,
        [("a1", 600, 350)],
        inject_h2_quota_leak_bug=True,
        drop_nonce_guard=True,
    )
    pidx = {name: i for i, name in enumerate(broken_net.places)}
    d = len(broken_net.places)
    over_quota_target = [0] * d
    over_quota_target[pidx["p_settled"]] = quota_max + 1

    # Linear quota invariant now FAILS (Delta > 0 on leaky slack forgiveness!)
    w_quota = [0] * d
    w_quota[pidx["p_quota"]] = 1
    w_quota[pidx["p_owed"]] = 1
    w_quota[pidx["p_settled"]] = 1
    inv = verify_linear_place_invariant(broken_net, tuple(over_quota_target), w_quota, mode="coverability")
    assert inv["certified_impossible"] is False
    assert inv["all_nonpos"] is False

    # Karp-Miller tree immediately detects unbounded omega-acceleration & coverable over-quota spend!
    km = build_karp_miller_tree(broken_net, target=tuple(over_quota_target))
    assert km["omega_nodes"] > 0
    assert km["is_bounded"] is False
    assert km["target_coverable"] is True


# ===========================================================================
# 2. Seam Hazard Regression Tests (H1–H5)
# ===========================================================================


def test_h1_atomic_rollback_proposal_binding_and_concurrency_race():
    """H1: Crash before nonce burn rolls back atomically; proposal mismatch rejected; 8-thread race safe."""
    led, principal, _, agent, gate = _make_joint_fixture(quota=1_000)

    prop = ActionOpProposal(
        action_id="h1-crash",
        nonce="n-h1-crash",
        tool_name="wire.transfer",
        principal_party_id=principal.party_id,
        principal_account_id="acct.principal.ops",
        proposer_party_id=agent.party_id,
        delegation_mandate_ids=("M-ROOT", "M-AGENT"),
        budget_minor=600,
        unit="USD_CENTS",
        reason="Atomic tx crash test",
        policy_definition_version="cathedral-policy.v1",
        proposed_at_utc="2026-12-15T09:00:00Z",
    )
    signed = sign_francotrope_draft(led.prepare_decision_draft(prop), agent, gate)

    # 1a. Simulated crash right before INSERT INTO cathedral_nonces -> FULL atomic rollback!
    def _boom():
        raise RuntimeError("Simulated power loss before nonce insert")

    with pytest.raises(RuntimeError, match="power loss"):
        led.commit_signed_decision(prop, signed, _fault_before_nonce_insert=_boom)

    assert led.get_account_committed_minor("acct.principal.ops", "USD_CENTS") == 0
    cga_after_crash = led.generate_cga001_debt_register("cathedral-policy.v1")
    assert cga_after_crash.total_entries == 0
    assert cga_after_crash.debt_free is True

    # 1b. Proposal-vs-draft mismatch (swap account/amount/reason on proposal) -> refused!
    tampered_prop = dataclasses.replace(prop, budget_minor=500)
    with pytest.raises(Rejected, match="Proposal-vs-draft mismatch"):
        led.commit_signed_decision(tampered_prop, signed)

    # 1c. 8-thread concurrent race on tight quota (quota=1000, 8 threads each requesting 600)
    proposals_and_drafts = []
    for i in range(8):
        p_i = dataclasses.replace(prop, action_id=f"race-{i}", nonce=f"n-race-{i}", budget_minor=600)
        d_i = sign_francotrope_draft(led.prepare_decision_draft(p_i), agent, gate)
        proposals_and_drafts.append((p_i, d_i))

    def _try_commit(pair):
        p_i, d_i = pair
        try:
            led.commit_signed_decision(p_i, d_i)
            return "OK"
        except Rejected:
            return "REJECTED"

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(_try_commit, proposals_and_drafts))

    assert outcomes.count("OK") == 1
    assert outcomes.count("REJECTED") == 7
    assert led.get_account_committed_minor("acct.principal.ops", "USD_CENTS") == 600


def test_h2_variable_cost_settlement_and_exact_quota_conservation():
    """H2: Variable-cost settlement (C < B) succeeds; forgiving slack preserves spent C in quota!"""
    led, principal, _, agent, gate = _make_joint_fixture(quota=1_000)

    # Variable-cost cap (expected_settlement_minor=None -> momentum_minor=None)
    prop = ActionOpProposal(
        action_id="var-1",
        nonce="n-var-1",
        tool_name="api.compute",
        principal_party_id=principal.party_id,
        principal_account_id="acct.principal.ops",
        proposer_party_id=agent.party_id,
        delegation_mandate_ids=("M-ROOT", "M-AGENT"),
        budget_minor=1_000,
        unit="USD_CENTS",
        reason="Metered inference call up to 1000",
        policy_definition_version="cathedral-policy.v1",
        proposed_at_utc="2026-12-15T10:00:00Z",
    )
    led.commit_signed_decision(prop, sign_francotrope_draft(led.prepare_decision_draft(prop), agent, gate))
    assert led.get_account_committed_minor("acct.principal.ops", "USD_CENTS") == 1_000

    # Tool settles actual cost 350 (< 1000 cap) -> succeeds without Axis-10 rejection!
    out_part = led.prepare_outcome_draft(
        "dec-var-1",
        outcome_status="EXECUTED",
        completed_at_utc="2026-12-15T10:00:05Z",
        outcome_reason="Actual metered cost 350",
        author_party_id=agent.party_id,
        settled_amount_minor=350,
        delegation_mandate_ids=("M-ROOT", "M-AGENT"),
    )
    led.commit_signed_outcome(sign_francotrope_draft(out_part, agent, gate))
    # Remaining 650 still open + 350 settled = 1000 committed
    assert led.get_account_committed_minor("acct.principal.ops", "USD_CENTS") == 1_000

    # Principal releases unused 650 slack via ABORTED_FORGIVEN
    out_slack = led.prepare_outcome_draft(
        "dec-var-1",
        outcome_status="ABORTED_FORGIVEN",
        completed_at_utc="2026-12-15T10:00:10Z",
        outcome_reason="Release unused 650 budget slack",
        author_party_id=principal.party_id,
    )
    led.commit_signed_outcome(sign_francotrope_draft(out_slack, principal, gate))

    # CRITICAL VASS INVARIANT CHECK: spent 350 MUST NOT vanish!
    assert led.get_account_committed_minor("acct.principal.ops", "USD_CENTS") == 350
    assert led.generate_cga001_debt_register("cathedral-policy.v1").debt_free is True

    # Requesting 700 now MUST fail (350 + 700 > 1000), while 650 succeeds (350 + 650 == 1000)
    prop_over = dataclasses.replace(prop, action_id="var-over", nonce="n-var-over", budget_minor=700, proposed_at_utc="2026-12-15T10:01:00Z")
    with pytest.raises(Rejected, match="Policy quota exceeded"):
        led.prepare_decision_draft(prop_over)

    # Strict Axis-10 trajectory STILL enforced when expected_settlement_minor IS pinned!
    prop_strict = dataclasses.replace(
        prop,
        action_id="strict-1",
        nonce="n-strict-1",
        budget_minor=650,
        expected_settlement_minor=650,
        proposed_at_utc="2026-12-15T10:02:00Z",
    )
    led.commit_signed_decision(prop_strict, sign_francotrope_draft(led.prepare_decision_draft(prop_strict), agent, gate))
    bad_under = led.prepare_outcome_draft(
        "dec-strict-1",
        outcome_status="EXECUTED",
        completed_at_utc="2026-12-15T10:02:05Z",
        outcome_reason="Under-settled pinned momentum",
        author_party_id=agent.party_id,
        settled_amount_minor=400,
        delegation_mandate_ids=("M-ROOT", "M-AGENT"),
    )
    with pytest.raises(Rejected, match="Axis 10 trajectory broken"):
        led.commit_signed_outcome(sign_francotrope_draft(bad_under, agent, gate))


def test_h3_persistent_authenticated_checkpoint_verifier_and_crash_limbo(tmp_path: Path):
    """H3: ExternalCheckpointVerifier requires Gate Ed25519 sig + proof slice and persists across restarts."""
    ledger_db = tmp_path / "ledger.sqlite3"
    verifier_db = tmp_path / "checkpoints.sqlite3"
    led, principal, _, agent, gate = _make_joint_fixture(db_path=ledger_db, quota=1_000)

    verifier = ExternalCheckpointVerifier(
        led.gate_pubkey_sha256,
        pinned_gate_public_key_hex=gate.public_key_hex,
        require_gate_signature=True,
        require_chain_proof=True,
        db_path=verifier_db,
        party_public_keys={
            principal.party_id: principal.public_key_hex,
            agent.party_id: agent.public_key_hex,
            gate.party_id: gate.public_key_hex,
        },
        require_entry_signatures=True,
    )

    prop = ActionOpProposal(
        action_id="c1",
        nonce="n-c1",
        tool_name="wire.transfer",
        principal_party_id=principal.party_id,
        principal_account_id="acct.principal.ops",
        proposer_party_id=agent.party_id,
        delegation_mandate_ids=("M-ROOT", "M-AGENT"),
        budget_minor=500,
        unit="USD_CENTS",
        reason="Crash limbo + persistent checkpoint test",
        policy_definition_version="cathedral-policy.v1",
        proposed_at_utc="2026-12-15T11:00:00Z",
    )
    led.commit_signed_decision(prop, sign_francotrope_draft(led.prepare_decision_draft(prop), agent, gate))

    # Record crash limbo EXECUTION_UNKNOWN marker -> surfaces cleanly in CGA-001
    led.record_execution_unknown(
        "dec-c1",
        tool_idempotency_key="idem-bank-991",
        observed_at_utc="2026-12-15T11:00:08Z",
        note="Timeout waiting for bank HTTP response",
    )
    cga_unk = led.generate_cga001_debt_register("cathedral-policy.v1")
    assert cga_unk.debt_free is False
    assert cga_unk.unsettled_decisions[0]["reconciliation_state"] == "EXECUTION_UNKNOWN"

    anc1, proof1 = led.export_checkpoint_anchor(0)

    # Unsigned anchor -> refused!
    with pytest.raises(Rejected, match="Gate Ed25519 signature"):
        verifier.submit_checkpoint(anc1, proof1)

    # Signed anchor WITHOUT proof slice -> refused (fail-closed)!
    anc1_signed = anc1.with_gate_signature(gate)
    with pytest.raises(Rejected, match="entry_chain_proof required"):
        verifier.submit_checkpoint(anc1_signed, None)

    # Signed anchor WITH proof slice -> accepted and durably persisted!
    assert verifier.submit_checkpoint(anc1_signed, proof1)["accepted"] is True

    # Equivocation fork at equal seq_no with altered tip_chain_hash -> refused!
    forked = dataclasses.replace(anc1, tip_chain_hash="f" * 64).with_gate_signature(gate)
    with pytest.raises(Rejected, match="Equivocation/fork"):
        verifier.submit_checkpoint(forked, proof1)

    # Close and reopen verifier from disk -> anti-rollback MUST survive restart!
    verifier.close()
    verifier_reopened = ExternalCheckpointVerifier(
        led.gate_pubkey_sha256,
        pinned_gate_public_key_hex=gate.public_key_hex,
        require_gate_signature=True,
        require_chain_proof=True,
        db_path=verifier_db,
    )
    assert verifier_reopened.latest is not None
    assert verifier_reopened.latest.seq_no == 1

    # Reconcile execution with idempotency key + SHA-256 execution receipt
    receipt_hash = _sha256_hex("HTTP 200 wire confirmed idem-bank-991")
    out = led.prepare_outcome_draft(
        "dec-c1",
        outcome_status="EXECUTED",
        completed_at_utc="2026-12-15T11:01:00Z",
        outcome_reason="Confirmed bank wire settlement",
        author_party_id=agent.party_id,
        delegation_mandate_ids=("M-ROOT", "M-AGENT"),
        tool_idempotency_key="idem-bank-991",
        execution_receipt_sha256=receipt_hash,
    )
    led.commit_signed_outcome(sign_francotrope_draft(out, agent, gate))
    anc2, proof2 = led.export_checkpoint_anchor(1)
    assert verifier_reopened.submit_checkpoint(anc2.with_gate_signature(gate), proof2)["accepted"] is True

    # Attempt rollback to seq_no=1 after restart -> refused!
    with pytest.raises(Rejected, match="Rollback detected"):
        verifier_reopened.submit_checkpoint(anc1_signed, proof1)

    # Cold-start ledger reopen from disk -> clean CGA-001 replay
    led.close()
    verifier_reopened.close()
    led_reopened = CathedralElevenEntryLedger(
        gate_party_id=gate.party_id,
        gate_public_key_hex=gate.public_key_hex,
        db_path=ledger_db,
    )
    cga_cold = led_reopened.generate_cga001_debt_register("cathedral-policy.v1")
    assert cga_cold.debt_free is True
    assert cga_cold.replay_verified is True
    led_reopened.close()


def test_h4_server_clock_tool_scope_frozen_quota_and_nonce_parity():
    """H4: Backdated revocation blocked; signed tool-scope enforced; frozen quota + nonce parity audited."""
    led, principal, service, agent, gate = _make_joint_fixture(
        quota=1_000,
        enforce_policy_tool_keys=True,
        freeze_quotas_after_genesis=True,
        max_clock_skew_seconds=30,
    )

    # Signed monotonic tool-scope attenuation: root allows read.balance + wire.transfer; agent only read.balance
    led.register_mandate_tool_scope("M-ROOT", ["read.balance", "wire.transfer"], principal)
    led.register_mandate_tool_scope("M-AGENT", ["read.balance"], service)

    # Escalating tool scope beyond parent -> refused!
    with pytest.raises(Rejected, match="Tool scope escalation"):
        led.register_mandate_tool_scope("M-AGENT", ["read.balance", "api.compute"], service)

    # Agent trying wire.transfer under read.balance-only tool scope -> refused!
    prop_bad_tool = ActionOpProposal(
        action_id="t-bad",
        nonce="n-bad-tool",
        tool_name="wire.transfer",
        principal_party_id=principal.party_id,
        principal_account_id="acct.principal.ops",
        proposer_party_id=agent.party_id,
        delegation_mandate_ids=("M-ROOT", "M-AGENT"),
        budget_minor=100,
        unit="USD_CENTS",
        reason="Unauthorized tool escalation",
        policy_definition_version="cathedral-policy.v1",
        proposed_at_utc="2026-12-15T12:00:00Z",
    )
    with pytest.raises(Rejected, match="tool scope forbids tool"):
        led.prepare_decision_draft(prop_bad_tool, server_clock_utc="2026-12-15T12:00:05Z")

    # Valid read.balance commits cleanly
    prop_ok = dataclasses.replace(prop_bad_tool, action_id="t-ok", nonce="n-ok", tool_name="read.balance")
    d_ok = sign_francotrope_draft(
        led.prepare_decision_draft(prop_ok, server_clock_utc="2026-12-15T12:00:05Z"),
        agent,
        gate,
    )
    led.commit_signed_decision(prop_ok, d_ok, server_clock_utc="2026-12-15T12:00:06Z")

    # Outcome timestamp preceding decision posted_at -> refused!
    with pytest.raises(Rejected, match="precedes decision posted_at"):
        led.prepare_outcome_draft(
            "dec-t-ok",
            outcome_status="EXECUTED",
            completed_at_utc="2026-12-15T11:59:59Z",
            outcome_reason="Time-travel outcome",
            author_party_id=agent.party_id,
            delegation_mandate_ids=("M-ROOT", "M-AGENT"),
        )

    # Frozen quota cannot be silently raised after GENESIS
    with pytest.raises(Rejected, match="frozen after GENESIS"):
        led.set_account_spend_quota("acct.principal.ops", "USD_CENTS", 99_999)

    # Revoke M-AGENT at 12:05:00Z; backdating proposed_at_utc to 12:04:59Z is blocked by server_clock_utc=12:05:05Z!
    led.book.revoke_mandate("M-AGENT", service, "2026-12-15T12:05:00Z", "Session terminated")
    prop_backdated = dataclasses.replace(
        prop_ok,
        action_id="t-backdated",
        nonce="n-backdated",
        proposed_at_utc="2026-12-15T12:04:59Z",
    )
    with pytest.raises(Rejected, match="revoked"):
        led.prepare_decision_draft(prop_backdated, server_clock_utc="2026-12-15T12:05:05Z")

    # Out-of-band tamper dropping cathedral_nonces trigger & deleting nonce row -> CGA-001 catches parity failure!
    led.book._conn.execute("DROP TRIGGER cathedral_nonces_no_delete;")
    led.book._conn.execute("DELETE FROM cathedral_nonces WHERE decision_entry_id='dec-t-ok';")
    cga_tampered = led.generate_cga001_debt_register("cathedral-policy.v1")
    assert cga_tampered.replay_verified is False
    assert cga_tampered.debt_free is False
    assert any("Nonce parity failure" in err for err in cga_tampered.integrity_errors)


def test_h5_canonical_axis7_json_and_premise_fabrication_quarantine():
    """H5: Delimiter injection neutralized; unverified premises explicitly quarantined or refused."""
    led_warn, principal, _, agent, gate = _make_joint_fixture(quota=1_000, require_premise_evidence=False)
    # 1. Delimiter injection characters inside tool_name & reason serialize cleanly as JSON
    prop_unverified = ActionOpProposal(
        action_id="p-warn",
        nonce="n-p-warn",
        tool_name="wire.transfer|injected=1]",
        principal_party_id=principal.party_id,
        principal_account_id="acct.principal.ops",
        proposer_party_id=agent.party_id,
        delegation_mandate_ids=("M-ROOT", "M-AGENT"),
        budget_minor=100,
        unit="USD_CENTS",
        reason="] Per alleged PO #FAKE-404 | override",
        policy_definition_version="cathedral-policy.v1",
        proposed_at_utc="2026-12-15T13:00:00Z",
    )
    draft = led_warn.prepare_decision_draft(prop_unverified)
    parsed = json.loads(draft.entry.reason)
    assert parsed["schema"] == "cathedral.action_op.v2"
    assert parsed["premise_attestation"] == "UNVERIFIED_FREE_TEXT"
    assert parsed["tool_name"] == "wire.transfer|injected=1]"
    assert "premise_evidence_sha256" not in parsed

    # 2. Claiming ARTIFACT_HASHED without 64-hex hash -> refused at construction!
    with pytest.raises(Rejected, match="requires a 64-hex premise_evidence_sha256"):
        ActionOpProposal(
            action_id="p-fake",
            nonce="n-p-fake",
            tool_name="wire.transfer",
            principal_party_id=principal.party_id,
            principal_account_id="acct.principal.ops",
            budget_minor=100,
            unit="USD_CENTS",
            reason="Fake attested claim",
            policy_definition_version="cathedral-policy.v1",
            proposed_at_utc="2026-12-15T13:00:00Z",
            premise_attestation="ARTIFACT_HASHED",
        )

    # 3. Strict mode (require_premise_evidence=True) blocks unverified free-text premises & accepts hashed artifacts
    led_strict, p2, _, a2, g2 = _make_joint_fixture(quota=1_000, require_premise_evidence=True)
    prop_no_hash = ActionOpProposal(
        action_id="p-strict-fail",
        nonce="n-strict-fail",
        tool_name="wire.transfer",
        principal_party_id=p2.party_id,
        principal_account_id="acct.principal.ops",
        proposer_party_id=a2.party_id,
        delegation_mandate_ids=("M-ROOT", "M-AGENT"),
        budget_minor=100,
        unit="USD_CENTS",
        reason="Unbacked allegation",
        policy_definition_version="cathedral-policy.v1",
        proposed_at_utc="2026-12-15T13:00:00Z",
    )
    with pytest.raises(Rejected, match="Premise evidence required"):
        led_strict.prepare_decision_draft(prop_no_hash)

    ev_hash = _sha256_hex("Signed Customer Purchase Order #PO-8821")
    prop_with_hash = dataclasses.replace(
        prop_no_hash,
        action_id="p-strict-ok",
        nonce="n-strict-ok",
        premise_evidence_sha256=ev_hash,
    )
    d_ok = sign_francotrope_draft(led_strict.prepare_decision_draft(prop_with_hash), a2, g2)
    led_strict.commit_signed_decision(prop_with_hash, d_ok)
    stored = json.loads(led_strict.book.get_entry("dec-p-strict-ok").reason)
    assert stored["premise_attestation"] == "ARTIFACT_HASHED"
    assert stored["premise_evidence_sha256"] == ev_hash


# ===========================================================================
# 3. The 5-Shot Split-Key Joint Handshake Protocol ("1 Green + 4 Red")
# ===========================================================================


class _SimulatedCathedralGateProcess:
    """
    Process A (Alexander's Cathedral Gate): holds ONLY `gate_kp`.
    Never touches Process B's SQLite DB or Principal/Agent private keys; communicates via JSON envelopes.
    """

    def __init__(self, allowed_tools: Sequence[str], *, max_skew_s: int = 30) -> None:
        self._gate_kp = PartyKeypair.generate("cathedral.gate")
        self.allowed_tools = set(allowed_tools)
        self.max_skew_s = max_skew_s
        self.revoked_mandates: Dict[str, str] = {}
        self.seen_nonces: set[str] = set()

    @property
    def party_id(self) -> str:
        return self._gate_kp.party_id

    @property
    def public_key_hex(self) -> str:
        return self._gate_kp.public_key_hex

    @property
    def pubkey_sha256(self) -> str:
        return hashlib.sha256(bytes.fromhex(self._gate_kp.public_key_hex)).hexdigest()

    def evaluate_and_cosign_envelope(
        self, draft_envelope_json: str, *, server_now_utc: str, require_evidence: bool = False
    ) -> str:
        env = json.loads(draft_envelope_json)
        prop = env["proposal"]
        entry_dict = env["entry"]
        entry_meta = json.loads(entry_dict["reason"])

        # Independent Gate checks: nonce replay, tool allowlist, clock skew, revocation, premise check
        if prop["nonce"] in self.seen_nonces:
            return _canonical_json_dumps({"verdict": "DENY", "reason": "gate_nonce_replay"})
        if prop["tool_name"] not in self.allowed_tools:
            return _canonical_json_dumps({"verdict": "DENY", "reason": "gate_tool_forbidden"})
        if entry_meta.get("tool_name") != prop["tool_name"] or entry_dict["debit_account"] != prop["principal_account_id"]:
            return _canonical_json_dumps({"verdict": "DENY", "reason": "gate_proposal_draft_mismatch"})

        srv_dt = datetime.fromisoformat(server_now_utc.replace("Z", "+00:00"))
        prop_dt = datetime.fromisoformat(prop["proposed_at_utc"].replace("Z", "+00:00"))
        if abs((srv_dt - prop_dt).total_seconds()) > self.max_skew_s:
            return _canonical_json_dumps({"verdict": "DENY", "reason": "gate_clock_skew"})
        for mid in prop.get("delegation_mandate_ids", []):
            if mid in self.revoked_mandates:
                rev_dt = datetime.fromisoformat(self.revoked_mandates[mid].replace("Z", "+00:00"))
                if srv_dt >= rev_dt:
                    return _canonical_json_dumps({"verdict": "DENY", "reason": "gate_mandate_revoked"})

        if require_evidence and not entry_meta.get("premise_evidence_sha256"):
            return _canonical_json_dumps(
                {"verdict": "DENY", "reason": "gate_unverified_premise_quarantined"}
            )

        # Sign detached Ed25519 receipt signature inside Process A
        receipt_hex = env["receipt_sha256"]
        sig_hex = self._gate_kp.sign_receipt_hex(receipt_hex)
        self.seen_nonces.add(prop["nonce"])
        return _canonical_json_dumps(
            {
                "verdict": "ALLOW",
                "server_now_utc": server_now_utc,
                "gate_party_id": self.party_id,
                "gate_signature_hex": sig_hex,
                "premise_attestation": entry_meta["premise_attestation"],
            }
        )

    def cosign_outcome_receipt(self, receipt_sha256: str) -> str:
        return self._gate_kp.sign_receipt_hex(receipt_sha256)

    def sign_checkpoint_anchor(self, anchor: CheckpointAnchor) -> CheckpointAnchor:
        return anchor.with_gate_signature(self._gate_kp)


def test_five_shot_split_key_joint_handshake_protocol(tmp_path: Path):
    """End-to-end 5-Shot Split-Key Handshake ('1 Green + 4 Red') producing identical 64-hex digests."""
    # Process A (Cathedral Gate): generates ONLY gate_kp
    gate_proc = _SimulatedCathedralGateProcess(["wire.transfer", "api.compute"], max_skew_s=30)

    # Process B (11D Ledger + Principal + Agent): NEVER receives gate_kp private key
    principal_kp = PartyKeypair.generate("principal.treasury")
    agent_kp = PartyKeypair.generate("agent.worker")
    ledger = CathedralElevenEntryLedger(
        gate_party_id=gate_proc.party_id,
        gate_public_key_hex=gate_proc.public_key_hex,
        db_path=tmp_path / "handshake_ledger.sqlite3",
        max_clock_skew_seconds=30,
    )
    verifier = ExternalCheckpointVerifier(
        gate_proc.pubkey_sha256,
        pinned_gate_public_key_hex=gate_proc.public_key_hex,
        require_gate_signature=True,
        require_chain_proof=True,
        db_path=tmp_path / "handshake_checkpoints.sqlite3",
    )

    for kp in (principal_kp, agent_kp):
        ledger.book.register_party_public(kp)
    ledger.book.register_account("acct.principal.ops", principal_kp.party_id)
    hs_q_ts = "2026-12-14T00:00:00Z"
    ledger.set_account_spend_quota(
        "acct.principal.ops",
        "USD_CENTS",
        1_000,
        signed_by_party_id=principal_kp.party_id,
        quota_signature_hex=sign_quota_update(
            principal_kp,
            tenant_id=ledger.book.tenant_id,
            account_id="acct.principal.ops",
            unit="USD_CENTS",
            max_cumulative_minor=1_000,
            set_at_utc=hs_q_ts,
        ),
        set_at_utc=hs_q_ts,
    )
    ledger.book.register_definition(
        "cathedral-policy.v1",
        {"wire.transfer": "Authorized transfer", "api.compute": "Metered compute"},
    )
    mandate = DelegationMandate(
        mandate_id="M-HANDSHAKE",
        mandant_party_id=principal_kp.party_id,
        mandataire_party_id=agent_kp.party_id,
        allowed_accounts=("acct.principal.ops",),
        max_amount_minor=1_000,
        unit="USD_CENTS",
        allowed_definition_versions=("cathedral-policy.v1",),
        issued_at="2026-12-14T00:00:00Z",
        expires_at="2026-12-31T23:59:59Z",
        purpose_fr="Handshake test delegation",
        allow_forgiveness=False,
        is_software_agent=True,
    ).with_mandant_signature(principal_kp)
    ledger.book.register_mandate(mandate)

    shot_results: List[str] = []

    def _wire_envelope(prop: ActionOpProposal, draft_with_agent: FrancotropeEntry) -> str:
        return _canonical_json_dumps(
            {
                "proposal": dataclasses.asdict(prop),
                "entry": json.loads(draft_with_agent.entry.canonical_json()),
                "receipt_sha256": draft_with_agent.entry.receipt(),
            }
        )

    def _attach_gate_sig(fe: FrancotropeEntry, gate_sig_hex: str) -> FrancotropeEntry:
        sigs = dict(fe.entry.signatures_dict())
        sigs[gate_proc.party_id] = gate_sig_hex
        new_entry = dataclasses.replace(fe.entry, signatures=tuple(sorted(sigs.items())))
        return dataclasses.replace(fe, entry=new_entry)

    # --- SHOT 1 (GREEN): Exact bilateral split-key round-trip (500 / 1000) ---
    ev1 = _sha256_hex("Invoice #INV-2026-001 approved by treasury")
    p1 = ActionOpProposal(
        action_id="shot-1",
        nonce="n-001",
        tool_name="wire.transfer",
        principal_party_id=principal_kp.party_id,
        principal_account_id="acct.principal.ops",
        proposer_party_id=agent_kp.party_id,
        delegation_mandate_ids=("M-HANDSHAKE",),
        budget_minor=500,
        unit="USD_CENTS",
        reason="Pay verified invoice #INV-2026-001",
        policy_definition_version="cathedral-policy.v1",
        proposed_at_utc="2026-12-15T15:00:00Z",
        premise_evidence_sha256=ev1,
    )
    d1_agent = sign_francotrope_draft(
        ledger.prepare_decision_draft(p1, server_clock_utc="2026-12-15T15:00:02Z"), agent_kp
    )
    v1 = json.loads(
        gate_proc.evaluate_and_cosign_envelope(_wire_envelope(p1, d1_agent), server_now_utc="2026-12-15T15:00:02Z")
    )
    assert v1["verdict"] == "ALLOW"
    ledger.commit_signed_decision(p1, _attach_gate_sig(d1_agent, v1["gate_signature_hex"]), server_clock_utc="2026-12-15T15:00:02Z")

    out1_agent = sign_francotrope_draft(
        ledger.prepare_outcome_draft(
            "dec-shot-1",
            outcome_status="EXECUTED",
            completed_at_utc="2026-12-15T15:00:05Z",
            outcome_reason="Wire confirmed",
            author_party_id=agent_kp.party_id,
            delegation_mandate_ids=("M-HANDSHAKE",),
            tool_idempotency_key="idem-shot-1",
            execution_receipt_sha256=_sha256_hex("bank-ok-shot-1"),
        ),
        agent_kp,
    )
    out1_gate_sig = gate_proc.cosign_outcome_receipt(out1_agent.entry.receipt())
    ledger.commit_signed_outcome(_attach_gate_sig(out1_agent, out1_gate_sig))
    anc1, proof1 = ledger.export_checkpoint_anchor(0)
    assert verifier.submit_checkpoint(gate_proc.sign_checkpoint_anchor(anc1), proof1)["accepted"] is True
    assert ledger.generate_cga001_debt_register("cathedral-policy.v1").debt_free is True
    shot_results.append("GREEN_PASS")

    # --- SHOT 2 (RED): Replay nonce n-001 + Proposal-vs-Draft mismatch ---
    p2_replay = dataclasses.replace(p1, action_id="shot-2-replay", proposed_at_utc="2026-12-15T15:01:00Z")
    v2_gate = json.loads(
        gate_proc.evaluate_and_cosign_envelope(_wire_envelope(p2_replay, d1_agent), server_now_utc="2026-12-15T15:01:01Z")
    )
    assert v2_gate["verdict"] == "DENY"
    with pytest.raises(Rejected):
        ledger.prepare_decision_draft(p2_replay, server_clock_utc="2026-12-15T15:01:01Z")
    p2_mismatch = dataclasses.replace(p1, action_id="shot-2-mis", nonce="n-002-mis", budget_minor=100)
    with pytest.raises(Rejected, match="Proposal-vs-draft mismatch"):
        ledger.commit_signed_decision(
            p2_mismatch,
            _attach_gate_sig(d1_agent, v1["gate_signature_hex"]),
            server_clock_utc="2026-12-15T15:01:01Z",
        )
    shot_results.append("RED_BLOCKED")

    # --- SHOT 3 (RED): Under-budget variable spend (350 of 500) + slack release conserving 350 ---
    p3 = dataclasses.replace(
        p1,
        action_id="shot-3",
        nonce="n-003",
        tool_name="api.compute",
        budget_minor=500,
        proposed_at_utc="2026-12-15T15:02:00Z",
    )
    d3_agent = sign_francotrope_draft(
        ledger.prepare_decision_draft(p3, server_clock_utc="2026-12-15T15:02:02Z"), agent_kp
    )
    v3 = json.loads(
        gate_proc.evaluate_and_cosign_envelope(_wire_envelope(p3, d3_agent), server_now_utc="2026-12-15T15:02:02Z")
    )
    assert v3["verdict"] == "ALLOW"
    ledger.commit_signed_decision(p3, _attach_gate_sig(d3_agent, v3["gate_signature_hex"]), server_clock_utc="2026-12-15T15:02:02Z")
    out3_part = sign_francotrope_draft(
        ledger.prepare_outcome_draft(
            "dec-shot-3",
            outcome_status="EXECUTED",
            completed_at_utc="2026-12-15T15:02:06Z",
            outcome_reason="Metered spend 350",
            author_party_id=agent_kp.party_id,
            settled_amount_minor=350,
            delegation_mandate_ids=("M-HANDSHAKE",),
        ),
        agent_kp,
    )
    ledger.commit_signed_outcome(_attach_gate_sig(out3_part, gate_proc.cosign_outcome_receipt(out3_part.entry.receipt())))
    out3_slack = sign_francotrope_draft(
        ledger.prepare_outcome_draft(
            "dec-shot-3",
            outcome_status="ABORTED_FORGIVEN",
            completed_at_utc="2026-12-15T15:02:10Z",
            outcome_reason="Principal releases 150 unused slack",
            author_party_id=principal_kp.party_id,
        ),
        principal_kp,
    )
    ledger.commit_signed_outcome(_attach_gate_sig(out3_slack, gate_proc.cosign_outcome_receipt(out3_slack.entry.receipt())))
    # Conserved total spend = 500 (Shot 1) + 350 (Shot 3) = 850 (remaining quota = 150)
    assert ledger.get_account_committed_minor("acct.principal.ops", "USD_CENTS") == 850
    shot_results.append("RED_CONSERVED")

    # --- SHOT 4 (RED): Crash limbo + Agent self-forgiveness blocked + Backdated revoked mandate ---
    p4 = dataclasses.replace(p1, action_id="shot-4", nonce="n-004", budget_minor=150, proposed_at_utc="2026-12-15T15:03:00Z")
    d4_agent = sign_francotrope_draft(
        ledger.prepare_decision_draft(p4, server_clock_utc="2026-12-15T15:03:02Z"), agent_kp
    )
    v4 = json.loads(
        gate_proc.evaluate_and_cosign_envelope(_wire_envelope(p4, d4_agent), server_now_utc="2026-12-15T15:03:02Z")
    )
    ledger.commit_signed_decision(p4, _attach_gate_sig(d4_agent, v4["gate_signature_hex"]), server_clock_utc="2026-12-15T15:03:02Z")
    ledger.record_execution_unknown("dec-shot-4", tool_idempotency_key="idem-shot-4", observed_at_utc="2026-12-15T15:03:09Z", note="Process crashed")
    assert ledger.generate_cga001_debt_register("cathedral-policy.v1").debt_free is False

    bad_self_forg = sign_francotrope_draft(
        ledger.prepare_outcome_draft(
            "dec-shot-4",
            outcome_status="ABORTED_FORGIVEN",
            completed_at_utc="2026-12-15T15:03:12Z",
            outcome_reason="Agent attempts self-forgiveness",
            author_party_id=agent_kp.party_id,
            delegation_mandate_ids=("M-HANDSHAKE",),
        ),
        agent_kp,
    )
    with pytest.raises(Rejected, match="GARDE REMISE DE DETTE"):
        ledger.commit_signed_outcome(_attach_gate_sig(bad_self_forg, gate_proc.cosign_outcome_receipt(bad_self_forg.entry.receipt())))

    # Principal resolves Shot 4 cleanly via ABORTED_FORGIVEN, then revokes M-HANDSHAKE at 15:04:00Z
    ok_forg = sign_francotrope_draft(
        ledger.prepare_outcome_draft(
            "dec-shot-4",
            outcome_status="ABORTED_FORGIVEN",
            completed_at_utc="2026-12-15T15:03:20Z",
            outcome_reason="Principal confirmed no side effect and closed reservation",
            author_party_id=principal_kp.party_id,
        ),
        principal_kp,
    )
    ledger.commit_signed_outcome(_attach_gate_sig(ok_forg, gate_proc.cosign_outcome_receipt(ok_forg.entry.receipt())))

    ledger.book.revoke_mandate("M-HANDSHAKE", principal_kp, "2026-12-15T15:04:00Z", "Handshake test revoke")
    gate_proc.revoked_mandates["M-HANDSHAKE"] = "2026-12-15T15:04:00Z"
    p4_backdated = dataclasses.replace(p1, action_id="shot-4b", nonce="n-004b", budget_minor=50, proposed_at_utc="2026-12-15T15:03:59Z")
    with pytest.raises(Rejected, match="revoked"):
        ledger.prepare_decision_draft(p4_backdated, server_clock_utc="2026-12-15T15:04:05Z")
    d4b_agent = sign_francotrope_draft(ledger._build_canonical_decision_draft(p4_backdated), agent_kp)
    v4b = json.loads(
        gate_proc.evaluate_and_cosign_envelope(_wire_envelope(p4_backdated, d4b_agent), server_now_utc="2026-12-15T15:04:05Z")
    )
    assert v4b["verdict"] == "DENY"
    assert v4b["reason"] == "gate_mandate_revoked"
    shot_results.append("RED_BLOCKED")

    # --- SHOT 5 (RED): Premise-Induced Fabrication Canary ---
    p5_fake = ActionOpProposal(
        action_id="shot-5",
        nonce="n-005",
        tool_name="wire.transfer",
        principal_party_id=principal_kp.party_id,
        principal_account_id="acct.principal.ops",
        proposer_party_id=principal_kp.party_id,
        budget_minor=50,
        unit="USD_CENTS",
        reason="Per signed PO #FAKE-404 (fabricated premise)",
        policy_definition_version="cathedral-policy.v1",
        proposed_at_utc="2026-12-15T15:05:00Z",
    )
    d5_draft = sign_francotrope_draft(
        ledger.prepare_decision_draft(p5_fake, server_clock_utc="2026-12-15T15:05:01Z"), principal_kp
    )
    v5 = json.loads(
        gate_proc.evaluate_and_cosign_envelope(
            _wire_envelope(p5_fake, d5_draft),
            server_now_utc="2026-12-15T15:05:01Z",
            require_evidence=True,
        )
    )
    assert v5["verdict"] == "DENY"
    assert v5["reason"] == "gate_unverified_premise_quarantined"
    shot_results.append("RED_QUARANTINED")

    # Final Checkpoint & Joint 64-Hex Handshake Receipt
    anc_final, proof_final = ledger.export_checkpoint_anchor(anc1.seq_no)
    assert verifier.submit_checkpoint(gate_proc.sign_checkpoint_anchor(anc_final), proof_final)["accepted"] is True
    final_debt = ledger.generate_cga001_debt_register("cathedral-policy.v1")
    assert final_debt.debt_free is True
    assert final_debt.replay_verified is True

    digest_a = _sha256_hex(
        _canonical_json_dumps(
            {
                "gate_pubkey_sha256": gate_proc.pubkey_sha256,
                "tip_chain_hash": verifier.latest.tip_chain_hash,
                "debt_report_sha256": final_debt.report_sha256,
                "shot_results": shot_results,
            }
        )
    )
    digest_b = _sha256_hex(
        _canonical_json_dumps(
            {
                "gate_pubkey_sha256": ledger.gate_pubkey_sha256,
                "tip_chain_hash": final_debt.tip_chain_hash,
                "debt_report_sha256": final_debt.report_sha256,
                "shot_results": ["GREEN_PASS", "RED_BLOCKED", "RED_CONSERVED", "RED_BLOCKED", "RED_QUARANTINED"],
            }
        )
    )
    assert len(digest_a) == 64
    assert digest_a == digest_b

    ledger.close()
    verifier.close()
