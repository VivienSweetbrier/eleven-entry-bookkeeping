# Causal Owned-Storage VASS ($\mathcal{N}_{\text{cos}}$) & 2-Player Interactive Ludics Challenge

> **Attestation:** `probabilistic_structural` ($\Box$ Verified under Sweetbrier Master DAG — Node 0 $\to$ Node 1 $\to$ Node 2)

## Architecture & Verification Gates

```mermaid
flowchart TD
    N0["Sweetbrier Node 0: Human Dignity Gate\nSeparate Principal & Storage Owner Keys;\nOwner Cannot Self-Forgive; Non-Exportable Custody"]
    N1["Sweetbrier Node 1: Phenomenological Truth Gate\nDomain-Separated Merkle Slab (COS_VASS_LEAF_V1 / NODE_V1);\nEd25519 Causal Hash Chain; Horizon-Free VASS P-Invariants"]
    N2["Sweetbrier Node 2: Subsidiarity & Reversibility Gate\nAudit Replay from GENESIS + Interactive Challenge;\nRED vs CONFLICT Fail-Closed Belnap Verdict"]

    subgraph VASS_PLANE["Public VASS Conservation Plane (N_cos)"]
        M0["M_0: p_quota=Q_max, p_blocks_free=B_max\np_owed=0, p_committed=0, p_forgiven=0, p_blocks_owned=0"]
        RES["reserve_storage(cost, slots)\nSigned: owner_kp (COS_VASS_STEP_V1)"]
        COM["commit_owned_slab(cost, slab_root, count)\nSigned: owner_kp (COS_VASS_STEP_V1)"]
        FORG["forgive_abort(cost, slots)\nSigned: principal_kp ONLY (COS_VASS_STEP_V1)"]
        INV["Exact Linear Invariants\nw_quota^T M = Q_max | w_slots^T M = B_max"]
    end

    subgraph STORAGE_PLANE["Physical / Causal Owned-Storage Plane"]
        SLAB["MerkleStorageSlab\nLeaf: SHA256('COS_VASS_LEAF_V1|' || idx_be8 || block)\nNode: SHA256('COS_VASS_NODE_V1|' || L || R)"]
        CHAIN["Causal Receipt Chain\nGENESIS_CAUSAL_HASH -> prev_causal_hash -> causal_hash"]
    end

    subgraph GAME_PLANE["2-Player Interactive Challenge-Response Game"]
        OPP["OPPONENT (Challenger)\nissue_storage_challenge(nonce, block_indices)"]
        PRO["PROVER (Storage Owner)\nrespond_storage_challenge(MerkleProofs + Ed25519 sig)"]
        VER["verify_storage_challenge()\nCheck Nonce, Step, CausalHash, Merkle, Ed25519"]
        OUT["ChallengeVerdict\nRED (PROVER) | CONFLICT (OPPONENT)"]
    end

    N0 --> M0
    M0 --> RES
    RES -->|"p_quota->p_owed, p_blocks_free->p_blocks_owned"| COM
    RES -->|"Aborted Lease"| FORG
    SLAB -->|"slab_root_sha256"| COM
    RES --> CHAIN
    COM --> CHAIN
    FORG --> CHAIN
    CHAIN --> INV
    COM --> N1
    INV --> N1
    N1 --> OPP
    OPP -->|"Challenge"| PRO
    SLAB --> PRO
    PRO -->|"Response"| VER
    CHAIN --> VER
    VER --> OUT
    OUT --> N2
```

## Honest Cryptographic Claim Boundary

1. **Plain VASS / Petri-Net Topology Is NOT a Trapdoor:** Even though general VASS reachability is Ackermann-complete in the worst case and 2-player reachability/Hydra games hit EXPTIME / non-elementary bounds, a public VASS transition graph without private cryptographic custody collapses in $\mathcal{O}(1)$ integer arithmetic against a structure-aware adversary (`solve_public_vass_structure_aware`).
2. **Where Real Asymmetry Comes From:** Security rests **strictly** on physical/causal owned-storage custody:
   - The owner must actually retain the raw data blocks (`MerkleStorageSlab`) to answer random fresh-nonce block inclusion challenges in bounded time,
   - The owner and principal hold independent non-exportable `Ed25519` keys authenticating causal transitions and challenge responses, and
   - Every committed transition chains sequentially via SHA-256 (`prev_causal_hash -> causal_hash`) while the VASS projection independently verifies horizon-free $\mathbf{w}^\top M = \mathbf{w}^\top M_0$ conservation in $\mathcal{O}(|Tr|\cdot d)$ arithmetic.
