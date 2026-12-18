# Eleven-Entry Bookkeeping & SOFIA Production Infrastructure Blueprint

> **Governance Attestation:** `probabilistic_structural` ($\Box$ Verified under Sweetbrier Master DAG Nodes 0, 1, 2)

## 5-Container / 4-Network Trust-Zone Topology

| Service | Container Image / Entrypoint | Network(s) | Hardening & Persistence | Role & Guarantees |
| :--- | :--- | :--- | :--- | :--- |
| `postgres` | `postgres:16-alpine` (`init.sql`) | `db_net` (`internal: true`) | `pg_data:/var/lib/postgresql/data`, `1.0` CPU / `512M` | `BIGINT` minor-unit ledger, 13 `fn_forbid_mutation` triggers, `enforcer_role`/`tool_role`/`verifier_role`, `infra/pg_backend.py` (`SERIALIZABLE` + `WITH RECURSIVE desc_m` + `LEFT JOIN` limbo detection) |
| `checkpoint-verifier` | `asgi_entrypoints:build_checkpoint_asgi` | `checkpoint_net` (`internal: true`) | `10001:10001`, `read_only: true`, `cap_drop: [ALL]`, `verifier_data:/data/checkpoint` | `ExternalCheckpointVerifier`, pinned gate pubkey, anti-rollback `checkpoint_anchors` |
| `enforcer` | `asgi_entrypoints:build_enforcer_asgi` | `db_net`, `checkpoint_net`, `gateway_net`, `storage_net` | `10001:10001`, `read_only: true`, `cap_drop: [ALL]`, `enforcer_data`, `enforcer_keys:ro` | `BookedDelegationEnforcer` + `BookV2` + `pq_ledger_v2` / `pq_custody` (Ed25519 + SLH-DSA FIPS-205), `reconcile_checkpoints()`, sole cross-zone bridge |
| `tool-gateway` | `asgi_entrypoints:build_tool_gateway_asgi` | `gateway_net` (`internal: true`) | `10001:10001`, `read_only: true`, `cap_drop: [ALL]`, `tool_data`, `tool_keys:ro` | `CapabilityProtectedTool`, fail-closed `make_http_revocation_checker`, TX1/TX2 lease burn log |
| `storage-vass` | `asgi_entrypoints:build_storage_vass_asgi` | `storage_net` (`internal: true`) | `10001:10001`, `read_only: true`, `cap_drop: [ALL]`, `storage_data:/data/storage`, `storage_keys:ro` | `PersistentCausalStorageVASS` (SQLite-WAL + abort triggers), `MerkleStorageSlab`, principal-only `/vass/forgive` (zero principal private key in container) |

## Isolated Trust Zones & Verification Flows

```mermaid
flowchart TD
    %% Sweetbrier Node Gates
    N0["Node 0: Human Dignity Gate\nZero silent money loss, crash-limbo surfaced as CONFLICT,\nprincipal human signature sovereignty"]
    N1["Node 1: Phenomenological Truth Gate\nEd25519 + SLH-DSA FIPS-205 verification, BIGINT conservation,\nSQL & SQLite-WAL mutation triggers, SHA-256 chain parity"]
    N2["Node 2: Subsidiarity & Reversibility Gate\nLeast-privilege OS/DB roles, 4 internal-only bridges,\nencrypted Scrypt-AES256-GCM keyfiles, read-only rootfs containers"]

    %% 4 Isolated Internal Networks & 5 Containers
    subgraph DB_NET["db_net (internal: true)"]
        PG["postgres:16-alpine\nAppend-Only Triggers + BIGINT Money\ninfa/pg_backend.py SERIALIZABLE"]
    end

    subgraph ENF_ZONE["Control & Ledger Plane (Sole Bridge)"]
        ENF["enforcer\nBookedDelegationEnforcer + BookV2\nRecursive CTE + PQ Custody\nreconcile_checkpoints()"]
    end

    subgraph CP_NET["checkpoint_net (internal: true)"]
        CP["checkpoint-verifier\nExternalCheckpointVerifier\nImmutable CheckpointAnchors\nzero DB net access"]
    end

    subgraph GW_NET["gateway_net (internal: true)"]
        GW["tool-gateway\nCapabilityProtectedTool\nPOST /invoke + GET /audit/leases\nzero PG/storage net access"]
    end

    subgraph SV_NET["storage_net (internal: true)"]
        SV["storage-vass\nPersistentCausalStorageVASS (SQLite-WAL)\nPOST /vass/reserve, /commit, /forgive, /challenge\nzero principal privkey / zero PG/GW net access"]
    end

    subgraph LUDICS_STORE["Local Epistemic Design & PQ Plane"]
        JS["JsonlDesignStore + pq_custody\nmscvrt/flock .lock + .pid.uuid.tmp\nSLH-DSA FIPS-205 + Ed25519"]
    end

    %% Connections across Trust Boundaries
    N0 --> ENF
    ENF -->|"db_net: SERIALIZABLE SQL\nWITH RECURSIVE desc_m + LEFT JOIN"| PG
    ENF -->|"checkpoint_net: RemoteCheckpointClient\nPOST /checkpoint/anchor (fail-closed)"| CP
    ENF -->|"gateway_net: GET /audit/leases\ncross-check consumed vs executed"| GW
    GW -->|"gateway_net: make_http_revocation_checker\nGET /mandates/{id}/revoked (fail-closed)"| ENF
    ENF -->|"storage_net: RemoteStorageChallengeClient\n/vass/reserve, /commit, /forgive, /challenge (RED/PROVER)"| SV

    %% Crash-Limbo & Recovery State Transitions
    GW -->|"TX1 Burn Lease -> External Effect -> TX2 Log\nCrash before TX2 = crash_limbo_leases"| ENF
    ENF -->|"reconcile_checkpoints()\npush unanchored BookV2 tip"| CP

    %% Verification Gate Links
    PG --> N1
    CP --> N1
    GW --> N1
    SV --> N1
    JS --> N2
    N1 --> N2
```

## Trust Boundary Guarantees

1. **Zero Network Transitivity:** `storage-vass`, `tool-gateway`, `checkpoint-verifier`, and `postgres` sit on separate `internal: true` bridges (`storage_net`, `gateway_net`, `checkpoint_net`, `db_net`) and cannot reach one another. Only `enforcer` bridges all 4 internal networks.
2. **Out-of-Process Principal Key Sovereignty on Storage VASS:** `storage-vass` holds only the encrypted `storage.owner` keyfile and the pinned `STORAGE_PRINCIPAL_PUBLIC_KEY_HEX`. The principal private key never enters the container; `/vass/forgive` rejects owner/forged/replayed signatures with HTTP 403.
3. **Crash-Limbo Detection (SQLite & PostgreSQL):** `audit_book()` and `PostgresToolStore.find_crash_limbo_leases()` cross-check `tool_consumed_leases` against `bd_receipts` via SQL `LEFT JOIN`; any burned lease missing its receipt immediately marks `action_carroll_standing[action_id] = "CONFLICT"` and `off_the_books_clean = False`.
4. **Checkpoint Split-Brain Recovery:** If a crash occurs after `COMMIT` and before `_anchor_checkpoint_after_commit()`, `audit_book()` fails closed (`checkpoint_ok = False`) until `reconcile_checkpoints()` pushes the unanchored committed slice to `ExternalCheckpointVerifier`.
5. **Cross-Process Lock Safety:** `JsonlDesignStore` serializes writers via `.lock` OS file locks (`msvcrt.locking` on Windows, `fcntl.flock` on POSIX) and writes manifests to PID+UUID unique `.tmp` siblings before atomic `os.replace()`.
