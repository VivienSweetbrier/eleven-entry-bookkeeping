# Eleven-Entry Bookkeeping (`11E` / `11D`) — Deterministic Agent & Governance Ledger

**License:** GNU AGPL-3.0-or-later | **Core Dependencies:** Python 3.10+ stdlib (`sqlite3`, `hashlib`, `json`) + `cryptography` (`Ed25519`, `Scrypt`, `AES-256-GCM`)  
**Optional Runtime Dependencies:** `fastapi`, `uvicorn`, `httpx`, `psycopg[binary]` (`pip install -e ".[infra]"` for split-process HTTP/PostgreSQL services); Node.js (`node`) for `compiled_policy_gate.py` zero-import WebAssembly execution.  
**Author:** Christopher Vivian Duguay (*uh-oh! TECHNIQUE / Sweetbrier Lab, Winnipeg, MB*) — `hello@sweetbrier.si`

**The cryptography is the lock; determinism is the building.**  
Eleven-Entry Bookkeeping extends Luca Pacioli's double-entry arithmetic (1494) and Yuji Ijiri / Ian Grigg's triple-entry receipts into an **eleven-axis deterministic ledger** (`Axis 11 = forgiveness`) with **zero private-key custody**, **multi-hop capability-attenuating `Ed25519` delegation mandates**, **NIST FIPS 205 (`SLH-DSA-SHA2-128f`) post-quantum agility**, and a drop-in adapter for **Cathedral `v0.2` (`cathedralgov.com`) & `CGA-001` Governance Debt Registers**.

---

## Quickstart (30 Seconds)

```bash
# Core standalone install + dev test suite (zero external private repos required)
pip install -e ".[dev]"

# Optional: full split-process HTTP + PostgreSQL runtime dependencies
# pip install -e ".[infra,dev]"

# 1. Run the Booked Delegation Runtime + 6-Attack Adversarial Gauntlet (all 12 Rules & §9.1 Gateway)
python demo_booked_delegation.py

# 2. Run the Cathedral v0.2 + CGA-001 Governance-Coupled 11E Demo
python demo_cathedral_11e.py

# 3. Run the minimal v1 11-axis food-bank proof of concept
python demo.py

# 4. Run the standalone adversarial, delegation, VASS & NIST FIPS-205 KAT test suite
pytest -v
```

> **Note on optional tests:** Cross-repo monorepo tests and PostgreSQL `psycopg` tests automatically skip cleanly when optional dependencies (`psycopg[binary]`, `flask`, `node`) or sibling workspace repositories are not installed.

---

## The Eleven Canonical Axes (`ledger_v2.py`)

Every entry `EntryV2` is frozen at posting, sealed into a `SHA-256` hash-chained SQLite WAL table (`BEFORE UPDATE` and `BEFORE DELETE` abort triggers), and countersigned out-of-process by **party-held `Ed25519` keys** (`BookV2` stores **zero** private keys):

| Axis | Field | Invariant Enforced |
| :--- | :--- | :--- |
| **1** | `debit_account` | Registered origin account (`debit_account != credit_account`; wash transfers refused). |
| **2** | `credit_account` | Registered destination / escrow account. |
| **3** | `amount_minor` (+ `unit`) | Strictly positive integer minor units (`bool`, `float`, `0`, negatives refused). |
| **4** | `posted_at` | Timezone-aware UTC ISO-8601 timestamp. |
| **5** | `provenance` | Parent `entry_id` or `"GENESIS"`; must walk back acyclically to `"GENESIS"`. |
| **6** | `author` | Registered `party_id` whose `Ed25519` signature seals the common receipt. |
| **7** | `reason` | Non-empty stated purpose frozen at posting time. |
| **8** | `consent` (+ `signatures`) | Detached counterparty `Ed25519` signatures for every touched account owner (or verified terminal delegate). |
| **9** | `definition_version` | Content-addressed policy/term dictionary (`SHA-256` pinned; symmetric diffs catch added, removed, or redefined terms). |
| **10** | `momentum_minor` | Declared trajectory (projected next movement size along the provenance chain; enforced on child entries). |
| **11** | `forgiveness` | **`"owed"` \| `"settled"` \| `"forgiven"`** — tied to the atomic `obligations` conservation ledger blocking repeatable grace double-spends. |

---

## Cathedral `v0.2` & `CGA-001` Integration (`cathedral_11e_adapter.py`)

Designed to match Cathedral's (`cathedralgov.com`) exact `Python + cryptography (Ed25519) + SQLite` footprint without requiring invasive modifications to external Cathedral gate code:

1. **Pre-Execution Admissibility (`ActionOpProposal` $\to$ `Axis 11 = "owed"`):**
   - Verifies multi-hop `Ed25519` `DelegationMandate` chains (`Principal -> Orchestrator -> Worker Agent`) enforcing strict monotonic capability attenuation (spend ceiling, allowed accounts, expiry, pinned Axis-9 policy dictionaries, and append-only revocation).
   - Enforces SQLite nonce uniqueness + cumulative account spend quotas, booking Cathedral's Decision Receipt as an open `'owed'` reservation countersigned by **both** Proposer and Cathedral Gate.
2. **Post-Execution Accountability (`"settled"` or `"forgiven"`):**
   - Discharges the open reservation once-only on execution completion (`"settled"`), blocking authorization reuse and trajectory violations.
   - Enforces the **Express Forgiveness Guard**: an autonomous software agent (`is_software_agent=True`, `allow_forgiveness=False`) **cannot** self-forgive an aborted/unfulfilled reservation without the Principal's countersignature (or express `allow_forgiveness=True` across every mandate hop).
3. **External Anti-Rollback Checkpoint Verifier (`ExternalCheckpointVerifier` & `infra/services/checkpoint_service.py`):**
   - Verifies monotonic `(seq_no, chain_hash)` proofs out-of-process and rejects history rollback or tampering.
4. **Automated `CGA-001` Governance Debt Register (`generate_cga001_debt_register`):**
   - Deterministically inventories unclosed `'owed'` Decision Receipts, symmetric Axis-9 policy definition drift, and full `GENESIS` replay integrity into a `SHA-256`-sealed `CGA001DebtReport`.

---

## Repository Modules

- `11d-delegation.md` — Normative specification for **Booked Delegation** (§1–§9: authority seats, mandate lifecycle, 12 checker rules, prospective revocation, and §9.1 zero-ambient-authority boundary).
- `booked_delegation.py` & `demo_booked_delegation.py` — Working **Booked Delegation Enforcement Runtime** (`sweetbrier.si/11d/delegation`, §1–§9): all 5 authority seats, 8 lifecycle stages, 12 deterministic checker rules, monotonic server clock, cumulative budget/count/sliding-window rate caps across mandate chains, fresh-ID & fresh-key semantic duplicate rejection, restart-safe SQLite WAL `CapabilityProtectedTool` (§9.1 zero-ambient-authority gateway), prospective ancestor-propagating revocations, and sidecar-to-`BookV2` cryptographic parity audit.
- `compiled_policy_gate.py` & `policy_artifacts/` — Zero-import WebAssembly (`policy_artifacts/EMLQueueGate.wasm`, `policy_artifacts/EMLBayes1PLNegLogPost.wasm`) fail-closed policy gate with pinned SHA-256 provenance (`policy_artifacts/sofia_provenance_bundle.json`, `policy_artifacts/eml_all5_suite_receipt.json`) executed via Node.js V8 (`WebAssembly.instantiate(bytes, {})`).
- `ed25519_strict.py` — RFC 8032 strict Edwards25519 prime-order subgroup (`[L]A = O`, `[L]R = O`), canonical point encoding, and canonical scalar (`S < L`) verification guard wired across all ledger, mandate, checkpoint, PQ, and HTTP auth verifiers.
- `ledger_v2.py` — Production Eleven-Entry engine (`BookV2`, `EntryV2`, `PartyKeypair`, `Scrypt + AES-256-GCM` offline key backup ritual).
- `nf11_francotrope.py` — `FrancotropeBook` & `DelegationMandate` chains + 4-standard (`SYSCOHADA` / `CPA-IGRF` / `OQLF` / `PCG`) accounting crosswalk.
- `cathedral_11e_adapter.py` & `demo_cathedral_11e.py` — Cathedral `v0.2` + `CGA-001` sidecar adapter (atomic single-tx nonce/quota commits, conserved variable-cost settlements, authenticated persistent checkpoints, and structured Axis-7 premise provenance) and live CLI walkthrough.
- `causal_owned_storage_vass.py` & `CAUSAL_OWNED_STORAGE_VASS.md` — Causal Owned Storage VASS state machine enforcing conserved quota/slot invariants and Principal/Owner Ed25519 receipt verification.
- `ADDENDUM_CATHEDRAL_VASS_DUALITY.md` & `tests/test_cathedral_vass_joint.py` — Joint **Cathedral $\dashv$ Eleven-Entry $\times$ VASS** duality specification, Petri-net conservation proof ($\mathcal{N}_{\text{C11}}$, 6 linear place-invariants), Seam Hazards `H1–H5` regression suite, VASS tests `V1–V3`, and the 5-Shot Split-Key Joint Handshake Protocol.
- `infra/` (`infra/pg_backend.py`, `infra/services/`, `infra/postgres/`, `infra/Dockerfile.service`, `infra/docker-compose.yml`) — Split-process FastAPI trust-boundary services (`checkpoint_service`, `enforcer_service`, `tool_gateway_service`, `storage_vass_service`, `request_auth`, `key_custody`, `pq_custody`, `asgi_entrypoints`) and PostgreSQL 16 SERIALIZABLE storage mirror.
- `pq_ledger_v2.py` & `pq_slh_dsa_fips205.py` — Axis-9 crypto-agile Post-Quantum hybrid upgrade (`Ed25519 + NIST FIPS 205 SLH-DSA-SHA2-128f`, NIST ACVP KAT verified).
- `ledger.py` & `demo.py` — Minimal zero-dependency stdlib v1 proof of concept.
- `eleven-entry-bookkeeping-whitepaper.md` — Normative specification & architecture paper.
