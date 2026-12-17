# Eleven-Entry Bookkeeping (`11E` / `11D`) — Deterministic Agent & Governance Ledger

**License:** GNU AGPL-3.0-or-later | **Dependencies:** Python 3.10+ stdlib (`sqlite3`, `hashlib`, `json`) + `cryptography` (`Ed25519`, `Scrypt`, `AES-256-GCM`)  
**Author:** Christopher Vivian Duguay (*uh-oh! TECHNIQUE / Sweetbrier Lab, Winnipeg, MB*) — `hello@sweetbrier.si`

**The cryptography is the lock; determinism is the building.**  
Eleven-Entry Bookkeeping extends Luca Pacioli's double-entry arithmetic (1494) and Yuji Ijiri / Ian Grigg's triple-entry receipts into an **eleven-axis deterministic ledger** (`Axis 11 = forgiveness`) with **zero private-key custody**, **multi-hop capability-attenuating `Ed25519` delegation mandates**, **NIST FIPS 205 (`SLH-DSA-SHA2-128f`) post-quantum agility**, and a drop-in adapter for **Cathedral `v0.2` (`cathedralgov.com`) & `CGA-001` Governance Debt Registers**.

---

## Quickstart (30 Seconds)

```bash
pip install cryptography pytest

# 1. Run the Booked Delegation Runtime + 6-Attack Adversarial Gauntlet (all 12 Rules & §9.1 Gateway)
python demo_booked_delegation.py

# 2. Run the Cathedral v0.2 + CGA-001 Governance-Coupled 11E Demo
python demo_cathedral_11e.py

# 3. Run the minimal v1 11-axis food-bank proof of concept
python demo.py

# 4. Run the full adversarial, delegation, VASS & NIST FIPS-205 KAT test suite
pytest -v
```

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

Designed to match Cathedral's (`cathedralgov.com`) exact `Python + cryptography (Ed25519) + SQLite` footprint with zero invasive changes to `gate_core.py`:

1. **Pre-Execution Admissibility (`ActionOpProposal` $\to$ `Axis 11 = "owed"`):**
   - Verifies multi-hop `Ed25519` `DelegationMandate` chains (`Principal -> Orchestrator -> Worker Agent`) enforcing strict monotonic capability attenuation (spend ceiling, allowed accounts, expiry, pinned Axis-9 policy dictionaries, and append-only revocation).
   - Enforces SQLite nonce uniqueness + cumulative account spend quotas, booking Cathedral's Decision Receipt as an open `'owed'` reservation countersigned by **both** Proposer and Cathedral Gate.
2. **Post-Execution Accountability (`"settled"` or `"forgiven"`):**
   - Discharges the open reservation once-only on execution completion (`"settled"`), blocking authorization reuse and trajectory violations.
   - Enforces the **Express Forgiveness Guard**: an autonomous software agent (`is_software_agent=True`, `allow_forgiveness=False`) **cannot** self-forgive an aborted/unfulfilled reservation without the Principal's countersignature (or express `allow_forgiveness=True` across every mandate hop).
3. **External Anti-Rollback Checkpoint Verifier (`ExternalCheckpointVerifier`):**
   - Counterpart to `checkpoint_verifier_server.py`: verifies monotonic `(seq_no, chain_hash)` proofs out-of-process and rejects history rollback or tampering.
4. **Automated `CGA-001` Governance Debt Register (`generate_cga001_debt_register`):**
   - Deterministically inventories unclosed `'owed'` Decision Receipts, symmetric Axis-9 policy definition drift, and full `GENESIS` replay integrity into a `SHA-256`-sealed `CGA001DebtReport`.

---

## Repository Modules

- `booked_delegation.py` & `demo_booked_delegation.py` — Working **Booked Delegation Enforcement Runtime** (`sweetbrier.si/11d/delegation`, §1–§9): all 5 authority seats, 8 lifecycle stages, 12 deterministic checker rules, monotonic server clock, cumulative budget/count/sliding-window rate caps across mandate chains, fresh-ID & fresh-key semantic duplicate rejection, restart-safe SQLite WAL `CapabilityProtectedTool` (§9.1 zero-ambient-authority gateway), prospective ancestor-propagating revocations, and sidecar-to-`BookV2` cryptographic parity audit.
- `ledger_v2.py` — Production Eleven-Entry engine (`BookV2`, `EntryV2`, `PartyKeypair`, `Scrypt + AES-256-GCM` offline key backup ritual).
- `nf11_francotrope.py` — `FrancotropeBook` & `DelegationMandate` chains + 4-standard (`SYSCOHADA` / `CPA-IGRF` / `OQLF` / `PCG`) accounting crosswalk.
- `cathedral_11e_adapter.py` & `demo_cathedral_11e.py` — Cathedral `v0.2` + `CGA-001` sidecar adapter (atomic single-tx nonce/quota commits, conserved variable-cost settlements, authenticated persistent checkpoints, and structured Axis-7 premise provenance) and live CLI walkthrough.
- `ADDENDUM_CATHEDRAL_VASS_DUALITY.md` & `tests/test_cathedral_vass_joint.py` — Joint **Cathedral $\dashv$ Eleven-Entry $\times$ VASS** duality specification, Petri-net conservation proof ($\mathcal{N}_{\text{C11}}$, 6 linear place-invariants), Seam Hazards `H1–H5` regression suite, VASS tests `V1–V3`, and the 5-Shot Split-Key Joint Handshake Protocol.
- `pq_ledger_v2.py` & `pq_slh_dsa_fips205.py` — Axis-9 crypto-agile Post-Quantum hybrid upgrade (`Ed25519 + NIST FIPS 205 SLH-DSA-SHA2-128f`, NIST ACVP KAT verified).
- `ledger.py` & `demo.py` — Minimal zero-dependency stdlib v1 proof of concept.
- `eleven-entry-bookkeeping-whitepaper.md` — Normative specification & architecture paper.
