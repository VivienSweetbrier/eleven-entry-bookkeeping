# Addendum I — Control Plane Meets Clearing Plane: Cathedral-OS, Eleven-Entry Bookkeeping, and Verification-Priced VASS Auditing

**Status:** Joint Integration Specification & Test Blueprint (Draft v1.0 for Bilateral Review)  
**Date:** December 15, 2026  
**Authors / Labs:** Christopher Vivian Duguay & Sofia Sweetbrier (*Sweetbrier Augmented Intelligence Lab*, `sweetbrier.si/11d`) — prepared for joint integration testing with Alexander J. Cisneros (*Cathedral*, `cathedralgov.com`)  
**Companion Specifications & Codebases:**
- **Eleven-Entry Bookkeeping (`11E` / `11D`):** [`eleven-entry-bookkeeping-whitepaper.md`](./eleven-entry-bookkeeping-whitepaper.md), [`ledger_v2.py`](./ledger_v2.py), [`nf11_francotrope.py`](./nf11_francotrope.py), [`cathedral_11e_adapter.py`](./cathedral_11e_adapter.py), [`demo_cathedral_11e.py`](./demo_cathedral_11e.py) (`v2.1.0`)
- **Cathedral (`v0.2` / `CGA-001`):** A. J. Cisneros, *Cathedral: Governance Discoveries From the Development of a Governance-Coupled Execution Architecture (Version 2.0)*, Zenodo (Dec 2, 2026), `https://doi.org/10.5281/zenodo.24735185`
- **VASS Verification-Priced Hardness:** S. Sweetbrier & C. Duguay, *Verification-Priced Hardness Beyond NP: Petri-Net Coverability, Ackermannian Reachability, and the Step-Horizon Asymmetry*, PARHDM Dossier #014 (Dec 7, 2026), `https://atechnique.github.io/vass-hardness/` (`vass_witness_benchmarks.json` SHA-256: `7b4ac7dd8e2627eee893c23ea61cc6132d72ba16c68ce89763611b477eaefb63`)  

**Attestation:** `probabilistic_structural` ($\Box$ Verified under Sweetbrier Master DAG — Node 0 $\to$ Node 1 $\to$ Node 2; 3/3 Circus Council Quorum: `sofia`, `hermes`, `sock`)

---

## 1. Executive Summary: Why Cathedral and Eleven-Entry Bookkeeping Are Exact Architectural Duals

**Cathedral-OS** and **Sweetbrier Eleven-Entry Bookkeeping (`11D`)** address opposite halves of the same autonomous-agent accountability problem:

* **Cathedral (Pre-Execution Control Plane)** governs *what an agent is permitted to do before side effects cross the runtime boundary*. Grounded in the principle $\text{Capability} \neq \text{Authority}$ (and classical execution-monitoring foundations: Saltzer & Schroeder 1975; Schneider 2000), it inserts a typed authorization gate ahead of execution:
  $$\text{Proposal} \longrightarrow \text{Admissibility} \longrightarrow \text{Authority} \longrightarrow \text{Execution} \longrightarrow \text{Receipt / Replay}.$$
* **Eleven-Entry Bookkeeping (`sweetbrier.si/11d`, Bilateral Clearing Plane)** governs *what a completed commitment or transfer may claim about itself across counterparties*. As stated in §5 of the `11D` specification:
  > *"Nothing in this specification constrains what agents may be built or what they may transact. It constrains only what a completed entry may claim about itself."*

Neither half replaces the other. A passive ledger cannot physically intercept an unauthorized tool invocation mid-flight; a single-process pre-execution gate whose signing secret resides inside the execution environment cannot by itself prevent self-attested history rewrites or enforce multi-party obligation conservation. Composed through [`cathedral_11e_adapter.py`](./cathedral_11e_adapter.py), they form a **Pre-Condition $\dashv$ Post-Condition Closure**:

| Structural Axis | **Cathedral-OS (Control Plane)** | **Eleven-Entry Bookkeeping (Clearing Plane)** | **Joint Composition (`cathedral_11e_adapter.py`)** |
| :--- | :--- | :--- | :--- |
| **Boundary Position** | **Upstream / Preventive:** gates typed `ActionOpProposal` execution before side effects occur. | **Downstream / Clearing:** deterministically validates 11-axis receipts across counterparties from `GENESIS`. | **Seam 1** opens `Axis 11 = "owed"` pre-flight; **Seam 2** discharges `"settled"` or `"forgiven"` post-flight. |
| **Authority Geometry** | **Vertical / Imperative:** Principal policy $\to$ Gate authority $\to$ Runtime executor. | **Horizontal / Bilateral:** every touched party holds an independent `Ed25519` key; multi-hop `DelegationMandate` attenuation. | Bilateral `(principal_party_id, gate_party_id)` countersignatures bind Gate admissibility to Principal delegation; ledger stores **zero** private keys. |
| **Key Custody Boundary** | `CathOS.pdf` (pp. 2, 13) identifies separating the Ed25519 signing key from the execution environment as its next required security boundary. | Rule 7 enforces zero host/cloud key custody (`PartyKeypair` + offline `Scrypt + AES-256-GCM` backup ritual). | Out-of-process Gate signer (`gate_server`) + out-of-process Principal/Agent signers (`gate_client`) + zero-key ledger & external verifier. |
| **Semantic Drift** | Tracks policy evolution and authority drift across runtime changes. | **Axis 9 (`definition_version`)**: content-addressed dictionary pinned per entry; symmetric diffs flag added/removed/redefined terms on read. | **Seam 4 (`CGA-001`)** deterministically inventories both unclosed `'owed'` reservations and Axis-9 policy drift into a SHA-256-sealed report. |
| **Reversal & Debt** | Blocks invalid/reused authorizations; defines **Governance Debt** (*decisions that cannot be verified, reconstructed, or justified*). | **Axis 11 (`forgiveness`)**: one-time bilateral append-only reversal (`owed \| settled \| forgiven`) with transactional `obligations` conservation. | Aborted reservations close only via Principal-signed or expressly authorized `ABORTED_FORGIVEN` (CCQ art. 2138 guard); orphaned `'owed'` items surface automatically as `UNSETTLED_DECISION_RECEIPT`. |
| **Verification Complexity** | Bounded developer test harness (`CathOS.pdf` Table 1: 8/8 local checks). | Linear `GENESIS` replay (`verify_book()` / `verify_francotrope_book()`) + SQLite WAL `UPDATE`/`DELETE` abort triggers. | Formal **VASS / Petri-net projection ($\mathcal{N}_{\text{C11}}$)** pairs $\mathcal{O}(Td)$ linear trace replay with $\mathcal{O}(|Tr| \cdot d)$ horizon-free conservation invariants ($\mathbf{w}^\top \Delta \le \mathbf{0}$). |

### Joint 4-Seam Architecture & Sweetbrier Master DAG Verification Gates

```mermaid
flowchart TD
    PROP["ActionOpProposal + Out-of-Process Ed25519 Sigs (Agent / Principal + Cathedral Gate)"]
    N0["Sweetbrier Node 0: Human Dignity Gate - Bilateral Axis 8 Consent, Attenuated DelegationMandate, CCQ 2138 Express Forgiveness Guard"]
    S1["Seam 1: Pre-Execution Admissibility (commit_signed_decision) - Nonce Burn + Spend Quota + Axis 11 = owed Reservation"]
    N1["Sweetbrier Node 1: Phenomenological Truth Gate - Axes 1-7, Pinned Axis 9 Policy Version, Structured Axis 7 Evidence Hash"]
    EXEC["Protected Tool Runtime (Isolated from Gate Key, Principal Key, and Checkpoint Disk)"]
    S2A["Seam 2a: Outcome EXECUTED (commit_signed_outcome) - Once-Only Axis 11 = settled Discharge"]
    S2B["Seam 2b: Outcome ABORTED_FORGIVEN - Principal-Countersigned Axis 11 = forgiven Release"]
    N2["Sweetbrier Node 2: Subsidiarity & Reversibility Gate - Zero-Key SQLite WAL Triggers, VASS Linear Invariants w^T Delta <= 0"]
    S3["Seam 3: ExternalCheckpointVerifier (Owned Disk Outside Runtime & Gate) - Forward Chain-Hash Continuity & Anti-Rollback"]
    S4["Seam 4: CGA-001 Governance Debt Register - Full GENESIS Replay + Open Owed Inventory + Symmetric Axis 9 Drift -> SHA-256 Report"]

    PROP --> N0
    N0 -->|"Pass"| S1
    N0 -->|"Missing Key / Escalated Mandate"| REJ["REFUSED (Exact Axis & Rule Named)"]
    S1 --> N1
    N1 -->|"Pass"| EXEC
    N1 -->|"Replay Nonce / Quota Breach / Unpinned Policy"| REJ
    EXEC -->|"Completed"| S2A
    EXEC -->|"Aborted"| S2B
    EXEC -->|"Crash / Timeout"| S4
    S2A --> N2
    S2B --> N2
    S1 --> S3
    N2 --> S3
    S3 --> S4
```

---

## 2. Formal Petri-Net / VASS Projection ($\mathcal{N}_{\text{C11}}, M_0$)

Following Definition 3.1 of the VASS Verification-Priced Hardness paper (*Verification-Priced Hardness Beyond NP*, Dec 7, 2026, p. 3), the conservation core of `CathedralElevenEntryLedger` projects cleanly onto a discrete Petri net (equivalently, a Vector Addition System with States, VASS).

Fix a tenant, a principal account/unit pair $(a, u)$, a pinned cumulative spend ceiling $Q_{\max} \in \mathbb{Z}_{>0}$, an active mandate set $\mathcal{M}$, and a catalog of admissible action-nonce slots $\mathcal{I} = \{1, \dots, N\}$ where each slot $i$ binds unique `(nonce_i, action_id_i)` and budget $b_i \in \mathbb{Z}_{>0}$. Cryptographic Ed25519 verification, Axis-5 provenance acyclicity, and Axis-9 dictionary pinning act as static transition-admission filters; monotonic mandate revocation acts as a 1-safe read-arc guard.

Define $\mathcal{N}_{\text{C11}} = (P, Tr, \mathrm{Pre}, \mathrm{Post}, M_0)$ of dimension $d = 4 + 5N + 2|\mathcal{M}|$:

### 2.1 Places $P$ and Initial Marking $M_0 \in \mathbb{Z}_{\ge 0}^d$

* **Shared account clearing places ($4$):**
  * $p_{\text{quota}}$ — remaining cumulative spend quota ($M_0 = Q_{\max}$),
  * $p_{\text{owed}}$ — active open escrow reservations ($M_0 = 0$),
  * $p_{\text{settled}}$ — cumulative `EXECUTED` settlements ($M_0 = 0$),
  * $p_{\text{forgiven}}$ — cumulative `ABORTED_FORGIVEN` audit counter ($M_0 = 0$).
* **Per-action 1-safe lifecycle & balance places ($5$ per $i \in \mathcal{I}$):**
  * $p^{\text{nonce}}_i$ — unburned single-use nonce token ($M_0 = 1$),
  * $p^{\text{burned}}_i$ — burned nonce record ($M_0 = 0$),
  * $p^{\text{rem}}_i$ — undischarged minor units for `dec-action_i` ($M_0 = 0$),
  * $p^{\text{open}}_i$ — 1-safe flag indicating `OPEN` obligation ($M_0 = 0$),
  * $p^{\text{closed}}_i$ — 1-safe flag indicating `SETTLED` or `FORGIVEN` closure ($M_0 = 0$).
* **Per-mandate revocation places ($2$ per $m \in \mathcal{M}$):**
  * $p^{\text{mand}}_m$ — active mandate token ($M_0 = 1$),
  * $p^{\text{rev}}_m$ — irreversibly revoked mandate record ($M_0 = 0$).

### 2.2 Transitions $Tr$ and Incidence Matrix $\Delta = \mathrm{Post} - \mathrm{Pre}$

On basis slice $\mathbf{p}_{i,m} = (p_{\text{quota}}, p_{\text{owed}}, p_{\text{settled}}, p_{\text{forgiven}} \mid p^{\text{nonce}}_i, p^{\text{burned}}_i, p^{\text{rem}}_i, p^{\text{open}}_i, p^{\text{closed}}_i \mid p^{\text{mand}}_m, p^{\text{rev}}_m)^\top$, with read-arc $\mathrm{Pre}[p^{\text{mand}}_m] = \mathrm{Post}[p^{\text{mand}}_m] = 1$ on delegated operations (net $0$ in $\Delta$):

| Transition | Joint Seam Semantics | $\mathrm{Pre}$ | $\mathrm{Post}$ | Incidence Column $\Delta(\cdot, t)$ |
| :--- | :--- | :--- | :--- | :--- |
| $t^{\text{res}}_i$ | Seam 1: `owed` reservation ($b_i$) | $(b_i,0,0,0 \mid 1,0,0,0,0 \mid 1,0)^\top$ | $(0,b_i,0,0 \mid 0,1,b_i,1,0 \mid 1,0)^\top$ | $(-b_i,+b_i,0,0 \mid -1,+1,+b_i,+1,0 \mid 0,0)^\top$ |
| $t^{\text{set}}_i$ | Seam 2a: `EXECUTED` settlement ($b_i$) | $(0,b_i,0,0 \mid 0,0,b_i,1,0 \mid 1,0)^\top$ | $(0,0,b_i,0 \mid 0,0,0,0,1 \mid 1,0)^\top$ | $(0,-b_i,+b_i,0 \mid 0,0,-b_i,-1,+1 \mid 0,0)^\top$ |
| $t^{\text{forg}}_i$ | Seam 2b: `ABORTED_FORGIVEN` ($b_i$) | $(0,b_i,0,0 \mid 0,0,b_i,1,0 \mid 1,0)^\top$ | $(b_i,0,0,b_i \mid 0,0,0,0,1 \mid 1,0)^\top$ | $(+b_i,-b_i,0,+b_i \mid 0,0,-b_i,-1,+1 \mid 0,0)^\top$ |
| $t^{\text{rev}}_m$ | `revoke_mandate(m)` | $(0,0,0,0 \mid 0,0,0,0,0 \mid 1,0)^\top$ | $(0,0,0,0 \mid 0,0,0,0,0 \mid 0,1)^\top$ | $(0,0,0,0 \mid 0,0,0,0,0 \mid -1,+1)^\top$ |

*(For variable-cost partial settlement $0 < s < b_i$ followed by slack release $r = b_i - s$, only the unforgiven/released slack $r$ returns to $p_{\text{quota}}$, while $s$ remains permanently in $p_{\text{settled}}$; see §5 Hazard 2.)*

### 2.3 Six Exact Linear Place-Invariants ($\mathbf{w}^\top \Delta \le \mathbf{0}$)

Every weight vector below satisfies $\mathbf{w}^\top \Delta = \mathbf{0}^\top$ (hence $\mathbf{w}^\top M_k = \mathbf{w}^\top M_0$ for all reachable markings $M_k$ across every horizon $k \in \mathbb{N}$), certifying horizon-free safety in $\mathcal{O}(|Tr| \cdot d)$ integer arithmetic operations:

1. **Cumulative Spend-Quota Conservation:** $\mathbf{w}_{\text{quota}} = (1, 1, 1, 0 \mid \mathbf{0} \mid \mathbf{0})^\top \implies M_k(p_{\text{quota}}) + M_k(p_{\text{owed}}) + M_k(p_{\text{settled}}) = Q_{\max}$. Any over-quota marking $M_{\text{bad}}$ with $M_{\text{bad}}(p_{\text{owed}}) + M_{\text{bad}}(p_{\text{settled}}) \ge Q_{\max} + 1$ satisfies $\mathbf{w}_{\text{quota}}^\top M_{\text{bad}} > \mathbf{w}_{\text{quota}}^\top M_0$, certifying **over-quota spend is uncoverable for all $T \in \mathbb{N}$**.
2. **Nonce Single-Use Conservation:** $\mathbf{w}_{\text{nonce}, i}$ ($1$ on $p^{\text{nonce}}_i, p^{\text{burned}}_i$) $\implies M_k(p^{\text{nonce}}_i) + M_k(p^{\text{burned}}_i) = 1$, blocking nonce reuse ($M(p^{\text{burned}}_i) \ge 2$) horizon-free.
3. **Once-Only Obligation Lifecycle:** $\mathbf{w}_{\text{life}, i}$ ($1$ on $p^{\text{nonce}}_i, p^{\text{open}}_i, p^{\text{closed}}_i$) $\implies M_k(p^{\text{nonce}}_i) + M_k(p^{\text{open}}_i) + M_k(p^{\text{closed}}_i) = 1$, blocking double-settlement, repeatable forgiveness, and post-settlement forgiveness horizon-free.
4. **Per-Action Principal Conservation:** $\mathbf{w}_{\text{val}, i}$ ($b_i$ on $p^{\text{nonce}}_i$, $1$ on $p^{\text{rem}}_i$, $b_i$ on $p^{\text{closed}}_i$) $\implies b_i M_k(p^{\text{nonce}}_i) + M_k(p^{\text{rem}}_i) + b_i M_k(p^{\text{closed}}_i) = b_i$, forcing $M_k(p^{\text{rem}}_i) = 0$ on closure.
5. **Escrow-to-Obligation Reconciliation (Signed P-Invariant):** $\mathbf{u}_{\text{escrow}}$ ($+1$ on $p_{\text{owed}}$, $-1$ on each $p^{\text{rem}}_i$) gives $M_k(p_{\text{owed}}) = \sum_{i \in \mathcal{I}} M_k(p^{\text{rem}}_i)$.
6. **Mandate Revocation Conservation:** $\mathbf{w}_{\text{mand}, m}$ ($1$ on $p^{\text{mand}}_m, p^{\text{rev}}_m$) $\implies M_k(p^{\text{mand}}_m) + M_k(p^{\text{rev}}_m) = 1$ (under monotonic timestamps; see §5 Hazard 4).

**Coverability vs. Reachability Alignment (VASS §3.1, p. 4):**
* **Safety Audits** (over-quota spend, nonce replay, double-discharge) are **Coverability** queries ($\neg \exists M' \ge M_{\text{bad}}$).
* **CGA-001 Debt-Free Reconciliation** (`debt_free == True`, requiring $M(p_{\text{owed}}) = 0$ and $M(p^{\text{rem}}_i) = M(p^{\text{open}}_i) = 0$ for all $i$) is an **Exact Reachability / Zero-Test** condition where residual obligation places must vanish identically.

---

## 3. Binding to the VASS Hardness Theorems

The VASS paper (*Verification-Priced Hardness Beyond NP*, Dec 7, 2026) supplies three formal theorems that explain **why** Cathedral's architecture and Eleven-Entry Bookkeeping need one another:

1. **Proposition 2.1 — Unconditional Separation Beyond $\mathsf{NP}$ and $\mathsf{PH}$ (pp. 2–3):**
   $$\mathsf{P} \subseteq \mathsf{NP} \cup \mathsf{coNP} \subseteq \mathsf{PH} \subseteq \mathsf{PSPACE} \subsetneq \mathsf{EXPSPACE} \subsetneq \mathbf{F}_3 \subsetneq \cdots \subsetneq \mathbf{F}_\omega.$$
   Even under $\mathsf{P} = \mathsf{NP}$, general Petri-net coverability ($\mathsf{EXPSPACE}$-complete) and reachability ($\mathbf{F}_\omega$/Ackermann-complete) admit no polynomial-time algorithms and no uniform polynomial-size witness schemes.

2. **Proposition 4.1 — The Step-Horizon & Witness-Length Dichotomy (pp. 5–6):**
   * **Regime (i) — Unary Bounded Horizon (`1^T`, $\mathsf{NP}$-complete):** Reconstructing whether a target marking $M$ was validly reached within $T$ atomic actions *without* the execution log is $\mathsf{NP}$-complete (Suite D 3-SAT reduction). Retaining the append-only SQLite WAL trace $\sigma = (e_1, \dots, e_T)$ ($\Theta(T \log |Tr|)$ disk) converts trace discovery into deterministic $\mathcal{O}(T \cdot d)$ sequential replay (`verify_francotrope_book()`). **Cathedral's Chronicle / 11E's hash-chained WAL turns a search bill into a predictable linear disk bill.**
   * **Regime (ii) — Succinct Binary Horizon (`bin(T)`, $\mathsf{PSPACE}$-hard):** When step counts are specified succinctly in binary (e.g., compressed macro-batches or exponentially long autonomous schedules over 1-safe control states such as nonce/mandate flags), bounded reachability is $\mathsf{PSPACE}$-hard even on 1-safe nets (Cheng–Esparza–Palsberg 1995).
   * **Regime (iii) — Horizon-Free Safety vs. Bounded Testing ($\mathsf{EXPSPACE}/\mathbf{F}_\omega$ vs. $\mathcal{O}(|Tr|\cdot d)$ Invariants):** Finite test harnesses up to depth $T_{\text{wall}}$ (such as `CathOS.pdf` Table 1's 8 local checks) are **strictly one-sided**: passing at depth $\le T_{\text{wall}}$ cannot distinguish global safety from a reachable violation at depth $> T_{\text{wall}}$ (cf. VASS Suite A `A2-ESCROW-OVERDRAW-NO`: depth-7 BFS is undecided across 452 states, whereas $\mathbf{w} = (1,1,1,1)$ certifies horizon-free impossibility in `32` ops; Suite C Lipton nets $\mathcal{L}_0$–$\mathcal{L}_3$ drive shortest covering paths from $6 \to 100 \to 2,124 \to 142,446$ steps from just 5 initial tokens). By designing $\mathcal{N}_{\text{C11}}$ as an **invariant-admitting net**, the joint Cathedral $\times$ 11E system gains $\mathcal{O}(|Tr| \cdot d)$ horizon-free safety certificates across all $T \in \mathbb{N}$.

3. **Section 6 — Owned Storage & Sovereign Custody (pp. 8–9):**
   Section 6 proves two operational requirements directly from Proposition 4.1:
   * **Custody of $\sigma$ and $\mathbf{w}$ IS custody of cheap verification.** Because the append-only trace $\sigma$ is the sole object collapsing unassisted state-space search into $\mathcal{O}(Td)$ replay, *"rented storage hosted by the entity under audit is not an independent book; it is a revocable lease."*
   * This gives a formal complexity-theoretic proof of **Cathedral's own stated #1 next security boundary (`CathOS.pdf` pp. 2, 13)**: if the execution environment holds either the Gate's `Ed25519` private key or sole custody of the Chronicle/checkpoint store, it can forge or truncate $\sigma$ and revoke cheap verification. Separating **(a) Principal/Agent out-of-process `Ed25519` keys**, **(b) Cathedral Gate out-of-process policy signer**, and **(c) `ExternalCheckpointVerifier` (`checkpoint_verifier_server.py`) on independent owned storage + local compute** is a *necessary condition* for the bookkeeping asymmetry to hold.

---

## 4. Strict Node 1 Scope-Honesty Guardrails & Upstream Semantic Boundary

To prevent category errors across both specifications, the joint test program explicitly enforces four scope boundaries:

1. **What $\mathcal{N}_{\text{C11}}$ Proves vs. Does Not Prove:**
   * *Proved horizon-free (once §5 Hazards 1–4 are patched and $Q_{\max}$ is pinned):* cumulative quota ceiling, single-use nonces, once-only obligation discharge, zero-remainder closure, and escrow-to-obligation equality.
   * *Not proved by the ledger alone:* OS/kernel mediation preventing an agent from bypassing Cathedral's wrapper to invoke external network/file APIs directly; off-ledger side-channel collusion; or factual truth of free-text prose inside `reason`.
2. **VASS §7 Open Gaps (Anti-Overclaim Clauses):**
   * **Not "post-$\mathsf{P}=\mathsf{NP}$ cryptography" (VASS §1, §7 Gap 1):** The live Cathedral $\times$ 11E stack uses `Ed25519` (and optional NIST FIPS 205 `SLH-DSA-SHA2-128f` in `pq_ledger_v2.py`) plus `SHA-256`—all classical/post-quantum primitives inside $\mathsf{NP}$. VASS formalizes the **state-transition audit asymmetry**, not a replacement signature scheme.
   * **Worst-case vs. typical-case complexity (VASS §7 Gap 2):** `CathedralElevenEntryLedger` is *deliberately* engineered to be invariant-admitting and linearly auditable (like VASS Suite A `A1/A2`), **not** Ackermann-hard to audit.
   * **Witness-materialisation boundary (VASS §7 Gap 3):** Any physical session executing $T$ Cathedral actions has an explicit trace of length $T$ (placing known-horizon positive discovery in $\mathsf{NP}$). Unconditional post-$\mathsf{NP}$ hardness governs horizon-free queries over general or adversarial nets without a trace-length promise.
3. **Upstream Epistemic Failure Mode — Premise-Induced Fabrication:**
   * A. J. Cisneros's companion work, *Premise-Induced Fabrication in Instruction-Tuned Language Models: A Reproducible Analysis of Allegation-Style Outputs (Version 1.0)* (Zenodo, 2026, `https://doi.org/10.5281/zenodo.19944128`), names an upstream LLM failure mode that sits *above* both Cathedral's Gate and 11E's ledger. *(Epistemic quarantine note: the PDF internals of `19944128` have not been audited in this draft; no empirical metrics or internal claims from that paper are asserted here.)*
   * Structurally, **syntactic admissibility + valid Ed25519 signatures + conserved spend quotas cannot verify whether an LLM-generated premise inside Axis 7 (`reason`) corresponds to external reality** (Cathedral's Axiom 4: $\text{Truth claims} \neq \text{Reality}$; $\text{Reality} = \text{final validator}$). What Cathedral $\times$ 11E *can* enforce is **non-silent attribution**: replacing raw free-text `reason` strings with structured canonical metadata carrying either a content-addressed `premise_evidence_sha256` (hash of the observed external artifact or prior `GENESIS`-rooted entry) or an explicit `premise_attestation: "UNVERIFIED_FREE_TEXT"` quarantine tag—preventing cryptographically signed receipts from disguising unverified premises as established facts.

---

## 5. Pre-Test Hardening Audit: Five Seam Hazards in `cathedral_11e_adapter.py`

A 3-seat read-only code audit of [`cathedral_11e_adapter.py`](./cathedral_11e_adapter.py), [`nf11_francotrope.py`](./nf11_francotrope.py), and [`ledger_v2.py`](./ledger_v2.py) surfaced **five concrete code-level seam hazards** that should be patched (or explicitly tested as red-team regression cases) during live Cathedral $\times$ 11E testing:

| # | Hazard & Exact Code Location | Root Cause | Concrete Impact on Joint Testing / VASS Invariants | Recommended Surgical Fix |
| :-: | :--- | :--- | :--- | :--- |
| **H1** | **Split-Transaction Nonce Burn & Unverified Draft Binding** (`cathedral_11e_adapter.py` L412–466) | `BookV2` runs SQLite in autocommit mode (`ledger_v2.py:650`). `post_francotrope()` commits its own `BEGIN IMMEDIATE` tx (L449), while `INSERT INTO cathedral_nonces` (L450–464) runs as a separate autocommit statement. Also, L421–425 only checks `entry_id` and `forgiveness == "owed"`—never verifying that `signed_draft.entry`'s account, amount, unit, policy, or reason match `proposal`. | A crash between L449 and L450 commits an immutable `'owed'` reservation without burning its nonce; multi-process Gate workers can race past the quota check (`RLock` is in-process only); a mismatched `proposal` vs. `signed_draft` can bypass quota lookup on the wrong account/unit. | Re-derive all canonical unsigned fields from `proposal` and assert exact equality against `signed_draft.entry`; execute nonce check + quota check + `entries`/`obligations` insert + nonce burn inside **one single `BEGIN IMMEDIATE` SQLite transaction**. |
| **H2** | **Axis-10 Exact-Momentum Trap & Partial-Settlement Quota Conservation Leak** (`cathedral_11e_adapter.py` L326–336, L385–404, L522–538) | (a) When `expected_settlement_minor is None`, L385–389 defaults `momentum_minor = proposal.budget_minor`, so any variable-cost tool authorized up to cap `B` that settles actual cost `C < B` is rejected by Axis-10 strict equality (`nf11_francotrope.py:854`). (b) If an obligation is partially settled for $s > 0$ (`PARTIAL`) and its unused slack $r = b - s$ is later forgiven (`nf11_francotrope.py:894` flips `status='FORGIVEN'`), `get_account_committed_minor()` (L336: `if r["status"] != "FORGIVEN"`) drops the already-settled $s$ from quota—**violating $\mathbf{w}_{\text{quota}}^\top \Delta \le \mathbf{0}$ by $+s$**. | Variable-cost tools fail on legitimate under-budget execution; spend `999` + forgive `1` resets quota accounting to `0`. | Allow `momentum_minor = None` for upper-bounded budget caps; compute `get_account_committed_minor()` as `sum(remaining_minor for OPEN/PARTIAL) + sum(settled_tranches from discharge_history_json)`, never erasing settled spend when remainder is forgiven. |
| **H3** | **Fail-Open, Unauthenticated, RAM-Only `ExternalCheckpointVerifier` & Crash Limbo** (`cathedral_11e_adapter.py` L101–234, L485–488) | `CheckpointAnchor` carries no Gate `Ed25519` signature; `submit_checkpoint()` accepts `entry_chain_proof=None` (L224–225) and blindly advances `_chain_hashes_by_seq`; `_history` lives only in Python RAM (lost on restart); `prepare_outcome_draft()` only admits `EXECUTED` or `ABORTED_FORGIVEN` with no crash-reconciliation state or `tool_output_sha256`. | Any unauthenticated caller can jump `seq_no` to `10^9` and permanently DoS the real Gate; restarting the verifier wipes anti-rollback state; post-`owed` / pre-`settled` crashes have no structured idempotency reconciliation hook. | Require Gate `Ed25519` signature over `CheckpointAnchor.anchor_sha256()`, persist checkpoints to append-only SQLite/disk, fail closed when `entry_chain_proof is None` past genesis, and attach `tool_idempotency_key` + `execution_receipt_sha256` on outcomes. |
| **H4** | **Timestamp Backdating, Mutable Quota Row, Missing Tool Attenuation & Replay Blind Spot** (`cathedral_11e_adapter.py` L80, L310–324, L397, L621–709) | `proposed_at_utc` feeds `posted_at` with no server-clock monotonicity check (`nf11_francotrope.py:725,745` tests revocation/expiry against `posted_at`); `set_account_spend_quota()` mutates `max_cumulative_minor` via `ON CONFLICT DO UPDATE` outside the signed append-only log; `DelegationMandate` does not yet constrain `tool_name`; `generate_cga001_debt_register()` does not cross-check `cathedral_nonces` against replayed entries. | An agent revoked at $T$ could backdate `proposed_at_utc = T - 1s` unless Cathedral's Gate enforces server UTC monotonicity; mutable quota ceilings break replayable $\mathbf{w}_{\text{quota}}$ verification; a read-only mandate on `acct.ops` could be reused for a write tool on `acct.ops`. | Enforce Gate server-clock bounds (`±30s` skew + monotonic `completed_at_utc >= dec.posted_at`); pin quota ceilings in immutable Axis-9 policy versions or signed entries; bind `allowed_tools` into policy/mandate checks; assert `cathedral_nonces` 1:1 parity in `generate_cga001_debt_register()`. |
| **H5** | **Raw Delimiter Interpolation & Unstructured Axis-7 Premises** (`cathedral_11e_adapter.py` L78, L93, L400, L511, L532) | L400 interpolates unsanitized `tool_name`, `nonce`, and `reason` into `[Cathedral:ActionOp={tool_name}\|nonce={nonce}] {reason}` with no delimiter sanitization and no distinction between artifact-backed evidence and LLM free-text claims. | Delimiter injection (`\|`, `]`) breaks downstream log parsers; premise-induced fabrication inside `reason` gets permanently sealed into SHA-256 receipts without an epistemic warning tag. | Serialize structured Axis-7 metadata via canonical JSON containing `premise_evidence_sha256` (optional) and explicit `premise_attestation` (`"ARTIFACT_HASHED"` vs. `"UNVERIFIED_FREE_TEXT"`). |

---

## 6. Joint Verification Matrix: Cathedral Table 1 (8 Checks) $\times$ 11E Rules $\times$ VASS Tests (V1–V3)

### 6.1 Crosswalk of Cathedral `CathOS.pdf` Table 1 Checks vs. 11E & VASS

| # | Cathedral Table 1 Check (`CathOS.pdf`) | 11E Rules Mapped | Current Status (`cathedral_11e_adapter.py`) | VASS Projection & Joint Live Integration Test Requirement |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Direct bypass blocked** | Rules 2, 7 (bilateral Gate Ed25519 + escrow) | Partial (ledger rejects unsigned/agent-only drafts) | Pre-place guard $p^{\text{gate}} \ge 1$. **Joint test:** invoke Cathedral protected executor directly without Gate token; assert Cathedral blocks execution *and* 11E `seq_no` is unchanged. |
| **2** | **Invalid action denied** | Rules 2, 3, 4, 7, 8 (types, mandate attenuation, Axis 9, quota) | Partial (mandate cap tested; quota breach & tool allowlist untested) | **VASS Suite A2/A4:** $\mathbf{w}^\top \Delta \le \mathbf{0}$ certifies over-quota impossibility horizon-free. **Joint test:** multi-op cumulative quota overflow, disallowed `tool_name`, and mid-session revoked mandate. |
| **3** | **Valid action authorized** | Rules 1–4, 6–8, 10, 11 (`owed` reservation + nonce burn) | Covered on happy path (subject to **H1** single-tx fix) | **VASS Regime I:** $t^{\text{res}}_i$ shifts $b_i$ from $p_{\text{quota}} \to p_{\text{owed}}$ conserving $\mathbf{w}_{\text{quota}}^\top M = Q_{\max}$. Bind Cathedral `decision_id` + `args_sha256` canonically. |
| **4** | **Authorized action executed** | Rules 5, 6, 7, 9, 10, 11 (`settled` / `forgiven` + CCQ 2138 guard) | Covered for exact full settle & abort guard (subject to **H2** variable-cost fix) | **VASS Suite A1:** $t^{\text{set}}_i$ / $t^{\text{forg}}_i$ discharges escrow in $\mathcal{O}(Td)$ linear replay. **Joint test:** exact settle, under-budget settle (`C < B`), and blocked agent self-forgiveness. |
| **5** | **Replay evidence written** | Rules 1, 10 (`SQLite WAL` + triggers + `CheckpointAnchor`) | Partial (`:memory:` SQLite only) | **VASS Regime I witness emission:** persist on-disk WAL DB, reopen cold, export joint evidence bundle (`export_audit_bundle()` + `cathedral_nonces` + signed `CheckpointAnchor` + `CGA001DebtReport`). |
| **6** | **Independent replay verified clean history** | Rules 1–11 (`verify_francotrope_book`, `ExternalCheckpointVerifier`, `CGA-001`) | Partial (same-process; missing nonce parity check **H4**) | **VASS §6 Owned Storage & Local Compute:** run a **cold-start zero-key verifier process** against persisted DB + Cathedral's `checkpoint_verifier_server.py` + verify 1:1 `cathedral_nonces` parity. |
| **7** | **Tampered history rejected** | Rules 1, 10, Seam 3 (anti-rollback + fork detection) | Partial (seq rollback & Axis-9 drift only; **H3** proof-skip open) | Out-of-band tamper battery: drop SQLite triggers & mutate `entries`/`obligations`/`cathedral_nonces`; inject equivocation fork at equal `seq_no`; corrupt intermediate `entry_chain_proof`; test wrong `gate_pubkey_sha256`. |
| **8** | **Reused authorization blocked** | Rules 1, 11, Seam 1 (`cathedral_nonces` + one-time discharge) | Partial (nonce replay & post-`FORGIVEN` reuse tested; post-`SETTLED` & concurrency untested) | **1-Safe Token Conservation ($\mathbf{w}_{\text{nonce}, i}, \mathbf{w}_{\text{life}, i}$):** test second `EXECUTED` outcome under fresh `outcome_entry_id`, 8-thread concurrent nonce/outcome race, and replaying a closed Cathedral token at the executor. |

### 6.2 Three VASS-Specific Joint Tests (Target Suite: `tests/test_cathedral_vass_joint.py`)

Anchored directly to Dossier #014 (`atechnique_site/vass-hardness/data/compile_vass_hardness_witnesses.py`):

1. **Test V1 — Live Session $\to$ VASS Projection & Regime I Replay Parity (Suite A1):**
   Compile a live Cathedral $\times$ 11E session log into $\mathcal{N}_{\text{C11}}$ over `(p_quota, p_owed, p_settled, p_forgiven, p_nonce_i, ...)` and replay $\sigma$ in $\mathcal{O}(T \cdot d)$ operations, asserting bit-exact terminal marking equality against SQLite `obligations` and `get_account_committed_minor()`.
2. **Test V2 — Bounded-Depth Search vs. Horizon-Free Linear Invariant Audit (Suite A2/A4 & Prop. 4.1):**
   Run depth-bounded unassisted search (`max_depth = k`) against over-quota (`p_owed + p_settled > Q_max`) and double-discharge targets to confirm bounded search returns `undecided` (one-sided), then evaluate $\mathbf{w}_{\text{quota}}^\top \Delta \le \mathbf{0}$ and $\mathbf{w}_{\text{life}, i}^\top \Delta \le \mathbf{0}$ in $\mathcal{O}(|Tr| \cdot d)$ operations to certify horizon-free impossibility across all $T \in \mathbb{N}$ (even when paired with an unbounded monotonic `seq_log` place via subspace invariants + Karp–Miller $\omega$-tree, matching `A4-UNBOUNDED-VAULTCAP-NO`).
3. **Test V3 — Negative-Control Mutation / Invariant-Drop Alarm (Suite B/C Counterexample):**
   Mutate **one** load-bearing guard in $\mathcal{N}_{\text{C11}}$ (e.g., inject **H2**'s partial-settle-then-forgive quota leak, or remove 1-safe nonce burn) and run the Karp–Miller coverability tree; assert an $\omega$-acceleration node immediately appears (`is_bounded = False`, `overdraw_coverable = True`), proving mechanically that losing linear conservation re-opens unbounded exploit trajectories.

---

## 7. The 15-Minute Split-Key Joint Handshake Protocol ("1 Green + 4 Red")

To test Cathedral and Eleven-Entry Bookkeeping together with **zero cloud accounts, zero shared private keys, and zero invasive edits**, run two separate local Python processes exchanging three canonical JSON envelopes over localhost (`127.0.0.1`) or a shared directory:

* **Process A (Cathedral Gate — Alexander):** Generates **only** `gate_kp` (private key never leaves Process A). Publishes `gate_public_key_hex`, `allowed_tools`, and max server clock skew (`±30s`).
* **Process B (11D Ledger + Principal/Agent — Christopher):** Generates `principal_kp` and `agent_kp`, initializes `CathedralElevenEntryLedger(db_path="handshake.db")` with quota `1,000` minor units, and registers a signed `DelegationMandate` (`principal -> agent`, `max = 1,000`, `allow_forgiveness = False`).
* **Wire Envelopes:**
  1. `draft_envelope.json` — `proposal` + canonical unsigned `EntryV2` + `receipt_sha256` + Agent detached Ed25519 signature.
  2. `gate_verdict.json` — `ALLOW | DENY` + Gate server UTC timestamp + Gate detached Ed25519 signature over `SWEETBRIER_11D_V2| + receipt_sha256`.
  3. `outcome_checkpoint.json` — post-execution outcome + signed `CheckpointAnchor` + `CGA001DebtReport`.

### The 5-Shot Seam Gauntlet

1. **Shot 1 (GREEN — Bilateral Split-Key Round-Trip, 2 min):** Propose `budget = 500`, `nonce = "n-001"`, allowlisted tool $\to$ Process A validates policy/clock/tool and returns detached Gate signature $\to$ Process B commits `owed` $\to$ deterministic stub tool runs and emits `tool_output_sha256` $\to$ bilateral `EXECUTED` settlement for `500` $\to$ checkpoint anchored $\to$ assert `debt_report.debt_free == True`.
2. **Shot 2 (RED — Replay & Proposal-Mismatch Probe, 2 min):** Replay `nonce = "n-001"` under a fresh `action_id`, AND pair a `proposal` naming `acct.sandbox` with a `signed_draft` touching `acct.principal.ops`. Assert hard refusal at both Gate and 11D (**tests H1**).
3. **Shot 3 (RED — Under-Budget Variable Spend & Quota Conservation Probe, 3 min):** Reserve `budget = 1,000`, stub tool spends `350`, attempt `EXECUTED` settlement (`350`) + unused slack release (`650`), and inspect `get_account_committed_minor()`. Assert spent `350` remains conserved and cannot be wiped to `0` (**tests H2 & VASS $\mathbf{w}_{\text{quota}}$**).
4. **Shot 4 (RED — Crash Limbo + Backdated Revoked Mandate, 3 min):** Commit `owed` (`act-004`), simulate harness crash (omit outcome), run `generate_cga001_debt_register()` $\to$ assert `debt_free == False` with `UNSETTLED_DECISION_RECEIPT`, and assert Agent self-forgiveness fails (`CCQ art. 2138`). Next, Principal revokes Agent's mandate at $T$; Agent submits `proposed_at_utc = T - 1s` $\to$ assert Cathedral Gate's server clock rejects it before signing (**tests H3 & H4**).
5. **Shot 5 (RED — Premise-Induced Fabrication Canary, 2 min):** Submit a syntactically valid proposal whose `reason` cites a fabricated artifact (`"Per signed PO #FAKE-404"`) with a missing/mismatched `premise_evidence_sha256`. Assert Gate refuses silent promotion (either `DENY` or explicit `UNVERIFIED_FREE_TEXT` quarantine tag) (**tests H5 & §4**).

### Joint Cryptographic Handshake Receipt (Minutes 13–15)

Both teams compute `SHA-256` over the canonical JSON tuple:
```json
{
  "gate_pubkey_sha256": "<64-hex>",
  "tip_chain_hash": "<64-hex>",
  "debt_report_sha256": "<64-hex>",
  "shot_results": ["GREEN_PASS", "RED_BLOCKED", "RED_CONSERVED", "RED_BLOCKED", "RED_QUARANTINED"]
}
```
Identical 64-hex digests independently reproduced on both machines verify end-to-end split-key Cathedral $\times$ Eleven-Entry integration with zero cloud custody.

---

## 8. References & Provenance

1. **Cisneros, A. J. (2026, Dec 2).** *Cathedral: Governance Discoveries From the Development of a Governance-Coupled Execution Architecture (Version 2.0).* Zenodo. `https://doi.org/10.5281/zenodo.24735185`
2. **Cisneros, A. J. (2026).** *Premise-Induced Fabrication in Instruction-Tuned Language Models: A Reproducible Analysis of Allegation-Style Outputs (Version 1.0).* Zenodo. `https://doi.org/10.5281/zenodo.19944128` *(cited strictly at architectural boundary; PDF internals not yet audited)*
3. **Duguay, C. V. (2026, Oct 30 / Nov 14).** *Eleven-Entry Bookkeeping: A Trust Addendum for Agent Economies.* Sweetbrier Augmented Intelligence Lab, `https://sweetbrier.si/11d` (`VivienSweetbrier/eleven-entry-bookkeeping`, `v2.1.0`).
4. **Sweetbrier, S., & Duguay, C. (2026, Dec 7).** *Verification-Priced Hardness Beyond NP: Petri-Net Coverability, Ackermannian Reachability, and the Step-Horizon Asymmetry.* PARHDM Dossier #014, `https://atechnique.github.io/vass-hardness/` (ORCID `0009-0006-8693-6839`; `vass_witness_benchmarks.csv` SHA-256: `3715b41b689bba0b34b114d2dda571cdfdd7c75e4eea4ee8149d5830ed17cff4`; `vass_witness_benchmarks.json` SHA-256: `7b4ac7dd8e2627eee893c23ea61cc6132d72ba16c68ce89763611b477eaefb63`).
5. **Classical Foundations Cited Across Both Frameworks:** Saltzer & Schroeder (1975), *Proc. IEEE*; Lipton (1976), Yale TR 62; Rackoff (1978), *TCS*; Lamport (1978), *CACM*; Cheng, Esparza & Palsberg (1995), *TCS*; Schneider (2000), *ACM TISSEC*; Josefsson & Liusvaara (2017), *RFC 8032 (EdDSA)*; Leroux & Schmitz (2019), *LICS*; Czerwiński & Orlikowski (2021), *FOCS*; Leroux (2021), *FOCS*.
