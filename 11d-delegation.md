# Booked Delegation: Authority Handoff Addendum to Eleven-Entry Bookkeeping

**Version:** 0.1 draft  
**Purpose:** Record when responsibility-bearing work is delegated to an LLM or other agent, under what authority, and how that authority ends.

## 1. The distinction

A conventional agent log begins with an action: the model proposed or executed something, a gate allowed or denied it, and a receipt was produced.

Booked delegation begins one step earlier, with the human or institutional act that made the machine action permissible. It asks:

1. Who had authority before the handoff?
2. Exactly what operational authority was granted?
3. To which identified delegate, model, configuration, tools, data, counterparties, and limits?
4. Who could pause, veto, revoke, or release the result?
5. What actually happened?
6. Who reviewed and accepted or rejected the outcome?
7. When did the delegate's authority expire or return?
8. Who remains accountable, and how was the obligation discharged?

The eleven-entry ledger can carry these records. The delegation protocol supplies their semantics.

## 2. Authority is not one thing

A mandate must distinguish at least five seats:

- **Decision authority:** who decides that the work should be done and on what terms.
- **Execution authority:** who or what may perform specified operations.
- **Release authority:** who may allow a result to leave the system or produce an external effect.
- **Accountability:** the named human or office that answers for the delegation and its consequences.
- **Record custody:** who keeps the book, ideally neither delegator nor delegate.

Delegation normally grants bounded execution authority. It does not automatically transfer accountability. An LLM cannot become the accountable seat merely because it selected the words, tool call, price, recipient, or timing.

| Phase | Decision authority | Execution authority | Release authority | Accountability |
|---|---|---|---|---|
| Before handoff | Principal | Principal | Principal | Principal |
| During mandate | Principal, within the mandate's terms | Delegate, only inside scope | Principal or named reviewer, unless expressly delegated | Principal or another named accountable office |
| After expiry, revocation, or completion | Principal | Returned or extinguished | Principal or named reviewer | Principal or named accountable office until discharge |

A mandate may allocate these seats differently, but it may not leave them implicit.

## 3. The mandate

No consequential delegated act is authorized by a chat impression. It is authorized by a signed mandate created before execution.

A mandate contains:

```text
mandate_id
parent_mandate_id              nullable; required for subdelegation
principal_id / office
delegator_id
delegate_id
delegate_type                  human | llm | agent_system | tool
model_id + version             when applicable
configuration_hash             prompts, tools, policies, and runtime settings
custodian_id
accountable_party_id
reviewer_id / release_authority_id
objective
instructions_hash + sealed location
allowed_actions[]
forbidden_actions[]
allowed_tools[]
allowed_data_classes[]
allowed_counterparties[]
jurisdiction / venue
budget_cap + unit
rate_and_count_limits
valid_from / valid_until
review_gates[]
subdelegation_policy
revocation_conditions
escalation_contact
required_evidence[]
definition_version
signatures[]
```

The instructions themselves may be sealed for privacy. Their hash, version, custodian, and disclosure rule may not be omitted. Otherwise the book proves that *some* instructions existed while making their content conveniently unrecoverable.

## 4. Lifecycle

### 4.1 Proposed

A mandate is drafted but confers no authority.

### 4.2 Issued

The principal or authorized delegator signs the mandate. Issuance records the exact scope and the accountable seat.

### 4.3 Bound and activated

For a human delegate, activation requires signed acceptance.

For an LLM, the system must not pretend the model has given legal consent. Activation instead binds the mandate to a specific model, version, configuration hash, tool set, credential set, and runtime enforcement point, then emits an activation receipt. A model or configuration change outside the mandate requires amendment or a new mandate.

### 4.4 Action proposed

Each consequential action records:

```text
action_id
mandate_id
actor_id
proposed_action
parameters_hash
artifact_hash                  when an artifact is involved
counterparty
expected_external_effect
estimated_cost
authority_check_result
gate_decision                  proceed | pause | veto | escalate
gate_decider_id
```

Approval binds the exact action and artifact. Changing the recipient, amount, text, file, tool, or material parameter invalidates the approval.

### 4.5 Executed

Execution records the tool or external system used, its receipt or transaction identifier, timestamp, actual cost, and result hash. A delegate's claim that something happened is not itself an execution receipt.

### 4.6 Returned and reviewed

The result returns to the named reviewer or principal, who records one of:

- accepted;
- accepted with remediation;
- rejected;
- incident opened;
- unable to verify.

Approval without inspection must be recorded as approval without inspection. If the mandate requires inspection, that approval is invalid rather than merely regrettable.

### 4.7 Suspended, revoked, or expired

Suspension and revocation are signed, timestamped, prospective entries. They do not rewrite earlier authority. The mandate must state what happens to in-flight actions: complete, halt at the next safe boundary, or escalate for human release.

Expiry is automatic. Silence does not renew a mandate.

### 4.8 Discharged

Discharge closes the obligation created by the mandate or action. It may occur through satisfactory completion, settlement, compensation, adjudication, or forgiveness.

Forgiveness can discharge a claim after a failure or breach. It cannot retroactively create authority that did not exist, convert an unauthorized act into an authorized one, or erase the incident from the book.

## 5. Subdelegation

A delegate may subdelegate only when the parent mandate expressly permits it.

Every child mandate must be narrower than or equal to its parent in every dimension:

- actions;
- tools;
- data;
- counterparties;
- budget;
- rate and count;
- time;
- jurisdiction;
- release authority.

A child mandate cannot extend its own expiry, enlarge its budget, weaken a review gate, or transfer accountability to a model or tool. The full parent chain must remain walkable to the accountable principal or office.

## 6. Checker rules

A conforming checker refuses or flags:

1. Execution without an active mandate.
2. Execution outside the mandate's action, tool, data, counterparty, budget, rate, jurisdiction, or time scope.
3. A model, configuration, credential, or tool-set change not covered by the mandate.
4. Approval applied to a changed artifact or changed action parameters.
5. Subdelegation broader than its parent.
6. Execution after revocation or expiry, subject only to the mandate's explicit in-flight rule.
7. A required review recorded without the required inspection evidence.
8. Duplicate execution under fresh action identifiers.
9. A successful outcome used to launder an unauthorized act.
10. Forgiveness used to erase, rather than discharge, a breach.
11. A missing external execution receipt where the mandate requires one.
12. An accountability seat assigned to an LLM, tool, unnamed team, or the record custodian by default.

## 7. Relation to the eleven axes

The existing axes remain useful:

- **Debit and credit** can represent the movement of an obligation or value.
- **Amount** bounds financial exposure where money is involved.
- **Provenance** links mandate, action, result, review, and discharge.
- **Author** identifies who made each entry.
- **Reason** freezes the stated purpose.
- **Consent** records the relevant parties' signatures.
- **Definition version** prevents silent changes in the meaning of authority, completion, or discharge.
- **Momentum** can declare the expected next step or trajectory.
- **Forgiveness** discharges an obligation once, without deleting its history.
- **Receipt and hash chain** make the recorded sequence tamper-evident.

What the substrate did not supply was the mandate grammar: scope, expiry, revocation, model binding, review gates, subdelegation limits, and the before/during/after allocation of authority. That is this addendum's job.

## 8. Worked example: delegated email

**Before:** Christopher holds decision, execution, release, and accountability.

**Mandate:** Dash may research recipients and draft an email. Dash may not send it, alter the recipient after approval, or reuse the approval for revised text.

**During:** Dash holds bounded execution authority for research and drafting. Christopher retains release authority and accountability. The draft is identified by hash.

**Review:** Christopher sees the exact recipient, subject, body, and attachments. Approval binds that hash.

**Execution:** The send action records the approved hash, actual recipient, timestamp, and mail-system receipt.

**After:** Dash's authority for that send is extinguished. Christopher reviews the delivery record. The obligation is discharged, or an incident is opened if the recipient or text differed.

The important record is not merely “an email was sent.” It is that drafting was delegated, sending was not delegated until exact approval, and accountability never moved into the model.

## 9. Limits stated plainly

1. **Completeness:** The book proves the integrity of recorded entries. Without a mandatory enforcement point, it does not prove that no off-book action occurred.
2. **Identity:** Signatures prove control of keys, not by themselves the legal identity or authority of the key holder.
3. **Judgement:** A valid mandate and a signed gate receipt do not prove the decision was wise or the gate was right.
4. **Model behaviour:** Binding a mandate to a model and configuration does not make the model's internal reasoning transparent.
5. **Law:** The protocol creates evidence and allocates responsibility operationally. It does not by itself settle statutory liability.

Those limits are part of the specification, not footnotes to be discovered later.
