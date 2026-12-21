-- =============================================================================
-- Eleven-Entry Bookkeeping (11D) Production PostgreSQL 16 Schema
-- Attestation: probabilistic_structural (Sweetbrier Master DAG Nodes 0, 1, 2)
-- Invariants:
--   1. STRICT BIGINT minor-unit money columns (ZERO FLOAT/REAL/DOUBLE columns)
--   2. Append-only BEFORE UPDATE OR DELETE mutation-forbidding triggers
--   3. Concurrency-immune ON CONFLICT idempotency & least-privilege DB roles
-- =============================================================================

CREATE OR REPLACE FUNCTION fn_forbid_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'append-only table %: % forbidden', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'check_violation';
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION fn_guard_bd_meta_mutation()
RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'append-only table bd_meta: DELETE forbidden'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.meta_key = 'schema_version' AND NEW.meta_val IS DISTINCT FROM OLD.meta_val THEN
        RAISE EXCEPTION 'bd_meta schema_version is immutable'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.meta_key IN ('last_server_ts', 'last_server_clock_utc') AND (NEW.meta_val::timestamptz < OLD.meta_val::timestamptz) THEN
        RAISE EXCEPTION 'bd_meta monotonic clock rollback forbidden (% < %)', NEW.meta_val, OLD.meta_val
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION fn_guard_obligations_mutation()
RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'append-only table obligations: DELETE forbidden'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.status IN ('SETTLED', 'FORGIVEN') THEN
        RAISE EXCEPTION 'obligations terminal row (%) cannot be modified', OLD.status
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.principal_minor IS DISTINCT FROM OLD.principal_minor THEN
        RAISE EXCEPTION 'obligations principal_minor is immutable'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.discharged_minor < OLD.discharged_minor THEN
        RAISE EXCEPTION 'obligations discharged_minor cannot regress'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION fn_guard_bd_actions_mutation()
RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'append-only table bd_actions: DELETE forbidden'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.status IN ('DISCHARGED', 'DISCHARGED_BREACH') THEN
        RAISE EXCEPTION 'bd_actions terminal row (%) cannot be modified', OLD.status
            USING ERRCODE = 'check_violation';
    END IF;
    IF (OLD.status <> 'LEASED' AND NEW.status = 'LEASED')
        OR (OLD.status IN ('REVIEWED_ACCEPTED', 'REVIEWED_FLAGGED', 'HALTED') AND NEW.status = 'EXECUTED')
        OR (OLD.status = 'REVIEWED_FLAGGED' AND NEW.status NOT IN ('REVIEWED_FLAGGED', 'DISCHARGED', 'DISCHARGED_BREACH'))
        OR (OLD.status = 'HALTED' AND NEW.status NOT IN ('HALTED', 'DISCHARGED_BREACH')) THEN
        RAISE EXCEPTION 'bd_actions invalid status downgrade (% -> %) forbidden', OLD.status, NEW.status
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.mandate_id IS DISTINCT FROM OLD.mandate_id
        OR NEW.semantic_fingerprint IS DISTINCT FROM OLD.semantic_fingerprint
        OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
        OR NEW.lease_id IS DISTINCT FROM OLD.lease_id
        OR NEW.tool_name IS DISTINCT FROM OLD.tool_name
        OR NEW.proposed_action IS DISTINCT FROM OLD.proposed_action
        OR NEW.counterparty IS DISTINCT FROM OLD.counterparty
        OR NEW.parameters_hash IS DISTINCT FROM OLD.parameters_hash
        OR NEW.artifact_hash IS DISTINCT FROM OLD.artifact_hash
        OR NEW.estimated_cost_minor IS DISTINCT FROM OLD.estimated_cost_minor
        OR NEW.unit IS DISTINCT FROM OLD.unit
        OR NEW.leased_at IS DISTINCT FROM OLD.leased_at
        OR NEW.lease_expires_at IS DISTINCT FROM OLD.lease_expires_at
        OR NEW.owed_entry_id IS DISTINCT FROM OLD.owed_entry_id
        OR NEW.owed_amount_minor IS DISTINCT FROM OLD.owed_amount_minor
        OR NEW.token_json IS DISTINCT FROM OLD.token_json THEN
        RAISE EXCEPTION 'bd_actions immutable columns cannot be modified'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.approval_json IS NOT NULL AND NEW.approval_json IS DISTINCT FROM OLD.approval_json THEN
        RAISE EXCEPTION 'bd_actions approval_json is immutable once recorded'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.actual_cost_minor IS NOT NULL AND NEW.actual_cost_minor IS DISTINCT FROM OLD.actual_cost_minor THEN
        RAISE EXCEPTION 'bd_actions actual_cost_minor cannot be overwritten once booked'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- ---------------------------------------------------------------------------
-- 1. Core BookV2 Double/Eleven-Entry Immutable Ledger
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS entries (
    tenant_id TEXT NOT NULL,
    seq_no BIGINT NOT NULL CHECK (seq_no > 0),
    entry_id TEXT NOT NULL,
    debit_account TEXT NOT NULL,
    credit_account TEXT NOT NULL,
    amount_minor BIGINT NOT NULL CHECK (amount_minor > 0),
    unit TEXT NOT NULL,
    posted_at TIMESTAMPTZ NOT NULL,
    provenance TEXT NOT NULL,
    canonical_json TEXT NOT NULL,
    receipt_sha256 TEXT NOT NULL,
    signatures_json TEXT NOT NULL,
    prev_chain_hash TEXT NOT NULL,
    chain_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, seq_no),
    UNIQUE (tenant_id, entry_id),
    UNIQUE (tenant_id, chain_hash)
);

CREATE TABLE IF NOT EXISTS obligations (
    tenant_id TEXT NOT NULL,
    obligation_entry_id TEXT NOT NULL,
    principal_minor BIGINT NOT NULL CHECK (principal_minor > 0),
    discharged_minor BIGINT NOT NULL CHECK (discharged_minor >= 0 AND discharged_minor <= principal_minor),
    status TEXT NOT NULL CHECK (status IN ('OPEN', 'PARTIAL', 'SETTLED', 'FORGIVEN')),
    history_json TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, obligation_entry_id)
);

-- ---------------------------------------------------------------------------
-- 2. Booked Delegation 12-Rule Sidecar & Policy Tables
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS bd_meta (
    tenant_id TEXT NOT NULL,
    meta_key TEXT NOT NULL,
    meta_val TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, meta_key)
);

CREATE TABLE IF NOT EXISTS bd_parties (
    tenant_id TEXT NOT NULL,
    party_id TEXT NOT NULL,
    party_kind TEXT NOT NULL CHECK (party_kind IN ('human', 'office', 'llm', 'agent_system', 'tool', 'custodian', 'enforcer')),
    public_key_hex TEXT NOT NULL,
    registered_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, party_id)
);

CREATE TABLE IF NOT EXISTS bd_proposed_mandates (
    tenant_id TEXT NOT NULL,
    mandate_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    digest_sha256 TEXT NOT NULL,
    proposed_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, mandate_id)
);

CREATE TABLE IF NOT EXISTS bd_mandates (
    tenant_id TEXT NOT NULL,
    mandate_id TEXT NOT NULL,
    parent_mandate_id TEXT,
    depth INTEGER NOT NULL CHECK (depth >= 0),
    payload_json TEXT NOT NULL,
    signatures_json TEXT NOT NULL,
    digest_sha256 TEXT NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL,
    book_entry_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, mandate_id),
    FOREIGN KEY (tenant_id, book_entry_id) REFERENCES entries(tenant_id, entry_id)
);

CREATE TABLE IF NOT EXISTS bd_activations (
    tenant_id TEXT NOT NULL,
    mandate_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    activated_at TIMESTAMPTZ NOT NULL,
    book_entry_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, mandate_id),
    FOREIGN KEY (tenant_id, mandate_id) REFERENCES bd_mandates(tenant_id, mandate_id),
    FOREIGN KEY (tenant_id, book_entry_id) REFERENCES entries(tenant_id, entry_id)
);

CREATE TABLE IF NOT EXISTS bd_revocations (
    tenant_id TEXT NOT NULL,
    revocation_id TEXT NOT NULL,
    mandate_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('revoked', 'suspended', 'resumed')),
    payload_json TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    effective_at TIMESTAMPTZ NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    book_entry_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, revocation_id),
    FOREIGN KEY (tenant_id, mandate_id) REFERENCES bd_mandates(tenant_id, mandate_id)
);

CREATE TABLE IF NOT EXISTS bd_actions (
    tenant_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    mandate_id TEXT NOT NULL,
    semantic_fingerprint TEXT NOT NULL,
    idempotency_key TEXT,
    lease_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    proposed_action TEXT NOT NULL,
    counterparty TEXT NOT NULL,
    parameters_hash TEXT NOT NULL,
    artifact_hash TEXT NOT NULL,
    estimated_cost_minor BIGINT NOT NULL CHECK (estimated_cost_minor >= 0),
    actual_cost_minor BIGINT CHECK (actual_cost_minor >= 0),
    unit TEXT NOT NULL,
    leased_at TIMESTAMPTZ NOT NULL,
    lease_expires_at TIMESTAMPTZ NOT NULL,
    owed_entry_id TEXT NOT NULL,
    owed_amount_minor BIGINT NOT NULL CHECK (owed_amount_minor > 0),
    status TEXT NOT NULL,
    token_json TEXT NOT NULL,
    approval_json TEXT,
    PRIMARY KEY (tenant_id, action_id),
    UNIQUE (tenant_id, semantic_fingerprint),
    UNIQUE (tenant_id, mandate_id, idempotency_key),
    UNIQUE (tenant_id, lease_id)
);

CREATE TABLE IF NOT EXISTS bd_receipts (
    tenant_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    lease_id TEXT NOT NULL,
    mandate_id TEXT NOT NULL,
    tool_tx_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    book_entry_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, action_id),
    UNIQUE (tenant_id, lease_id)
);

CREATE TABLE IF NOT EXISTS bd_reviews (
    tenant_id TEXT NOT NULL,
    review_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    mandate_id TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('accepted', 'accepted_with_remediation', 'rejected', 'incident_opened', 'unable_to_verify')),
    approval_without_inspection BOOLEAN NOT NULL,
    payload_json TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    book_entry_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, review_id)
);

CREATE TABLE IF NOT EXISTS bd_discharges (
    tenant_id TEXT NOT NULL,
    discharge_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    mandate_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    breach_preserved BOOLEAN NOT NULL,
    retroactive_authority_granted BOOLEAN NOT NULL CHECK (retroactive_authority_granted = FALSE),
    payload_json TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    book_entry_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, discharge_id),
    UNIQUE (tenant_id, action_id)
);

CREATE TABLE IF NOT EXISTS bd_incidents (
    tenant_id TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    mandate_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    owed_entry_id TEXT NOT NULL,
    owed_amount_minor BIGINT NOT NULL CHECK (owed_amount_minor > 0),
    PRIMARY KEY (tenant_id, incident_id)
);

CREATE TABLE IF NOT EXISTS bd_gate_decisions (
    tenant_id TEXT NOT NULL,
    decision_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    mandate_id TEXT NOT NULL,
    reviewer_id TEXT NOT NULL,
    gate_decision TEXT NOT NULL CHECK (gate_decision IN ('pause', 'veto', 'escalate')),
    payload_json TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    book_entry_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, decision_id),
    FOREIGN KEY (tenant_id, mandate_id) REFERENCES bd_mandates(tenant_id, mandate_id),
    FOREIGN KEY (tenant_id, book_entry_id) REFERENCES entries(tenant_id, entry_id)
);

CREATE TABLE IF NOT EXISTS bd_tool_bindings (
    tenant_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    tool_party_id TEXT NOT NULL,
    bound_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, tool_name)
);

-- ---------------------------------------------------------------------------
-- 3. CapabilityProtectedTool Persistence Boundary
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS tool_meta (
    meta_key TEXT PRIMARY KEY,
    meta_val TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tool_consumed_leases (
    tenant_id TEXT NOT NULL DEFAULT 'booked-delegation-v1',
    lease_id TEXT PRIMARY KEY,
    action_id TEXT NOT NULL,
    mandate_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    consumed_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_executions (
    exec_seq BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'booked-delegation-v1',
    lease_id TEXT NOT NULL UNIQUE,
    action_id TEXT NOT NULL,
    mandate_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    tool_tx_id TEXT NOT NULL UNIQUE,
    artifact_hash TEXT NOT NULL,
    result_hash TEXT NOT NULL,
    actual_cost_minor BIGINT NOT NULL CHECK (actual_cost_minor >= 0),
    executed_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_policy_attestations (
    attest_seq BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'booked-delegation-v1',
    lease_id TEXT NOT NULL UNIQUE,
    action_id TEXT NOT NULL,
    mandate_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    module_name TEXT NOT NULL,
    gate_code INTEGER NOT NULL,
    gate_name TEXT NOT NULL,
    margin_q16 BIGINT NOT NULL,
    wasm_sha256 TEXT NOT NULL,
    bundle_sha256 TEXT NOT NULL,
    rea_evidence_id TEXT NOT NULL,
    graphify_source TEXT NOT NULL,
    decision_sha256 TEXT NOT NULL,
    attested_at TIMESTAMPTZ NOT NULL
);

-- ---------------------------------------------------------------------------
-- 4. ExternalCheckpointVerifier Anti-Rollback Table
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS checkpoint_anchors (
    tenant_id TEXT NOT NULL,
    seq_no BIGINT NOT NULL CHECK (seq_no > 0),
    tip_entry_id TEXT NOT NULL,
    tip_receipt_sha256 TEXT NOT NULL,
    tip_chain_hash TEXT NOT NULL,
    open_obligations_count BIGINT NOT NULL CHECK (open_obligations_count >= 0),
    open_obligations_minor BIGINT NOT NULL CHECK (open_obligations_minor >= 0),
    gate_pubkey_sha256 TEXT NOT NULL,
    anchored_at_utc TIMESTAMPTZ NOT NULL,
    gate_signature_hex TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, seq_no)
);

-- ---------------------------------------------------------------------------
-- 5. Append-Only Triggers (BEFORE UPDATE / BEFORE DELETE)
-- ---------------------------------------------------------------------------

DROP TRIGGER IF EXISTS entries_no_mut ON entries;
CREATE TRIGGER entries_no_mut BEFORE UPDATE OR DELETE ON entries
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS obligations_no_del ON obligations;
DROP TRIGGER IF EXISTS obligations_guard_mut ON obligations;
CREATE TRIGGER obligations_guard_mut BEFORE UPDATE OR DELETE ON obligations
    FOR EACH ROW EXECUTE FUNCTION fn_guard_obligations_mutation();

DROP TRIGGER IF EXISTS bd_meta_no_del ON bd_meta;
DROP TRIGGER IF EXISTS bd_meta_guard_mut ON bd_meta;
CREATE TRIGGER bd_meta_guard_mut BEFORE UPDATE OR DELETE ON bd_meta
    FOR EACH ROW EXECUTE FUNCTION fn_guard_bd_meta_mutation();

DROP TRIGGER IF EXISTS bd_parties_no_mut ON bd_parties;
CREATE TRIGGER bd_parties_no_mut BEFORE UPDATE OR DELETE ON bd_parties
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS bd_proposed_mandates_no_mut ON bd_proposed_mandates;
CREATE TRIGGER bd_proposed_mandates_no_mut BEFORE UPDATE OR DELETE ON bd_proposed_mandates
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS bd_mandates_no_mut ON bd_mandates;
CREATE TRIGGER bd_mandates_no_mut BEFORE UPDATE OR DELETE ON bd_mandates
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS bd_activations_no_mut ON bd_activations;
CREATE TRIGGER bd_activations_no_mut BEFORE UPDATE OR DELETE ON bd_activations
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS bd_revocations_no_mut ON bd_revocations;
CREATE TRIGGER bd_revocations_no_mut BEFORE UPDATE OR DELETE ON bd_revocations
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS bd_actions_no_del ON bd_actions;
DROP TRIGGER IF EXISTS bd_actions_guard_mut ON bd_actions;
CREATE TRIGGER bd_actions_guard_mut BEFORE UPDATE OR DELETE ON bd_actions
    FOR EACH ROW EXECUTE FUNCTION fn_guard_bd_actions_mutation();

DROP TRIGGER IF EXISTS bd_receipts_no_mut ON bd_receipts;
CREATE TRIGGER bd_receipts_no_mut BEFORE UPDATE OR DELETE ON bd_receipts
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS bd_reviews_no_mut ON bd_reviews;
CREATE TRIGGER bd_reviews_no_mut BEFORE UPDATE OR DELETE ON bd_reviews
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS bd_discharges_no_mut ON bd_discharges;
CREATE TRIGGER bd_discharges_no_mut BEFORE UPDATE OR DELETE ON bd_discharges
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS bd_incidents_no_mut ON bd_incidents;
CREATE TRIGGER bd_incidents_no_mut BEFORE UPDATE OR DELETE ON bd_incidents
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS bd_gate_decisions_no_mut ON bd_gate_decisions;
CREATE TRIGGER bd_gate_decisions_no_mut BEFORE UPDATE OR DELETE ON bd_gate_decisions
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS bd_tool_bindings_no_mut ON bd_tool_bindings;
CREATE TRIGGER bd_tool_bindings_no_mut BEFORE UPDATE OR DELETE ON bd_tool_bindings
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS tool_meta_no_del ON tool_meta;
CREATE TRIGGER tool_meta_no_del BEFORE DELETE ON tool_meta
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS tool_consumed_leases_no_mut ON tool_consumed_leases;
CREATE TRIGGER tool_consumed_leases_no_mut BEFORE UPDATE OR DELETE ON tool_consumed_leases
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS tool_executions_no_mut ON tool_executions;
CREATE TRIGGER tool_executions_no_mut BEFORE UPDATE OR DELETE ON tool_executions
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS tool_policy_attestations_no_mut ON tool_policy_attestations;
CREATE TRIGGER tool_policy_attestations_no_mut BEFORE UPDATE OR DELETE ON tool_policy_attestations
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS checkpoint_anchors_no_mut ON checkpoint_anchors;
CREATE TRIGGER checkpoint_anchors_no_mut BEFORE UPDATE OR DELETE ON checkpoint_anchors
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

-- ---------------------------------------------------------------------------
-- 6. Recursive CTE & Audit Query Indexes
-- ---------------------------------------------------------------------------

CREATE INDEX IF NOT EXISTS idx_entries_tenant_seq ON entries(tenant_id, seq_no);
CREATE INDEX IF NOT EXISTS idx_bd_mandates_parent ON bd_mandates(tenant_id, parent_mandate_id);
CREATE INDEX IF NOT EXISTS idx_bd_actions_mandate_leased ON bd_actions(tenant_id, mandate_id, leased_at);
CREATE INDEX IF NOT EXISTS idx_bd_actions_status ON bd_actions(tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_bd_actions_lease_expires ON bd_actions(tenant_id, lease_expires_at);
CREATE INDEX IF NOT EXISTS idx_bd_revocations_mandate_eff ON bd_revocations(tenant_id, mandate_id, effective_at);
CREATE INDEX IF NOT EXISTS idx_bd_receipts_mandate ON bd_receipts(tenant_id, mandate_id);
CREATE INDEX IF NOT EXISTS idx_bd_receipts_lease ON bd_receipts(tenant_id, lease_id);
CREATE INDEX IF NOT EXISTS idx_bd_reviews_action ON bd_reviews(tenant_id, action_id);
CREATE INDEX IF NOT EXISTS idx_bd_discharges_mandate ON bd_discharges(tenant_id, mandate_id);
CREATE INDEX IF NOT EXISTS idx_bd_incidents_action ON bd_incidents(tenant_id, action_id);
CREATE INDEX IF NOT EXISTS idx_tool_consumed_leases_tenant_mandate ON tool_consumed_leases(tenant_id, mandate_id, consumed_at);
CREATE INDEX IF NOT EXISTS idx_tool_consumed_leases_action ON tool_consumed_leases(tenant_id, action_id);
CREATE INDEX IF NOT EXISTS idx_tool_executions_tenant_mandate ON tool_executions(tenant_id, mandate_id, executed_at);
CREATE INDEX IF NOT EXISTS idx_tool_policy_attestations_tenant_mandate ON tool_policy_attestations(tenant_id, mandate_id, attested_at);
CREATE INDEX IF NOT EXISTS idx_checkpoint_tenant_seq ON checkpoint_anchors(tenant_id, seq_no DESC);

-- ---------------------------------------------------------------------------
-- 7. Concurrency-Immune Idempotent Bootstrap Seeds (ON CONFLICT DO NOTHING)
-- ---------------------------------------------------------------------------

INSERT INTO bd_meta(tenant_id, meta_key, meta_val)
VALUES ('booked-delegation-v1', 'schema_version', '2.2.0-pg16')
ON CONFLICT (tenant_id, meta_key) DO NOTHING;

INSERT INTO tool_meta(meta_key, meta_val)
VALUES ('schema_version', '2.2.0-pg16')
ON CONFLICT (meta_key) DO NOTHING;

-- ---------------------------------------------------------------------------
-- 8. Least-Privilege Service Roles (Zero Cross-Zone DB Privilege)
-- ---------------------------------------------------------------------------

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'enforcer_role') THEN
        CREATE ROLE enforcer_role LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tool_role') THEN
        CREATE ROLE tool_role LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'verifier_role') THEN
        CREATE ROLE verifier_role LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
    END IF;
END
$$;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO enforcer_role, tool_role, verifier_role;

GRANT SELECT, INSERT ON entries, bd_parties, bd_proposed_mandates, bd_mandates, bd_activations, bd_revocations,
    bd_receipts, bd_reviews, bd_discharges, bd_incidents, bd_gate_decisions, bd_tool_bindings TO enforcer_role;
GRANT SELECT, INSERT, UPDATE ON obligations, bd_meta, bd_actions TO enforcer_role;
GRANT SELECT ON tool_consumed_leases, tool_executions, tool_policy_attestations TO enforcer_role;

GRANT SELECT, INSERT, UPDATE ON tool_meta TO tool_role;
GRANT SELECT, INSERT ON tool_consumed_leases, tool_executions, tool_policy_attestations TO tool_role;
GRANT USAGE, SELECT ON SEQUENCE tool_executions_exec_seq_seq, tool_policy_attestations_attest_seq_seq TO tool_role;

GRANT SELECT, INSERT ON checkpoint_anchors TO verifier_role;
