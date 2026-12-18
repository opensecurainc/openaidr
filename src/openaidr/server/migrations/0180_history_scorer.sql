-- Budgeted Guardrail scoring of imported history. See docs/history-import.md.

-- Arrival cursor over imported events, as detect_history_cursors is for detection.
CREATE TABLE history_scoring_cursors (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    last_received_at timestamptz NOT NULL,
    last_event_id uuid NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- Sessions with imported actions that may still need an assessment.
CREATE TABLE history_scoring_sessions (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    session_id uuid NOT NULL,
    last_time timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, session_id)
);

-- One assessment request per imported event. The receipt copy in
-- service_credit_receipts has no purpose field, so this table records which
-- Guardrail requests were history scoring and carries the weekly spend.
CREATE TABLE history_scoring_calls (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    event_id uuid NOT NULL,
    request_id uuid NOT NULL UNIQUE,
    session_id uuid,
    origin text NOT NULL,
    -- The limit sent with the request. No dispatch means no possible charge.
    admitted_microcredits bigint NOT NULL CHECK (admitted_microcredits BETWEEN 0 AND 9007199254740991),
    state text NOT NULL CHECK (state IN ('dispatched', 'scored', 'failed', 'unresolved')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    completed_at timestamptz,
    PRIMARY KEY (tenant_id, event_id)
);
CREATE INDEX history_scoring_calls_recent_idx ON history_scoring_calls(tenant_id, created_at);
