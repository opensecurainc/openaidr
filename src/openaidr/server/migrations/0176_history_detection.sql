-- History detection: evaluate imported history apart from the live cursor.
-- See docs/history-import.md.

-- True when the finding's primary event is imported history.
ALTER TABLE findings ADD COLUMN historical boolean NOT NULL DEFAULT false;

-- Arrival position of the last imported event queued for replay.
CREATE TABLE detect_history_cursors (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    last_received_at timestamptz NOT NULL,
    last_event_id uuid NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- Sessions with imported events not yet replayed. A session is replayed after
-- no new history has arrived for it for a settle period.
CREATE TABLE detect_history_sessions (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    session_id uuid NOT NULL,
    last_received_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id,session_id)
);
CREATE INDEX detect_history_sessions_settled_idx ON detect_history_sessions(tenant_id,last_received_at);
