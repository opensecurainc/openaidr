-- The latest history import progress each sensor reported in its heartbeat.
-- See docs/history-import.md.
CREATE TABLE sensor_history_progress (
    sensor_id uuid PRIMARY KEY REFERENCES sensors(id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    state text NOT NULL
        CHECK (state IN ('disabled','pending','waiting','running','paused','complete','failed')),
    error text NOT NULL DEFAULT '' CHECK (length(error) <= 512),
    queued_bytes bigint NOT NULL DEFAULT 0 CHECK (queued_bytes >= 0),
    -- [{home, product, files, files_total, events, limited}]
    scopes jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(scopes) = 'array'),
    reported_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX sensor_history_progress_tenant_idx ON sensor_history_progress(tenant_id);
