-- History import: store each imported source record once per device.
-- See docs/history-import.md.

-- The highest stored (sequence, part) of each imported stream on a device.
-- part -1 with sequence 0 means nothing is stored yet, so a source-level gap
-- marker at (0, 0) is still accepted once.
CREATE TABLE history_import_streams (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    device_key text NOT NULL,
    product text NOT NULL,
    stream_id text NOT NULL,
    sequence bigint NOT NULL DEFAULT 0,
    part bigint NOT NULL DEFAULT -1,
    complete boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, device_key, product, stream_id)
);

-- True while every event stored for the session is imported history.
-- Existing sessions were captured live.
ALTER TABLE agent_sessions ADD COLUMN history_only boolean NOT NULL DEFAULT false;

-- Finds imported events without adding a column to the partitioned table.
CREATE INDEX events_history_idx ON events(tenant_id,received_at,id)
    WHERE body->'evidence'->>'origin'='history';
