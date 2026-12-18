-- Downtime recovery (docs/history-import.md, step 8). A sensor that was
-- stopped recovers the hook and OTel activity it missed from agent transcripts
-- and uploads it with evidence.origin "recovered".

-- The highest stored source position of each recovered stream on a device.
-- It is separate from history_import_streams, so a recovered window and a
-- later history import of earlier records in the same stream never raise each
-- other's floor, and the history ledger's key and queries stay unchanged.
CREATE TABLE downtime_recovery_streams (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    device_key text NOT NULL,
    product text NOT NULL,
    stream_id text NOT NULL,
    sequence bigint NOT NULL DEFAULT 0,
    part bigint NOT NULL DEFAULT -1,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, device_key, product, stream_id)
);

-- Periods without live capture that a sensor reported in a sensor_downtime
-- observation: from the previous run's coverage watermark until the next run
-- accepted hook connections. A window is recorded even when nothing in it
-- could be recovered.
CREATE TABLE sensor_downtime_windows (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    sensor_id uuid NOT NULL REFERENCES sensors(id) ON DELETE CASCADE,
    covered_until timestamptz NOT NULL,
    resumed_at timestamptz NOT NULL,
    event_id uuid NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (sensor_id, covered_until),
    CHECK (resumed_at > covered_until)
);
CREATE INDEX sensor_downtime_windows_tenant_idx ON sensor_downtime_windows (tenant_id, resumed_at DESC);
