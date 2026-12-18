CREATE TABLE skill_daily_summary (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    day date NOT NULL,
    scanned integer NOT NULL CHECK (scanned >= 0),
    need_action integer NOT NULL CHECK (need_action BETWEEN 0 AND scanned),
    recorded_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, day),
    CHECK (day = (recorded_at AT TIME ZONE 'UTC')::date)
);
