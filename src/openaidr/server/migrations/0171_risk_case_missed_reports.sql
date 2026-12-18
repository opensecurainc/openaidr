-- Analyst reports are evidence, not investigation jobs or model conclusions.
CREATE TABLE risk_case_missed_reports (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    case_id uuid NOT NULL,
    session_id uuid NOT NULL REFERENCES agent_sessions(id) ON DELETE CASCADE,
    description text NOT NULL CHECK (char_length(description) BETWEEN 1 AND 2000),
    reporter_id uuid NOT NULL,
    reporter_name text NOT NULL,
    reported_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (case_id,tenant_id) REFERENCES risk_cases(id,tenant_id) ON DELETE CASCADE
);
CREATE INDEX risk_case_missed_reports_case_idx
    ON risk_case_missed_reports(tenant_id,case_id,reported_at DESC,id DESC);
