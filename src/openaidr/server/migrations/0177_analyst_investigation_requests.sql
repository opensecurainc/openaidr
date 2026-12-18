-- Analyst requests to investigate one ordinary session outside risk-budget
-- selection, such as a session imported from agent history. The detection
-- worker turns a pending request into a job; budgets and credits still apply.
CREATE TABLE analyst_investigation_requests (
    session_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    requested_by uuid REFERENCES tenant_users(id) ON DELETE SET NULL,
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    job_id uuid
);
CREATE INDEX analyst_investigation_requests_tenant_idx ON analyst_investigation_requests(tenant_id,requested_at);

ALTER TABLE session_investigation_jobs
    DROP CONSTRAINT session_investigation_jobs_routing_reason_check,
    ADD CONSTRAINT session_investigation_jobs_routing_reason_check CHECK (
        routing_reason IN ('risk_threshold','persistent_gap','session_risk','user_pattern','urgent_risk','sample',
                           'benchmark','analyst_request'));
