-- History scoring: the tenant's opt-in and weekly credit cap for Guardrail
-- assessments of imported history, separate from investigation budgets.
-- See docs/history-import.md.
CREATE TABLE tenant_history_scoring (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    enabled boolean NOT NULL DEFAULT false,
    weekly_microcredits bigint NOT NULL DEFAULT 0
        CHECK (weekly_microcredits BETWEEN 0 AND 9007199254740991),
    version integer NOT NULL DEFAULT 1,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- Enabling always has a positive cap; there is no default cap.
    CHECK (NOT enabled OR weekly_microcredits > 0)
);
