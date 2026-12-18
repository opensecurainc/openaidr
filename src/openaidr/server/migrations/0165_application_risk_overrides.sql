-- Organization-set risk levels for AI applications. Kept apart from
-- application_classifications so research refreshes and evidence changes never
-- remove an override, and the generated assessment stays recorded unchanged.
CREATE TABLE application_risk_overrides (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    product_id text NOT NULL CHECK (length(product_id) BETWEEN 1 AND 80),
    level text NOT NULL CHECK (level IN ('high', 'moderate', 'low')),
    reason text NOT NULL DEFAULT '' CHECK (length(reason) <= 500),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, product_id)
);
