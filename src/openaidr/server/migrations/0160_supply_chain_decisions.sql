-- Team records only; no policy or hook behavior reads these decisions.
CREATE TABLE supply_chain_decisions (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    component_key text NOT NULL CHECK (component_key ~ '^[0-9a-f]{64}$'),
    approved boolean,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, component_key)
);
