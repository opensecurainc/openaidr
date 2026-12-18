-- Only public model pricing metadata is shared across tenants.
CREATE TABLE agent_price_catalog (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision text,
    generation bigint NOT NULL DEFAULT 0,
    published_at timestamptz,
    etag text NOT NULL DEFAULT '',
    license text NOT NULL DEFAULT '',
    rates jsonb NOT NULL DEFAULT '{}',
    history jsonb NOT NULL DEFAULT '{}'
);
-- A stable lock target also serializes the first publication with projections.
INSERT INTO agent_price_catalog (singleton) VALUES (true);

ALTER TABLE agent_cost_records
    ADD COLUMN catalog_version text,
    ADD COLUMN pricing_inputs jsonb;

CREATE INDEX agent_cost_records_missing_price_idx
    ON agent_cost_records (model,happened_at,tenant_id,event_key)
    WHERE is_usage AND cost_usd IS NULL;
