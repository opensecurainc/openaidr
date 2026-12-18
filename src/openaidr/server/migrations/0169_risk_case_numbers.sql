-- The migration transaction holds the ALTER TABLE lock through backfill and
-- trigger installation, so old writers cannot insert an unnumbered case.
ALTER TABLE risk_cases ADD COLUMN number integer;

WITH numbered AS (
    SELECT id,row_number() OVER (PARTITION BY tenant_id ORDER BY opened_at,id) AS number
    FROM risk_cases
)
UPDATE risk_cases c SET number=n.number FROM numbered n WHERE c.id=n.id;

ALTER TABLE risk_cases ALTER COLUMN number SET NOT NULL;
ALTER TABLE risk_cases ADD CONSTRAINT risk_case_number_positive CHECK (number>0);
ALTER TABLE risk_cases ADD CONSTRAINT risk_case_tenant_number_unique UNIQUE (tenant_id,number);

-- Keep the high-water mark after case deletion. Only tenant deletion resets it.
CREATE TABLE risk_case_number_counters (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    last_number integer NOT NULL CHECK (last_number>0)
);
INSERT INTO risk_case_number_counters(tenant_id,last_number)
    SELECT tenant_id,max(number) FROM risk_cases GROUP BY tenant_id;

CREATE FUNCTION assign_risk_case_number() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='UPDATE' THEN
        IF NEW.number IS DISTINCT FROM OLD.number OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
            RAISE EXCEPTION 'case number and tenant are immutable' USING ERRCODE='23514';
        END IF;
    ELSE
        IF NEW.number IS NOT NULL THEN
            RAISE EXCEPTION 'case number is assigned automatically' USING ERRCODE='23514';
        END IF;
        INSERT INTO risk_case_number_counters(tenant_id,last_number) VALUES(NEW.tenant_id,1)
            ON CONFLICT(tenant_id) DO UPDATE
                SET last_number=risk_case_number_counters.last_number+1
            RETURNING last_number INTO NEW.number;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER risk_case_number_insert BEFORE INSERT ON risk_cases
    FOR EACH ROW EXECUTE FUNCTION assign_risk_case_number();
CREATE TRIGGER risk_case_number_update BEFORE UPDATE OF number,tenant_id ON risk_cases
    FOR EACH ROW EXECUTE FUNCTION assign_risk_case_number();
