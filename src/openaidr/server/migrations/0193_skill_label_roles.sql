-- Keep the exact v2 JSON contract for deployed dashboards.
ALTER TABLE skill_labels ADD COLUMN owner varchar(80), ADD COLUMN audience varchar(160);

-- Older generators also reset the input hash when page facts change. Clear
-- the roles with the old label even if such a generator runs after rollback.
CREATE FUNCTION clear_skill_label_roles() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.owner := NULL;
    NEW.audience := NULL;
    RETURN NEW;
END;
$$;
CREATE TRIGGER skill_label_roles_reset BEFORE UPDATE OF input_hash, label ON skill_labels
    FOR EACH ROW WHEN (NEW.input_hash <> OLD.input_hash OR NEW.label IS NULL)
    EXECUTE FUNCTION clear_skill_label_roles();
