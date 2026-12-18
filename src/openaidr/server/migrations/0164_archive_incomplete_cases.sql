ALTER TABLE risk_cases ADD COLUMN archived_at timestamptz;

CREATE FUNCTION restore_archived_risk_cases() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    investigation_id uuid;
BEGIN
    IF TG_TABLE_NAME='risk_case_jobs' THEN investigation_id := NEW.job_id;
    ELSE investigation_id := NEW.id;
    END IF;
    UPDATE risk_cases c SET archived_at=NULL,version=version+1,updated_at=clock_timestamp()
    WHERE c.archived_at IS NOT NULL AND EXISTS (
        SELECT 1 FROM risk_case_jobs cj WHERE cj.case_id=c.id AND cj.tenant_id=c.tenant_id
          AND cj.job_id=investigation_id
    );
    RETURN NEW;
END;
$$;

CREATE TRIGGER restore_case_on_new_investigation AFTER INSERT ON risk_case_jobs
    FOR EACH ROW EXECUTE FUNCTION restore_archived_risk_cases();
CREATE TRIGGER restore_case_on_investigation_progress AFTER UPDATE OF state ON session_investigation_jobs
    FOR EACH ROW WHEN (NEW.state IN ('queued','running','completed'))
    EXECUTE FUNCTION restore_archived_risk_cases();
