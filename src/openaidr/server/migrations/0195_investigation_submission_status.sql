-- The original CHECK parsed the complete request even for status-only writes.
-- Request and attempt_id are immutable. Validate their binding when supplied.
CREATE FUNCTION check_investigation_request_id() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- A missing key or a non-object JSON value returns NULL.
    IF (NEW.request::json->>'request_id') IS DISTINCT FROM NEW.attempt_id::text THEN
        RAISE EXCEPTION 'investigation request does not match its attempt'
            USING ERRCODE='23514', CONSTRAINT='session_investigation_submissions_check2';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER investigation_request_id_check BEFORE INSERT OR UPDATE OF request,attempt_id
    ON session_investigation_submissions FOR EACH ROW
    WHEN (NEW.request IS NOT NULL AND NEW.attempt_id IS NOT NULL)
    EXECUTE FUNCTION check_investigation_request_id();
ALTER TABLE session_investigation_submissions ENABLE ALWAYS TRIGGER investigation_request_id_check;
ALTER TABLE session_investigation_submissions DROP CONSTRAINT session_investigation_submissions_check2;

DROP TRIGGER investigation_submission_guard ON session_investigation_submissions;
CREATE TRIGGER investigation_submission_guard
    BEFORE UPDATE OF attempt_id,tenant_id,origin,api_tenant_id,request,request_sha256,created_at
    ON session_investigation_submissions FOR EACH ROW EXECUTE FUNCTION preserve_investigation_submission();
-- Recovery sets remote_id on every poll. Only a change to an established ID
-- needs the immutability check.
CREATE TRIGGER investigation_remote_id_guard BEFORE UPDATE OF remote_id ON session_investigation_submissions
    FOR EACH ROW WHEN (OLD.remote_id IS NOT NULL AND NEW.remote_id IS DISTINCT FROM OLD.remote_id)
    EXECUTE FUNCTION preserve_investigation_submission();
