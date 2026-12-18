ALTER TABLE session_investigation_submissions ADD COLUMN dedup_sha256 text
    CHECK (dedup_sha256 ~ '^[a-f0-9]{64}$');
ALTER TABLE session_investigation_submissions ADD COLUMN dedup_retired boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX investigation_submission_input
    ON session_investigation_submissions(tenant_id,origin,dedup_sha256) WHERE NOT dedup_retired;

CREATE FUNCTION preserve_investigation_input() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.dedup_sha256 IS NOT NULL AND NEW.dedup_sha256 IS DISTINCT FROM OLD.dedup_sha256 THEN
        RAISE EXCEPTION 'investigation input fingerprint is immutable' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER investigation_input_guard BEFORE UPDATE OF dedup_sha256
    ON session_investigation_submissions FOR EACH ROW EXECUTE FUNCTION preserve_investigation_input();

ALTER TABLE session_investigation_attempts ADD COLUMN source_attempt_id uuid,
    ADD CONSTRAINT investigation_reuse_source FOREIGN KEY(source_attempt_id,tenant_id)
        REFERENCES session_investigation_attempts(id,tenant_id) DEFERRABLE INITIALLY DEFERRED,
    ADD CONSTRAINT investigation_reuse_unsent CHECK (
        source_attempt_id IS NULL OR (source_attempt_id<>id AND dispatched_at IS NULL AND state='released'));

CREATE FUNCTION preserve_investigation_reuse() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.source_attempt_id IS NOT NULL AND NEW.source_attempt_id IS DISTINCT FROM OLD.source_attempt_id THEN
        RAISE EXCEPTION 'investigation reuse source is immutable' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER investigation_reuse_guard BEFORE UPDATE OF source_attempt_id
    ON session_investigation_attempts FOR EACH ROW EXECUTE FUNCTION preserve_investigation_reuse();
