-- A complete-job create request leaves the tenant only after this marker
-- commits. A stopped submission without it never sent a request, so its attempt
-- can release the credit reservation instead of holding it as uncertain.
ALTER TABLE session_investigation_submissions ADD COLUMN create_started_at timestamptz;

-- Earlier submissions may have sent a request without a marker. Treat them as
-- sent so their reservations and recovery stay as conservative as before.
UPDATE session_investigation_submissions SET create_started_at=created_at;

-- The current writer inserts NULL explicitly. A writer that predates this
-- column, for example after a code rollback, sends without marking, so its
-- rows default to sent.
ALTER TABLE session_investigation_submissions ALTER COLUMN create_started_at SET DEFAULT clock_timestamp();

CREATE FUNCTION preserve_investigation_create_started() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'investigation create marker is immutable' USING ERRCODE='23514';
END;
$$;
CREATE TRIGGER investigation_create_started_guard BEFORE UPDATE OF create_started_at
    ON session_investigation_submissions FOR EACH ROW
    WHEN (OLD.create_started_at IS NOT NULL AND NEW.create_started_at IS DISTINCT FROM OLD.create_started_at)
    EXECUTE FUNCTION preserve_investigation_create_started();

-- Raw retention erases the closed submission. Keep proof of a pre-send release
-- with the attempt, alongside its immutable admission and dispatch timestamps.
ALTER TABLE session_investigation_attempts ADD COLUMN released_unsent boolean NOT NULL DEFAULT false
    CHECK (NOT released_unsent OR state='released');
