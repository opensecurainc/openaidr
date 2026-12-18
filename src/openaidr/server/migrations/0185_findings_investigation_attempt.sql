CREATE INDEX findings_investigation_attempt_idx ON findings (investigation_attempt_id)
    WHERE investigation_attempt_id IS NOT NULL;
