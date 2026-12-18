ALTER TABLE risk_cases
    ADD COLUMN fp_reason text CHECK (fp_reason IN ('expected_test','benign','detection_error')),
    ADD COLUMN verdict_note text CHECK (char_length(verdict_note) <= 2000);
