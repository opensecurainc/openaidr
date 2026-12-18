ALTER TABLE skill_bundles
    DROP CONSTRAINT skill_bundles_content_bytes_check,
    ADD CONSTRAINT skill_bundles_content_bytes_check
        CHECK (content_bytes BETWEEN 0 AND 33554432);
