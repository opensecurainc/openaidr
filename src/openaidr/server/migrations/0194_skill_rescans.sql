-- Preserve every paid attempt and its original accounting identity.
ALTER TABLE skill_llm_jobs ADD COLUMN rescan boolean NOT NULL DEFAULT false;
ALTER TABLE skill_llm_jobs DROP CONSTRAINT skill_llm_jobs_tenant_id_sha256_profile_key;
CREATE UNIQUE INDEX skill_llm_first_attempt ON skill_llm_jobs(tenant_id,sha256,profile) WHERE NOT rescan;
CREATE UNIQUE INDEX skill_llm_active_attempt ON skill_llm_jobs(tenant_id,sha256,profile)
    WHERE status IN ('pending','running');
CREATE INDEX skill_llm_active_rescan ON skill_llm_jobs(tenant_id,sha256)
    WHERE rescan AND status IN ('pending','running');

ALTER TABLE skill_bundles ADD COLUMN rescan_report_status text;
ALTER TABLE skill_labels ADD COLUMN refresh_id uuid;
-- Preserve the published roles when a rescan queues a replacement label.
DROP TRIGGER skill_label_roles_reset ON skill_labels;
CREATE TRIGGER skill_label_roles_reset BEFORE UPDATE OF input_hash, label ON skill_labels
    FOR EACH ROW WHEN ((NEW.input_hash <> OLD.input_hash AND NEW.refresh_id IS NULL) OR NEW.label IS NULL)
    EXECUTE FUNCTION clear_skill_label_roles();
