-- Analyst reports are evidence, not investigation jobs or model conclusions.
CREATE TABLE risk_case_missed_reports (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    case_id uuid NOT NULL,
    session_id uuid NOT NULL REFERENCES agent_sessions(id) ON DELETE CASCADE,
    description text NOT NULL CHECK (char_length(description) BETWEEN 1 AND 2000),
    reporter_id uuid NOT NULL,
    reporter_name text NOT NULL,
    reported_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (case_id,tenant_id) REFERENCES risk_cases(id,tenant_id) ON DELETE CASCADE
);
CREATE INDEX risk_case_missed_reports_case_idx
    ON risk_case_missed_reports(tenant_id,case_id,reported_at DESC,id DESC);

-- Only an analyst-created case with no job can adopt the first snapshot's
-- identity. An unknown identity in actual evidence still counts as evidence.
ALTER TABLE risk_cases ADD COLUMN identity_pending boolean NOT NULL DEFAULT false;

CREATE OR REPLACE FUNCTION attach_risk_cases(job session_investigation_jobs) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    identity_record record;
    identity_kind text;
    case_kind text;
    case_key text;
    case_id uuid;
BEGIN
    IF EXISTS(SELECT 1 FROM risk_case_jobs WHERE job_id=job.id) THEN RETURN; END IF;
    SELECT count(DISTINCT COALESCE(body->'host'->>'user','') COLLATE "C") AS identity_count,
        min(COALESCE(body->'host'->>'user','') COLLATE "C") AS reported_user,
        min(COALESCE(body->'host'->>'hostname','')) AS hostname,
        min(COALESCE(body->'agent'->>'product','')) AS product,
        COALESCE(array_agg(DISTINCT (body->'agent'->>'account') COLLATE "C"
            ORDER BY (body->'agent'->>'account') COLLATE "C")
            FILTER (WHERE COALESCE(body->'agent'->>'account','')<>''),'{}'::text[]) AS accounts
    INTO identity_record FROM session_snapshot_items
    WHERE snapshot_id=job.snapshot_id AND kind='observation'
        AND EXISTS(SELECT 1 FROM session_snapshots WHERE id=job.snapshot_id AND tenant_id=job.tenant_id)
        AND body->>'kind' NOT IN ('sensor','session.start','session.end');
    identity_kind := CASE WHEN identity_record.identity_count>1 THEN 'mixed'
        WHEN identity_record.identity_count=0 OR identity_record.reported_user='' THEN 'unknown' ELSE 'os_user' END;
    IF identity_kind<>'os_user' THEN identity_record.reported_user := ''; END IF;
    FOREACH case_kind IN ARRAY ARRAY['sessions','users'] LOOP
        IF case_kind='users' AND identity_kind<>'os_user' THEN CONTINUE; END IF;
        case_key := CASE WHEN case_kind='sessions' THEN COALESCE(job.session_id::text,job.registration_id::text)
            ELSE encode(sha256(convert_to(jsonb_build_array('os_user',identity_record.reported_user,
                job.sensor_id)::text,'UTF8')),'hex') END;
        INSERT INTO risk_cases(tenant_id,kind,subject_key,identity_kind,reported_user,hostname,product,accounts,opened_at)
            VALUES(job.tenant_id,case_kind,case_key,identity_kind,identity_record.reported_user,
                COALESCE(identity_record.hostname,''),COALESCE(identity_record.product,''),identity_record.accounts,job.created_at)
            ON CONFLICT(tenant_id,kind,subject_key) WHERE outcome='review' DO UPDATE
                SET version=risk_cases.version+1,updated_at=clock_timestamp(),
                    accounts=ARRAY(SELECT DISTINCT value COLLATE "C" FROM unnest(risk_cases.accounts||EXCLUDED.accounts) value
                        ORDER BY value COLLATE "C"),
                    identity_pending=false,
                    hostname=CASE WHEN risk_cases.identity_pending THEN EXCLUDED.hostname ELSE risk_cases.hostname END,
                    identity_kind=CASE WHEN risk_cases.identity_pending THEN EXCLUDED.identity_kind
                        WHEN risk_cases.identity_kind<>EXCLUDED.identity_kind
                        OR risk_cases.reported_user<>EXCLUDED.reported_user THEN 'mixed' ELSE risk_cases.identity_kind END,
                    reported_user=CASE WHEN risk_cases.identity_pending THEN EXCLUDED.reported_user
                        WHEN risk_cases.identity_kind<>EXCLUDED.identity_kind
                        OR risk_cases.reported_user<>EXCLUDED.reported_user THEN '' ELSE risk_cases.reported_user END
            RETURNING id INTO case_id;
        INSERT INTO risk_case_jobs(case_id,tenant_id,job_id,kind) VALUES(case_id,job.tenant_id,job.id,case_kind);
    END LOOP;
END;
$$;
