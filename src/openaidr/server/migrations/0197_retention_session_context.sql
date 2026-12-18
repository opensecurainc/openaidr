CREATE OR REPLACE FUNCTION retire_telemetry_day(tenant uuid, day date, audit_id uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
    root text;
    leaf text;
    schema_name text := current_schema();
    pending boolean;
    policy tenant_telemetry_retention%ROWTYPE;
BEGIN
    IF tenant IS NULL OR day IS NULL OR audit_id IS NULL THEN
        RAISE EXCEPTION 'Bound telemetry retirement required' USING ERRCODE='22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('telemetry-retention:' || tenant::text,0));
    SELECT * INTO policy FROM tenant_telemetry_retention WHERE tenant_id=tenant FOR UPDATE;
    IF NOT FOUND OR day >= (clock_timestamp() AT TIME ZONE 'UTC')::date
        OR NOT EXISTS (SELECT 1 FROM telemetry_partition_days
                       WHERE tenant_id=tenant AND storage_day=day AND retired_at IS NULL) THEN
        RETURN false;
    END IF;
    -- Age expiry or the existing disk-pressure latch must authorize this day.
    IF NOT (policy.pressure_active AND policy.cleanup_threshold_percent IS NOT NULL)
        AND (policy.last_deleted_day IS NULL OR day > policy.last_deleted_day) THEN
        IF policy.mode NOT IN ('7','30','90') OR policy.mode IS NULL THEN RETURN false; END IF;
        IF day >= (clock_timestamp() AT TIME ZONE 'UTC')::date - policy.mode::integer THEN RETURN false; END IF;
    END IF;
    PERFORM s.id FROM agent_sessions s WHERE s.tenant_id=tenant
        AND EXISTS(SELECT 1 FROM events e WHERE e.tenant_id=tenant AND e.storage_day=day AND e.session_id=s.id)
        FOR UPDATE OF s NOWAIT;
    PERFORM r.id FROM session_registrations r WHERE r.tenant_id=tenant
        AND EXISTS(SELECT 1 FROM agent_sessions s JOIN events e ON e.session_id=s.id AND e.tenant_id=s.tenant_id
                   WHERE s.registration_id=r.id AND e.tenant_id=tenant AND e.storage_day=day)
        FOR UPDATE OF r NOWAIT;
    FOREACH root IN ARRAY ARRAY['events','telemetry_exports'] LOOP
        leaf := root || '_' || replace(tenant::text,'-','') || '_' || to_char(day,'YYYYMMDD');
        -- A matching name is insufficient: only a day leaf in the expected tree.
        IF NOT EXISTS (SELECT 1 FROM pg_inherits child JOIN pg_inherits parent ON parent.inhrelid=child.inhparent
                       WHERE child.inhrelid=to_regclass(format('%I.%I',schema_name,leaf))
                         AND parent.inhparent=to_regclass(format('%I.%I',schema_name,root))) THEN
            RAISE EXCEPTION 'Telemetry partition ancestry differs' USING ERRCODE='23514';
        END IF;
        EXECUTE format('LOCK TABLE %I.%I IN ACCESS EXCLUSIVE MODE NOWAIT',schema_name,leaf);
    END LOOP;
    SELECT
        EXISTS(SELECT 1 FROM telemetry_exports WHERE tenant_id=tenant AND storage_day=day
            AND (resource_summary IS NULL OR (signal='logs' AND (translated_at IS NULL OR costs_processed_at IS NULL))
                OR (signal='metrics' AND service_names @> ARRAY['cursor']::text[]
                    AND received_at>=now()-interval '30 days' AND costs_processed_at IS NULL)))
        OR EXISTS(SELECT 1 FROM events e LEFT JOIN detect_cursors c ON c.tenant_id=e.tenant_id
            WHERE e.tenant_id=tenant AND e.storage_day=day AND
            (c.tenant_id IS NULL OR (e.received_at,e.id)>(c.last_received_at,c.last_event_id)
             OR e.risk->>'status'='pending'
             OR (e.received_at>=clock_timestamp()-interval '24 hours' AND
                 (e.risk IS NULL OR e.risk->>'status'='error'))))
        OR EXISTS(SELECT 1 FROM events e LEFT JOIN detect_history_cursors c ON c.tenant_id=e.tenant_id
            WHERE e.tenant_id=tenant AND e.storage_day=day AND e.body->'evidence'->>'origin'='history'
              AND (c.tenant_id IS NULL OR (e.received_at,e.id)>(c.last_received_at,c.last_event_id)
                   OR EXISTS(SELECT 1 FROM detect_history_sessions q
                             WHERE q.tenant_id=tenant AND q.session_id=e.session_id)
                   OR EXISTS(SELECT 1 FROM history_scoring_calls h
                             WHERE h.tenant_id=tenant AND h.event_id=e.id AND h.state='dispatched')))
        OR EXISTS(SELECT 1 FROM events e JOIN agent_sessions s ON s.id=e.session_id
            JOIN session_registrations r ON r.id=s.registration_id
            LEFT JOIN session_finalizations f ON f.registration_id=r.id
            LEFT JOIN tenant_session_detection_settings settings ON settings.tenant_id=r.tenant_id
            WHERE e.tenant_id=tenant AND e.storage_day=day AND r.assessment_mode='inline'
            AND (f.snapshot_id IS NULL OR f.lifecycle NOT IN ('closed','incomplete') OR f.failure_code<>''
                OR f.next_evaluation_at IS NOT NULL OR COALESCE(f.settings_version,0)<>COALESCE(settings.version,0)
                OR EXISTS(SELECT 1 FROM session_input_dirty WHERE registration_id=r.id)
                OR NOT EXISTS(SELECT 1 FROM session_snapshots WHERE id=f.snapshot_id)))
        OR EXISTS(
            -- Use the pending-risk and received-time indexes independently.
            -- Probe the candidate day's session index once per waiting session.
            WITH waiting_sessions AS (
                SELECT session_id FROM events WHERE tenant_id=tenant AND session_id IS NOT NULL
                    AND risk->>'status'='pending'
                UNION
                SELECT session_id FROM events WHERE tenant_id=tenant AND session_id IS NOT NULL
                    AND received_at>=statement_timestamp()-interval '24 hours'
                    AND (risk IS NULL OR risk->>'status'='error')
            )
            SELECT 1 FROM waiting_sessions w CROSS JOIN LATERAL (
                SELECT 1 FROM events old WHERE old.tenant_id=tenant AND old.storage_day=day
                    AND old.session_id=w.session_id LIMIT 1
            ) old_context) INTO pending;
    IF pending THEN RETURN false; END IF;
    FOREACH root IN ARRAY ARRAY['events','telemetry_exports'] LOOP
        leaf := root || '_' || replace(tenant::text,'-','') || '_' || to_char(day,'YYYYMMDD');
        EXECUTE format('DROP TABLE %I.%I',schema_name,leaf);
    END LOOP;
    UPDATE telemetry_partition_days SET retired_at=clock_timestamp() WHERE tenant_id=tenant AND storage_day=day;
    UPDATE tenant_telemetry_retention SET last_deleted_day=GREATEST(last_deleted_day,day),last_cleanup_at=clock_timestamp() WHERE tenant_id=tenant;
    INSERT INTO audit_log(id,tenant_id,actor_type,actor_id,actor_name,action,target_type,target_id,details)
        VALUES(audit_id,tenant,'system','','Retention worker','telemetry.retention.delete','telemetry',tenant::text,
               jsonb_build_object('storage_day',day::text));
    RETURN true;
END;
$$;

-- Preserve the trusted lookup path of the privileged maintenance entry point.
DO $$
BEGIN
    EXECUTE format('ALTER FUNCTION %I.retire_telemetry_day(uuid,date,uuid) SET search_path TO %I, pg_catalog, pg_temp',
                   current_schema(), current_schema());
END;
$$;
