-- Runtime needs bounded partition maintenance, not schema ownership. The
-- deployment grants these two entry points only to its explicit runtime role.
CREATE FUNCTION retire_telemetry_day(tenant uuid, day date, audit_id uuid)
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
    IF NOT (policy.pressure_active AND policy.cleanup_threshold_percent IS NOT NULL) THEN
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
        OR EXISTS(SELECT 1 FROM events e JOIN agent_sessions s ON s.id=e.session_id
            JOIN session_registrations r ON r.id=s.registration_id
            LEFT JOIN session_finalizations f ON f.registration_id=r.id
            LEFT JOIN tenant_session_detection_settings settings ON settings.tenant_id=r.tenant_id
            WHERE e.tenant_id=tenant AND e.storage_day=day AND r.assessment_mode='inline'
            AND (f.snapshot_id IS NULL OR f.lifecycle NOT IN ('closed','incomplete') OR f.failure_code<>''
                OR f.next_evaluation_at IS NOT NULL OR COALESCE(f.settings_version,0)<>COALESCE(settings.version,0)
                OR EXISTS(SELECT 1 FROM session_input_dirty WHERE registration_id=r.id)
                OR NOT EXISTS(SELECT 1 FROM session_snapshots WHERE id=f.snapshot_id)))
        OR EXISTS(SELECT 1 FROM events waiting WHERE waiting.tenant_id=tenant
            AND (waiting.risk->>'status'='pending' OR (waiting.received_at>=clock_timestamp()-interval '24 hours'
                AND (waiting.risk IS NULL OR waiting.risk->>'status'='error')))
            AND EXISTS(SELECT 1 FROM events old WHERE old.tenant_id=tenant AND old.storage_day=day
                AND old.session_id=waiting.session_id)) INTO pending;
    IF pending THEN RETURN false; END IF;
    FOREACH root IN ARRAY ARRAY['events','telemetry_exports'] LOOP
        leaf := root || '_' || replace(tenant::text,'-','') || '_' || to_char(day,'YYYYMMDD');
        EXECUTE format('DROP TABLE %I.%I',schema_name,leaf);
    END LOOP;
    UPDATE telemetry_partition_days SET retired_at=clock_timestamp() WHERE tenant_id=tenant AND storage_day=day;
    UPDATE tenant_telemetry_retention SET last_deleted_day=day,last_cleanup_at=clock_timestamp() WHERE tenant_id=tenant;
    INSERT INTO audit_log(id,tenant_id,actor_type,actor_id,actor_name,action,target_type,target_id,details)
        VALUES(audit_id,tenant,'system','','Retention worker','telemetry.retention.delete','telemetry',tenant::text,
               jsonb_build_object('storage_day',day::text));
    RETURN true;
END;
$$;

-- Normal ingestion uses the current UTC receive date, not the event timestamp.
-- Bound owner-authorized DDL for runtime callers. Administrative backfill keeps
-- its existing explicit authority without granting that authority to runtime.
CREATE OR REPLACE FUNCTION ensure_telemetry_partitions(tenant uuid,
    day date DEFAULT (clock_timestamp() AT TIME ZONE 'UTC')::date)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET lock_timeout='1s' AS $$
DECLARE
    root text;
    tenant_table text;
    day_table text;
    bucket date;
    caller name := CASE current_setting('role') WHEN 'none' THEN session_user ELSE current_setting('role') END;
    today date := (clock_timestamp() AT TIME ZONE 'UTC')::date;
BEGIN
    IF tenant IS NULL OR day IS NULL THEN
        RAISE EXCEPTION 'Bound telemetry provisioning required' USING ERRCODE='22023';
    END IF;
    IF NOT pg_has_role(caller,current_user,'MEMBER') AND (day < today-1 OR day > today+1) THEN
        RAISE EXCEPTION 'Runtime partition day outside ingestion window' USING ERRCODE='42501';
    END IF;
    IF (SELECT count(*)=2 FROM telemetry_partition_days
        WHERE tenant_id=tenant AND storage_day IN (day,day+1)) THEN RETURN; END IF;
    PERFORM pg_advisory_xact_lock(684021562);
    IF (SELECT count(*)=2 FROM telemetry_partition_days
        WHERE tenant_id=tenant AND storage_day IN (day,day+1)) THEN RETURN; END IF;
    FOREACH root IN ARRAY ARRAY['events','telemetry_exports'] LOOP
        tenant_table := root || '_' || replace(tenant::text,'-','');
        IF to_regclass(tenant_table) IS NULL THEN
            EXECUTE format('CREATE TABLE %I PARTITION OF %I FOR VALUES IN (%L) PARTITION BY RANGE (storage_day)',tenant_table,root,tenant);
        END IF;
        FOREACH bucket IN ARRAY ARRAY[day,day+1] LOOP
            day_table := tenant_table || '_' || to_char(bucket,'YYYYMMDD');
            IF to_regclass(day_table) IS NULL THEN
                EXECUTE format('CREATE TABLE %I PARTITION OF %I FOR VALUES FROM (%L) TO (%L)',day_table,tenant_table,bucket,bucket+1);
            END IF;
        END LOOP;
    END LOOP;
    INSERT INTO telemetry_partition_days VALUES(tenant,day),(tenant,day+1) ON CONFLICT DO NOTHING;
END;
$$;

-- Pin the schema of this migration, including isolated test schemas. Putting
-- pg_temp last prevents caller-created temporary relations from shadowing it.
DO $$
DECLARE schema_name text := current_schema();
BEGIN
    EXECUTE format('ALTER FUNCTION %I.retire_telemetry_day(uuid,date,uuid) SET search_path TO %I, pg_catalog, pg_temp',schema_name,schema_name);
    EXECUTE format('ALTER FUNCTION %I.ensure_telemetry_partitions(uuid,date) SECURITY DEFINER',schema_name);
    EXECUTE format('ALTER FUNCTION %I.ensure_telemetry_partitions(uuid,date) SET search_path TO %I, pg_catalog, pg_temp',schema_name,schema_name);
END;
$$;
REVOKE ALL ON FUNCTION retire_telemetry_day(uuid,date,uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION ensure_telemetry_partitions(uuid,date) FROM PUBLIC;
