"""Restricted PostgreSQL partition maintenance with synthetic data."""
from datetime import timedelta
from types import SimpleNamespace
import os

import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg.types.json import Jsonb
import pytest

from openaidr.server import telemetry_retention as retention
from openaidr.server.store import now, new_id
from test_store import db as db
from test_telemetry_partitions import database as database
from retention_fixtures import seed


def test_restricted_runtime_partition_maintenance_and_audit_boundary(db):
    from openaidr.server.store import Store

    st = db
    bootstrap = st.bootstrap_tenant("Privileges", "privileges")
    sensor, _, _ = st.enroll_sensor({"enrollment_token": bootstrap["enrollment_token"], "hostname": "test"})
    tenant = sensor['tenant_id']
    cfg = config(st, tenant)
    policy(st, tenant, cfg, mode='7')
    expired, day = seed(st, sensor, 12)
    pending, pending_day = seed(st, sensor, 11, pending=True)
    schema = st.scalar('SELECT current_schema()')
    role = 'retention_' + new_id().replace('-', '')
    url = os.environ['OPENAIDR_TEST_DATABASE_URL']
    with psycopg.connect(url, autocommit=True) as admin:
        admin.execute(sql.SQL('CREATE ROLE {} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS').format(sql.Identifier(role)))
        admin.execute(sql.SQL('GRANT USAGE ON SCHEMA {} TO {}').format(sql.Identifier(schema),sql.Identifier(role)))
        admin.execute(sql.SQL('GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA {} TO {}').format(sql.Identifier(schema),sql.Identifier(role)))
        admin.execute(sql.SQL('REVOKE UPDATE,DELETE ON {}.audit_log FROM {}').format(sql.Identifier(schema),sql.Identifier(role)))
        for signature in ['retire_telemetry_day(uuid,date,uuid)','ensure_telemetry_partitions(uuid,date)']:
            admin.execute(sql.SQL('GRANT EXECUTE ON FUNCTION {}.{} TO {}').format(sql.Identifier(schema),sql.SQL(signature),sql.Identifier(role)))
        runtime = Store(make_conninfo(url, options=f'-c search_path={schema} -c role={role}'))
        try:
            assert runtime.scalar('SELECT current_user') == role
            for statement in ['CREATE TABLE forbidden(id int)', 'CREATE ROLE forbidden',
                              'DELETE FROM audit_log', 'UPDATE audit_log SET actor_name=actor_name',
                              'TRUNCATE audit_log', f'DROP TABLE events_{tenant.replace("-", "")}_{day:%Y%m%d}']:
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    runtime.execute(statement)
            # A caller's temporary schema cannot replace the audited table.
            with runtime.transaction() as conn:
                conn.execute('CREATE TEMP TABLE audit_log(placeholder int) ON COMMIT DROP')
                assert runtime.scalar('SELECT retire_telemetry_day($1,$2,$3)',tenant,day,new_id(),conn=conn)
            assert st.scalar('SELECT count(*) FROM events WHERE id=$1',expired) == 0
            assert st.scalar("SELECT count(*) FROM audit_log WHERE action='telemetry.retention.delete'") == 1
            assert not runtime.scalar('SELECT retire_telemetry_day($1,$2,$3)',tenant,pending_day,new_id())
            assert st.scalar('SELECT count(*) FROM events WHERE id=$1',pending) == 1
            assert not runtime.scalar('SELECT retire_telemetry_day($1,$2,$3)',tenant,now().date(),new_id())
            for forbidden_day in [now().date()-timedelta(days=365), now().date()+timedelta(days=365)]:
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    runtime.execute('SELECT ensure_telemetry_partitions($1,$2)',tenant,forbidden_day)
            runtime.execute('SELECT ensure_telemetry_partitions($1,$2)',tenant,now().date()+timedelta(days=1))
            assert st.scalar('SELECT count(*) FROM telemetry_partition_days WHERE tenant_id=$1 AND storage_day=$2',tenant,now().date()+timedelta(days=2)) == 1
        finally:
            runtime.close()
            admin.execute(sql.SQL('DROP OWNED BY {}').format(sql.Identifier(role)))
            admin.execute(sql.SQL('DROP ROLE {}').format(sql.Identifier(role)))


def config(st, tenant='', path=''):
    return SimpleNamespace(tenant_id=tenant, host_metrics_path=path, telemetry_retention_disk_path='/data' if path else '')


def policy(st, tenant, cfg, mode='7', **options):
    current = retention.get_settings(st, tenant, cfg)
    return retention.save_settings(st, tenant, {'mode': mode, 'version': current['version'], **options}, {}, cfg)


def test_risk_work_in_another_day_preserves_its_session_context(database):
    st, sensor = database
    tenant = sensor['tenant_id']
    today = new_id()
    st.ingest_batch(sensor, [{'id': today, 'kind': 'command', 'time': now().isoformat(),
                              'agent': {'product': 'claude-code'}, 'session': {'id': 'risk-context'},
                              'command': {'text': 'echo hello'}}])
    session = st.scalar('SELECT session_id FROM events WHERE id=$1', today)
    old, day = seed(st, sensor, 30)
    earlier, _ = seed(st, sensor, 3, pending=True)
    st.execute('UPDATE events SET session_id=$1 WHERE id=ANY($2::uuid[])', session, [old, earlier])
    policy(st, tenant, config(st), '7')
    retire = 'SELECT retire_telemetry_day($1,$2,$3)'
    st.execute("UPDATE events SET risk='{}' WHERE id=$1", today)
    assert not st.scalar(retire, tenant, day, new_id())  # Pending even outside the 24-hour window.
    st.execute('UPDATE events SET risk=$1 WHERE id=$2', Jsonb({'status': 'error'}), earlier)
    for risk in (None, Jsonb({'status': 'error'})):
        st.execute('UPDATE events SET risk=$1 WHERE id=$2', risk, today)
        assert not st.scalar(retire, tenant, day, new_id())
    st.execute("UPDATE events SET risk='{}' WHERE id=$1", today)
    assert st.scalar(retire, tenant, day, new_id())
    assert st.scalar('SELECT count(*) FROM events WHERE id=ANY($1::uuid[])', [earlier, today]) == 2
