"""Tenant-scoped skill counts, missing days, and history retention."""

from datetime import timedelta
from threading import Event

from psycopg import sql
from psycopg.types.json import Jsonb

from openaidr.server import skill_history
from openaidr.server.auth import CONSOLE_COOKIE
from test_app_inventory_server import inventory  # noqa: F401
from skill_inventory_fixtures import API, bundle, snapshot, headers, upload, enabled, report, claim, finish


def test_daily_skill_counts_follow_current_inventory_and_replace_same_day(inventory):
    st, cfg, client, token = enabled(inventory)
    tenant = cfg.tenant_id
    snap = snapshot(bundle(), names=("critical", "copy", "high", "medium", "partial", "pending"))
    assert client.post("/ingest/v1/inventory/snapshots", headers=headers(token), json=snap).status_code == 200
    hashes = {}
    for name, score in (("critical", 85), ("high", 80), ("medium", 47), ("partial", 100)):
        data = bundle(f"print('{name}')\n")
        hashes[name] = data["sha256"]
        upload(client, token, snap, data, name)
        if name == "critical":
            upload(client, token, snap, data, "copy")
        result = {**report(complete=name != "partial"), "score": score}
        assert finish(client, cfg, claim(client, cfg)["job"], {"report": result}).status_code == 200

    def check(scanned, critical):
        assert client.get(API, params={"status": "assessed"}).json()["total"] == scanned
        skill_history.tick(st, tenant)
        today = client.get(API + "/history").json()["days"][-1]
        assert (today["scanned"], today["need_action"]) == (scanned, critical)
        assert st.scalar("SELECT count(*) FROM skill_daily_summary WHERE tenant_id=$1", tenant) == 1

    check(3, 1)
    # Need action counts the score band; a complete fact label changes it in neither direction.
    for name, level in (("critical", "low"), ("medium", "critical"), ("partial", "critical")):
        st.execute("""INSERT INTO skill_labels(tenant_id,sha256,input_hash,status,label)
            VALUES ($1,$2,$2,'complete',$3)""", tenant, hashes[name], Jsonb({"level": level}))
        check(3, 1)
    st.execute("UPDATE skill_bundles SET completed_at=now()-interval '2 days' WHERE tenant_id=$1 AND sha256=$2",
               tenant, hashes["medium"])
    check(2, 1)
    st.execute("UPDATE sensors SET deleted_at=now() WHERE tenant_id=$1", tenant)
    check(0, 0)


def test_skill_history_dates_gaps_retention_and_access(inventory):
    st, _, client, identities = inventory
    first, token, _ = identities[0]
    other, _, other_session = identities[1]
    tenant = first["tenant_id"]
    endpoint = API + "/history"
    today = st.scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
    expected = [{"day": (today - timedelta(days=offset)).isoformat(), "scanned": None, "need_action": None}
                for offset in range(29, -1, -1)]
    assert client.get(endpoint).json() == {"days": expected}
    st.execute("""INSERT INTO skill_daily_summary (tenant_id,day,scanned,need_action,recorded_at)
        SELECT $1, $2::date - age, 4, 3, ($2::date - age)::timestamp AT TIME ZONE 'UTC'
        FROM unnest(ARRAY[2,29,30,399,400,401]) AS age""", tenant, today)
    skill_history.tick(st, tenant)
    for offset in (2, 29):
        expected[-1 - offset].update(scanned=4, need_action=3)
    expected[-1].update(scanned=0, need_action=0)
    assert st.scalar("SELECT min(day) FROM skill_daily_summary WHERE tenant_id=$1", tenant) == today - timedelta(days=400)
    assert st.scalar("SELECT count(*) FROM skill_daily_summary WHERE tenant_id=$1", tenant) == 6
    for role in ("it_admin", "security_analyst", "security_leadership"):
        st.execute("UPDATE tenant_users SET roles=$2 WHERE tenant_id=$1", tenant, [role])
        reply = client.get(endpoint)
        assert reply.status_code == 200 and reply.headers["cache-control"] == "no-store"
        assert reply.json() == {"days": expected}
    client.cookies.set(CONSOLE_COOKIE, other_session)
    foreign_days = client.get(endpoint, params={"tenant_id": tenant}).json()["days"]
    assert all(day["scanned"] is None and day["need_action"] is None for day in foreign_days)
    skill_history.tick(st)
    assert client.get(endpoint).json()["days"][-1] == expected[-1]
    st.execute("UPDATE tenant_users SET status='disabled' WHERE tenant_id=$1", other["tenant_id"])
    assert client.get(endpoint).status_code in (401, 403)
    client.cookies.clear()
    assert client.get(endpoint).status_code == 401
    assert client.get(endpoint, headers=headers(token)).status_code == 401


def test_skill_history_startup_sweep_isolates_a_failed_observation(inventory, monkeypatch):
    st, _, client, identities = inventory
    first, other = (sensor["tenant_id"] for sensor, _, _ in identities)
    with st.transaction() as conn:
        conn.execute(sql.SQL("ALTER TABLE skill_daily_summary ADD CHECK (tenant_id <> {})").format(sql.Literal(first)))
    finished = Event()
    sweep = skill_history.tick

    def observe(st, tenant):
        sweep(st, tenant)
        finished.set()

    monkeypatch.setattr(skill_history, "tick", observe)
    with client:
        assert finished.wait(10)
        assert st.many("SELECT tenant_id,scanned,need_action FROM skill_daily_summary") == [
            {"tenant_id": other, "scanned": 0, "need_action": 0}]
        assert client.get(API + "/history").json()["days"][-1]["scanned"] is None
