"""History import admission: the tenant setting, heartbeat boundaries and leases, and upload limits."""

from dataclasses import replace

from fastapi.testclient import TestClient
import pytest

from openaidr.server import auth, ingest_evidence as evidence
from openaidr.server.app import create_app
from openaidr.server.config import Config
from test_activity_ingestion import enrolled, event, history
from test_store import db as db, tenant

SETTING = "/api/v1/settings/history-import"
ALICE, BOB = "C:/Users/alice", "C:/Users/bob"


@pytest.fixture
def admission(db):
    own = tenant(db)
    users = {role: db.create_user(own["id"], role + "@example.test", role, "hash", role) for role in ("owner", "viewer")}
    cookies = {role: {"Cookie": auth.CONSOLE_COOKIE + "=" + db.create_session(user["id"], own["id"]),
                      auth.CSRF_HEADER: "1"} for role, user in users.items()}
    sensors = {name: enrolled(db, own["id"], machine) for name, machine in (
        ("alice", "machine-1"), ("bob", "machine-1"), ("root", "machine-1"), ("other", "machine-2"))}
    cfg = Config(database_url=db.url, public_url="http://testserver", cost_processing=False,
                 history_import_leases=2)
    cfg.set_services("ingest,api")
    with TestClient(create_app(cfg, db)) as client:
        yield db, own, client, cookies, sensors


def heartbeat(admission, name, homes=None, lease=None, report=True, status=None):
    _, _, client, _, sensors = admission
    body = {"history_import": {"version": 1, "homes": homes or [], "lease": lease}} if report else {}
    if status is not None:
        body["history_import"]["status"] = status
    reply = client.post("/ingest/v1/heartbeat", json=body, headers=sensors[name][1])
    assert reply.status_code == 200, reply.text
    return reply.json()["history_import"]


def configure(admission, status=200, user="owner", **changes):
    _, _, client, cookies, _ = admission
    current = client.get(SETTING, headers=cookies["owner"]).json()
    payload = {"enabled": current["enabled"], "lookback_days": current["lookback_days"],
               "paused": current["paused"], "version": current["version"], **changes}
    reply = client.put(SETTING, json=payload, headers=cookies[user])
    assert reply.status_code == status, reply.text
    return reply.json()


def upload(admission, name, events):
    _, _, client, _, sensors = admission
    return client.post("/ingest/v1/events", content=evidence.encode({"events": events}), headers=sensors[name][1])


def test_setting_delivers_per_home_boundaries_and_one_lease_per_scope(admission):
    db, own, client, cookies, sensors = admission
    stream = {"product": "codex-cli", "stream_id": "s1", "complete": True}
    assert client.post("/ingest/v1/history/streams", json={"streams": [stream]},
                       headers=sensors["alice"][1]).status_code == 409
    assert not db.scalar("SELECT count(*) FROM history_import_streams")
    assert heartbeat(admission, "alice", report=False) == {"enabled": False}
    assert heartbeat(admission, "alice", [ALICE], ALICE) == {"enabled": False}
    assert db.scalar("SELECT count(*) FROM sensor_history_homes") == 0
    initial = client.get(SETTING, headers=cookies["owner"])
    assert initial.headers["cache-control"] == "no-store"
    # New tenants keep raw telemetry for 30 days, which bounds the lookback.
    assert initial.json() == {"enabled": False, "lookback_days": 30, "paused": False, "version": 0,
                              "updated_at": None, "max_lookback_days": 30, "deployment_paused": False}
    assert client.get(SETTING).status_code == 401
    configure(admission, 403, user="viewer", enabled=True)
    configure(admission, 400, lookback_days=31)
    assert configure(admission, enabled=True)["version"] == 1
    # Retention without an age limit allows a year; a shorter one caps delivery.
    db.execute("UPDATE tenant_telemetry_retention SET mode='unlimited' WHERE tenant_id=$1", own["id"])
    assert client.get(SETTING, headers=cookies["owner"]).json()["max_lookback_days"] == 365
    configure(admission, 400, lookback_days=366, version=1)
    db.execute("UPDATE tenant_telemetry_retention SET mode='7' WHERE tenant_id=$1", own["id"])
    configure(admission, 400, lookback_days=30, version=1, enabled=True)
    reply = heartbeat(admission, "alice", [ALICE])
    assert reply["lookback_days"] == 7 and reply["rounds"] is True

    # Each sensor's first live capture bounds the homes it reports, on its own device only.
    for name, time in (("alice", "2026-11-01T00:00:00Z"), ("bob", "2026-11-05T00:00:00Z"),
                       ("other", "2026-10-01T00:00:00Z")):
        assert upload(admission, name, [event(time=time)]).status_code == 200
    assert heartbeat(admission, "alice", [ALICE])["until"] == {ALICE: {"claude-code": "2026-11-01T00:00:00Z"}}
    assert heartbeat(admission, "bob", [BOB])["until"] == {BOB: {"claude-code": "2026-11-05T00:00:00Z"}}
    assert upload(admission, "root", [event(time="2026-10-20T00:00:00Z")]).status_code == 200
    assert heartbeat(admission, "root", [ALICE, BOB])["until"] == {
        ALICE: {"claude-code": "2026-10-20T00:00:00Z"}, BOB: {"claude-code": "2026-10-20T00:00:00Z"}}
    assert heartbeat(admission, "other", [ALICE])["until"] == {ALICE: {"claude-code": "2026-10-01T00:00:00Z"}}
    # Imported history never moves the boundary.
    assert upload(admission, "alice", [history("s1", 10, time="2026-01-01T00:00:00Z")]).status_code == 200
    assert heartbeat(admission, "alice", [ALICE])["until"][ALICE]["claude-code"] == "2026-10-20T00:00:00Z"

    granted = heartbeat(admission, "alice", [ALICE], ALICE)["lease"]
    assert {key: granted[key] for key in ("home", "events_per_second", "bytes_per_second")} == {
        "home": ALICE, "events_per_second": 50, "bytes_per_second": 262144}
    assert heartbeat(admission, "root", [ALICE, BOB], ALICE)["lease"] is None
    assert heartbeat(admission, "bob", [BOB], BOB)["lease"]["home"] == BOB
    assert heartbeat(admission, "other", [ALICE], ALICE)["lease"] is None
    assert heartbeat(admission, "alice", [ALICE])["lease"] is None
    assert heartbeat(admission, "root", [ALICE, BOB], ALICE)["lease"]["home"] == ALICE
    assert heartbeat(admission, "other", [ALICE], ALICE)["lease"] is None
    db.execute("UPDATE history_import_leases SET expires_at=now()-interval '1 second' WHERE home=$1", ALICE)
    assert heartbeat(admission, "other", [ALICE], ALICE)["lease"]["home"] == ALICE

    invalid = client.post("/ingest/v1/heartbeat", json={"history_import": {"version": 1, "homes": [ALICE], "lease": BOB}},
                          headers=admission[4]["alice"][1])
    assert invalid.status_code == 200 and invalid.json()["history_import"]["lease"] is None
    paused = configure(admission, paused=True, lookback_days=7)
    assert paused["paused"] is True and db.scalar("SELECT count(*) FROM history_import_leases") == 0
    reply = heartbeat(admission, "other", [ALICE], ALICE)
    assert (reply["paused"], reply["lease"]) == (True, None)


def scope(home, product="claude-code", files=1, files_total=2, events=10, limited=False):
    return {"home": home, "product": product, "files": files, "files_total": files_total,
            "events": events, "limited": limited}


def test_sensors_report_import_progress_for_the_dashboard(admission):
    db, own, client, cookies, sensors = admission
    configure(admission, enabled=True)
    # A scope stopped at the scope total reports its round and when the next one starts.
    rounds = {**scope(ALICE, "codex-cli", 4, 9, 100, True), "round": 2, "next_round_at": "2026-11-19T14:00:00+08:00"}
    running = {"state": "running", "queued_bytes": 4096,
               "scopes": [scope(ALICE), scope(ALICE, "gemini-cli", 0, 3, 0), scope(ALICE, "kiro", 0, 0, 0), rounds]}
    reply = heartbeat(admission, "alice", [ALICE], ALICE, status=running)
    assert reply["lease"]["home"] == ALICE
    heartbeat(admission, "root", [ALICE, BOB], status={"state": "failed", "error": "disk\x00 full" + "x" * 600,
                                                        "scopes": [scope(BOB, events=5, limited=True)]})
    heartbeat(admission, "bob", [BOB])  # A sensor without progress reporting.

    # Invalid progress is dropped; the homes and the lease still apply.
    for invalid in ({"state": "done"}, {"state": "running", "scopes": [scope("C:/Users/eve")]},
                    {"state": "running", "scopes": [scope(ALICE, files=3)]},
                    {"state": "running", "scopes": [scope(ALICE, product="not-a-product")]},
                    {"state": "running", "scopes": [scope(ALICE), scope(ALICE)]},
                    {"state": "running", "queued_bytes": -1}, {"state": "running", "extra": 1},
                    *({"state": "running", "scopes": [{**scope(ALICE), **fields}]} for fields in (
                        {"round": 1}, {"round": 0, "next_round_at": None}, {"round": True, "next_round_at": None},
                        {"round": 2, "next_round_at": "2026-11-19T06:00:00"},
                        {"round": 2, "next_round_at": "tomorrow"}, {"round": 2, "next_round_at": 5},
                        {"round": 2, "next_round_at": "0001-01-01T00:00:00+05:00"},
                        {"round": 2, "next_round_at": "9999-12-31T23:59:59-05:00"}))):
        assert heartbeat(admission, "alice", [ALICE], ALICE, status=invalid)["lease"]["home"] == ALICE
    # Older sensors' reports without progress keep the last report.
    heartbeat(admission, "alice", [ALICE], ALICE)

    progress = client.get(SETTING + "/progress", headers=cookies["owner"])
    assert progress.status_code == 200 and progress.headers["cache-control"] == "no-store"
    body = progress.json()
    assert [(row["sensor_id"], row["state"]) for row in body["sensors"]] == [
        (str(sensors["root"][0]["id"]), "failed"), (str(sensors["alice"][0]["id"]), "running"),
        (str(sensors["bob"][0]["id"]), "unreported")]
    root, alice, bob = body["sensors"]
    assert root["error"] == "disk full" + "x" * 503 and root["lease"] is None
    assert alice["lease"]["home"] == ALICE and alice["queued_bytes"] == 4096
    assert alice["scopes"] == [*running["scopes"][:3], {**rounds, "next_round_at": "2026-11-19T06:00:00Z"}]
    assert bob["scopes"] == [] and bob["reported_at"] is None
    assert body["totals"] == {"sensors": 3, "states": {"failed": 1, "running": 1, "unreported": 1},
                              "files": 6, "files_total": 16, "events": 115}
    assert body["truncated"] is False
    assert client.get(SETTING + "/progress", headers=cookies["viewer"]).status_code == 403
    assert client.get(SETTING + "/progress").status_code == 401

    # Progress stays per tenant, and removed sensors are not listed.
    other = tenant(db)
    stranger, headers = enrolled(db, other["id"], "machine-9")
    db.execute("INSERT INTO tenant_history_import(tenant_id,enabled) VALUES($1,true)", other["id"])
    client.post("/ingest/v1/heartbeat", headers=headers, json={"history_import": {
        "version": 1, "homes": [ALICE], "lease": None, "status": {"state": "complete"}}})
    db.execute("UPDATE sensors SET deleted_at=now() WHERE id=$1", sensors["bob"][0]["id"])
    assert [row["state"] for row in client.get(SETTING + "/progress", headers=cookies["owner"]).json()["sensors"]] == [
        "failed", "running"]


def test_history_uploads_need_the_setting_and_pass_the_tenant_rate(admission):
    db, own, *_ = admission
    disabled = upload(admission, "alice", [history("s1", 10)])
    assert disabled.status_code == 409, disabled.text
    assert upload(admission, "alice", [event()]).json()["accepted"] == 1
    configure(admission, enabled=True)
    records = [history("s1", sequence) for sequence in (10, 20, 30)]
    assert upload(admission, "alice", records[:1]).json()["accepted"] == 1
    db.execute("UPDATE history_import_rates SET tokens=1,updated_at=now()+interval '1 hour' WHERE tenant_id=$1", own["id"])
    throttled = upload(admission, "alice", records[1:])
    assert throttled.status_code == 429 and throttled.headers["retry-after"] == "1"
    assert upload(admission, "alice", [event()]).json()["accepted"] == 1
    db.execute("UPDATE history_import_rates SET tokens=1000,updated_at=now() WHERE tenant_id=$1", own["id"])
    assert upload(admission, "alice", records[1:]).json()["accepted"] == 2
    configure(admission, paused=True)
    paused = upload(admission, "alice", [history("s1", 40)])
    assert paused.status_code == 429 and paused.headers["retry-after"] == "60"


def test_operators_can_only_lower_history_limits():
    cfg = Config(database_url="postgresql://unused", history_import_paused=True, history_import_tenant_rate=100)
    cfg.validate(allow_unbound=True)
    for name in ("history_import_leases", "history_import_tenant_rate",
                 "history_import_sensor_events", "history_import_sensor_bytes"):
        for value in (0, getattr(Config(), name) + 1, "5"):
            with pytest.raises(ValueError, match=name):
                replace(cfg, **{name: value}).validate(allow_unbound=True)


def test_history_scoring_needs_an_it_admin_and_a_positive_weekly_cap(admission):
    db, own, client, cookies, _ = admission
    url = "/api/v1/settings/history-scoring"
    initial = client.get(url, headers=cookies["owner"])
    assert initial.headers["cache-control"] == "no-store"
    assert initial.json() == {"enabled": False, "weekly_credits": "0", "version": 0, "updated_at": None,
                              "spent_credits": "0"}
    assert client.get(url).status_code == 401

    def put(status, user="owner", **changes):
        payload = {"enabled": True, "weekly_credits": "50", "version": 0, **changes}
        reply = client.put(url, json=payload, headers=cookies[user])
        assert reply.status_code == status, reply.text
        return reply.json()

    put(403, user="viewer")
    # Enabling needs an explicit cap above zero; there is no default cap.
    for changes in ({"weekly_credits": "0"}, {"weekly_credits": 50}, {"weekly_credits": "-1"},
                    {"weekly_credits": "1e3"}, {"enabled": "yes"}, {"version": -1}):
        put(400, **changes)
    assert client.put(url, json={"enabled": True, "weekly_credits": "50"}, headers=cookies["owner"]).status_code == 400
    on = put(200)
    assert (on["enabled"], on["weekly_credits"], on["version"]) == (True, "50", 1)
    put(409, weekly_credits="75")
    # Turning it off keeps the cap for the next time it is turned on.
    off = put(200, enabled=False, weekly_credits="12.5", version=1)
    assert (off["enabled"], off["weekly_credits"], off["version"]) == (False, "12.5", 2)
    assert client.get(url, headers=cookies["owner"]).json() == off
    audit = db.many("""SELECT details FROM audit_log WHERE tenant_id=$1 AND action='history_scoring.configure'
                       ORDER BY (details->>'version')::int""", own["id"])
    assert [row["details"] for row in audit] == [
        {"before": {"enabled": False, "weekly_credits": "0"}, "enabled": True, "weekly_credits": "50", "version": 1},
        {"before": {"enabled": True, "weekly_credits": "50"}, "enabled": False, "weekly_credits": "12.5", "version": 2},
    ]
    # The database refuses an enabled setting without a cap.
    with pytest.raises(Exception, match="check"):
        db.execute("UPDATE tenant_history_scoring SET enabled=true,weekly_microcredits=0 WHERE tenant_id=$1", own["id"])


RECOVERY = "/api/v1/settings/downtime-recovery"


def recovered(stream, sequence, **extra):
    value = history(stream, sequence, **extra)
    value["evidence"]["origin"] = "recovered"
    return value


def test_downtime_recovery_is_off_by_default_and_its_setting_gates_heartbeats_and_uploads(admission):
    db, own, client, cookies, sensors = admission

    def instructions(name):
        reply = client.post("/ingest/v1/heartbeat", json={}, headers=sensors[name][1])
        assert reply.status_code == 200, reply.text
        return reply.json()["downtime_recovery"]

    def recover(enabled, version, user="owner", status=200):
        reply = client.put(RECOVERY, json={"enabled": enabled, "version": version}, headers=cookies[user])
        assert reply.status_code == status, reply.text
        return reply.json()

    def gap(start, end):
        window = event(kind="sensor", downtime={"covered_until": start, "resumed_at": end})
        window["evidence"] = {"version": 1, "logical_id": "downtime", "observation_id": "downtime-" + start[:10],
                              "stream_id": "coverage", "sequence": 0, "part": 0, "gaps": ["sensor_downtime"]}
        window.pop("session")
        window.pop("tool")
        return window

    malformed = recovered("r0", 1)
    malformed["evidence"]["origin"] = ["recovered"]
    assert upload(admission, "alice", [malformed]).json()["rejected"][0]["reason"] == "invalid evidence.origin"
    on = {"enabled": True, "max_hours": 168, "products": ["claude-code", "codex-cli", "workbuddy"]}
    assert client.get(RECOVERY, headers=cookies["owner"]).json() == {"enabled": False, "version": 0, "updated_at": None}
    assert instructions("alice") == {**on, "enabled": False}
    recover(True, 0, user="viewer", status=403)
    assert upload(admission, "alice", [recovered("r1", 10)]).status_code == 409
    window = gap("2026-11-18T10:00:00+00:00", "2026-11-18T10:20:00+00:00")
    assert upload(admission, "alice", [window]).status_code == 409
    assert not db.scalar("SELECT count(*) FROM sensor_downtime_windows")
    assert not db.scalar("SELECT count(*) FROM downtime_recovery_streams")
    assert recover(True, 0)["version"] == 1
    assert instructions("alice") == on
    # Recovered uploads pass while history import is off and while it is paused, and share its rate.
    assert upload(admission, "alice", [recovered("r1", 10)]).json()["accepted"] == 1
    configure(admission, enabled=True, paused=True)
    assert upload(admission, "alice", [history("h1", 10)]).status_code == 429
    assert upload(admission, "alice", [recovered("r1", 20)]).json()["accepted"] == 1
    tokens = db.scalar("SELECT tokens FROM history_import_rates WHERE tenant_id=$1", own["id"])
    assert tokens < Config().history_import_tenant_rate

    recover(False, 0, status=409)
    assert recover(False, 1)["version"] == 2
    assert db.scalar("""SELECT array_agg(details->>'enabled' ORDER BY (details->>'version')::int) FROM audit_log
                        WHERE tenant_id=$1 AND action='downtime_recovery.configure'""", own["id"]) == ["true", "false"]
    assert instructions("alice") == {**on, "enabled": False}
    refused = upload(admission, "alice", [recovered("r1", 30)])
    assert refused.status_code == 409 and refused.json()["error"]["message"] == "downtime recovery is not enabled"
    assert upload(admission, "alice", [window]).status_code == 409
    recover(True, 2)
    # A sensor the backend disabled recovers nothing.
    db.execute("UPDATE sensors SET disabled=true WHERE id=$1", sensors["other"][0]["id"])
    assert instructions("other")["enabled"] is False

    # Recovered events stay out of the live feed; the device's downtime windows are listed newest first.
    rows, _, _ = db.live_events(own["id"])
    assert not any((row["body"].get("evidence") or {}).get("origin") == "recovered" for row in rows)
    for start, end in (("2026-11-18T10:00:00+00:00", "2026-11-18T10:20:00+00:00"),
                       ("2026-11-19T06:20:42+00:00", "2026-11-19T06:22:42+00:00")):
        window = gap(start, end)
        assert upload(admission, "alice", [window]).json()["accepted"] == 1
    alice = sensors["alice"][0]["id"]
    listed = client.get(f"/api/v1/sensors/{alice}/downtime", headers=cookies["owner"])
    assert listed.status_code == 200, listed.text
    assert [item["covered_until"][:16] for item in listed.json()["items"]] == ["2026-11-19T06:20", "2026-11-18T10:00"]
    assert client.get(f"/api/v1/sensors/{alice}/downtime", headers=cookies["viewer"]).status_code == 403
    other_tenant = tenant(db)
    stranger = enrolled(db, other_tenant["id"], "machine-9")[0]["id"]
    assert client.get(f"/api/v1/sensors/{stranger}/downtime", headers=cookies["owner"]).status_code == 404


def test_blocked_history_in_a_mixed_batch_never_stalls_live_activity(admission):
    db, own, _, _, _ = admission
    batch = [history("a", 1), event(), recovered("b", 2)]
    reply = upload(admission, "alice", batch)
    assert reply.status_code == 200 and reply.json()["accepted"] == 1
    assert [(r["index"], r["reason"]) for r in reply.json()["rejected"]] == [
        (0, "history_disabled"), (2, "recovery_disabled")]
    assert db.scalar("SELECT count(*) FROM events WHERE tenant_id=$1", own["id"]) == 1
    configure(admission, enabled=True, paused=True)
    reply = upload(admission, "alice", [event(), history("a", 2)])
    assert reply.status_code == 200 and reply.json()["accepted"] == 1
    assert [r["reason"] for r in reply.json()["rejected"]] == ["history_throttled"]
    assert db.scalar("SELECT count(*) FROM history_import_streams") == 0
    assert db.scalar("SELECT count(*) FROM downtime_recovery_streams") == 0
