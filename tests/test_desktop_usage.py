"""Real accounting and sensor-authenticated desktop usage boundaries."""

from datetime import timedelta, timezone
import json

from fastapi.testclient import TestClient
from psycopg.conninfo import conninfo_to_dict, make_conninfo
import pytest

from openaidr.core.telemetry import decode_export, encode_export
from openaidr.sensor import bridge
from openaidr.sensor.telemetry import Telemetry
from openaidr.server.agent_cost_usage import process_pending
from openaidr.server.desktop_usage import overview
from openaidr.server.store import Store, new_id
from test_telemetry_dashboard import dashboard, cost_payload  # noqa: F401
from test_telemetry_sensor import config as sensor_config


def report(st, sensor, effort, calls=20, model="example-model", when=None):
    when = when or st.scalar("SELECT now()") - timedelta(hours=1)
    attrs = {"model": model, "cost_usd": "0.25", "input_tokens": "100", "output_tokens": "50"}
    if effort is not None:
        attrs["effort"] = effort
    st.ingest_telemetry(sensor, "logs", new_id(), cost_payload("claude-code", when, [
        ("claude_code.api_request", {**attrs, "request_id": new_id()}) for _ in range(calls)
    ]), calls)


def test_desktop_usage_auth_accounting_and_company_cohort(dashboard):
    st, _, client, sensor, token, remote = dashboard
    headers = {"Authorization": "Bearer " + token}
    endpoint = "/ingest/v1/usage/summary"
    assert client.post(endpoint, json={"days": 30}).status_code == 401
    for params in ({"days": True}, {"days": 365}, {"sensor_id": remote["id"]}, {"tenant_id": remote["tenant_id"]}):
        assert client.post(endpoint, json=params, headers=headers).status_code == 400
    report(st, sensor, "high")
    report(st, sensor, None, calls=4)
    report(st, remote, "low", calls=100)
    assert process_pending(st)["failed"] == 0
    result = client.post(endpoint, json={"days": 30}, headers=headers)
    assert result.status_code == 200, result.text
    assert result.headers["cache-control"] == "no-store"
    result = result.json()
    assert result["summary"]["calls"] == 24
    assert result["summary"]["tokens"] == 3600
    assert result["summary"]["cost_usd"] == 6
    assert sum(day["tokens"] for day in result["series"]) == 3600
    assert len(result["series"]) == 30
    assert {row["name"]: row["calls"] for row in result["by_reasoning_effort"]} == {"high": 20, "unknown": 4}
    assert result["baseline"]["status"] == "insufficient_data"
    assert result["history_incomplete"] is False

    enrollment = st.create_enrollment_token(sensor["tenant_id"])
    for index in range(5):
        peer, _, _ = st.enroll_sensor({"enrollment_token": enrollment["token"], "hostname": f"peer-{index}"})
        report(st, peer, "medium", calls=4)
        assert process_pending(st)["failed"] == 0
        baseline = overview(st, sensor, 7)["baseline"]
        assert baseline["status"] == ("available" if index == 4 else "insufficient_data")
    assert baseline["own_high_share"] == 1
    assert baseline["company_high_share"] == 0
    assert baseline["peer_calls"] == 20 and baseline["peer_devices"] == 5
    assert baseline["own_coverage"] == 20 / 24
    assert "suggest_lower_effort" not in baseline
    st.execute("UPDATE agent_cost_records SET model='Unattributed' WHERE tenant_id=$1", sensor["tenant_id"])
    assert overview(st, sensor, 7)["baseline"]["status"] == "insufficient_data"

    # Migration 0051 backfills existing accounting on partitioned storage.
    st.execute("UPDATE agent_cost_records SET sensor_id=NULL WHERE tenant_id=$1", sensor["tenant_id"])
    assert overview(st, sensor, 30)["history_incomplete"] is True
    st.execute("ALTER TABLE agent_cost_records DROP COLUMN sensor_id, DROP COLUMN reasoning_effort")
    st.execute("DELETE FROM schema_migrations WHERE version=51")
    assert st.migrate() == ["0051_desktop_usage_effort.sql"]
    assert overview(st, sensor, 30)["summary"] == result["summary"]
    assert process_pending(st)["failed"] == 0
    restored = overview(st, sensor, 30)
    assert restored["summary"] == result["summary"]
    assert restored["by_reasoning_effort"] == result["by_reasoning_effort"]
    assert restored["history_incomplete"] is False
    st.execute("DELETE FROM telemetry_exports WHERE tenant_id=$1", sensor["tenant_id"])
    assert overview(st, sensor, 30)["summary"] == result["summary"]
    st.update_sensor(sensor["tenant_id"], sensor["id"], disabled=True)
    assert client.post(endpoint, json={"days": 7}, headers=headers).status_code == 403


def test_desktop_usage_keeps_utc_buckets_with_non_utc_database(dashboard):
    st, _, _, sensor, _, _ = dashboard
    today = st.scalar("SELECT now()").astimezone(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    for days in (7, 30):
        report(st, sensor, "high", calls=1, when=today - timedelta(days=days - 1) + timedelta(hours=1))
    assert process_pending(st)["failed"] == 0
    for zone in ("America/Los_Angeles", "Asia/Tokyo"):
        params = conninfo_to_dict(st.url)
        params["options"] += f" -c TimeZone={zone}"
        zoned = Store(make_conninfo(**params))
        try:
            assert zoned.scalar("SHOW TimeZone") == zone
            for days in (7, 30):
                result = overview(zoned, sensor, days)
                first = result["series"][0]
                assert first["date"] == (today - timedelta(days=days - 1)).date().isoformat()
                assert first["tokens"] == 150
                assert sum(day["tokens"] for day in result["series"]) == (150 if days == 7 else 300)
        finally:
            zoned.close()


@pytest.mark.parametrize("effort_key", ["reasoning_effort", "model_reasoning_effort"])
def test_effort_is_reported_per_request_and_unknown_stays_unpriced(dashboard, effort_key):
    st, _, _, sensor, _, _ = dashboard
    when = st.scalar("SELECT now()") - timedelta(hours=1)
    events = []
    for effort in ("low", "HIGH", "xhigh", "none", "auto", "future", "", "4000"):
        events.append(("codex.sse_event", {
            "event.kind": "response.completed", "model": "unknown-model", "response_id": new_id(),
            "input_token_count": "100", "output_token_count": "20", effort_key: effort,
            "reasoning_token_count": "10",
        }))
    st.ingest_telemetry(sensor, "logs", new_id(), cost_payload("codex", when, events), len(events))
    assert process_pending(st)["failed"] == 0
    result = overview(st, sensor, 7)
    assert result["summary"] == dict(calls=8, priced_calls=0, tokens=960, cost_usd=None)
    assert {row["name"]:row["calls"] for row in result["by_reasoning_effort"]} == {
        "low":1, "high":1, "xhigh":1, "none":1, "auto":1, "unknown":3,
    }


@pytest.mark.parametrize("media", ["application/json", "application/x-protobuf"])
def test_codex_native_event_names_reach_local_and_server_usage(dashboard, tmp_path, media):
    st, _, client, sensor, token, _ = dashboard
    when = st.scalar("SELECT now()") - timedelta(hours=1)
    attrs = {
        "event.kind": "response.completed", "model": "gpt-6-astra",
        "conversation.id": "codex-session", "model_reasoning_effort": "high",
        "input_token_count": "1000", "output_token_count": "200",
        "cached_token_count": "600", "cache_write_token_count": "100",
        "access_token": "credential-must-not-leave",
    }
    # Codex 0.161.0 emits a tracing source location in eventName, with its
    # semantic event name in event.name and numeric counters as strings.
    payload = cost_payload("codex-app-server", when, [
        *[("codex.sse_event", {**attrs, "model_reasoning_effort": effort})
          for effort in ["xhigh"] * 5 + ["low"] * 3],
        ("codex.sse_event", {**attrs, "event.kind": "response.output_text.delta"}),
        ("codex.sse_event", {**attrs, "input_token_count": "credential-must-not-leave"}),
    ], label="attribute")
    for item in payload["resourceLogs"][0]["scopeLogs"][0]["logRecords"]:
        item["eventName"] = "event otel/src/events/session_telemetry.rs:1105"
    reviews = cost_payload("codex-app-server", when, [
        ("codex.sse_event", {
            **attrs, "model": "codex-auto-review", "auth_mode": auth,
            "response_id": f"review-{index}",
        }) for index, auth in enumerate(("Chatgpt", "ApiKey", "Chatgpt"))
    ])["resourceLogs"]
    # Receipt time alone cannot establish eligibility for the free rate.
    del reviews[0]["scopeLogs"][0]["logRecords"][-1]["timeUnixNano"]
    payload["resourceLogs"] += reviews
    payload["resourceLogs"] += cost_payload("claude-code", when, [
        ("claude_code.api_request", {
            "model": "claude-opus-5-5", "input_tokens": "100",
            "output_tokens": "50", "cost_usd": "0.25",
        }) for _ in range(9)
    ])["resourceLogs"]

    cfg = sensor_config(tmp_path)
    cfg.update(sensor_id=sensor["id"], tenant_id=sensor["tenant_id"], sensor_token=token)
    cfg.save()
    telemetry = Telemetry(cfg)
    telemetry.http.close()
    telemetry.http = TestClient(client.app)
    try:
        packet = encode_export("logs", payload, media)
        # A rebatch of the same native records must not count usage twice.
        for _ in range(2):
            telemetry.accept("logs", packet, media)
            queued = telemetry.queue.next()
            clean = decode_export("logs", queued["body"], media)
            assert "credential-must-not-leave" not in json.dumps(clean)
            assert telemetry.forward_once()
            assert telemetry.queue.status()["queue_depth"] == 0
        local = bridge.handle({
            "action": "usage.summary", "config_path": str(cfg.path), "params": {"days": 7},
        })
    finally:
        telemetry.close()
    assert process_pending(st)["failed"] == 0
    response = client.post("/ingest/v1/usage/summary", json={"days": 7},
                           headers={"Authorization": "Bearer " + token})
    assert response.status_code == 200, response.text
    remote = response.json()
    assert (local["summary"]["calls"], remote["summary"]["calls"]) == (20, 20)
    for result in (local, remote):
        models = {row["name"]: row for row in result["by_model"]}
        assert models["gpt-6-astra"]["calls"] == 8
        assert models["gpt-6-astra"]["tokens"] == 9600
        assert models["gpt-6-astra"]["cost_usd"] == pytest.approx(.1188)
        assert models["claude-opus-5-5"]["calls"] == 9
        assert models["codex-auto-review"]["calls"] == 3
        assert models["codex-auto-review"]["priced_calls"] == 1
        assert models["codex-auto-review"]["cost_usd"] == 0
        assert models["codex-auto-review"]["tokens"] == 3600
        assert result["summary"]["priced_calls"] == 18
        assert result["summary"]["tokens"] == 14550
        efforts = {row["name"]: row for row in result["by_reasoning_effort"]}
        assert {name: row["calls"] for name, row in efforts.items()} == {"xhigh": 5, "low": 3, "high": 3, "unknown": 9}
        assert efforts["xhigh"]["cost_usd"] == pytest.approx(.07425)
        assert efforts["low"]["cost_usd"] == pytest.approx(.04455)
        assert efforts["unknown"]["cost_usd"] == pytest.approx(2.25)
    for endpoint in ("/api/v1/costs/agents", "/api/v1/costs/agents/summary"):
        result = client.get(endpoint, params={"model": "codex-auto-review"}).json()
        assert result["summary"]["calls"] == 3
        assert result["summary"]["priced_calls"] == 1
        assert result["summary"]["unpriced_calls"] == 2
        assert result["summary"]["cost_usd"] == 0
        assert result["summary"]["tokens"] == 3600


def test_workspace_report_matches_dashboard_at_the_same_device_window_and_revision(dashboard):
    st, _, client, sensor, token, remote = dashboard
    tenant, sensor_id = sensor["tenant_id"], sensor["id"]
    until = st.scalar("SELECT now()").astimezone(timezone.utc).replace(second=0, microsecond=0)
    enrolled = until - timedelta(days=2)
    st.execute("UPDATE sensors SET enrolled_at=$2 WHERE id=$1", sensor_id, enrolled)
    report(st, sensor, "low", calls=1, when=enrolled - timedelta(seconds=1))
    report(st, remote, "low", calls=3, when=until - timedelta(hours=1))
    report(st, sensor, "high", calls=2, when=enrolled)
    report(st, sensor, "medium", calls=1, when=until)
    at = until - timedelta(minutes=10)
    st.ingest_telemetry(sensor, "logs", new_id(), cost_payload("claude-code", at, [
        ("claude_code.api_request", {"model": "zero", "request_id": new_id(),
                                     "input_tokens": 1, "output_tokens": 2, "cost_usd": 0}),
        ("claude_code.api_request", {"model": "missing", "request_id": new_id(),
                                     "input_tokens": 1, "output_tokens": 2}),
    ]), 2)
    assert process_pending(st)["failed"] == 0
    app = "/ingest/v1/usage/device-report"
    ui = "/api/v1/costs/agents/device-report"
    headers = {"Authorization": "Bearer " + token}
    params = dict(range="30d", until=until.isoformat(), time_zone="Asia/Kathmandu")

    def both():
        desktop = client.post(app, headers=headers, json=params)
        dashboard_result = client.get(ui, params={**params, "sensor_id": sensor_id})
        for result in (desktop, dashboard_result):
            assert result.status_code == 200, result.text
            assert result.headers["cache-control"] == "no-store"
        assert desktop.json() == dashboard_result.json()
        return desktop.json()

    for period in ("30d", "24h"):
        params["range"] = period
        result = both()
        assert result["enrolled_at"] == enrolled.isoformat()
        outside_day = 2 if period == "30d" else 0
        assert result["summary"] == dict(calls=2 + outside_day, priced_calls=1 + outside_day,
            unpriced_calls=1, tokens=6 + 150 * outside_day, cached_input_tokens=0,
            uncached_input_tokens=2 + 100 * outside_day, output_tokens=4 + 50 * outside_day,
            cost_usd=.25 * outside_day)
        models = {r["name"]: r for r in result["by_model"]}
        assert models["zero"]["cost_usd"] == 0 and models["missing"]["cost_usd"] is None
        assert sum(r["calls"] for r in result["series"]) == result["summary"]["calls"]
        assert sum(r["tokens"] for r in result["by_reasoning_effort"]) == result["summary"]["tokens"]
        for bucket in result["series"]:
            assert (bucket["time"].endswith("18:15:00+00:00") if period == "30d"
                    else bucket["time"] == bucket["date"])
    # The same window changes only when this device's snapshot changes.
    original = both()
    report(st, remote, "high", calls=1, when=at)
    assert process_pending(st)["failed"] == 0
    assert both() == original
    report(st, sensor, "high", calls=1, when=at)
    waiting = both()
    assert waiting["pending_exports"] == 1 and waiting["summary"] == original["summary"]
    assert process_pending(st)["failed"] == 0
    updated = both()
    assert updated["pending_exports"] == 0
    assert updated["revision"] != original["revision"]
    assert updated["summary"]["calls"] == original["summary"]["calls"] + 1
    assert updated["summary"]["cost_usd"] == original["summary"]["cost_usd"] + .25
    # The reports use the newly committed quote for the same request and fixed window.
    st.execute("""UPDATE agent_cost_records SET cost_usd=.01234,price_source='calculated'
                  WHERE tenant_id=$1 AND sensor_id=$2 AND is_usage AND model='missing'""", tenant, sensor_id)
    repriced = both()
    assert repriced["revision"] != updated["revision"]
    assert repriced["summary"]["calls"] == updated["summary"]["calls"]
    assert repriced["summary"]["unpriced_calls"] == 0
    assert repriced["summary"]["cost_usd"] == .26234

    assert client.post(app, json=params).status_code == 401
    for extra in ({"sensor_id": remote["id"]}, {"tenant_id": tenant}, {"range": []},
                  {"time_zone": "../outside"}, {"until": "2026-01-01"}, {"until": "9999-01-01T00:00:00Z"}):
        assert client.post(app, headers=headers, json={**params, **extra}).status_code == 400
    assert client.get(ui, params={"sensor_id": remote["id"]}).status_code == 404
    options = "/api/v1/costs/agents/devices"
    first = client.get(options, params={"limit": 2}).json()
    last = client.get(options, params={"limit": 2, "cursor": first["next_cursor"]}).json()
    assert first["next_cursor"] and not last["next_cursor"]
    assert {row["hostname"] for row in first["items"] + last["items"]} == {
        "linux-demo", "old-device", "disabled-device"}
    st.execute("UPDATE tenant_users SET roles=ARRAY['security_analyst'] WHERE tenant_id=$1", tenant)
    assert client.get(ui, params={"sensor_id": sensor_id}).status_code == 403
    assert client.get(options).status_code == 403
    st.update_sensor(tenant, sensor_id, disabled=True)
    assert client.post(app, headers=headers, json=params).status_code == 403


def test_workspace_bridge_cache_tracks_enrollment_and_discards_denied_reports(tmp_path, monkeypatch):
    import httpx
    from openaidr.sensor.workspace_usage import connection_scope
    from test_hooks_setup import sensor_config as enrolled_config

    cfg = enrolled_config(tmp_path)
    cfg.update(tenant_id="first", connection_mode="organization")
    cfg.save()
    scope = connection_scope(cfg)
    state = {"code": 200}
    body = {"version": 1, "source": "workspace", "sensor_id": cfg["sensor_id"], "tenant_id": "first",
            "range": "30d", "days": 30, "timezone": "UTC", "revision": "abc",
            "since": "2026-10-01T00:00:00Z", "until": "2026-10-31T00:00:00Z",
            "summary": {"calls": 1, "cost_usd": 23.82}, "series": [{"date": "2026-10-15"}]}
    requests = []

    def handle(request):
        requests.append(request)
        if state["code"] == "offline":
            raise httpx.ConnectError("offline", request=request)
        return httpx.Response(state["code"], json=body)

    original = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: original(**kw, transport=httpx.MockTransport(handle)))

    def read(scope):
        return bridge.handle({"action": "usage.workspace", "config_path": str(cfg.path),
                              "params": {"days": 30, "time_zone": "UTC", "scope": scope}})

    assert read(scope)["offline"] is False
    assert json.loads(requests[-1].content) == {"range": "30d", "time_zone": "UTC"}
    state["code"] = "offline"
    assert read(scope) == {**body, "scope": scope, "offline": True}
    cfg["tenant_id"] = "second"
    cfg.save()
    with pytest.raises(ValueError, match="connection changed"):
        read(scope)
    assert len(requests) == 2
    with pytest.raises(ValueError, match="Could not read"):
        read(connection_scope(cfg))
    cfg["tenant_id"] = "first"
    cfg.save()
    state["code"] = 403
    with pytest.raises(ValueError, match="unavailable"):
        read(scope)
    state["code"] = "offline"
    with pytest.raises(ValueError, match="Could not read"):
        read(scope)
    before = len(requests)
    cfg["connection_mode"] = "free"
    cfg.save()
    assert connection_scope(cfg) is None
    with pytest.raises(ValueError, match="connection changed"):
        read(scope)
    assert len(requests) == before


def test_many_device_models_fit_native_report_and_preserve_totals(dashboard):
    st, _, client, device, token, _ = dashboard
    when = st.scalar("SELECT now()") - timedelta(hours=2)
    st.execute("UPDATE sensors SET enrolled_at=$2 WHERE id=$1", device["id"], when - timedelta(seconds=1))
    payload = cost_payload("claude-code", when, [
        ("claude_code.api_request", {"model": f"{i}-" + "a" * 240, "request_id": new_id(),
                                     "input_tokens": 1, "cost_usd": str(i)})
        for i in range(3000)
    ])
    st.ingest_telemetry(device, "logs", new_id(), payload, 3000)
    assert process_pending(st)["failed"] == 0
    result = client.post("/ingest/v1/usage/device-report", json={"range": "30d"},
                         headers={"Authorization": "Bearer " + token}).json()
    assert result["summary"]["cost_usd"] == sum(range(3000))
    assert result["summary"]["calls"] == result["model_count"] == 3000
    assert [row["cost_usd"] for row in result["by_model"]] == list(range(2999, 2974, -1))
    assert len(json.dumps(result).encode()) < 1024 * 1024


def test_antigravity_requests_reconcile_the_device_and_workspace_once(dashboard):
    from openaidr.server.agent_cost_summaries import rebuild_pending

    st, _, client, sensor, token, _ = dashboard
    tenant = sensor["tenant_id"]
    when = (st.scalar("SELECT now()") - timedelta(hours=2)).astimezone(timezone.utc)
    st.execute("UPDATE sensors SET username='Alice',enrolled_at=$2 WHERE id=$1", sensor["id"], when)
    peer, _, _ = st.enroll_sensor({"enrollment_token": st.create_enrollment_token(tenant)["token"],
                                   "hostname": "peer", "user": "other"})
    for device, costs in ((sensor, (109.04, 12.04)), (peer, (199.07,))):
        items = [("claude_code.api_request", dict(request_id=new_id(), model="baseline", cost_usd=amount,
                                                  input_tokens=100, output_tokens=10)) for amount in costs]
        st.ingest_telemetry(device, "logs", new_id(), cost_payload("claude-code", when, items), len(items))
    assert process_pending(st)["failed"] == 0
    api = "/ingest/v1/usage/antigravity-requests"
    headers = {"Authorization": "Bearer " + token}
    discovery = client.post(api, headers=headers, json={"requests": []}).json()
    assert discovery == dict(tenant_id=tenant, sensor_id=sensor["id"], enrolled_at=when.isoformat(), accepted=0)
    request = dict(request_id="a"*64, happened_at=when.isoformat(), model="gemini-4-neon-high",
                   input_tokens=90, cache_read_tokens=250, cache_write_tokens=10, output_tokens=3,
                   estimated_cost_usd=None, price_date=None)
    summary_url = "/api/v1/costs/agents?range=30d"
    assert client.get(summary_url).json()["summary"]["cost_usd"] == 320.15
    assert client.post(api, headers=headers, json={"requests": [request]}).status_code == 200
    unpriced = client.get(summary_url).json()["summary"]
    assert (unpriced["cost_usd"], unpriced["calls"], unpriced["unpriced_calls"]) == (320.15, 4, 1)

    request.update(estimated_cost_usd=208.37, price_date=(when - timedelta(days=10)).date().isoformat())
    for estimate in (208.37, 208.37, 400):
        replay = client.post(api, headers=headers, json={"requests": [dict(request, estimated_cost_usd=estimate)]})
        assert replay.status_code == 200 and replay.json() == {**discovery, "accepted": 1}
        result = client.get(summary_url).json()
        assert (result["summary"]["cost_usd"], result["summary"]["tokens"], result["summary"]["calls"],
                result["summary"]["calculated_calls"], result["summary"]["unpriced_calls"]) == (528.52, 683, 4, 1, 0)
        assert {user["name"]: user["cost_usd"] for user in result["by_user"]} == {"Alice": 329.45, "other": 199.07}
        assert result["price_dates"] == [request["price_date"]]
        device = client.get("/api/v1/costs/agents/device-report",
                            params={"sensor_id": sensor["id"], "range": "30d"}).json()["summary"]
        assert (device["cost_usd"], device["calls"], device["cached_input_tokens"],
                device["uncached_input_tokens"], device["output_tokens"]) == (329.45, 3, 250, 300, 23)
        rebuild_pending(st, tenant)


def test_antigravity_requests_reject_invalid_scope_and_batches_atomically(dashboard):
    st, _, client, sensor, token, remote = dashboard
    when = st.scalar("SELECT now()").astimezone(timezone.utc) - timedelta(minutes=5)
    st.execute("UPDATE sensors SET enrolled_at=$2 WHERE id=$1", sensor["id"], when)
    url = "/ingest/v1/usage/antigravity-requests"
    headers = {"Authorization": "Bearer " + token}
    good = dict(request_id="a"*64, happened_at=when.isoformat(), model="example",
                input_tokens=10, output_tokens=2, cache_read_tokens=0, cache_write_tokens=0,
                estimated_cost_usd=0, price_date=None)
    assert client.post(url, json={"requests": []}).status_code == 401
    for extra in ({"tenant_id": remote["tenant_id"]}, {"sensor_id": remote["id"]}):
        assert client.post(url, headers=headers, json={"requests": [], **extra}).status_code == 400
    for invalid in (dict(prompt="private"), dict(happened_at=(when - timedelta(microseconds=1)).isoformat()),
                    dict(happened_at=(when + timedelta(days=1)).isoformat()), dict(cache_read_tokens=True),
                    dict(cache_write_tokens=-1), dict(estimated_cost_usd="1"), dict(estimated_cost_usd=-1),
                    dict(request_id="wrong"), dict(model="x\0y"), dict(price_date="invalid")):
        result = client.post(url, headers=headers, json={"requests": [good, dict(good, **invalid)]})
        assert result.status_code == 400, result.text
    assert client.post(url, headers=headers, json={"requests": [good]*101}).status_code == 400
    assert st.scalar("SELECT count(*) FROM agent_cost_records") == 0
    assert client.post(url, headers=headers, json={"requests": [good, good]}).json()["accepted"] == 2
    assert client.post(url, headers=headers, json={"requests": [dict(good, request_id="b"*64),
                                                               dict(good, model="changed")]}).status_code == 409
    assert st.scalar("SELECT count(*) FROM agent_cost_records") == 1
    st.execute("UPDATE tenants SET status='suspended' WHERE id=$1", sensor["tenant_id"])
    assert client.post(url, headers=headers, json={"requests": []}).status_code == 403
    st.execute("UPDATE tenants SET status='active' WHERE id=$1", sensor["tenant_id"])
    st.update_sensor(sensor["tenant_id"], sensor["id"], disabled=True)
    assert client.post(url, headers=headers, json={"requests": []}).status_code == 403
