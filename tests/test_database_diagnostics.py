from openaidr.server.database_diagnostics import deltas, query_label, QUERY_COUNTERS, TABLES
from openaidr.server.config import Config
import pytest


def test_counter_resets_missing_baselines_and_safe_query_labels():
    original = dict(calls=10, total_exec_time=20, shared_blks_hit=40, shared_blks_read=2)
    current = dict(calls=12, total_exec_time=25, shared_blks_hit=50, shared_blks_read=2)
    measured, skipped = deltas({"same": original, "reset": original},
                               {"same": current, "reset": {**current, "calls": 1}, "new": current}, QUERY_COUNTERS)
    assert measured == [dict(calls=2, total_exec_time=5, shared_blks_hit=10, shared_blks_read=0)]
    assert skipped == 2
    assert query_label("UPDATE agents SET first_seen=$1,last_seen=$2") == "Update agent statistics"
    assert query_label("UPDATE events SET risk=$1 WHERE id IN (SELECT id FROM risk_assessment_usage)") == "Claim risk assessment work"
    for statement, label in [("SELECT 'secret'", "Read query"), ("ALTER USER alice PASSWORD 'secret'", "Other statement"),
                             ("/* secret */ SELECT 1", "Other statement"), (None, "Other statement")]:
        assert query_label(statement) == label
    assert TABLES.fullmatch("events_" + "a" * 32 + "_20261007")
    assert not TABLES.fullmatch("customer_private_data")


def test_diagnostics_configuration_requires_a_bound_tenant():
    config = Config(database_url="postgresql://localhost/test", database_diagnostics=True)
    config.set_services("api")
    with pytest.raises(ValueError, match="tenant-bound"):
        config.validate()
    config.validate(allow_unbound=True)
    config.tenant_id = "01000000-0000-7000-8000-000000000001"
    config.validate()


def test_source_headers_are_allowlisted_and_route_values_are_removed():
    from openaidr.server.query_sources import request_source

    source = request_source("GET", "/api/v1/sessions/private-record/detection?token=secret", {
        "x-openaidr-page": "/administration/server", "x-openaidr-card": "database-health",
    })
    assert source.page == "Server Health" and source.card == "Database health"
    assert source.endpoint == "GET /api/v1/sessions/:id/detection"
    for page in ("/administration/app", "/administration/sensors"):
        source = request_source("GET", "/api/v1/sensors/health", {"x-openaidr-page": page})
        assert source.page == "App Health"
    for page in ("/costs/openaidr", "/costs/detections"):
        source = request_source("GET", "/api/v1/costs/detections", {"x-openaidr-page": page})
        assert source.page == "Credits & Usage"
    for headers in ({}, {"x-openaidr-page": "/private-name?token=secret", "x-openaidr-card": "secret"}):
        source = request_source("GET", "/api/v1/users/private-name", headers)
        assert not source.page and not source.card
        assert "private-name" not in source.endpoint
    source = request_source("POST", "/ingest/v1/events", {
        "x-openaidr-page": "/administration/server", "x-openaidr-card": "database-health",
    })
    assert not source.page and not source.card


def test_source_window_expiry_limits_and_failed_calls(monkeypatch):
    from openaidr.server import query_sources as sources

    clock = [1000.0]
    monkeypatch.setattr(sources, "monotonic", lambda: clock[0])
    monkeypatch.setattr(sources, "MAX_OBSERVATIONS", 3)
    collector = sources.QuerySources()
    first, second = sources.Source(page="Overview"), sources.Source(job="Risk assessment")
    assert not collector.active()
    assert collector.read()["items"] == []
    for source, failed in ((first, False), (second, False), (first, True)):
        collector.record("app:test", "Read query", source, 10, failed, clock[0])
    rows = collector.read()["items"]
    assert [(r["calls"], r["failures"], r["total_time_ms"]) for r in rows] == [(2, 1, 20), (1, 0, 10)]
    collector.record("app:test", "Read query", second, 10, False, clock[0])
    assert collector.read()["dropped_observations"] == 1
    with collector.lock:
        collector.record("app:test", "Read query", second, 10, False, clock[0])
    assert collector.read()["status"] == "limited"
    # Keep the lease alive while every observation ages out of the window.
    for _ in range(7):
        clock[0] += 50
        result = collector.read()
    assert not result["items"] and result["window_seconds"] == 300
    clock[0] += 61
    assert not collector.active()
    assert collector.read()["dropped_observations"] == 0
    collector.record("app:old", "Read query", first, 999, False, 1000)
    assert not collector.read()["items"]
    collector.clear()
    assert not collector.active()


def test_activity_source_requires_the_same_checkout_throughout_the_sample():
    from openaidr.server.database_diagnostics import sampled_query_sources
    from openaidr.server.query_sources import Source

    connection, source = object(), Source(job="Risk assessment")
    first = (connection, source)
    next_checkout = (connection, source)
    before = {1: first, 2: first, 3: first}
    after = {1: first, 2: next_checkout, 4: next_checkout}
    active = [{"pid": pid, "query_id": str(pid)} for pid in range(1, 6)]
    active.append({"pid": 1, "query_id": None})
    assert sampled_query_sources(active, before, after) == [("1", source)]


def test_workload_history_records_disjoint_intervals_and_sustained_material_drift(tmp_path, monkeypatch):
    from datetime import datetime, timezone
    import json
    import sqlite3
    from types import SimpleNamespace

    from openaidr.server import database_diagnostics as diagnostics
    from openaidr.server import query_history
    from openaidr.server.query_sources import QuerySources, Source

    path = tmp_path / "history.sqlite3"
    st = SimpleNamespace(query_sources=QuerySources())
    samples = {}
    stamp = [0]
    epoch = ["original"]
    fail = [False]
    tenant = "tenant"
    collector = diagnostics.Diagnostics(path)
    monkeypatch.setattr(query_history, "INTERVAL_SECONDS", 30)
    monkeypatch.setattr(diagnostics, "__version__", "first")
    monkeypatch.setattr(diagnostics, "monotonic", lambda: stamp[0])

    def snapshot(store, target):
        if fail[0]:
            raise TimeoutError
        return dict(status="ok", sampled_at=datetime.fromtimestamp(stamp[0], timezone.utc).isoformat(),
                    identity=None, epoch=epoch[0], query_epoch=[1], query_status="ok", scan_status="ok",
                    queries={key: dict(row) for key, row in samples.items()}, scans={}, active=[], active_total=0,
                    sampled_sources=[])

    monkeypatch.setattr(diagnostics, "snapshot", snapshot)

    def sample(calls=5, blocks=1, duration=100, cancellations=0, advance=30):
        stamp[0] += advance
        for ident in range(12):
            # The drift candidate ranks below the live panel's cutoff in every sample.
            row = samples.setdefault(str(ident), dict(query_id=str(ident), label="Read query", calls=0,
                                     total_exec_time=0, shared_blks_hit=0, shared_blks_read=0))
            row["calls"] += calls if ident == 11 else 5
            row["total_exec_time"] += duration if ident == 11 else 50000
            row["shared_blks_hit"] += calls * blocks if ident == 11 else 500
        for _ in range(cancellations):
            st.query_sources.record_cancellation(Source(job="Worker"))
        collector.collect(st, tenant)
        return collector.read()

    assert sample()["workload_history"]["status"] == "warming"
    assert sample()["workload_history"]["query_groups"] == 12
    assert not sample()["workload_history"]["signals"]
    monkeypatch.setattr(diagnostics, "__version__", "second")
    assert not sample(100, 2000, 2000, 3)["workload_history"]["signals"]
    result = sample(100, 2000, 2000, 3)
    history = result["workload_history"]
    assert {s["kind"] for s in history["signals"]} == {"calls_per_second", "buffers_per_call", "cancellations"}
    assert history["release"] == "second" and history["reference_releases"] == ["first"]
    assert "11" not in {row["query_id"] for row in result["queries"]["items"]}
    with sqlite3.connect(path) as db:
        stored = list(db.execute("SELECT release, observation FROM intervals ORDER BY end"))
    assert [release for release, _ in stored] == ["first", "first", "second", "second"]
    assert [json.loads(data)["queries"]["11"][0] for _, data in stored] == [5, 5, 100, 100]
    assert history["cancellations"] == {"Worker": 3}

    # An API restart drops the in-flight interval and keeps completed intervals on disk.
    collector = diagnostics.Diagnostics(path)
    assert sample()["workload_history"]["status"] == "warming"
    assert not sample(100, 2000)["workload_history"]["signals"]
    epoch[0] = "changed"
    reset = sample(cancellations=3)["workload_history"]
    assert reset["queries_status"] == "rebaselining" and reset["query_groups"] == 0
    assert reset["cancellations"] == {"Worker": 3}
    assert not sample(200, 5000, 3000)["workload_history"]["signals"]
    assert sample(advance=100)["workload_history"]["status"] == "warming"
    fail[0] = True
    assert sample()["status"] == "unavailable"
    fail[0] = False
    assert sample()["workload_history"]["status"] == "warming"
    tenant = "replacement"
    assert sample()["workload_history"]["status"] == "warming"
    assert sample()["workload_history"]["query_groups"] == 12
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT count(*) FROM intervals").fetchone() == (1,)
        assert db.execute("SELECT tenant FROM source").fetchone() == ("replacement",)
    collector.history_path = tmp_path / "missing" / "file"
    result = sample()
    assert result["status"] == "ok" and result["workload_history"]["status"] == "unavailable"


def test_workload_archive_distinguishes_new_material_queries_and_prunes(tmp_path, monkeypatch):
    from datetime import datetime, timezone
    import sqlite3

    from openaidr.server import query_history

    path = tmp_path / "archive.sqlite3"
    step = query_history.INTERVAL_SECONDS
    end = 1800000000

    def record(ids, *, epoch="epoch1", identity="cluster1"):
        nonlocal end
        start, end = end, end + step
        rows = [dict(query_id=ident, calls=10, total_exec_time=milliseconds,
                     shared_blks_hit=0, shared_blks_read=0) for ident, milliseconds in ids]
        return query_history.record(path, "tenant", identity, epoch, epoch,
                                    datetime.fromtimestamp(start, timezone.utc).isoformat(),
                                    datetime.fromtimestamp(end, timezone.utc).isoformat(),
                                    step, rows, 0, {}, "ok", False)

    old = [("original", 100)]
    new = old + [("light", 200), ("expensive", step * 250)]
    record(old)
    record(old)
    assert record(new, epoch="restarted")["signals"] == []
    signals = record(new, epoch="restarted")["signals"]
    assert [(s["query_id"], s["kind"]) for s in signals] == [("expensive", "new_material_query")]
    assert record(new, identity="replacement_cluster")["signals"] == []
    monkeypatch.setattr(query_history, "MAX_INTERVALS", 2)
    record(new)
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT count(*) FROM intervals").fetchone() == (2,)
    end += query_history.RETENTION_SECONDS
    assert not record(new)["signals"]
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT count(*) FROM intervals").fetchone() == (1,)


def test_gradual_workload_growth_uses_previous_days_at_the_same_time(tmp_path):
    from datetime import datetime, timezone

    from openaidr.server import query_history

    path = tmp_path / "archive.sqlite3"
    day = 1_800_000_000
    step = query_history.INTERVAL_SECONDS

    def record(end, calls):
        def stamp(value):
            return datetime.fromtimestamp(value, timezone.utc).isoformat()
        rows = [dict(query_id="7", calls=calls, total_exec_time=calls * 10,
                     shared_blks_hit=calls * 2000, shared_blks_read=0)]
        return query_history.record(path, "tenant", "cluster", "epoch", "release", stamp(end-step),
                                    stamp(end), step, rows, 0, {}, "ok", False)

    record(day, 300)
    record(day + step, 300)
    tomorrow = day + 86400
    for index in range(-9, 1):
        record(tomorrow + index * step, 900)
    signal, = record(tomorrow + step, 900)["signals"]
    assert signal["kind"] == "calls_per_second"
    assert signal["baseline"] == 1 and signal["current"] == 3
