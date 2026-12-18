"""Mixed activity batches remain durable through PostgreSQL and HTTP failures."""

import base64
import hashlib
import json

import psycopg

from fastapi.testclient import TestClient
import pytest

from openaidr.core.event import new_id, now
from openaidr.server import ingest_evidence as evidence
from openaidr.server.app import create_app
from openaidr.server.config import Config
from test_store import db as db, sensor, tenant

PATH = "/ingest/v1/events"


@pytest.fixture
def activity(db):
    own = tenant(db)
    device, token, _ = sensor(db, own["id"])
    cfg = Config(database_url=db.url)
    cfg.set_services("ingest")
    with TestClient(create_app(cfg, db)) as client:
        yield db, device, client, {"Authorization": "Bearer " + token}


def event(**extra):
    return {"id": new_id(), "time": now(), "kind": "tool.result", "agent": {"product": "claude-code"},
            "session": {"id": "session"}, "tool": {"name": "Bash", "output": "done"}, **extra}


def post(activity, events):
    _, _, client, headers = activity
    return client.post(PATH, content=evidence.encode({"events": events}), headers=headers)


def test_mixed_batch_retains_unsupported_evidence_and_retries_without_duplicates(activity):
    db, device, client, headers = activity
    good = event(tool={"name": "Bash", "output": "😀 中文 café\n\t\u001b " + r"\u0000"})
    bad = [
        event(tool={"name": "Bash", "output": "%PDF\x00"}),
        event(kind="command", command={"text": "echo\x00test"}),
        event(agent={"product": "claude\x00code"}),
        event(raw={"\ud800": "unpaired key", "nested": [{"value": "\udfff"}]}),
        event(raw={"number": evidence.Number("1e200000")}),
        event(raw={"number": float("nan")}),
        event(session={"id": 123}),
        event(source={"hook_request_id": 123}),
        event(tool={"call_id": {"invalid": "identity"}}),
        event(time="not a timestamp"),
        {},
    ]
    original = [evidence.encode(value) for value in bad]
    batch = [good, *bad, event(kind="session.end")]
    result = post(activity, batch)
    assert result.status_code == 200, result.text
    result = result.json()
    assert result["accepted"] == 2 and result["duplicates"] == 0
    assert [item["index"] for item in result["rejected"]] == list(range(1, len(bad) + 1))
    for rejected, raw in zip(result["rejected"], original):
        assert evidence.read(db, device["tenant_id"], rejected["retained_id"])["payload"] == raw
    assert db.get_event(device["tenant_id"], good["id"])["body"]["tool"] == good["tool"]
    assert db.scalar("SELECT events_total FROM sensor_activity WHERE sensor_id=$1", device["id"]) == 2
    retry = post(activity, batch).json()
    assert retry["accepted"] == 0 and retry["duplicates"] == 2
    assert retry["rejected"] == result["rejected"]
    assert db.scalar("SELECT count(*) FROM retained_ingest_evidence") == len(bad)
    assert db.scalar("SELECT count(*) FROM events") == 2
    # Authentication and disabled-state checks run before any fallback retention.
    raw = evidence.encode({"events": bad})
    assert client.post(PATH, content=raw).status_code == 401
    db.execute("UPDATE sensors SET disabled=true WHERE id=$1", device["id"])
    assert client.post(PATH, content=raw, headers=headers).status_code == 403
    assert db.scalar("SELECT count(*) FROM retained_ingest_evidence") == len(bad)


def test_backend_masks_credentials_an_older_sensor_sent(activity):
    db, device, _, _ = activity
    secret = "synthetic-arrival-secret-41c9"
    sent = event(kind="command", command={"text": "deploy password=" + secret, "cwd": "/srv/app"},
                 tool={"name": "Bash", "call_id": "call-7", "input": {"api_key": secret, "sessionId": "kept-id"}})
    rejected = event(session={"id": 123}, tool={"name": "Bash", "output": "password=" + secret})
    # Content the field masker cannot read is masked broadly, never kept as sent.
    malformed = event(kind="command", command={"text": 5}, tool={"name": "Bash", "output": "password=" + secret})
    result = post(activity, [sent, rejected, malformed]).json()
    assert result["accepted"] == 1 and [item["index"] for item in result["rejected"]] == [1, 2]
    unreadable = evidence.read(db, device["tenant_id"], result["rejected"][1]["retained_id"])["payload"]
    assert secret.encode() not in unreadable and malformed["id"].encode() in unreadable
    body = db.get_event(device["tenant_id"], sent["id"])["body"]
    assert secret not in json.dumps(body) and body["redacted"] is True
    assert body["tool"]["input"] == {"api_key": "[REDACTED:assignment]", "sessionId": "kept-id"}
    assert (body["id"], body["session"], body["tool"]["call_id"], body["command"]["cwd"]) == (
        sent["id"], sent["session"], "call-7", "/srv/app")
    assert secret not in db.scalar("SELECT command_text FROM events WHERE id=$1", sent["id"])
    retained = evidence.read(db, device["tenant_id"], result["rejected"][0]["retained_id"])["payload"]
    assert secret.encode() not in retained and b"session" in retained
    retry = post(activity, [sent, rejected, malformed]).json()
    assert retry["duplicates"] == 1 and retry["rejected"] == result["rejected"]


def test_rejected_batch_masks_unexpected_fields_and_deep_records(activity):
    db, device, client, headers = activity
    secret = "synthetic-invalid-batch-381"
    for raw in (evidence.encode({"events": {"sessionKey": secret}}),
                b'{"events":[{"raw":' + b'[' * 550 + b'{"password":"' + secret.encode() + b'"}' + b']' * 550 + b'}]}'):
        result = client.post(PATH, content=raw, headers=headers)
        assert result.status_code == 200
        rejected = result.json()["rejected"][0]
        retained = evidence.read(db, device["tenant_id"], rejected["retained_id"])
        assert secret.encode() not in retained["payload"]
        assert client.post(PATH, content=raw, headers=headers).json() == result.json()


def test_invalid_wire_bytes_and_batch_shapes_are_retained_before_acknowledgment(activity):
    db, device, client, headers = activity
    for raw in (b'{"events":[{"output":"\xff"}]}', b'{"events":[', b'{"events":"invalid"}', b'[]'):
        result = client.post(PATH, content=raw, headers=headers)
        assert result.status_code == 200, result.text
        rejected = result.json()["rejected"][0]
        retained = evidence.loads(evidence.read(db, device["tenant_id"], rejected["retained_id"])["payload"])
        if rejected["reason"] == "invalid_json":
            assert base64.b64decode(retained["wire_base64"]) == raw
        else:
            assert retained == evidence.loads(raw)
        assert client.post(PATH, content=raw, headers=headers).json() == result.json()
    assert db.scalar("SELECT count(*) FROM retained_ingest_evidence") == 4
    assert client.post(PATH, json={"sensor_id": new_id(), "events": [event()]}, headers=headers).status_code == 403
    assert post(activity, [event() for _ in range(501)]).status_code == 413
    assert db.scalar("SELECT count(*) FROM events") == 0


@pytest.mark.parametrize("sqlstate", ["22003", "55P03"])
def test_database_data_errors_are_isolated_but_transient_errors_roll_back(activity, sqlstate):
    db, device, *_ = activity
    # A real database error after inventory writes verifies savepoint rollback,
    # instead of replacing the persistence implementation with a mock.
    db.execute("""CREATE FUNCTION reject_test_record() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
        IF NEW.body->>'test_data_error'='yes' THEN
            RAISE EXCEPTION 'test database failure' USING ERRCODE='""" + sqlstate + """';
        END IF; RETURN NEW; END $$;
        CREATE TRIGGER reject_test_record BEFORE INSERT ON events FOR EACH ROW EXECUTE FUNCTION reject_test_record()""")
    first = event(session={"id": "first"})
    failed = event(session={"id": "failed"}, test_data_error="yes")
    unsupported = event(tool={"output": "nul\x00"})
    batch = [first, failed, unsupported, event(session={"id": "last"})]
    result = post(activity, batch)
    if sqlstate == "55P03":
        assert result.status_code == 503, result.text
        assert db.scalar("SELECT count(*) FROM events") == 0
        assert db.scalar("SELECT count(*) FROM event_keys") == 0
        assert db.scalar("SELECT count(*) FROM agents") == 0
        assert db.scalar("SELECT count(*) FROM retained_ingest_evidence") == 0
        db.execute("DROP TRIGGER reject_test_record ON events")
        result = post(activity, batch)
        assert result.status_code == 200 and result.json()["accepted"] == 3
        assert db.scalar("SELECT count(*) FROM retained_ingest_evidence") == 1
    else:
        assert result.status_code == 200, result.text
        assert result.json()["accepted"] == 2
        assert [row["index"] for row in result.json()["rejected"]] == [1, 2]
        assert db.scalar("SELECT count(*) FROM events") == 2
        assert db.scalar("SELECT count(*) FROM agent_sessions") == 2
        assert db.scalar("SELECT events_total FROM agents") == 2
        assert db.scalar("SELECT count(*) FROM retained_ingest_evidence") == 2
        retry = post(activity, batch).json()
        assert retry["duplicates"] == 2 and retry["accepted"] == 0
        assert retry["rejected"] == result.json()["rejected"]


@pytest.mark.parametrize("section,field", [("session", "id"), ("host", "user")])
def test_postgresql_index_limits_retain_original_records_without_blocking_neighbors(activity, section, field):
    db, device, *_ = activity
    # Deterministic, incompressible data exceeds PostgreSQL's actual btree limit.
    identity = "".join(hashlib.sha256(str(index).encode()).hexdigest() for index in range(100))
    bad = event(**{section: {field: identity}})
    with pytest.raises(psycopg.errors.ProgramLimitExceeded):
        db.ingest_batch(device, [bad])
    assert db.scalar("SELECT count(*) FROM agents") == 0
    batch = [event(session={"id": "before"}), bad, event(session={"id": "after"})]
    result = post(activity, batch)
    assert result.status_code == 200, result.text
    result = result.json()
    assert result["accepted"] == 2 and result["duplicates"] == 0
    assert len(result["rejected"]) == 1 and result["rejected"][0]["index"] == 1
    retained = evidence.read(db, device["tenant_id"], result["rejected"][0]["retained_id"])
    assert retained["payload"] == evidence.encode(bad)
    retry = post(activity, batch).json()
    assert retry["accepted"] == 0 and retry["duplicates"] == 2
    assert retry["rejected"] == result["rejected"]
    assert db.scalar("SELECT count(*) FROM retained_ingest_evidence") == 1
    assert db.scalar("SELECT count(*) FROM event_keys") == 2
    assert db.scalar("SELECT count(*) FROM agent_sessions") == 2
    assert db.scalar("SELECT count(*) FROM agents") == 1
    assert db.scalar("SELECT events_total FROM agents") == 2
    assert db.scalar("SELECT events_total FROM sensor_activity WHERE sensor_id=$1", device["id"]) == 2


def enrolled(db, tenant_id, machine_id):
    token = db.create_enrollment_token(tenant_id, "test", 3600, 1)
    device, secret, _ = db.enroll_sensor({
        "enrollment_token": token["token"], "hostname": "shared", "os": "windows", "arch": "amd64",
        "user": "alice", "device": {"machine_id": machine_id},
    })
    return device, {"Authorization": "Bearer " + secret}


def history(stream, sequence, part=0, kind="tool.result", **extra):
    value = event(kind=kind, **{"session": {"id": "imported"}, **extra})
    value["evidence"] = {
        "version": 1, "logical_id": f"{stream}-{sequence}", "observation_id": f"{stream}-{sequence}-{part}",
        "stream_id": stream, "sequence": sequence, "part": part,
        "gaps": ["history_limit"] if kind == "sensor" else [], "origin": "history",
    }
    return value


def test_a_later_round_stores_the_record_its_history_limit_marker_names(db):
    """The marker takes the position of the first record a round did not import."""
    own = tenant(db)
    (first, first_auth), (second, second_auth) = (enrolled(db, own["id"], "machine-1") for _ in range(2))
    db.execute("INSERT INTO tenant_history_import(tenant_id,enabled) VALUES($1,true)", own["id"])
    cfg = Config(database_url=db.url)
    cfg.set_services("ingest")
    with TestClient(create_app(cfg, db)) as client:
        def send(headers, events):
            reply = client.post(PATH, content=evidence.encode({"events": events}), headers=headers)
            assert reply.status_code == 200, reply.text
            return {key: reply.json()[key] for key in ("accepted", "duplicates")}

        marker = history("s1", 30, kind="sensor")
        assert send(first_auth, [history("s1", 10), history("s1", 20), marker]) == {"accepted": 3, "duplicates": 0}
        assert send(first_auth, [marker]) == {"accepted": 0, "duplicates": 1}
        # Another sensor's marker at the same position is kept; an older one is not.
        assert send(second_auth, [history("s1", 30, kind="sensor"), history("s1", 10, kind="sensor")]) == {
            "accepted": 1, "duplicates": 1}
        # The next round reads record 30 again, its lifecycle marker at part 0 included.
        resumed = [history("s1", 30, kind="session.start"), history("s1", 30, 1), history("s1", 40)]
        assert send(first_auth, resumed) == {"accepted": 3, "duplicates": 0}
        # Other gaps still need a position above the stored one.
        gap = history("s1", 40, kind="sensor")
        gap["evidence"]["gaps"] = ["skipped_history"]
        assert send(second_auth, [gap]) == {"accepted": 0, "duplicates": 1}
        assert db.scalar("""SELECT sequence FROM history_import_streams WHERE tenant_id=$1 AND stream_id='s1'""",
                         own["id"]) == 40


def test_history_is_stored_once_per_device_across_sensors(db):
    """Two sensors on one Windows host read the same home; a third device does not share it."""
    own = tenant(db)
    (first, first_auth), (second, second_auth), (other, other_auth) = (
        enrolled(db, own["id"], machine) for machine in ("machine-1", "machine-1", ""))
    db.execute("INSERT INTO tenant_history_import(tenant_id,enabled) VALUES($1,true)", own["id"])
    cfg = Config(database_url=db.url)
    cfg.set_services("ingest")
    with TestClient(create_app(cfg, db)) as client:
        def send(headers, events):
            reply = client.post(PATH, content=evidence.encode({"events": events}), headers=headers)
            assert reply.status_code == 200, reply.text
            return reply.json()

        def plan(headers, streams, status=200):
            reply = client.post("/ingest/v1/history/streams", json={"streams": streams}, headers=headers)
            assert reply.status_code == status, reply.text
            return reply.json()

        def records():
            # Every sensor parses the same file into the same positions with its own event IDs.
            return [history("s1", 0, kind="sensor"), history("s1", 10), history("s1", 10, 1), history("s1", 20)]

        assert send(first_auth, records()) == {"accepted": 4, "duplicates": 0, "rejected": []}
        overlap = [*records(), history("s1", 30)]
        assert send(second_auth, overlap) == {"accepted": 1, "duplicates": 4, "rejected": []}
        assert send(second_auth, overlap) == {"accepted": 0, "duplicates": 5, "rejected": []}
        assert send(other_auth, [history("s1", 10)])["accepted"] == 1
        live = event(session={"id": "imported"})
        live["evidence"] = {**history("s1", 10)["evidence"], "origin": "live"}
        assert send(first_auth, [live])["accepted"] == 1

        invalid = history("s1", 40)
        invalid["evidence"]["origin"] = "replay"
        registered = history("s1", 50, session={"id": "imported", "registration_id": new_id()})
        result = send(first_auth, [invalid, registered])
        assert [item["reason"] for item in result["rejected"]] == ["invalid evidence.origin", "history_registration"]

        stored = db.many(
            """SELECT sensor_id,(body->'evidence'->>'sequence')::int AS sequence,(body->'evidence'->>'part')::int AS part
               FROM events WHERE tenant_id=$1 AND body->'evidence'->>'origin'='history' ORDER BY 2,3,1""", own["id"])
        assert [(row["sensor_id"], row["sequence"], row["part"]) for row in stored] == [
            (first["id"], 0, 0), (first["id"], 10, 0), (other["id"], 10, 0), (first["id"], 10, 1),
            (first["id"], 20, 0), (second["id"], 30, 0)]
        imported = {row["sensor_id"]: row["history_only"] for row in db.many(
            "SELECT sensor_id,history_only FROM agent_sessions WHERE tenant_id=$1", own["id"])}
        assert imported == {first["id"]: False, second["id"]: True, other["id"]: True}
        rows, _, _ = db.live_events(own["id"])
        assert [row["id"] for row in rows] == [live["id"]]

        streams = [{"product": "claude-code", "stream_id": "s1"}, {"product": "claude-code", "stream_id": "s2"}]
        assert plan(second_auth, streams)["streams"] == [
            {"product": "claude-code", "stream_id": "s1", "sequence": 30, "part": 0, "complete": False},
            {"product": "claude-code", "stream_id": "s2", "sequence": None, "part": None, "complete": False}]
        done = plan(first_auth, [{**streams[0], "complete": True}])["streams"][0]
        assert (done["sequence"], done["complete"]) == (30, True)
        assert plan(other_auth, streams[:1])["streams"][0] == {**streams[0], "sequence": 10, "part": 0, "complete": False}
        plan(first_auth, [{"product": "claude-code", "stream_id": f"s{n}"} for n in range(501)], status=400)
        plan(first_auth, [{"product": "other", "stream_id": "s1"}], status=400)
        # Every product the importer reads is accepted, including Kiro.
        assert plan(first_auth, [{"product": "kiro", "stream_id": "k1"}])["streams"][0]["sequence"] is None
        plan(first_auth, [{**streams[0], "complete": "yes"}], status=400)

        # A rejected record leaves the position unchanged, so it can still be stored.
        registration = new_id()
        db.execute(
            """INSERT INTO session_registrations(id,tenant_id,sensor_id,product,external_id,expires_at)
               VALUES($1,$2,$3,'claude-code','managed',now()+interval '1 hour')""",
            registration, own["id"], first["id"])
        held = history("s3", 10, session={"id": "managed"})
        result = send(first_auth, [held])
        assert [item["reason"] for item in result["rejected"]] == ["session registration is required"]
        assert plan(second_auth, [{"product": "claude-code", "stream_id": "s3"}])["streams"][0]["sequence"] is None
        db.execute("DELETE FROM session_registrations WHERE id=$1", registration)
        assert send(second_auth, [{**held, "id": new_id()}])["accepted"] == 1


def recovered(stream, sequence, part=0, kind="tool.result", **extra):
    value = history(stream, sequence, part, kind, **extra)
    value["evidence"]["origin"] = "recovered"
    return value


def test_recovered_records_are_stored_once_and_skip_the_live_edges(db):
    """Two sensors on one device recover the same downtime window; a third device does not share it."""
    from datetime import datetime, timedelta, timezone

    def at(seconds):
        return (datetime(2026, 11, 19, 6, 0, tzinfo=timezone.utc) + timedelta(seconds=seconds)).isoformat()

    own = tenant(db)
    (first, first_auth), (second, second_auth), (other, other_auth) = (
        enrolled(db, own["id"], machine) for machine in ("machine-1", "machine-1", ""))
    cfg = Config(database_url=db.url)
    cfg.set_services("ingest")
    with TestClient(create_app(cfg, db)) as client:
        def send(headers, events):
            reply = client.post(PATH, content=evidence.encode({"events": events}), headers=headers)
            assert reply.status_code == 200, reply.text
            return reply.json()

        def counts(headers, events):
            reply = send(headers, events)
            return {key: reply[key] for key in ("accepted", "duplicates")}

        def floor(table):
            # The other device has its own row; this device holds the highest position.
            return db.scalar(f"SELECT max(sequence) FROM {table} WHERE tenant_id=$1 AND stream_id='r1'", own["id"])

        # An enabled recovery setting is independent of pre-install history import.
        db.execute("INSERT INTO tenant_downtime_recovery(tenant_id,enabled) VALUES($1,true)", own["id"])
        assert counts(first_auth, [recovered("r1", 10), recovered("r1", 20)]) == {"accepted": 2, "duplicates": 0}
        assert counts(second_auth, [recovered("r1", 10), recovered("r1", 20), recovered("r1", 30)]) == {
            "accepted": 1, "duplicates": 2}
        assert counts(other_auth, [recovered("r1", 10)]) == {"accepted": 1, "duplicates": 0}
        # A later history import of earlier records in the same stream is still stored.
        db.execute("INSERT INTO tenant_history_import(tenant_id,enabled) VALUES($1,true)", own["id"])
        assert counts(first_auth, [history("r1", 5)]) == {"accepted": 1, "duplicates": 0}
        assert (floor("history_import_streams"), floor("downtime_recovery_streams")) == (5, 30)

        # Edge check: a live hook on this device already captured the same tool call or prompt.
        live = [event(kind="tool.call", session={"id": "edge"}, tool={"name": "Bash", "call_id": "c1"}),
                event(kind="prompt", time=at(0), session={"id": "edge"}, text="run the tests")]
        live[1].pop("tool")
        assert counts(first_auth, live) == {"accepted": 2, "duplicates": 0}

        def edge(sequence, kind, **extra):
            value = recovered("e1", sequence, kind=kind, session={"id": "edge"}, **extra)
            if kind == "prompt":
                value.pop("tool")
            return value

        # A transcript can report the hook's tool.call as a command.
        same_call = edge(10, "command", tool={"name": "Bash", "call_id": "c1"}, command={"text": "pytest"})
        other_call = edge(20, "tool.call", tool={"name": "Bash", "call_id": "c2"})
        result_of_call = edge(30, "tool.result", tool={"name": "Bash", "call_id": "c1"})
        same_prompt = edge(40, "prompt", time=at(20), text="run the tests")
        late_prompt = edge(50, "prompt", time=at(40), text="run the tests")
        new_prompt = edge(60, "prompt", time=at(10), text="now fix them")
        assert counts(second_auth, [same_call, other_call, result_of_call, same_prompt, late_prompt, new_prompt]) == {
            "accepted": 4, "duplicates": 2}
        # The other device's live capture is not this device's.
        assert counts(other_auth, [{**same_call, "id": new_id()}])["accepted"] == 1
        stored = db.many("""SELECT body->'tool'->>'call_id' AS call,body->>'text' AS text FROM events
            WHERE tenant_id=$1 AND sensor_id=$2 AND body->'evidence'->>'stream_id'='e1'
            ORDER BY (body->'evidence'->>'sequence')::int""", own["id"], second["id"])
        assert [(row["call"], row["text"]) for row in stored] == [
            ("c2", None), ("c1", None), (None, "run the tests"), (None, "now fix them")]

        # Recovered sessions are not history, and recovered records do not set the live boundary.
        sessions = db.many("SELECT sensor_id,history_only FROM agent_sessions WHERE tenant_id=$1 AND external_id='edge'",
                           own["id"])
        assert {row["sensor_id"]: row["history_only"] for row in sessions} == {
            first["id"]: False, second["id"]: False, other["id"]: False}
        assert db.scalar("SELECT count(*) FROM sensor_live_products WHERE sensor_id=$1", second["id"]) == 0
        registered = recovered("r2", 10, session={"id": "imported", "registration_id": new_id()})
        assert [item["reason"] for item in send(first_auth, [registered])["rejected"]] == ["recovered_registration"]

        # Each reported downtime window is recorded once; malformed ones are retained, not stored.
        def downtime(start, end, **extra):
            value = event(kind="sensor", downtime={"covered_until": start, "resumed_at": end}, **extra)
            value["evidence"] = {"version": 1, "logical_id": "downtime", "observation_id": "downtime-" + start[:19].replace(":", "."),
                                 "stream_id": "coverage", "sequence": 0, "part": 0, "gaps": ["sensor_downtime"]}
            value.pop("session")
            value.pop("tool")
            return value

        window = downtime(at(0), at(1200))
        assert counts(first_auth, [window, {**window, "id": new_id()}]) == {"accepted": 2, "duplicates": 0}
        bad = [downtime(at(60), at(0)), downtime(at(0), "later"), {**downtime(at(0), at(60)), "kind": "prompt", "session": {"id": "edge"}}]
        missing = downtime(at(0), at(60))
        missing.pop("downtime")
        result = send(first_auth, [*bad, missing])
        assert [item["reason"] for item in result["rejected"]] == ["invalid_downtime"] * 4
        rows = db.many("SELECT sensor_id,covered_until,resumed_at FROM sensor_downtime_windows WHERE tenant_id=$1",
                       own["id"])
        assert [(row["sensor_id"], row["resumed_at"] - row["covered_until"]) for row in rows] == [
            (first["id"], timedelta(seconds=1200))]
