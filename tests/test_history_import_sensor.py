"""The sensor imports agent history only as the backend allows, once per record."""

from datetime import datetime, timedelta, timezone
import json
import os
import sqlite3
from pathlib import Path
import threading
import time
from types import SimpleNamespace

import httpx
import pytest

from openaidr.core.protocol import default_sensor_config
from openaidr.sensor import history_import
from openaidr.sensor.collectors import Collector, Offsets, _identity
from openaidr.sensor.history_import import HistoryImporter
from openaidr.sensor.spool import Spool
from test_store import db as db  # noqa: F401  (PostgreSQL fixture)

UNTIL = "2026-11-01T00:00:00Z"


class Backend:
    """Records requests and answers like the history import receiver."""

    def __init__(self):
        self.events, self.plans, self.fail = [], [], []
        self.stored, self.during_upload, self.complete = {}, [], set()

    def post(self, path, body):
        if path == "events" and self.during_upload:
            self.during_upload.pop(0)()
        if self.fail:
            status, headers = self.fail.pop(0)
            request = httpx.Request("POST", "https://backend.test/ingest/v1/" + path)
            raise httpx.HTTPStatusError("failed", request=request,
                                        response=httpx.Response(status, headers=headers, request=request))
        if path == "history/streams":
            self.plans.append(body["streams"])
            self.complete.update(item["stream_id"] for item in body["streams"] if item.get("complete"))
            return {"streams": [{**item, "sequence": self.stored.get(item["stream_id"]), "part": None,
                                 "complete": item["stream_id"] in self.complete} for item in body["streams"]]}
        assert path == "events"
        self.events.extend(body["events"])
        # Like ingestion, events with a NUL character are rejected and not stored.
        rejected = [{"index": index, "id": event["id"], "reason": "nul_character"}
                    for index, event in enumerate(body["events"]) if "\\u0000" in json.dumps(event)]
        for event in body["events"]:
            evidence = event["evidence"]
            self.stored[evidence["stream_id"]] = max(self.stored.get(evidence["stream_id"], 0), evidence["sequence"])
        return {"accepted": len(body["events"]) - len(rejected), "duplicates": 0, "rejected": rejected}


def sensor(tmp_path, backend):
    return SimpleNamespace(
        config={"data_dir": str(tmp_path / "data"), "sensor_id": "00000000-0000-4000-8000-000000000001"},
        client=backend, spool=Spool(tmp_path / "live"), host={"hostname": "host", "os": "linux", "user": "alice"},
        capture=default_sensor_config()["capture"], disabled=False, server_config={"batch_max_events": 500},
    )


def transcript(home, name, records):
    path = home / ".claude" / "projects" / "repo" / (name + ".jsonl")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(record) + "\n" for record in records))
    return path


def prompt(session, text, timestamp):
    return {"sessionId": session, "type": "user", "uuid": text, "timestamp": timestamp, "message": {"content": text}}


def instructions(home, lease=True, **changes):
    return {"enabled": True, "lookback_days": 3650, "paused": False,
            "until": {home: {"claude-code": UNTIL, "gemini-cli": UNTIL}},
            "lease": {"home": home, "expires_at": "2099-01-01T00:00:00Z",
                      "events_per_second": 1000000, "bytes_per_second": 1 << 30} if lease else None,
            **changes}


def drain(importer, steps=50):
    for _ in range(steps):
        importer.retry_at = 0
        importer.step()


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(history_import.hostinfo, "homes", lambda: [home])
    return home


def test_imports_records_before_the_boundary_once_and_marks_streams_complete(tmp_path, home):
    path = transcript(home, "session-a", [prompt("s", "old one", "2026-10-01T00:00:00Z"),
                                          prompt("s", "old two", "2026-10-02T00:00:00Z"),
                                          prompt("s", "captured live", "2026-11-02T00:00:00Z")])
    backend = Backend()
    importer = HistoryImporter(sensor(tmp_path, backend))
    key = home.as_posix()
    assert importer.report() == {"version": 1, "homes": [], "lease": None}
    importer.apply(instructions(key))
    assert importer.report()["lease"] == key
    # The start delay spreads a fleet upgrade; a home still to import is pending.
    importer.ready_at = time.monotonic() + 3600
    importer.step()
    assert importer.state == "pending" and not backend.events
    importer.ready_at = 0
    drain(importer)
    prompts = [event for event in backend.events if event["kind"] == "prompt"]
    assert [event["text"] for event in prompts] == ["old one", "old two"]
    stat = path.stat()
    assert {event["evidence"]["stream_id"] for event in backend.events} == {
        _identity("claude-code", str(path), f"{stat.st_dev}:{stat.st_ino}")}
    assert all(event["evidence"]["origin"] == "history" for event in backend.events)
    assert backend.plans[-1][0]["complete"] is True
    assert importer.report()["lease"] is None and importer.state == "complete"
    # The heartbeat reports the finished scope.
    assert importer.report()["status"] == {"state": "complete", "queued_bytes": 0, "scopes": [
        {"home": key, "product": "claude-code", "files": 1, "files_total": 1, "events": len(backend.events),
         "limited": False}]}

    # A restarted sensor, or another sensor reading the home, sends nothing again.
    count = len(backend.events)
    again = HistoryImporter(sensor(tmp_path, backend))
    again.apply(instructions(key))
    # Finished, it reports complete during the start delay instead of pending.
    again.ready_at = time.monotonic() + 3600
    again.step()
    assert again.report()["status"]["state"] == "complete"
    again.ready_at = 0
    drain(again)
    assert len(backend.events) == count
    other = HistoryImporter(sensor(tmp_path / "other", backend))
    other.apply(instructions(key))
    other.ready_at = 0
    drain(other)
    assert len(backend.events) == count


def test_events_the_server_rejects_are_not_counted_as_imported(tmp_path, home):
    transcript(home, "session-r", [prompt("s", "kept", "2026-10-01T00:00:00Z"),
                                   prompt("s", "nul \x00 inside", "2026-10-02T00:00:00Z")])
    backend = Backend()
    importer = HistoryImporter(sensor(tmp_path, backend))
    key = home.as_posix()
    importer.apply(instructions(key))
    importer.ready_at = 0
    drain(importer)
    assert [event["text"] for event in backend.events if event["kind"] == "prompt"] == ["kept", "nul \x00 inside"]
    assert importer.state == "complete"
    assert importer.report()["status"]["scopes"][0]["events"] == len(backend.events) - 1


def test_records_written_before_live_capture_starts_are_imported_once_it_does(tmp_path, home):
    # Claude Code has no live capture yet, so the boundary is the current time.
    path = transcript(home, "session-a", [prompt("s", "old", "2026-10-01T00:00:00Z")])
    backend = Backend()
    importer = HistoryImporter(sensor(tmp_path, backend))
    key = home.as_posix()
    importer.apply(instructions(key, until={key: {}}))
    importer.ready_at = 0
    drain(importer)
    assert [event["text"] for event in backend.events if event["kind"] == "prompt"] == ["old"]
    assert importer.state == "complete" and importer.report()["lease"] is None

    # A session without hooks keeps writing, and a new one starts, before live capture does.
    stamp = lambda moment: moment.isoformat().replace("+00:00", "Z")
    live = datetime.now(timezone.utc) + timedelta(minutes=10)
    with path.open("a") as file:
        for text, moment in (("meanwhile", live - timedelta(minutes=5)), ("captured live", live + timedelta(minutes=1))):
            file.write(json.dumps(prompt("s", text, stamp(moment))) + "\n")
    transcript(home, "session-b", [prompt("t", "new session", stamp(live - timedelta(minutes=1)))])
    importer.apply(instructions(key, until={key: {}}, lease=None))
    assert importer.report()["lease"] is None, "nothing to read until the boundary is known"

    importer.apply(instructions(key, until={key: {"claude-code": stamp(live)}}))
    assert importer.report()["lease"] == key
    drain(importer)
    assert [event["text"] for event in backend.events if event["kind"] == "prompt"] == [
        "old", "new session", "meanwhile"]
    assert importer.state == "complete" and importer.report()["lease"] is None
    assert importer.report()["status"]["scopes"][0]["files"] == 2

    # The boundary is applied once; a restart reads nothing again.
    count = len(backend.events)
    importer.apply(instructions(key, until={key: {"claude-code": stamp(live)}}))
    drain(importer)
    again = HistoryImporter(sensor(tmp_path, backend))
    again.apply(instructions(key, until={key: {"claude-code": stamp(live)}}))
    again.ready_at = 0
    drain(again)
    assert len(backend.events) == count and again.report()["lease"] is None


def test_gemini_documents_import_with_the_live_collector_identity(tmp_path, home):
    chats = home / ".gemini" / "tmp" / "project" / "chats"
    chats.mkdir(parents=True)
    path = chats / "session-1.json"
    path.write_text(json.dumps({"sessionId": "native-g", "messages": [
        {"type": "user", "content": "old prompt", "timestamp": "2026-10-01T00:00:00Z"},
        {"type": "gemini", "content": "", "timestamp": "2026-10-02T00:00:00Z",
         "toolCalls": [{"id": "t1", "name": "run_shell_command", "args": {"command": "ls"}, "status": "success"}]},
        {"type": "user", "content": "no time of its own"},
        {"type": "user", "content": "captured live", "timestamp": "2026-11-02T00:00:00Z"},
    ]}))
    (chats / "session-2.json").write_text("{")  # Malformed documents are not imported.
    backend = Backend()
    importer = HistoryImporter(sensor(tmp_path, backend))
    importer.apply(instructions(home.as_posix()))
    importer.ready_at = 0
    drain(importer)
    assert [event["text"] for event in backend.events if event["kind"] == "prompt"] == [
        "old prompt", "no time of its own"]
    assert "2026-10-02T00:00:00Z" == next(
        event["time"] for event in backend.events if event.get("text") == "no time of its own")
    assert [event["kind"] for event in backend.events if event["evidence"]["sequence"] == 2] == ["command", "tool.result"]

    live = []
    Collector("gemini-cli", [], [str(path)], Offsets(tmp_path / "offsets"), True, live.append).poll(True)
    evidence = lambda events: {(e["evidence"]["stream_id"], e["evidence"]["sequence"], e["evidence"]["part"],  # noqa: E731
                                e["evidence"]["observation_id"]) for e in events}
    assert evidence(backend.events) == evidence(e for e in live if e["evidence"]["sequence"] <= 3)
    assert {e["evidence"]["stream_id"] for e in backend.events} == {_identity("gemini-cli", str(path), "native-g")}
    assert backend.plans[-1] == [{"product": "gemini-cli", "stream_id": _identity("gemini-cli", str(path), "native-g"),
                                  "complete": True}]
    assert importer.state == "complete"


@pytest.mark.parametrize("product, default, tail", [
    ("kiro", ".kiro", "sessions/workspace/sess_1/messages.jsonl"),
    ("workbuddy", ".workbuddy-ai", "projects/workspace/session-1.jsonl"),
])
@pytest.mark.parametrize("place", ["outside every home", "inside a home", "the home's own directory",
                                   "the home's own directory, spelled differently"])
def test_history_under_a_recorded_agent_directory_is_listed_once_in_one_scope(tmp_path, monkeypatch, place,
                                                                              product, default, tail):
    alice, bob = tmp_path / "alice", tmp_path / "bob"
    for item in (alice, bob):
        item.mkdir()
    (bob / "sub").mkdir()
    monkeypatch.setattr(history_import.hostinfo, "homes", lambda: [alice, bob])
    monkeypatch.setattr(Path, "home", lambda: alice)
    # Live capture also covers a KIRO_HOME or WORKBUDDY_CONFIG_DIR a shell
    # recorded, which can be anywhere.
    root = {"outside every home": tmp_path / "shared", "inside a home": bob / "agent-home",
            "the home's own directory": bob / default,
            "the home's own directory, spelled differently": bob / "sub" / ".." / default}[place]
    # The home's own directory is listed under its default name.
    path = (bob / default if place.startswith("the home's own") else root) / tail
    path.parent.mkdir(parents=True)
    path.write_text("{}\n")
    node = sensor(tmp_path, Backend())
    node.config["hooks"] = {"homes": {product: str(root)}}
    importer = HistoryImporter(node)
    importer.setting = {"products": list(history_import.HISTORY_PRODUCTS)}
    # A root outside every home belongs to the sensor user's home.
    owner, other = (alice, bob) if place == "outside every home" else (bob, alice)
    stat = path.stat()
    stream_id = _identity(product, str(path), f"{stat.st_dev}:{stat.st_ino}")
    assert importer.discover(owner.as_posix(), {"lookback_days": 3650}) == [(product, str(path), stream_id)]
    assert importer.discover(other.as_posix(), {"lookback_days": 3650}) == []


def workbuddy(home, profile, session, records):
    """A WorkBuddy 5.9.4 session file, with its record shapes."""
    path = home / profile / "projects" / "c-workspace" / (session + ".jsonl")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(record) + "\n" for record in records))
    return path


def ms(text):
    return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() * 1000)


def workbuddy_session(session, prefix, day):
    base = {"sessionId": session, "cwd": "/work"}
    stamp = lambda clock: ms(f"2026-10-{day}T{clock}Z")  # noqa: E731
    return [
        {**base, "type": "session-meta", "id": prefix + "meta", "timestamp": stamp("00:00:00"), "meta": {}},
        # WorkBuddy's record of a hook outcome; the hook reported it live.
        {"id": prefix + "hook", "type": "message", "role": "assistant", "timestamp": stamp("00:00:01"),
         "content": [{"type": "output_text", "text": "blocked"}],
         "providerData": {"hookEvent": "UserPromptSubmit", "hookStatus": "blocked", "skipRun": True}},
        {**base, "id": prefix + "prompt", "type": "message", "role": "user", "timestamp": stamp("00:00:02"),
         "content": [{"type": "input_text", "text": f"{prefix} prompt"}],
         "providerData": {"startsNewUserRequest": True}},
        {"type": "file-history-snapshot", "timestamp": stamp("00:00:03"), "messageId": prefix + "prompt"},
        {**base, "id": prefix + "call", "type": "function_call", "timestamp": stamp("00:00:04"),
         "callId": prefix + "-call", "name": "WebFetch", "arguments": json.dumps({"url": "https://example.test/"}),
         "providerData": {"model": "default-model"}},
        {**base, "id": prefix + "result", "type": "function_call_result", "timestamp": stamp("00:00:05"),
         "callId": prefix + "-call", "name": "WebFetch", "status": "incomplete",
         "output": {"type": "text", "text": "timed out"}},
        {**base, "id": prefix + "reply", "type": "message", "role": "assistant", "status": "completed",
         "timestamp": stamp("00:00:06"), "content": [{"type": "output_text", "text": f"{prefix} reply"}]},
        {**base, "type": "ai-title", "id": prefix + "title", "timestamp": stamp("00:00:07"), "aiTitle": "title"},
    ]


def test_workbuddy_history_imports_once_the_backend_lists_it(tmp_path, home):
    # Both editions' profiles; the second session continues after live capture began.
    workbuddy(home, ".workbuddy-ai", "wb-1", workbuddy_session("wb-1", "early", "05"))
    workbuddy(home, ".workbuddy", "wb-2", workbuddy_session("wb-2", "late", "05")[:3]
              + workbuddy_session("wb-2", "after", "20")[2:])
    transcript(home, "session-c", [prompt("s", "claude", "2026-10-01T00:00:00Z")])
    backend = Backend()
    importer = HistoryImporter(sensor(tmp_path, backend))
    key = home.as_posix()
    until = {key: {"claude-code": UNTIL, "workbuddy": "2026-10-10T00:00:00Z"}}

    # A backend that lists no products accepts only the first version's.
    importer.apply(instructions(key, until=until))
    importer.ready_at = 0
    drain(importer)
    assert {event["agent"]["product"] for event in backend.events} == {"claude-code"}
    assert importer.state == "complete" and importer.report()["lease"] is None
    assert [scope["product"] for scope in importer.report()["status"]["scopes"]] == ["claude-code"]

    # Once it lists WorkBuddy, the finished home is imported again for WorkBuddy only.
    importer.apply(instructions(key, until=until, products=list(history_import.HISTORY_PRODUCTS)))
    assert importer.report()["lease"] == key
    drain(importer)
    events = [event for event in backend.events if event["agent"]["product"] == "workbuddy"]
    assert sorted((event["session"]["id"], event["kind"], event.get("text", "")) for event in events) == [
        ("wb-1", "network", ""), ("wb-1", "prompt", "early prompt"), ("wb-1", "response", "early reply"),
        ("wb-1", "session.start", ""), ("wb-1", "tool.result", ""),
        ("wb-2", "prompt", "late prompt"), ("wb-2", "session.start", ""),
    ]
    call = next(event for event in events if event["kind"] == "network")
    result = next(event for event in events if event["kind"] == "tool.result")
    # The IDs and tool names WorkBuddy's hooks report live.
    assert (call["tool"]["call_id"], call["tool"]["name"], call["network"]["host"]) == (
        "early-call", "WebFetch", "example.test")
    assert (result["tool"]["call_id"], result["tool"]["output"], result["tool"]["is_error"]) == (
        "early-call", "timed out", True)
    assert call["time"] == "2026-10-05T00:00:04Z" and call["session"]["cwd"] == "/work"
    assert all(event["evidence"]["origin"] == "history" for event in events)
    assert len(backend.events) == len({event["id"] for event in backend.events})
    assert importer.state == "complete" and importer.report()["lease"] is None
    assert {scope["product"]: scope["files"] for scope in importer.report()["status"]["scopes"]} == {
        "claude-code": 1, "workbuddy": 2}


def test_waits_for_lease_live_queue_and_retry_after_and_stops_when_off(tmp_path, home):
    transcript(home, "session-b", [prompt("s", f"record {n}", "2026-10-01T00:00:00Z") for n in range(3)])
    backend = Backend()
    owner = sensor(tmp_path, backend)
    importer = HistoryImporter(owner)
    key = home.as_posix()
    importer.apply(instructions(key, lease=False))
    importer.ready_at = 0
    drain(importer, 5)
    assert not backend.events and importer.state == "waiting"
    importer.apply(instructions(key))
    owner.spool.append({"kind": "prompt"})
    drain(importer, 5)
    assert not backend.events, "live events go first"
    owner.spool.ack(owner.spool.read(10))
    backend.fail = [(429, {"Retry-After": "7"})]
    importer.retry_at = 0
    importer.step()
    assert not backend.events and importer.retry_at - time.monotonic() > 5
    # A failed upload is reported until an upload succeeds.
    backend.fail = [(503, {})]
    importer.retry_at = 0
    importer.step()
    status = importer.report()["status"]
    assert status["state"] == "running" and status["error"] == "upload failed with HTTP 503"
    assert status["queued_bytes"] > 0 and status["scopes"][0]["files"] == 0 and status["scopes"][0]["files_total"] == 1
    drain(importer)
    assert len([event for event in backend.events if event["kind"] == "prompt"]) == 3
    assert "error" not in importer.report()["status"]

    transcript(home, "session-c", [prompt("t", "later", "2026-10-03T00:00:00Z")])
    fresh = HistoryImporter(sensor(tmp_path / "fresh", backend))
    fresh.apply(instructions(key))
    fresh.ready_at = 0
    fresh.fill(fresh.setting)
    assert fresh.queue.depth
    backend.fail = [(409, {})]
    fresh.retry_at = 0
    fresh.ship()
    assert fresh.setting is None and not fresh.queue.depth
    fresh.apply(None)
    assert fresh.state == "disabled"


def test_a_recovered_failure_is_not_reported_when_nothing_is_left_to_upload(tmp_path, home):
    # Every record was captured live, so the import finishes without an upload.
    transcript(home, "session-h", [prompt("s", "captured live", "2026-11-02T00:00:00Z")])
    backend = Backend()
    importer = HistoryImporter(sensor(tmp_path, backend))
    key = home.as_posix()
    importer.apply(instructions(key))
    importer.ready_at = 0
    backend.fail = [(503, {})]  # The stream plan request fails once.
    importer.tick()
    assert importer.report()["status"]["state"] == "failed"
    assert importer.report()["status"]["error"].startswith("failed")
    for _ in range(5):
        importer.retry_at = 0
        importer.tick()
    status = importer.report()["status"]
    assert not backend.events and status["state"] == "complete"
    assert "error" not in status, "the recovered failure is not reported on a finished import"


def test_a_transcript_removed_after_discovery_is_skipped_and_the_home_finishes(tmp_path, home):
    # An agent archived or deleted a session between discovery and reading it.
    kept = transcript(home, "session-kept", [prompt("k", "kept prompt", "2026-10-01T00:00:00Z")])
    gone = transcript(home, "session-gone", [prompt("g", "gone prompt", "2026-10-02T00:00:00Z")])
    os.utime(gone, (kept.stat().st_mtime + 60,) * 2)  # Newest first: read before the kept one.
    backend = Backend()
    importer = HistoryImporter(sensor(tmp_path, backend))
    discover = importer.discover

    def discover_then_remove(home_path, setting):
        streams = discover(home_path, setting)
        gone.unlink()
        return streams

    importer.discover = discover_then_remove
    key = home.as_posix()
    importer.apply(instructions(key))
    importer.ready_at = 0
    states = []
    for _ in range(20):
        importer.retry_at = 0
        importer.tick()
        states.append(importer.report()["status"]["state"])
    assert "failed" not in states
    assert [event["text"] for event in backend.events if event["kind"] == "prompt"] == ["kept prompt"]
    status = importer.report()["status"]
    assert status["state"] == "complete" and "error" not in status
    assert status["scopes"][0]["files"] == status["scopes"][0]["files_total"] == 2


def test_switching_off_reads_discarded_records_again_when_switched_back_on(tmp_path, home, monkeypatch):
    path = transcript(home, "session-f", [prompt("s", f"record {n}", "2026-10-01T00:00:00Z") for n in range(4)])
    monkeypatch.setattr(history_import, "SCOPE_TOTAL", 3)
    backend = Backend()
    importer = HistoryImporter(sensor(tmp_path, backend))
    key = home.as_posix()
    importer.apply(instructions(key))
    importer.ready_at = 0
    importer.fill(importer.setting)
    stat = path.stat()
    stream = _identity("claude-code", str(path), f"{stat.st_dev}:{stat.st_ino}")
    assert importer.progress.stream(stream)["read_to"] and importer.queue.depth, "read to its end, nothing sent"
    assert ("history_limit" in json.dumps(importer.queue.read(100)["events"])
            and not importer.progress.scope(key, "claude-code")["limited"]), "limit stored only once acknowledged"

    def queued():
        return sum(importer.queued.values()), sum(len(record["events"]) for record in importer.queue.read(100)["events"])

    # Switched off and on again while a batch is in flight: it counts against the old queue only.
    importer.record_limit = 1
    backend.during_upload = [lambda: (importer.apply(None), importer.apply(instructions(key)),
                                      importer.fill(importer.setting))]
    importer.ship()
    counted, actual = queued()
    assert counted == actual > 0

    # Switched off: the queue is dropped and the stream is read again from its acknowledged record.
    importer.apply(None)
    assert importer.state == "disabled" and not importer.queue.depth
    assert importer.progress.stream(stream)["read_to"] is None, "discarded records are read again"
    importer.apply(instructions(key))
    importer.ready_at = 0
    importer.record_limit = 100
    drain(importer)
    stored = {event["id"]: event for event in backend.events}.values()  # The backend deduplicates by ID.
    texts = [event["text"] for event in stored if event["kind"] == "prompt"]
    assert texts == ["record 0", "record 1"], "up to the 3-event limit (with the session start)"
    assert sum("history_limit" in json.dumps(event) for event in stored) == 1
    assert importer.progress.scope(key, "claude-code")["limited"]
    assert backend.plans[-1][0]["complete"] is True and importer.state == "complete"
    assert [(scope["files"], scope["files_total"], scope["limited"])
            for scope in importer.report()["status"]["scopes"]] == [(1, 1, True)]


def test_oversized_records_become_gaps_and_a_restart_sends_each_record_once(tmp_path, home, monkeypatch):
    monkeypatch.setattr(history_import, "MAX_RECORD", 400)
    big = lambda: {"type": "user", "message": {"content": "x" * 1000}}  # noqa: E731
    transcript(home, "session-g", [big(), prompt("s", "record 1", "2026-10-01T00:00:00Z"), big(),
                                   *[prompt("s", f"record {n}", f"2026-10-0{n}T00:00:00Z") for n in range(3, 7)]])
    backend = Backend()
    importer = HistoryImporter(sensor(tmp_path, backend))
    key = home.as_posix()
    importer.apply(instructions(key))
    importer.ready_at = 0
    importer.fill(importer.setting)
    importer.record_limit = 2
    importer.ship()
    sent = len(backend.events)
    assert 0 < sent and importer.queue.depth

    # The restarted sensor reads again from the acknowledged record instead of queueing it all twice.
    restarted = HistoryImporter(sensor(tmp_path, backend))
    restarted.apply(instructions(key))
    restarted.ready_at = 0
    drain(restarted)
    ids = [event["id"] for event in backend.events]
    assert len(ids) == len(set(ids)), "no record is sent twice"
    assert restarted.progress.scope(key, "claude-code")["imported"] == len(ids)
    assert [event["text"] for event in backend.events if event["kind"] == "prompt"] == [
        f"record {n}" for n in (1, 3, 4, 5, 6)], "reading continues after an oversized line"
    gaps = [event for event in backend.events if "oversized_record" in event["evidence"]["gaps"]
            and event["kind"] == "sensor"]
    assert [event["time"] for event in gaps] == ["2026-10-01T00:00:00Z"] * 2, "gaps take a neighbouring record's time"
    assert backend.plans[-1][0]["complete"] is True and restarted.state == "complete"


def test_full_queue_pauses_reading_until_half_drained(tmp_path, home, monkeypatch):
    transcript(home, "session-d", [prompt("s", "x" * 200 + str(n), "2026-10-01T00:00:00Z") for n in range(40)])
    monkeypatch.setattr(history_import, "QUEUE_LIMIT", 4000)
    backend = Backend()
    importer = HistoryImporter(sensor(tmp_path, backend))
    importer.apply(instructions(home.as_posix()))
    importer.ready_at = 0
    importer.fill(importer.setting)
    size = importer.queue_bytes()
    assert 4000 <= size < 6000, "reading stops at the limit, within one record"
    importer.fill(importer.setting)
    assert importer.full and importer.state == "paused" and importer.queue_bytes() == size
    importer.record_limit = 3
    while True:
        importer.retry_at = 0
        importer.ship()
        drained = importer.queue_bytes()
        importer.fill(importer.setting)
        if drained > 2000:
            assert importer.full and importer.queue_bytes() == drained, "paused until half drained"
            continue
        assert not importer.full and importer.queue_bytes() > drained, "reading resumes at half"
        break


def test_runs_in_its_own_thread_until_stopped(tmp_path, home):
    importer = HistoryImporter(sensor(tmp_path, Backend()))
    stop = threading.Event()
    thread = threading.Thread(target=importer.run, args=(stop,))
    thread.start()
    stop.set()
    thread.join(timeout=10)
    assert not thread.is_alive()
    assert os.path.isdir(tmp_path / "data" / "spool-history")


@pytest.fixture
def clock(monkeypatch):
    """Wall-clock time for the importer, moved forward by ``clock["offset"]`` seconds."""
    real, state = time.time, {"offset": 0.0}
    monkeypatch.setattr(history_import.time, "time", lambda: real() + state["offset"])
    state["real"] = real
    return state


def stamp(clock, hours):
    """A record time ``hours`` before the real current time."""
    return datetime.fromtimestamp(clock["real"]() - hours * 3600, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def until_due(importer, clock):
    """Move the clock just past the capped scope's next round and return its round."""
    scope = importer.report()["status"]["scopes"][0]
    due = datetime.fromisoformat(scope["next_round_at"].replace("Z", "+00:00")).timestamp()
    clock["offset"] = due - clock["real"]() + 1
    return scope["round"]


def unique(backend):
    """The events the backend stores; it deduplicates by event ID."""
    return list({event["id"]: event for event in backend.events}.values())


def test_a_capped_scope_imports_the_rest_in_later_rounds_from_a_fixed_start(tmp_path, home, monkeypatch, clock):
    monkeypatch.setattr(history_import, "SCOPE_TOTAL", 3)
    transcript(home, "session-new", [prompt("n", f"new {n}", stamp(clock, 2)) for n in range(4)])
    older = transcript(home, "session-old", [prompt("o", f"old {n}", stamp(clock, 20)) for n in range(3)])
    os.utime(older, (clock["real"]() - 3600, clock["real"]() - 3600))
    key = home.as_posix()

    def setting(**changes):
        # A one-day lookback: later rounds run more than a day after the first one.
        return {**instructions(key, lookback_days=1, until={key: {"claude-code": stamp(clock, 1)}}), "rounds": True,
                **changes}

    backend = Backend()
    importer = HistoryImporter(sensor(tmp_path, backend))
    importer.apply(setting())
    importer.ready_at = 0
    drain(importer)
    scope = importer.report()["status"]["scopes"][0]
    assert (scope["limited"], scope["round"], importer.state) == (True, 1, "complete")
    due = datetime.fromisoformat(scope["next_round_at"].replace("Z", "+00:00")).timestamp()
    assert clock["real"]() + 12 * 3600 - 5 <= due <= clock["real"]() + 24 * 3600 + 5

    # A restart keeps the time. A backend without rounds gets no later round and no round fields.
    assert until_due(importer, clock) == 1
    importer = HistoryImporter(sensor(tmp_path, backend))
    count = len(backend.events)
    importer.apply(setting(rounds=None))
    importer.ready_at = 0
    drain(importer)
    assert len(backend.events) == count and "round" not in importer.report()["status"]["scopes"][0]

    # Each later round starts at the record the limit marker names, after the device was off past its time.
    # Once a round is due, each heartbeat asks for the home's lease again.
    for expected in (2, 3, 4):
        importer.apply(setting())
        drain(importer)
        if expected < 4:
            assert until_due(importer, clock) == expected
    scope = importer.report()["status"]["scopes"][0]
    assert (scope["limited"], scope["round"], scope["next_round_at"]) == (False, 4, None)
    assert importer.state == "complete" and importer.report()["lease"] is None
    assert len(backend.events) == len(unique(backend)), "no record is sent twice"
    texts = [event["text"] for event in backend.events if event["kind"] == "prompt"]
    assert texts == [*(f"new {n}" for n in range(4)), *(f"old {n}" for n in range(3))]
    assert sum("history_limit" in event["evidence"]["gaps"] for event in backend.events) == 3


def test_scopes_capped_by_an_earlier_sensor_resume_and_a_changed_stream_is_not_misread(tmp_path, home, monkeypatch,
                                                                                         clock):
    monkeypatch.setattr(history_import, "SCOPE_TOTAL", 3)
    first = transcript(home, "session-a", [prompt("a", "a 0", "2026-10-02T00:00:00Z")])
    second = transcript(home, "session-b", [prompt("b", f"b {n}", "2026-10-01T00:00:00Z") for n in range(2)])
    os.utime(second, (clock["real"]() - 3600, clock["real"]() - 3600))
    key = home.as_posix()
    backend = Backend()
    importer = HistoryImporter(sensor(tmp_path, backend))
    importer.apply(instructions(key))
    importer.ready_at = 0
    drain(importer)
    assert [event["text"] for event in backend.events if event["kind"] == "prompt"] == ["a 0"]
    # An earlier sensor recorded neither the stream that reached the limit nor a next round.
    with sqlite3.connect(tmp_path / "data" / "history.sqlite3") as conn:
        conn.execute("""UPDATE scopes SET anchor=NULL,round=NULL,next_round_at=NULL,resume_stream=NULL,
                        resume_at=NULL""")

    importer = HistoryImporter(sensor(tmp_path, backend))
    importer.apply(instructions(key, rounds=True))
    importer.ready_at = 0
    importer.step()
    scope = importer.report()["status"]["scopes"][0]
    due = datetime.fromisoformat(scope["next_round_at"].replace("Z", "+00:00")).timestamp()
    assert scope["round"] == 1 and due <= clock["real"]() + history_import.START_DELAY_S + 5
    until_due(importer, clock)
    importer.apply(instructions(key, rounds=True))
    drain(importer)
    # Every completed stream is read again from its last record; the server reports those as duplicates,
    # which count towards the round, so this one stops again at the stream that reached the limit.
    assert until_due(importer, clock) == 2
    importer.apply(instructions(key, rounds=True))
    drain(importer)
    assert [event["text"] for event in unique(backend) if event["kind"] == "prompt"] == ["a 0", "b 0", "b 1"]
    assert importer.report()["status"]["scopes"][0]["limited"] is False

    # A stream truncated before the record a round resumes at gets a source_reset gap instead.
    third = transcript(home, "session-c", [prompt("c", f"c {n}", "2026-10-03T00:00:00Z") for n in range(4)])
    importer = HistoryImporter(sensor(tmp_path / "third", backend))
    importer.apply(instructions(key, rounds=True))
    importer.ready_at = 0
    drain(importer)
    third.write_text(json.dumps(prompt("c", "c 0", "2026-10-03T00:00:00Z")) + "\n")
    until_due(importer, clock)
    importer.apply(instructions(key, rounds=True))
    drain(importer)
    resets = [event for event in backend.events if "source_reset" in event["evidence"]["gaps"]]
    assert len(resets) == 1 and importer.report()["status"]["scopes"][0]["limited"] is False
    assert importer.state == "complete"


def test_sensor_and_backend_agree_on_the_history_contract(tmp_path, home, db):
    from fastapi.testclient import TestClient

    from openaidr.server.app import create_app
    from openaidr.server.config import Config
    from test_activity_ingestion import enrolled, event
    from test_store import tenant

    own = tenant(db)
    device, headers = enrolled(db, own["id"], "machine-1")
    db.execute("INSERT INTO tenant_history_import(tenant_id,enabled) VALUES($1,true)", own["id"])
    cfg = Config(database_url=db.url)
    cfg.set_services("ingest")
    with TestClient(create_app(cfg, db)) as client:
        class Live:
            def post(self, path, body):
                reply = client.post("/ingest/v1/" + path, content=json.dumps(body), headers=headers)
                reply.raise_for_status()
                return reply.json()

        backend = Live()
        day = lambda offset: (datetime.now(timezone.utc) + timedelta(days=offset)).strftime("%Y-%m-%dT%H:%M:%SZ")
        live_start = day(-1)
        backend.post("events", {"events": [event(time=live_start)]})
        # Within the default 30-day lookback: one record before live capture, one after.
        transcript(home, "session-e", [prompt("s", "older than lookback", day(-40)),
                                       prompt("s", "before capture", day(-5)),
                                       prompt("s", "after capture", day(0))])
        # WorkBuddy has no live capture yet, so its boundary is the current time.
        workbuddy(home, ".workbuddy-ai", "wb", [
            {"sessionId": "wb", "id": "p", "type": "message", "role": "user", "timestamp": ms(day(-3)),
             "content": [{"type": "input_text", "text": "workbuddy prompt"}],
             "providerData": {"startsNewUserRequest": True}}])
        owner = sensor(tmp_path, backend)
        owner.config["sensor_id"] = str(device["id"])
        importer = HistoryImporter(owner)
        for _ in range(2):  # The first heartbeat enables import; the second asks for the lease.
            importer.apply(backend.post("heartbeat", {"history_import": importer.report()})["history_import"])
        assert importer.lease["home"] == home.as_posix()
        assert importer.setting["until"] == {home.as_posix(): {"claude-code": live_start}}
        assert "workbuddy" in importer.setting["products"]
        importer.ready_at = 0
        drain(importer)
        texts = [row["text"] for row in db.many(
            """SELECT body->>'text' AS text FROM events WHERE tenant_id=$1 AND kind='prompt'
               AND body->'evidence'->>'origin'='history' ORDER BY body->>'text'""", own["id"])]
        assert texts == ["before capture", "workbuddy prompt"]
        assert db.scalar("SELECT bool_and(complete) FROM history_import_streams WHERE tenant_id=$1", own["id"])
        importer.apply(backend.post("heartbeat", {"history_import": importer.report()})["history_import"])
        assert importer.report()["lease"] is None and importer.lease is None
        # The backend accepts the sensor's progress and lists it for the dashboard.
        imported = db.scalar("""SELECT count(*) FROM events WHERE tenant_id=$1
                                AND body->'evidence'->>'origin'='history'""", own["id"])
        progress = db.one("SELECT state,error,queued_bytes,scopes FROM sensor_history_progress WHERE sensor_id=$1",
                          device["id"])
        assert (progress["state"], progress["error"], progress["queued_bytes"]) == ("complete", "", 0)
        workbuddy_events = db.scalar("""SELECT count(*) FROM events WHERE tenant_id=$1
                                        AND body->'agent'->>'product'='workbuddy'""", own["id"])
        assert progress["scopes"] == [
            {"home": home.as_posix(), "product": "claude-code", "files": 1, "files_total": 1,
             "events": imported - workbuddy_events, "limited": False, "round": 1, "next_round_at": None},
            {"home": home.as_posix(), "product": "workbuddy", "files": 1, "files_total": 1,
             "events": workbuddy_events, "limited": False, "round": 1, "next_round_at": None}]


def test_recovers_hook_products_written_while_stopped_only_when_the_backend_allows_it(tmp_path, home):
    """Claude Code, Codex, and WorkBuddy transcripts written during a downtime window."""
    stopped = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=30)
    resumed = stopped + timedelta(minutes=20)

    def at(minutes):
        return (stopped + timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")

    transcript(home, "claude", [prompt("cs", "before the stop", at(-5)), prompt("cs", "claude while stopped", at(5)),
                                prompt("cs", "captured live", at(25))])
    rollout = home / ".codex" / "sessions" / "2026" / "11" / "19" / "rollout-cx.jsonl"
    rollout.parent.mkdir(parents=True)
    user = lambda text, when: {"timestamp": when, "type": "response_item", "payload": {  # noqa: E731
        "type": "message", "role": "user", "content": [{"type": "input_text", "text": text}]}}
    rollout.write_text("".join(json.dumps(record) + "\n" for record in [
        {"timestamp": at(-1), "type": "session_meta", "payload": {"id": "cx", "cwd": "/work", "cli_version": "1"}},
        user("codex while stopped", at(8)), user("codex captured live", at(30))]))
    base = {"sessionId": "wb", "cwd": "/work"}
    workbuddy(home, ".workbuddy-ai", "wb", [
        {**base, "type": "session-meta", "id": "meta", "timestamp": ms(at(-2)), "meta": {}},
        {**base, "id": "prompt", "type": "message", "role": "user", "timestamp": ms(at(6)),
         "content": [{"type": "input_text", "text": "workbuddy while stopped"}],
         "providerData": {"startsNewUserRequest": True}}])
    untouched = transcript(home, "untouched", [prompt("u", "written before", at(-90))])
    os.utime(untouched, (stopped.timestamp() - 3600,) * 2)

    backend = Backend()
    importer = HistoryImporter(sensor(tmp_path, backend))
    importer.recovery.record(stopped.timestamp(), resumed.timestamp())

    def run(target, steps=60):
        for _ in range(steps):
            target.retry_at = target.recovery.retry_at = 0
            target.step()

    # A backend that does not advertise recovery receives nothing, and the window waits.
    importer.recovery.apply(None)
    run(importer, 5)
    assert not backend.events and len(importer.recovery.windows.pending()) == 1
    allowed = {"enabled": True, "max_hours": 168, "products": ["claude-code", "codex-cli", "workbuddy"]}
    importer.recovery.apply(allowed)
    importer.recovery.ready_at = 0
    run(importer)
    recovered = [event for event in backend.events if event["evidence"].get("origin") == "recovered"]
    assert sorted(event["text"] for event in recovered if event["kind"] == "prompt") == [
        "claude while stopped", "codex while stopped", "workbuddy while stopped"]
    assert {event["agent"]["product"] for event in recovered} == {"claude-code", "codex-cli", "workbuddy"}
    # The window is reported whole, as a live observation, once.
    reports = [event for event in backend.events if "sensor_downtime" in event["evidence"]["gaps"]]
    assert [report["downtime"] for report in reports] == [
        {"covered_until": stopped.isoformat(), "resumed_at": resumed.isoformat()}]
    assert "origin" not in reports[0]["evidence"] and reports[0]["kind"] == "sensor"
    assert importer.recovery.windows.pending() == [] and importer.recovery.status()["state"] == "complete"
    assert importer.status()["downtime_recovery"]["windows"] == 0

    # A restart resumes from the acknowledged positions and sends nothing again.
    count = len(backend.events)
    again = HistoryImporter(sensor(tmp_path, backend))
    again.recovery.apply(allowed)
    again.recovery.ready_at = 0
    run(again, 10)
    assert len(backend.events) == count

    # Records queued but not acknowledged before a stop are read again after it,
    # and so are records dropped with the queue while a backend lacked the field.
    for name, interrupt in (("stopped", None), ("rolled-back", lambda target: target.recovery.apply(None))):
        target = HistoryImporter(sensor(tmp_path / name, backend))
        target.recovery.record(stopped.timestamp(), resumed.timestamp())
        target.recovery.apply(allowed)
        target.recovery.ready_at = 0
        backend.fail = [(503, {})] * 3
        run(target, 3)
        streams = target.recovery.windows.streams(target.recovery.windows.pending()[0]["id"])
        assert any(item["read_to"] is not None and item["acked"] < item["read_to"] for item in streams)
        before = len(backend.events)
        if interrupt:
            interrupt(target)
        else:
            target = HistoryImporter(sensor(tmp_path / name, backend))
        target.recovery.apply(allowed)
        target.recovery.ready_at = 0
        backend.fail = []
        run(target)
        texts = sorted(event["text"] for event in backend.events[before:] if event["kind"] == "prompt")
        assert texts == ["claude while stopped", "codex while stopped", "workbuddy while stopped"], name
        assert target.recovery.windows.pending() == [] and target.recovery.status()["state"] == "complete"
    count = len(backend.events)

    # A 409 means the tenant turned recovery off: the queue and windows are dropped.
    refused = HistoryImporter(sensor(tmp_path / "refused", backend))
    refused.recovery.record(stopped.timestamp(), resumed.timestamp())
    refused.recovery.apply(allowed)
    refused.recovery.ready_at = 0
    backend.fail = [(409, {})]
    run(refused)
    assert len(backend.events) == count and backend.fail == []
    assert refused.recovery.status() == {"state": "disabled", "windows": 0, "queued": 0, "error": ""}

    # A product read by its transcript collector in this run is the collector's to recover.
    collected = sensor(tmp_path / "collected", backend)
    collected.collectors = [SimpleNamespace(name="claude-code")]
    other = HistoryImporter(collected)
    other.recovery.apply(allowed)
    assert other.recovery.products() == ("codex-cli", "workbuddy")
    # History import's boundary leaves earlier records to it, and a product without live capture is skipped.
    key, window = home.as_posix(), {"covered_until": stopped.timestamp(), "resumed_at": resumed.timestamp()}
    other.setting = instructions(key, until={key: {"claude-code": at(10)}})
    assert other.recovery.start(window, key, "claude-code") == stopped.timestamp() + 600
    assert other.recovery.start(window, key, "codex-cli") is None
    other.setting = None
    long = {"covered_until": stopped.timestamp() - 30 * 86400, "resumed_at": resumed.timestamp()}
    assert other.recovery.start(long, key, "codex-cli") == resumed.timestamp() - 168 * 3600
    other.recovery.apply({**allowed, "max_hours": 999})
    assert other.recovery.max_seconds() == 168 * 3600
    # Turned off, the tenant's pending windows are never recovered.
    other.recovery.record(resumed.timestamp() + 60, resumed.timestamp() + 120)
    other.recovery.apply({"enabled": False})
    assert other.recovery.windows.pending() == []
