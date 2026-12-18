"""Antigravity CLI response accounting and cumulative status-line snapshots."""

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import sqlite3
from stat import S_ISREG
import time
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from openaidr.core.agent_sessions import observations, report
from openaidr.core.agent_usage import number, text, token
from .config import Config


def has_parent(transcript, guard):
    """Read the CLI's lineage flag without opening transcript content or creating SQLite sidecars."""
    conversation = transcript.parents[2].name
    try:
        if str(UUID(conversation)) != conversation:
            raise ValueError
    except ValueError as exc:
        raise OSError("Invalid Antigravity conversation ID") from exc
    database = transcript.parents[4] / "conversations" / (conversation + ".db")

    def files():
        result = {}
        for suffix in ("", "-wal", "-shm", "-journal"):
            path = database.with_name(database.name + suffix)
            if guard.check(path) != path:
                raise PermissionError("Unexpected Antigravity database path")
            try:
                info = path.lstat()
            except FileNotFoundError:
                if not suffix:
                    raise OSError("Antigravity conversation database is missing") from None
                continue
            if not S_ISREG(info.st_mode):
                raise OSError("Antigravity database source is not a regular file")
            result[suffix] = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
        return result

    before = files()
    if "-journal" in before or ("-wal" in before) != ("-shm" in before):
        raise OSError("Antigravity conversation database is transitioning")
    # A read-only WAL connection can create missing sidecars. A standalone
    # database is safe to open immutable only while it stays standalone.
    standalone = "-wal" not in before
    uri = database.as_uri() + ("?mode=ro&immutable=1" if standalone else "?mode=ro")
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=0.2)) as db:
            # A view or a changed schema must not turn this into a content read.
            db.set_authorizer(lambda op, table, column, schema, caller: sqlite3.SQLITE_OK if caller is None and (
                op == sqlite3.SQLITE_SELECT or (op == sqlite3.SQLITE_READ and table == "parent_references" and not column)
            ) else sqlite3.SQLITE_DENY)
            parented = db.execute("SELECT EXISTS(SELECT 1 FROM parent_references)").fetchone()[0]
    except sqlite3.Error as exc:
        raise OSError("Antigravity conversation lineage is unavailable") from exc
    after = files()
    if (before.keys() != after.keys() or any(before[key][:2] != after[key][:2] for key in before)
            or (standalone and before[""] != after[""])):
        raise OSError("Antigravity conversation database changed during collection")
    return bool(parented)


def request_record(record, conversation_id):
    from .usage_import import timestamp

    if (record.get("type"), record.get("source"), record.get("status")) != ("PLANNER_RESPONSE", "MODEL", "DONE"):
        return None, None, 0, 0
    step = token(record, "step_index")
    if not conversation_id or step is None:
        return None, None, 0, 1
    key = hashlib.sha256(json.dumps(("antigravity", conversation_id, step)).encode()).hexdigest()
    when = timestamp(record.get("created_at"))
    # CLI transcripts report uncached input and cache reads separately. Even a
    # zero cache read is explicit on a completed 1.5.20 response.
    incoming = token(record, "input_tokens")
    outgoing = token(record, "output_tokens")
    cached = token(record, "cache_read_tokens")
    written = token(record, "cache_write_tokens", optional=True)
    if when is None or None in (incoming, outgoing, cached, written):
        return key, None, 1, 0
    total = incoming + outgoing + cached + written
    if not total:
        return key, None, 0, 0
    return key, dict(
        key=key, time=when, name="antigravity.api_request",
        model=text(record, "model") or "Unattributed", reasoning_effort="unknown",
        usage=dict(tokens=total, input_tokens=incoming, output_tokens=outgoing,
                   cache_read_tokens=cached, cache_write_tokens=written, cost=None),
        attributes={},
    ), 0, 0


def payload(state):
    session = state.get("conversation_id") or state.get("session_id")
    if not isinstance(session, str) or not session or len(session) > 256:
        return None
    values = {"session.id": session}
    context = state.get("context_window") or {}
    for source, target in (("total_input_tokens", "session.input_tokens"),
                           ("total_output_tokens", "session.output_tokens")):
        value = token(context, source)
        if value is not None:
            values[target] = str(value)
    cost = number((state.get("cost") or {}).get("total_usd"))
    if cost is not None and cost <= 1_000_000_000:
        values["session.estimated_cost_usd"] = str(cost)
    if len(values) == 1:
        return None
    return {"resourceLogs": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "antigravity-cli"}}]},
        "scopeLogs": [{"scope": {"name": "openaidr.antigravity"}, "logRecords": [{
            "eventName": "antigravity.session_usage", "timeUnixNano": str(time.time_ns()),
            "attributes": [{"key": key, "value": {"stringValue": value}} for key, value in values.items()],
        }]}],
    }]}


def submit(config_path, stream):
    # The native status-line command must never print accounting, credentials,
    # errors or submitted content, nor affect permissions or execution.
    try:
        from .telemetry import settings
        config = Config.load(config_path)
        options = settings(config)
        if not options["enabled"] or "antigravity" in options.get("disabled_agents", []):
            return
        raw = stream.read(65537)
        if len(raw) > 65536:
            return
        body = payload(json.loads(raw))
        if body is None or unchanged(config, body):
            return
        endpoint = "http://" + options["listen"] + "/v1/logs"
        url = urlsplit(endpoint)
        if not ipaddress.ip_address(url.hostname).is_loopback or url.username or url.password:
            return
        with httpx.Client(timeout=1, trust_env=False, follow_redirects=False) as client:
            client.post(endpoint, json=body)
    except Exception:
        return


def unchanged(config, body):
    from .usage import local_identity
    path = Path(config["data_dir"]) / "telemetry.sqlite3"
    item, = observations(dict(payload=body, received_at=datetime.now(timezone.utc)))
    try:
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.2)) as db:
            row = db.execute("""SELECT input_tokens,output_tokens,estimated_cost_usd FROM usage_sessions
                WHERE scope=? AND session_id=? AND observation_ns>?""",
                (local_identity(config), item["session_id"], time.time_ns() - 300 * 10**9)).fetchone()
            return row == (item["input_tokens"], item["output_tokens"], item["estimated_cost_usd"])
    except sqlite3.Error:
        return False


def initialize(db):
    db.execute("""CREATE TABLE IF NOT EXISTS antigravity_delivery (
        scope TEXT NOT NULL, event_key TEXT NOT NULL, happened_at REAL NOT NULL,
        priced INTEGER, quote_revision TEXT NOT NULL, retry_at REAL NOT NULL DEFAULT 0,
        PRIMARY KEY (scope,event_key)) WITHOUT ROWID""")
    db.execute("CREATE INDEX IF NOT EXISTS antigravity_delivery_time ON antigravity_delivery(happened_at)")
    db.execute("""CREATE TABLE IF NOT EXISTS usage_sessions (
        scope TEXT NOT NULL, session_id TEXT NOT NULL, observation_ns INTEGER NOT NULL,
        input_tokens INTEGER, output_tokens INTEGER, estimated_cost_usd TEXT,
        PRIMARY KEY (scope,session_id))""")
    db.execute("CREATE INDEX IF NOT EXISTS usage_sessions_time ON usage_sessions(observation_ns)")


def record(db, scope, export):
    for item in observations(export):
        db.execute("""INSERT INTO usage_sessions VALUES (?,?,?,?,?,?)
            ON CONFLICT(scope,session_id) DO UPDATE SET
                observation_ns=excluded.observation_ns,input_tokens=excluded.input_tokens,
                output_tokens=excluded.output_tokens,estimated_cost_usd=excluded.estimated_cost_usd
            WHERE excluded.observation_ns>usage_sessions.observation_ns""",
            (scope, item["session_id"], item["observation_ns"], item["input_tokens"],
             item["output_tokens"], item["estimated_cost_usd"]))


def prune(db):
    db.execute("DELETE FROM usage_sessions WHERE observation_ns<?", (time.time_ns() - 30 * 86400 * 10**9,))
    db.execute("""DELETE FROM usage_sessions WHERE rowid IN
        (SELECT rowid FROM usage_sessions ORDER BY observation_ns DESC,rowid DESC LIMIT -1 OFFSET 10000)""")


def overview(config):
    path = Path(config["data_dir"]) / "telemetry.sqlite3"
    items = []
    if path.exists():
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
            db.row_factory = sqlite3.Row
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='usage_sessions'").fetchone():
                for row in db.execute("""SELECT * FROM (
                        SELECT *,row_number() OVER (PARTITION BY session_id ORDER BY observation_ns DESC,rowid DESC) AS occurrence
                        FROM usage_sessions WHERE observation_ns>?) WHERE occurrence=1
                        ORDER BY observation_ns DESC,session_id LIMIT 10000""",
                        (time.time_ns() - 30 * 86400 * 10**9,)):
                    items.append(dict(session_id=row["session_id"],
                        observed_at=datetime.fromtimestamp(row["observation_ns"] / 1e9, timezone.utc).isoformat(),
                        input_tokens=row["input_tokens"], output_tokens=row["output_tokens"],
                        estimated_cost_usd=row["estimated_cost_usd"]))
    return report(items)
