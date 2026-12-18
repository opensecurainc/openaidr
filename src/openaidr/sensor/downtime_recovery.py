"""Recover hook and OTel activity missed while the sensor was stopped.

Claude Code, Codex, and WorkBuddy are captured through hooks and native OTel,
which nothing receives while the sensor is stopped. Their transcripts keep
the activity. After a restart, the previous run's coverage watermark and the
time this run started listening bound a downtime window. Once the backend's
heartbeat enables ``downtime_recovery``, this reads the transcripts modified
in the window from their start, so session and tool state match live capture,
and queues only the records timestamped in the window, marked
``evidence.origin: "recovered"``, in ``spool-recovery/``. Each window is also
reported as a ``sensor_downtime`` observation, even when nothing is recovered.

Recovery runs in the history importer's thread, so one batch at a time is
uploaded across both queues, only while the live queue is empty. Progress
advances only on acknowledgement and survives restarts in
``recovery.sqlite3``. Nothing runs against a backend that never sends
``downtime_recovery``.
"""

from contextlib import closing
from datetime import datetime, timezone
import glob
import json
import logging
import random
import shutil
import sqlite3
import threading
import time
from pathlib import Path

import httpx

from openaidr.core.event import now
from .collectors import Collector, _identity, workbuddy_pattern
from .spool import Spool

# Products captured through hooks or OTel that have a transcript parser.
PRODUCTS = ("claude-code", "codex-cli", "workbuddy")
QUEUE_LIMIT = 32 << 20
# A fleet update restarts every sensor at once; spread their recovery.
START_DELAY_S = 300
WINDOW_TOTAL = 10_000
MAX_HOURS = 168
# Windows kept while no backend allows recovery; older ones are dropped.
PENDING_LIMIT = 20
# Coarse file timestamps can predate a record written in the window.
MTIME_SLACK_S = 2
READ_RECORDS = 200
DEFAULT_RATE = {"events_per_second": 50, "bytes_per_second": 262144}
ERROR_LENGTH = 512


def _iso(moment):
    return datetime.fromtimestamp(moment, timezone.utc).isoformat()


def _time(value):
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.timestamp() if parsed.tzinfo else None


class Windows:
    """Downtime windows and their recovery progress in ``recovery.sqlite3``."""

    def __init__(self, path):
        self.path = path
        with closing(self._connect()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS windows (
                    id INTEGER PRIMARY KEY, covered_until REAL NOT NULL UNIQUE, resumed_at REAL NOT NULL,
                    state TEXT NOT NULL DEFAULT 'pending', reported INTEGER NOT NULL DEFAULT 0,
                    discovered INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS streams (
                    window INTEGER NOT NULL, stream_id TEXT NOT NULL, home TEXT NOT NULL, product TEXT NOT NULL,
                    path TEXT NOT NULL, start REAL NOT NULL, acked INTEGER NOT NULL DEFAULT 0, read_to INTEGER,
                    PRIMARY KEY (window, stream_id));
                CREATE TABLE IF NOT EXISTS counts (
                    window INTEGER NOT NULL, product TEXT NOT NULL, events INTEGER NOT NULL DEFAULT 0,
                    limited INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (window, product));
            """)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        return db

    def record(self, covered_until, resumed_at):
        with closing(self._connect()) as db, db:
            db.execute("INSERT OR IGNORE INTO windows(covered_until,resumed_at) VALUES(?,?)",
                       (covered_until, resumed_at))
            db.execute("""UPDATE windows SET state='skipped' WHERE state='pending' AND id NOT IN
                          (SELECT id FROM windows WHERE state='pending' ORDER BY covered_until DESC LIMIT ?)""",
                       (PENDING_LIMIT,))

    def pending(self):
        with closing(self._connect()) as db:
            return [dict(row) for row in db.execute(
                "SELECT * FROM windows WHERE state='pending' ORDER BY covered_until")]

    def skip_pending(self):
        with closing(self._connect()) as db, db:
            db.execute("UPDATE windows SET state='skipped' WHERE state='pending'")

    def update(self, window, **fields):
        with closing(self._connect()) as db, db:
            db.execute("UPDATE windows SET " + ",".join(f"{key}=?" for key in fields) + " WHERE id=?",
                       (*fields.values(), window))

    def track(self, window, stream_id, home, product, path, start):
        with closing(self._connect()) as db, db:
            db.execute("""INSERT OR IGNORE INTO streams(window,stream_id,home,product,path,start)
                          VALUES(?,?,?,?,?,?)""", (window, stream_id, home, product, path, start))

    def streams(self, window):
        with closing(self._connect()) as db:
            return [dict(row) for row in db.execute(
                "SELECT * FROM streams WHERE window=? ORDER BY rowid", (window,))]

    def rewind(self):
        """Unread the queued but unacknowledged part of pending windows' streams.

        Called whenever the queue is emptied, so the reader resumes from the
        acknowledged position instead of treating the stream as read."""
        with closing(self._connect()) as db, db:
            db.execute("""UPDATE streams SET read_to=NULL WHERE read_to IS NOT NULL AND acked<read_to
                          AND window IN (SELECT id FROM windows WHERE state='pending')""")

    def read_to(self, window, stream_id, position):
        with closing(self._connect()) as db, db:
            db.execute("UPDATE streams SET read_to=? WHERE window=? AND stream_id=?", (position, window, stream_id))

    def count(self, window, product):
        with closing(self._connect()) as db:
            row = db.execute("SELECT events,limited FROM counts WHERE window=? AND product=?",
                             (window, product)).fetchone()
            return dict(row) if row else {"events": 0, "limited": 0}

    def acknowledge(self, records):
        with closing(self._connect()) as db, db:
            for record in records:
                window = record["window"]
                if record.get("report"):
                    db.execute("UPDATE windows SET reported=1 WHERE id=?", (window,))
                    continue
                db.execute("UPDATE streams SET acked=max(acked,?) WHERE window=? AND stream_id=?",
                           (record["sequence"], window, record["stream"]))
                db.execute("""INSERT INTO counts(window,product,events,limited) VALUES(?,?,?,?)
                              ON CONFLICT(window,product) DO UPDATE SET events=events+excluded.events,
                                limited=max(limited,excluded.limited)""",
                           (window, record["product"], len(record["events"]), int(bool(record.get("limit")))))


class DowntimeRecovery:
    def __init__(self, importer):
        self.importer, self.sensor = importer, importer.sensor
        directory = Path(self.sensor.config["data_dir"])
        self.windows = Windows(directory / "recovery.sqlite3")
        self.queue_path = directory / "spool-recovery"
        # Progress is the acknowledged position; read again from there.
        shutil.rmtree(self.queue_path, ignore_errors=True)
        self.windows.rewind()
        self.queue = Spool(self.queue_path, max_total_bytes=2 * QUEUE_LIMIT)
        self.lock = threading.RLock()
        self.setting, self.ready_at, self.reader = None, None, None
        self.full, self.retry_at, self.backoff, self.record_limit = False, 0.0, 1.0, 100
        # Per window: whether its report is queued, and events queued per product.
        self.reporting, self.queued, self.limited = set(), {}, set()
        self.generation = 0
        self.state, self.error = "disabled", ""

    # Windows and heartbeat --------------------------------------------------

    def record(self, covered_until, resumed_at):
        """Keep the window from the previous run's watermark to this run's start."""
        if covered_until is not None and resumed_at > covered_until:
            self.windows.record(covered_until, resumed_at)

    def apply(self, instructions):
        """Apply the heartbeat's ``downtime_recovery``.

        An older backend never sends it: windows wait for one that does.
        Turned off, nothing is recovered, including windows already kept.
        """
        with self.lock:
            if not isinstance(instructions, dict):
                if self.queue.depth:
                    self.discard()
                self.setting, self.state = None, "disabled"
                return
            if instructions.get("enabled") is not True:
                if self.setting or self.queue.depth:
                    self.discard()
                self.windows.skip_pending()
                self.setting, self.state = None, "disabled"
                return
            self.setting = instructions
            if self.ready_at is None:
                self.ready_at = time.monotonic() + random.uniform(0, START_DELAY_S)

    def products(self):
        listed = (self.setting or {}).get("products")
        listed = listed if isinstance(listed, list) else []
        # A product read by its transcript collector in this run is recovered by
        # the collector's first poll, never by both.
        collected = {getattr(collector, "name", None) for collector in getattr(self.sensor, "collectors", [])}
        return tuple(product for product in PRODUCTS if product in listed and product not in collected)

    def max_seconds(self):
        hours = (self.setting or {}).get("max_hours")
        return (min(hours, MAX_HOURS) if type(hours) is int and hours > 0 else MAX_HOURS) * 3600

    def discard(self):
        self.close_reader()
        self.queue.close()
        shutil.rmtree(self.queue_path, ignore_errors=True)
        self.queue = Spool(self.queue_path, max_total_bytes=2 * QUEUE_LIMIT)
        self.windows.rewind()
        self.full, self.reporting, self.queued, self.limited = False, set(), {}, set()
        self.generation += 1

    def status(self):
        with self.lock:
            return {"state": self.state, "windows": len(self.windows.pending()), "queued": self.queue_bytes(),
                    "error": self.error}

    # Main step --------------------------------------------------------------

    def step(self):
        """Recover the oldest pending window; returns seconds until the next
        step, or None while there is nothing to do, so history import runs."""
        try:
            with self.lock:
                if not self.setting or self.sensor.disabled:
                    return None
                if self.ready_at is not None and time.monotonic() < self.ready_at:
                    self.state = "pending" if self.windows.pending() else "complete"
                    return None
                windows = self.windows.pending()
                if windows:
                    self.state = "running"
                    self.fill(windows[0])
                elif not self.queue.depth:
                    self.state = "complete"
                    return None
            return self.ship()
        except Exception as exc:
            logging.warning("downtime recovery failed: %s", exc)
            with self.lock:
                self.state, self.error = "failed", str(exc)[:ERROR_LENGTH]
                self.close_reader()
            return 30

    # Reading ----------------------------------------------------------------

    def queue_bytes(self):
        from .history_import import unacknowledged_bytes

        return unacknowledged_bytes(self.queue)

    def start(self, window, home, product):
        """When recovery of ``product`` in ``home`` starts, or None to skip it.

        A window longer than ``max_hours`` is recovered only for its most
        recent part. Records before a history import boundary are left to
        history import, and a product that history import says has no live
        capture in the home yet has nothing to recover.
        """
        start = max(window["covered_until"], window["resumed_at"] - self.max_seconds())
        history = self.importer.setting
        if isinstance(history, dict) and history.get("enabled") is True:
            bounds = (history.get("until") or {}).get(home)
            boundary = _time(bounds.get(product)) if isinstance(bounds, dict) else None
            if boundary is None:
                return None
            start = max(start, boundary)
        return start if start < window["resumed_at"] else None

    def discover(self, window):
        """Transcripts in the sensor's homes modified in the window."""
        seen = set()
        for home in self.importer.homes():
            for product in self.products():
                start = self.start(window, home, product)
                if start is None:
                    continue
                extra = ([workbuddy_pattern(root) for root in self.importer.workbuddy_roots(home)]
                         if product == "workbuddy" else [])
                for pattern in Collector(product, [home], extra, None).patterns:
                    for path in glob.iglob(str(Path(pattern).expanduser()), recursive=True):
                        try:
                            stat = Path(path).stat()
                        except OSError:
                            continue
                        key = (product, stat.st_dev, stat.st_ino) if stat.st_ino else (product, path)
                        if key in seen or not Path(path).is_file() or stat.st_mtime < start - MTIME_SLACK_S:
                            continue
                        seen.add(key)
                        self.windows.track(window["id"], _identity(product, path, f"{stat.st_dev}:{stat.st_ino}"),
                                           home, product, path, start)
        self.windows.update(window["id"], discovered=1)

    def fill(self, window):
        if not window["discovered"]:
            self.discover(window)
        if not window["reported"] and window["id"] not in self.reporting:
            self.append({"window": window["id"], "report": True, "events": [self.observation(window)]})
            self.reporting.add(window["id"])
        size = self.queue_bytes()
        if size >= QUEUE_LIMIT:
            self.full = True
        elif size <= QUEUE_LIMIT // 2:
            self.full = False
        if self.full:
            return
        streams = self.windows.streams(window["id"])
        if not self.reader:
            stream = next((item for item in streams if item["read_to"] is None), None)
            if stream is None:
                if (window["reported"] and not self.queue.depth
                        and all(item["acked"] >= item["read_to"] for item in streams)):
                    self.windows.update(window["id"], state="done")
                return
            from .history_import import Reader

            try:
                self.reader = Reader(stream["product"], stream["path"], stream["stream_id"], stream["acked"])
            except OSError:
                # Removed since discovery: nothing left to recover from it.
                self.windows.read_to(window["id"], stream["stream_id"], 0)
                return
            self.reader.window, self.reader.home, self.reader.start = window["id"], stream["home"], stream["start"]
        self.read(window)

    def read(self, window):
        reader, product = self.reader, self.reader.product
        key = (window["id"], product)
        stored = self.windows.count(*key)
        room = QUEUE_LIMIT - self.queue_bytes()
        finished = False
        for _ in range(READ_RECORDS):
            if room <= 0:
                break
            item = reader.next()
            if item is None:
                finished = True
                break
            position, line, events = item
            kept = []
            for event in events:
                moment = _time(event.get("time"))
                if moment is None or not reader.start <= moment < window["resumed_at"]:
                    continue
                prepared = self.importer.prepare(event, origin="recovered")
                if prepared is not None:
                    kept.append(prepared)
            if not kept:
                continue
            if key in self.limited or stored["limited"]:
                finished = True
                break
            if stored["events"] + self.queued.get(key, 0) + len(kept) > WINDOW_TOTAL:
                gap = [self.importer.prepare(event, origin="recovered")
                       for event in reader.parser.gap("history_limit", line, position=position)]
                room -= self.append({"window": window["id"], "stream": reader.stream_id, "product": product,
                                     "sequence": position, "events": [event for event in gap if event], "limit": True})
                self.limited.add(key)
                finished = True
                break
            room -= self.append({"window": window["id"], "stream": reader.stream_id, "product": product,
                                 "sequence": position, "events": kept})
        if finished:
            self.windows.read_to(window["id"], reader.stream_id, reader.queued)
            self.close_reader()

    def observation(self, window):
        """The window as a ``sensor_downtime`` gap observation."""
        start = int(window["covered_until"] * 1000)
        event = {
            "kind": "sensor", "time": _iso(window["resumed_at"]), "text": "sensor downtime",
            "agent": {"product": "unknown"},
            "downtime": {"covered_until": _iso(window["covered_until"]), "resumed_at": _iso(window["resumed_at"])},
            "evidence": {"version": 1, "logical_id": f"downtime-{start}", "observation_id": f"downtime-{start}",
                         "stream_id": "sensor-coverage", "sequence": 0, "part": 0, "gaps": ["sensor_downtime"]},
        }
        return self.importer.prepare(event, origin=None)

    def append(self, record):
        self.queue.append(record)
        if not record.get("report"):
            key = (record["window"], record["product"])
            self.queued[key] = self.queued.get(key, 0) + len(record["events"])
            if self.reader and self.reader.stream_id == record["stream"]:
                self.reader.queued = record["sequence"]
        return len(json.dumps(record, separators=(",", ":"))) + 1

    def close_reader(self):
        if self.reader:
            self.reader.close()
            self.reader = None

    # Uploading --------------------------------------------------------------

    def ship(self):
        if time.monotonic() < self.retry_at:
            return max(0.1, min(5, self.retry_at - time.monotonic()))
        if self.sensor.spool.read(1) is not None:
            return 1  # Live events always go first.
        batch_max = self.sensor.server_config["batch_max_events"]
        with self.lock:
            generation = self.generation
            batch = self.queue.read(self.record_limit)
            if batch is None:
                return 1
            records, count = [], 0
            for record in batch["events"]:
                if records and count + len(record["events"]) > batch_max:
                    break
                records.append(record)
                count += len(record["events"])
            if len(records) < len(batch["events"]):
                batch = self.queue.read(len(records))
        events = [event for record in records for event in record["events"]]
        body = {"schema_version": 1, "sensor_id": self.sensor.config["sensor_id"], "sent_at": now(), "events": events}
        try:
            self.sensor.client.post("events", body)
        except httpx.HTTPStatusError as exc:
            code = exc.response.status_code
            with self.lock:
                if code == 409:
                    # The tenant turned downtime recovery off.
                    self.discard()
                    self.windows.skip_pending()
                    self.setting, self.state = None, "disabled"
                    return 5
                if code == 413:
                    self.record_limit = max(1, self.record_limit // 2)
                    return 0.1
                if code == 429:
                    try:
                        wait = float(exc.response.headers.get("Retry-After", 30))
                    except ValueError:
                        wait = 30.0
                    self.retry_at = time.monotonic() + max(1.0, wait)
                    return min(5, wait)
            return self.retry_later("upload failed with HTTP %d" % code)
        except httpx.HTTPError as exc:
            return self.retry_later(str(exc))
        with self.lock:
            # Rejected events are retained by the server as evidence; the
            # position still advances, as for history.
            self.windows.acknowledge(records)
            if generation == self.generation:
                self.queue.ack(batch)
                for record in records:
                    if record.get("report"):
                        self.reporting.discard(record["window"])
                    else:
                        key = (record["window"], record["product"])
                        self.queued[key] = max(0, self.queued.get(key, 0) - len(record["events"]))
            self.backoff, self.error = 1.0, ""
            size = len(json.dumps(body, separators=(",", ":")))
            self.retry_at = time.monotonic() + max(len(events) / DEFAULT_RATE["events_per_second"],
                                                   size / DEFAULT_RATE["bytes_per_second"])
        return 0.1

    def retry_later(self, error):
        with self.lock:
            self.error = error[:ERROR_LENGTH]
            self.retry_at = time.monotonic() + self.backoff * (1 + random.random() / 5)
            self.backoff = min(300, self.backoff * 2)
        return 1
