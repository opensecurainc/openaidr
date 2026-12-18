"""Import agent history written before live capture started.

The backend turns this on per tenant. Once enabled, heartbeats report the home
directories this sensor reads and ask for a lease on one of them; the
response carries the setting, each home's live-capture boundary, and the
lease. Nothing runs against a backend that never sends ``history_import``.

Records are parsed with the live collectors' parsers, so stream IDs, sequence
positions, and observation IDs match live capture of the same file. Imported
events are marked ``evidence.origin: "history"``, queued in ``spool-history/``
one source record per line, and uploaded only while the live queue is empty,
at the rate the lease allows. Progress advances only after the server
acknowledges a record, and survives restarts in ``history.sqlite3``.
"""

from contextlib import closing
from datetime import datetime, timezone
import copy
import glob
import json
import logging
import os
import random
import shutil
import sqlite3
import threading
import time
import uuid
from pathlib import Path

import httpx

from openaidr.core.event import FIRST_HISTORY_PRODUCTS, HISTORY_PRODUCTS, now, validate_event
from openaidr.core.redact import redact_event
from . import hostinfo
from .collectors import Collector, Parser, _identity, kiro_patterns, workbuddy_pattern
from .spool import Spool

# Products this sensor can read; it imports those the backend also lists.
PRODUCTS = HISTORY_PRODUCTS
QUEUE_LIMIT = 128 << 20
START_DELAY_S = 3600
SCOPE_TOTAL = 100_000
# A scope that reaches SCOPE_TOTAL in a round continues in another round this
# many seconds later, from a backend that advertises rounds.
ROUND_DELAY_S = (12 * 3600, 24 * 3600)
PLAN_LIMIT = 500
HOMES_LIMIT = 64
READ_RECORDS = 200
MAX_RECORD = 8 << 20
# The live collector's limit for one Gemini CLI session document.
MAX_DOCUMENT = 64 << 20
DEFAULT_RATE = {"events_per_second": 50, "bytes_per_second": 262144}
# The backend stores at most this many characters of a reported error.
ERROR_LENGTH = 512


def _iso(moment):
    return None if moment is None else (
        datetime.fromtimestamp(moment, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"))


def _time(value):
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else None


class Progress:
    """Acknowledged position of every imported stream and per-scope totals."""

    def __init__(self, path):
        self.path = Path(path)
        with closing(self._connect()) as conn, conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS streams(
                stream_id TEXT PRIMARY KEY, home TEXT NOT NULL, product TEXT NOT NULL, path TEXT NOT NULL,
                acked INTEGER NOT NULL DEFAULT 0, read_to INTEGER, completed INTEGER NOT NULL DEFAULT 0)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS scopes(
                home TEXT NOT NULL, product TEXT NOT NULL, imported INTEGER NOT NULL DEFAULT 0,
                limited INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(home, product))""")
            conn.execute("CREATE TABLE IF NOT EXISTS homes(home TEXT PRIMARY KEY, done INTEGER NOT NULL DEFAULT 0)")
            # The products a finished home was imported for; NULL means the first version's.
            if "products" not in {row[1] for row in conn.execute("PRAGMA table_info(homes)")}:
                conn.execute("ALTER TABLE homes ADD COLUMN products TEXT")
            # Files the latest discovery of each home found, per product.
            conn.execute("""CREATE TABLE IF NOT EXISTS discovered(
                home TEXT NOT NULL, product TEXT NOT NULL, files INTEGER NOT NULL, PRIMARY KEY(home, product))""")
            # When a scope was first read to the end without a live-capture
            # boundary, and which streams that boundary reopened.
            if "provisional" not in {row[1] for row in conn.execute("PRAGMA table_info(scopes)")}:
                conn.execute("ALTER TABLE scopes ADD COLUMN provisional REAL")
            if "reopened" not in {row[1] for row in conn.execute("PRAGMA table_info(streams)")}:
                conn.execute("ALTER TABLE streams ADD COLUMN reopened INTEGER NOT NULL DEFAULT 0")
            # Later rounds: where a round resumes a stream, regardless of the
            # server's stored position, which a marker of an earlier backend holds.
            if "resume_from" not in {row[1] for row in conn.execute("PRAGMA table_info(streams)")}:
                conn.execute("ALTER TABLE streams ADD COLUMN resume_from INTEGER")
            # Per scope: when its first round started (the lookback counts back
            # from it), the rounds started, events imported in the current
            # round, when the next round starts, and the record it resumes at.
            columns = {row[1] for row in conn.execute("PRAGMA table_info(scopes)")}
            if "round_imported" not in columns:
                conn.execute("ALTER TABLE scopes ADD COLUMN round_imported INTEGER NOT NULL DEFAULT 0")
                # A scope imported before rounds existed is in its first round.
                conn.execute("UPDATE scopes SET round_imported=imported")
            for name, kind in (("anchor", "REAL"), ("round", "INTEGER"), ("next_round_at", "REAL"),
                               ("resume_stream", "TEXT"), ("resume_at", "INTEGER")):
                if name not in columns:
                    conn.execute(f"ALTER TABLE scopes ADD COLUMN {name} {kind}")

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=5)
        conn.row_factory = sqlite3.Row
        return conn

    def stream(self, stream_id):
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM streams WHERE stream_id=?", (stream_id,)).fetchone()
        return dict(row) if row else None

    def track(self, stream_id, home, product, path, acked=0):
        with closing(self._connect()) as conn, conn:
            conn.execute("""INSERT INTO streams(stream_id,home,product,path,acked) VALUES(?,?,?,?,?)
                ON CONFLICT(stream_id) DO UPDATE SET acked=MAX(acked,excluded.acked)""",
                         (stream_id, home, product, path, acked))

    def acknowledge(self, records, rejected=frozenset()):
        """Advance past acknowledged records. Events the server rejected, by
        index in the uploaded batch, are not counted as imported."""
        index = 0
        with closing(self._connect()) as conn, conn:
            for record in records:
                size = len(record["events"])
                stored = size - sum(1 for position in range(index, index + size) if position in rejected)
                index += size
                conn.execute("UPDATE streams SET acked=MAX(acked,?) WHERE stream_id=?",
                             (record["sequence"], record["stream"]))
                conn.execute("""INSERT INTO scopes(home,product,imported,round_imported,limited) VALUES(?,?,?,?,?)
                    ON CONFLICT(home,product) DO UPDATE SET imported=imported+excluded.imported,
                    round_imported=round_imported+excluded.round_imported,limited=MAX(limited,excluded.limited)""",
                             (record["home"], record["product"], stored, stored, int(bool(record.get("limit")))))
                if record.get("limit"):
                    # The next round starts at the record the limit marker names.
                    conn.execute("""UPDATE scopes SET resume_stream=?,resume_at=?,next_round_at=COALESCE(next_round_at,?)
                        WHERE home=? AND product=?""",
                                 (record["stream"], record["sequence"], time.time() + random.uniform(*ROUND_DELAY_S),
                                  record["home"], record["product"]))

    def read_to(self, stream_id, sequence):
        with closing(self._connect()) as conn, conn:
            conn.execute("UPDATE streams SET read_to=? WHERE stream_id=?", (sequence, stream_id))

    def reopen(self):
        """Read again every incomplete stream whose queued records were discarded."""
        with closing(self._connect()) as conn, conn:
            conn.execute("UPDATE streams SET read_to=NULL WHERE completed=0 AND acked<read_to")

    def completable(self, home):
        """Streams read to their end whose every queued record was acknowledged."""
        with closing(self._connect()) as conn:
            return [dict(row) for row in conn.execute(
                "SELECT * FROM streams WHERE home=? AND completed=0 AND read_to IS NOT NULL AND acked>=read_to",
                (home,))]

    def complete(self, stream_ids):
        with closing(self._connect()) as conn, conn:
            conn.executemany("UPDATE streams SET completed=1,reopened=0,resume_from=NULL WHERE stream_id=?",
                             [(i,) for i in stream_ids])

    def anchor(self, home, product, moment):
        """When ``home``'s ``product`` started its first round; every round
        imports from this time minus the lookback."""
        with closing(self._connect()) as conn, conn:
            row = conn.execute("SELECT anchor FROM scopes WHERE home=? AND product=?", (home, product)).fetchone()
            if row and row["anchor"] is not None:
                return row["anchor"]
            conn.execute("""INSERT INTO scopes(home,product,anchor,round) VALUES(?,?,?,1)
                ON CONFLICT(home,product) DO UPDATE SET anchor=excluded.anchor,round=COALESCE(round,1)""",
                         (home, product, moment))
        return moment

    def capped(self):
        """Scopes whose latest round stopped at the scope total."""
        with closing(self._connect()) as conn:
            return [dict(row) for row in conn.execute(
                "SELECT home,product,next_round_at,resume_stream,resume_at FROM scopes WHERE limited=1")]

    def schedule(self, home, product, moment):
        with closing(self._connect()) as conn, conn:
            conn.execute("UPDATE scopes SET next_round_at=? WHERE home=? AND product=?", (moment, home, product))

    def start_round(self, home, product):
        """Read ``home``'s ``product`` again from where its last round stopped.

        The stream that reached the limit resumes at the record its marker
        names. Earlier sensors did not record that stream, so each completed
        stream of the scope is read again from its last acknowledged record,
        which the server reports as a duplicate except at the limit marker.
        """
        with closing(self._connect()) as conn, conn:
            row = conn.execute("SELECT resume_stream,resume_at FROM scopes WHERE home=? AND product=?",
                               (home, product)).fetchone()
            if row and row["resume_stream"] is not None:
                conn.execute("""UPDATE streams SET completed=0,read_to=NULL,reopened=1,acked=?,resume_from=?
                    WHERE stream_id=?""", (row["resume_at"] - 1, row["resume_at"] - 1, row["resume_stream"]))
            else:
                conn.execute("""UPDATE streams SET completed=0,read_to=NULL,reopened=1,acked=MAX(acked-1,0),
                    resume_from=MAX(acked-1,0) WHERE home=? AND product=? AND completed=1 AND path<>''""",
                             (home, product))
            conn.execute("""UPDATE scopes SET limited=0,round=COALESCE(round,1)+1,round_imported=0,next_round_at=NULL,
                resume_stream=NULL,resume_at=NULL WHERE home=? AND product=?""", (home, product))
            conn.execute("UPDATE homes SET done=0 WHERE home=?", (home,))

    def abandon(self, home, found):
        """Complete streams a round reopened that the latest discovery no longer
        lists, such as a deleted or replaced file, so the home can finish."""
        with closing(self._connect()) as conn, conn:
            rows = conn.execute("SELECT stream_id FROM streams WHERE home=? AND completed=0 AND resume_from IS NOT NULL",
                                (home,)).fetchall()
            gone = [(row["stream_id"],) for row in rows if row["stream_id"] not in found]
            conn.executemany("UPDATE streams SET completed=1,reopened=0,resume_from=NULL WHERE stream_id=?", gone)

    def unbounded(self, home, product, moment):
        """Note that ``home``'s ``product`` files were read to their end, at
        ``moment``, before live capture of the product started. Records an
        agent writes afterwards are still history until live capture starts."""
        with closing(self._connect()) as conn, conn:
            conn.execute("""INSERT INTO scopes(home,product,provisional) VALUES(?,?,?)
                ON CONFLICT(home,product) DO UPDATE
                SET provisional=COALESCE(MIN(provisional,excluded.provisional),excluded.provisional)""",
                         (home, product, moment))

    def unbounded_scopes(self):
        with closing(self._connect()) as conn:
            return [dict(row) for row in conn.execute(
                "SELECT home,product,provisional FROM scopes WHERE provisional IS NOT NULL")]

    def bounded(self, home, product, since, until):
        """Live capture of the scope started at ``until``. When that is after
        ``since``, read files modified since then again from their last
        acknowledged record up to ``until``, and discover the home again for
        files created meanwhile. Returns whether the home must be read again."""
        reopen = until > since
        ids = []
        with closing(self._connect()) as conn, conn:
            if reopen:
                for row in conn.execute("""SELECT stream_id,path FROM streams
                        WHERE home=? AND product=? AND read_to IS NOT NULL AND path<>''""", (home, product)):
                    try:
                        modified = os.stat(row["path"]).st_mtime
                    except OSError:
                        continue
                    # Allow for coarse file system timestamps.
                    if modified >= since - 2:
                        ids.append(row["stream_id"])
                conn.executemany("UPDATE streams SET completed=0,read_to=NULL,reopened=1 WHERE stream_id=?",
                                 [(i,) for i in ids])
                conn.execute("UPDATE homes SET done=0 WHERE home=?", (home,))
            conn.execute("UPDATE scopes SET provisional=NULL WHERE home=? AND product=?", (home, product))
        return reopen

    def scope(self, home, product):
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT imported,round_imported,limited FROM scopes WHERE home=? AND product=?",
                               (home, product)).fetchone()
        return dict(row) if row else {"imported": 0, "round_imported": 0, "limited": 0}

    def done(self, home, value=None, products=FIRST_HISTORY_PRODUCTS):
        """Whether ``home`` finished importing every product in ``products``.

        A home finished before the backend listed a product is imported again
        for that product; streams already completed stay completed.
        """
        with closing(self._connect()) as conn, conn:
            if value is not None:
                conn.execute("""INSERT INTO homes(home,done,products) VALUES(?,?,?)
                    ON CONFLICT(home) DO UPDATE SET done=excluded.done,products=excluded.products""",
                             (home, int(value), ",".join(products)))
            row = conn.execute("SELECT done,products FROM homes WHERE home=?", (home,)).fetchone()
        if not row or not row["done"]:
            return False
        finished = (row["products"] or ",".join(FIRST_HISTORY_PRODUCTS)).split(",")
        return set(products) <= set(finished)

    def pending_streams(self, home):
        with closing(self._connect()) as conn:
            return conn.execute("SELECT count(*) FROM streams WHERE home=? AND completed=0",
                                (home,)).fetchone()[0]

    def discovered(self, home, counts):
        with closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM discovered WHERE home=?", (home,))
            conn.executemany("INSERT INTO discovered(home,product,files) VALUES(?,?,?)",
                             [(home, product, files) for product, files in counts.items()])

    def totals(self, homes, products=PRODUCTS, rounds=False):
        """Files completed and known, events imported, and the limit, per reported home and listed product.

        With ``rounds``, each scope also has its round and when the next one starts."""
        with closing(self._connect()) as conn:
            rows = conn.execute("""
                WITH keys AS (SELECT home,product FROM streams UNION SELECT home,product FROM scopes
                              UNION SELECT home,product FROM discovered)
                SELECT k.home,k.product,
                       (SELECT count(*) FROM streams s WHERE s.home=k.home AND s.product=k.product AND s.completed=1) AS files,
                       (SELECT count(*) FROM streams s WHERE s.home=k.home AND s.product=k.product) AS tracked,
                       COALESCE((SELECT files FROM discovered d WHERE d.home=k.home AND d.product=k.product),0) AS found,
                       COALESCE(c.imported,0) AS events,COALESCE(c.limited,0) AS limited,
                       COALESCE(c.round,1) AS round,c.next_round_at
                FROM keys k LEFT JOIN scopes c ON c.home=k.home AND c.product=k.product
                ORDER BY k.home,k.product""").fetchall()
        wanted = set(homes)
        # Streams found by an earlier, longer lookback stay known, so files never exceed the total.
        return [{"home": row["home"], "product": row["product"], "files": row["files"],
                 "files_total": max(row["found"], row["tracked"]), "events": row["events"],
                 "limited": bool(row["limited"]),
                 **({"round": row["round"], "next_round_at": _iso(row["next_round_at"])} if rounds else {})}
                for row in rows if row["home"] in wanted and row["product"] in products
                and (row["found"] or row["tracked"] or row["events"])]


class Records:
    """Records of one stream after a resume position, in source order.

    A gap carries no source time, so it takes the previous record's time, or
    is held for the next record's time when no earlier record has one.
    """

    def __init__(self, product, path, stream_id, resume):
        self.product, self.path, self.stream_id, self.resume = product, path, stream_id, resume
        self.parser = Parser(product, path, stream_id=stream_id)
        # The last position queued; a stream completes once it is acknowledged.
        self.queued = 0
        self.ready, self.held, self.last_time = [], [], None

    def next(self):
        """The next (position, line, events) after the resume position, or None at the end."""
        while not self.ready:
            if not self._parse():
                self.ready, self.held = self.held, []
                if not self.ready:
                    return None
        return self.ready.pop(0)

    def _parse(self):
        """Parse the next source record into ``_add``; False at the end."""
        return False

    def _add(self, position, line, events, gap):
        item = (position, line, events)
        if gap and self.last_time is None:
            if position > self.resume:
                self.held.append(item)
            return
        if gap:
            for event in events:
                event["time"] = self.last_time
        else:
            times = [event["time"] for event in events if _time(event.get("time"))]
            if times:
                for _, _, held in self.held:
                    for event in held:
                        event["time"] = times[0]
                self.ready.extend(self.held)
                self.held, self.last_time = [], times[-1]
        if position > self.resume:
            self.ready.append(item)

    def close(self):
        pass


class Reader(Records):
    """A JSONL transcript, one record per line at its byte position + 1.

    Earlier records are parsed but discarded, so session and tool state match
    a parser that read the file from its start. Like live capture, a line over
    ``MAX_RECORD`` becomes one ``oversized_record`` gap and reading continues
    after it.
    """

    def __init__(self, product, path, stream_id, resume):
        super().__init__(product, path, stream_id, resume)
        self.file = open(path, "rb")
        self.line = 0

    def _parse(self):
        position = self.file.tell() + 1
        raw = self.file.readline(MAX_RECORD + 1)
        gap = len(raw) > MAX_RECORD
        if gap:
            while raw and not raw.endswith(b"\n"):
                raw = self.file.readline(MAX_RECORD + 1)
        elif not raw.endswith(b"\n"):
            return False
        self.line += 1
        if gap:
            events = self.parser.gap("oversized_record", self.line, position=position)
        else:
            try:
                events = self.parser.parse(json.loads(raw), self.line, position)
            except (ValueError, UnicodeError):
                events, gap = self.parser.gap("malformed_record", self.line, position=position), True
        self._add(position, self.line, events, gap)
        return True

    def close(self):
        self.file.close()


def gemini_document(path):
    """A Gemini CLI session document and its live stream identity, or None.

    Like the live collector, the stream is named by the native session ID, or
    by the file identity when the document has none. An oversized or
    malformed document is not imported.
    """
    try:
        with Path(path).open("rb") as source:
            stat = os.fstat(source.fileno())
            content = source.read(MAX_DOCUMENT + 1) if stat.st_size <= MAX_DOCUMENT else b""
        if len(content) > MAX_DOCUMENT or not content:
            return None
        doc = json.loads(content)
    except (OSError, ValueError, UnicodeError):
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("messages"), list):
        return None
    native = doc.get("sessionId")
    if isinstance(native, str) and 1 <= len(native) <= 256:
        return doc, _identity("gemini-cli", path, native)
    if native:
        return None
    return doc, _identity("gemini-cli", path, f"{stat.st_dev}:{stat.st_ino}")


class DocumentReader(Records):
    """A Gemini CLI session document, one record per message at its index + 1."""

    def __init__(self, path, stream_id, resume, doc):
        super().__init__("gemini-cli", path, stream_id, resume)
        groups = {}
        for event in self.parser.gemini(doc, 0):
            groups.setdefault(event["evidence"]["sequence"], []).append(event)
        messages = doc["messages"]
        for sequence in sorted(groups):
            message = messages[sequence - 1] if 0 < sequence <= len(messages) else None
            # A message without its own time, or not an object, takes a neighbour's.
            gap = not isinstance(message, dict) or _time(message.get("timestamp")) is None
            self._add(sequence, sequence, groups[sequence], gap)


def unacknowledged_bytes(queue):
    """Bytes of a spool not yet acknowledged; acknowledged segment heads do not count."""
    with queue.lock:
        cursor = queue.cursor
        total = 0
        for path in queue.segments():
            if path.name < cursor.get("segment", ""):
                continue
            try:
                total += path.stat().st_size
            except OSError:
                continue
            if path.name == cursor.get("segment"):
                total -= cursor.get("offset", 0)
        return max(0, total)


class HistoryImporter:
    def __init__(self, sensor):
        self.sensor = sensor
        directory = Path(sensor.config["data_dir"])
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.progress = Progress(directory / "history.sqlite3")
        self.queue_path = directory / "spool-history"
        # Progress is the acknowledged position, so a previous run's queue would
        # be read again behind itself. Drop it and read again from there.
        shutil.rmtree(self.queue_path, ignore_errors=True)
        self.progress.reopen()
        # Uploads pause the reader at QUEUE_LIMIT, so the spool never drops records.
        self.queue = Spool(self.queue_path, max_total_bytes=2 * QUEUE_LIMIT)
        self.lock = threading.RLock()
        self.setting, self.lease, self.ready_at = None, None, None
        self.full, self.retry_at, self.backoff, self.record_limit = False, 0.0, 1.0, 100
        self.plan, self.reader, self.streams = {}, None, None
        # Stream IDs the latest discovery found.
        self.found = set()
        # Events queued but not yet acknowledged, and scopes whose limit gap is
        # queued, per (home, product).
        self.queued, self.limited = {}, set()
        # Bumped by discard(), so an upload in flight never acknowledges the new queue.
        self.generation = 0
        # A failed step's error clears when a step completes; an upload error
        # clears only when an upload succeeds.
        self.state, self.error, self.failure = "disabled", "", ""
        from .downtime_recovery import DowntimeRecovery

        # Inert until a backend's heartbeat enables downtime recovery.
        self.recovery = DowntimeRecovery(self)

    # Heartbeat exchange -------------------------------------------------

    def homes(self):
        return sorted({Path(home).as_posix() for home in hostinfo.homes()})[:HOMES_LIMIT]

    def kiro_roots(self, home):
        """Recorded ``KIRO_HOME`` directories whose history belongs to ``home``.

        Live capture reads these besides each home's ``~/.kiro``.
        """
        from .runtime import kiro_roots

        return self.owned(home, kiro_roots(self.sensor.config))

    def workbuddy_roots(self, home):
        """A recorded ``WORKBUDDY_CONFIG_DIR`` whose history belongs to ``home``.

        Live hooks cover this profile besides each home's two edition profiles.
        """
        from .hooks import recorded_home

        root = recorded_home(self.sensor.config, "workbuddy")
        return self.owned(home, [root] if root else [])

    def owned(self, home, roots):
        """The recorded directories in ``roots`` that belong to ``home``'s scope.

        A directory inside a reported home belongs to that home; any other
        belongs to the home of the user who runs the sensor.
        """
        homes = self.homes()
        result = []
        for root in roots:
            try:
                resolved = root.resolve()
                owner = next((item for item in homes if resolved.is_relative_to(Path(item).resolve())),
                             Path.home().as_posix())
            except OSError:
                continue
            if owner == home:
                result.append(root)
        return result

    def products(self):
        """The products to import: those this sensor reads that the backend
        lists. A backend that lists none accepts only the first version's
        products, and rejects a whole plan or progress report naming another."""
        listed = (self.setting or {}).get("products")
        if not isinstance(listed, list):
            listed = FIRST_HISTORY_PRODUCTS
        return tuple(product for product in PRODUCTS if product in listed)

    def rounds(self):
        """Whether the backend admits later rounds after the scope total."""
        return bool(self.setting and self.setting.get("rounds") is True)

    def wanted(self):
        """The first reported home whose import is not finished."""
        products = self.products()
        return next((home for home in self.homes() if not self.progress.done(home, products=products)), None)

    def report(self):
        with self.lock:
            if not self.setting:
                return {"version": 1, "homes": [], "lease": None}
            active = not self.setting.get("paused")
            homes = self.homes()
            status = {"state": self.state, "queued_bytes": self.queue_bytes(),
                      "scopes": self.progress.totals(homes, self.products(), self.rounds())}
            if self.failure or self.error:
                status["error"] = (self.failure or self.error)[:ERROR_LENGTH]
            return {"version": 1, "homes": homes, "lease": self.wanted() if active else None, "status": status}

    def apply(self, instructions):
        """Apply the heartbeat's ``history_import``; absent or off stops the import."""
        with self.lock:
            if not isinstance(instructions, dict) or instructions.get("enabled") is not True:
                if self.setting is not None or self.queue.depth:
                    self.discard()
                self.setting, self.lease, self.state, self.error, self.failure = None, None, "disabled", "", ""
                return
            self.setting = instructions
            self.reopen(instructions.get("until"))
            lease = instructions.get("lease")
            self.lease = lease if isinstance(lease, dict) and isinstance(lease.get("home"), str) else None
            if self.ready_at is None:
                # Live capture is confirmed by this heartbeat; spread a fleet upgrade.
                self.ready_at = time.monotonic() + random.uniform(0, START_DELAY_S)

    def reopen(self, until):
        """Read again scopes finished before their live capture started, once
        the boundary says when it did."""
        if not isinstance(until, dict):
            return
        for scope in self.progress.unbounded_scopes():
            products = until.get(scope["home"])
            moment = _time(products.get(scope["product"])) if isinstance(products, dict) else None
            if moment is not None and self.progress.bounded(
                    scope["home"], scope["product"], scope["provisional"], moment.timestamp()):
                self.streams = None

    def discard(self):
        """Drop queued records; progress stays at the last acknowledged record.

        Streams read to their end but not fully acknowledged are read again
        from that record when the import resumes.
        """
        self.close_reader()
        self.queue.close()
        shutil.rmtree(self.queue_path, ignore_errors=True)
        self.queue = Spool(self.queue_path, max_total_bytes=2 * QUEUE_LIMIT)
        self.progress.reopen()
        self.full, self.streams, self.plan, self.queued, self.limited = False, None, {}, {}, set()
        self.generation += 1

    def status(self):
        with self.lock:
            return {"state": self.state, "lease": (self.lease or {}).get("home"),
                    "queued": self.queue_bytes(), "error": self.failure or self.error,
                    "downtime_recovery": self.recovery.status()}

    # Main loop ------------------------------------------------------------

    def run(self, stop):
        while not stop.is_set():
            stop.wait(self.tick())

    def tick(self):
        """Run one step; returns seconds until the next."""
        try:
            delay = self.step()
        except Exception as exc:
            logging.warning("history import failed: %s", exc)
            with self.lock:
                self.failure, self.state = str(exc), "failed"
                self.close_reader()
            return 30
        with self.lock:
            self.failure = ""
        return delay

    def step(self):
        # Recovered activity is recent, so a pending window goes before history.
        delay = self.recovery.step()
        if delay is not None:
            return delay
        with self.lock:
            setting = self.setting
            if not setting or self.sensor.disabled:
                return 5
            if setting.get("paused"):
                self.state = "paused"
                return 5
            if self.ready_at is None or time.monotonic() < self.ready_at:
                # A device with nothing left to import is not waiting to start.
                self.state = "pending" if self.wanted() or self.due() else "complete"
                return 5
            if self.rounds():
                self.schedule()
            self.fill(setting)
        return self.ship()

    def due(self):
        """Whether a capped scope's next round starts once the start delay ends."""
        if not self.rounds():
            return False
        moment = time.time()
        return any(scope["next_round_at"] is None or scope["next_round_at"] <= moment
                   for scope in self.progress.capped())

    def schedule(self):
        """Start each capped scope's next round once its time has come.

        The time is wall-clock time, so a round that fell due while the device
        was off starts once the sensor runs again, after its start delay.
        """
        moment = time.time()
        for scope in self.progress.capped():
            home, product, due = scope["home"], scope["product"], scope["next_round_at"]
            if due is None:
                # Stopped at the limit by an earlier sensor without rounds.
                self.progress.schedule(home, product, moment + random.uniform(0, START_DELAY_S))
            elif due > moment + ROUND_DELAY_S[1]:
                # The clock moved back.
                self.progress.schedule(home, product, moment + random.uniform(*ROUND_DELAY_S))
            elif due <= moment:
                self.progress.start_round(home, product)
                self.limited.discard((home, product))
                self.streams = None

    # Reading ----------------------------------------------------------------

    def queue_bytes(self):
        return unacknowledged_bytes(self.queue)

    def fill(self, setting):
        home = (self.lease or {}).get("home")
        if home is None:
            self.state = "waiting" if self.wanted() else "complete"
            self.close_reader()
            return
        size = self.queue_bytes()
        if size >= QUEUE_LIMIT:
            self.full = True
        elif size <= QUEUE_LIMIT // 2:
            self.full = False
        if self.full:
            self.state = "paused"
            return
        self.state = "running"
        # A newly listed product needs a new discovery of the home.
        if self.streams is None or self.streams[0] != (home, self.products()):
            self.close_reader()
            self.streams = ((home, self.products()), self.discover(home, setting))
        self.mark_complete(home)
        while self.streams[1] and not self.reader:
            product, path, stream_id = self.streams[1][0]
            if (home, product) in self.limited or self.progress.scope(home, product)["limited"]:
                self.streams[1].pop(0)
                continue
            document = None
            if product == "gemini-cli":
                # Read again: the document may have changed since discovery.
                document = gemini_document(path)
                if document is None:
                    self.streams[1].pop(0)
                    continue
                document, stream_id = document
            known = self.progress.stream(stream_id) or {}
            if known.get("completed") or known.get("read_to") is not None:
                self.streams[1].pop(0)
                continue
            if known.get("resume_from") is not None:
                # A later round: the server's position can hold the limit marker itself.
                resume = max(known["acked"], known["resume_from"])
                if document is None and self.changed(home, product, path, stream_id, resume):
                    self.streams[1].pop(0)
                    continue
            else:
                resume = max(known.get("acked", 0), self.plan.get(stream_id, 0))
            self.progress.track(stream_id, home, product, path, resume)
            try:
                if document is not None:
                    self.reader = DocumentReader(path, stream_id, resume, document)
                else:
                    self.reader = Reader(product, path, stream_id, resume)
            except OSError as exc:
                # Deleted or moved since discovery, as when an agent archives a
                # session: nothing is left to read, so finish the stream at its
                # recorded position instead of failing every retry on it.
                logging.info("history import skipped %s: %s", path, exc)
                self.progress.read_to(stream_id, resume)
                self.streams[1].pop(0)
        if not self.reader:
            self.progress.abandon(home, self.found)
            if not self.progress.pending_streams(home):
                bounds = (setting.get("until") or {}).get(home)
                for product in self.products():
                    if _time((bounds or {}).get(product) if isinstance(bounds, dict) else None) is None:
                        # Files created before live capture starts are discovered then.
                        self.progress.unbounded(home, product, time.time())
                self.progress.done(home, True, self.products())
                self.lease = None
            return
        self.read(home, setting)

    def changed(self, home, product, path, stream_id, resume):
        """Whether a stream ends before the record a later round resumes at.

        The file was truncated or rewritten since the last round stopped in
        it, so a ``source_reset`` gap replaces reading from that position.
        """
        try:
            ends = os.path.getsize(path) <= resume
        except OSError:
            ends = True
        if ends:
            gap = Parser(product, path, stream_id=stream_id).gap("source_reset", 0, position=resume + 1)
            self.append(home, product, stream_id, resume + 1, [event for event in map(self.prepare, gap) if event])
            self.progress.read_to(stream_id, resume + 1)
        return ends

    def cutoff(self, home, product, setting):
        """The start of the scope's period: its first round's time minus the lookback."""
        return self.progress.anchor(home, product, time.time()) - setting.get("lookback_days", 30) * 86400

    def discover(self, home, setting):
        """Agent files in ``home`` within the lookback, newest first, with server positions."""
        cutoffs = {product: self.cutoff(home, product, setting) for product in self.products()}
        found, seen = [], set()
        for product in self.products():
            extra = ([pattern for root in self.kiro_roots(home) for pattern in kiro_patterns(root)] if product == "kiro"
                     else [workbuddy_pattern(root) for root in self.workbuddy_roots(home)] if product == "workbuddy"
                     else [])
            for pattern in Collector(product, [home], extra, None).patterns:
                for path in glob.iglob(str(Path(pattern).expanduser()), recursive=True):
                    if (product, path) in seen:
                        continue
                    seen.add((product, path))
                    try:
                        stat = Path(path).stat()
                    except OSError:
                        continue
                    # A recorded directory can name a default one differently.
                    if stat.st_ino and (product, stat.st_dev, stat.st_ino) in seen:
                        continue
                    seen.add((product, stat.st_dev, stat.st_ino))
                    if not Path(path).is_file() or stat.st_mtime < cutoffs[product]:
                        continue
                    # The live collector's stream identity for the same file.
                    if product == "gemini-cli":
                        document = gemini_document(path)
                        if document is None:
                            continue
                        stream_id = document[1]
                    else:
                        stream_id = _identity(product, path, f"{stat.st_dev}:{stat.st_ino}")
                    found.append((stat.st_mtime, product, path, stream_id))
        found.sort(key=lambda item: -item[0])
        streams = [(product, path, stream_id) for _, product, path, stream_id in found]
        self.found = {stream_id for _, _, stream_id in streams}
        counts = {}
        for product, _, _ in streams:
            counts[product] = counts.get(product, 0) + 1
        self.progress.discovered(home, counts)
        for start in range(0, len(streams), PLAN_LIMIT):
            chunk = streams[start:start + PLAN_LIMIT]
            reply = self.sensor.client.post("history/streams", {"streams": [
                {"product": product, "stream_id": stream_id} for product, _, stream_id in chunk]})
            for item in reply.get("streams", []):
                known = self.progress.stream(item["stream_id"]) if item.get("complete") else None
                if known and known["reopened"] and not known["completed"]:
                    # Reopened by a later boundary: resume after the stored position.
                    item = {**item, "complete": False}
                if item.get("complete"):
                    self.progress.track(item["stream_id"], home, item["product"], "", 0)
                    self.progress.complete([item["stream_id"]])
                elif type(item.get("sequence")) is int:
                    self.plan[item["stream_id"]] = item["sequence"]
        return streams

    def read(self, home, setting):
        """Queue the leased stream's next records until the queue reaches its limit."""
        reader, product = self.reader, self.reader.product
        bound = _time((setting.get("until") or {}).get(home, {}).get(product))
        until = bound or datetime.now(timezone.utc)
        cutoff = datetime.fromtimestamp(self.cutoff(home, product, setting), timezone.utc)
        room = QUEUE_LIMIT - self.queue_bytes()
        finished = False
        for _ in range(READ_RECORDS):
            if room <= 0:
                break
            item = reader.next()
            if item is None:
                finished = True
                if bound is None:
                    # Records written from now until live capture starts are history too.
                    self.progress.unbounded(home, product, time.time())
                break
            position, line, events = item
            kept = []
            for event in events:
                moment = _time(event.get("time"))
                if moment is not None and (moment >= until or moment < cutoff):
                    continue
                prepared = self.prepare(event)
                if prepared is not None:
                    kept.append(prepared)
            if not kept:
                continue
            # The limit applies to each round.
            scope = self.progress.scope(home, product)["round_imported"] + self.queued.get((home, product), 0)
            if scope + len(kept) > SCOPE_TOTAL:
                gap = [self.prepare(event) for event in reader.parser.gap("history_limit", line, position=position)]
                # The scope stops now; the limit is stored once the gap is acknowledged.
                self.append(home, product, reader.stream_id, position, [event for event in gap if event], limit=True)
                self.limited.add((home, product))
                finished = True
                break
            room -= self.append(home, product, reader.stream_id, position, kept)
        if finished:
            self.progress.read_to(reader.stream_id, reader.queued)
            self.close_reader()
            self.streams[1].pop(0)

    def prepare(self, event, origin="history"):
        """The live emit path's identity, host, and redaction, marked with ``origin``
        (``history``, ``recovered``, or None for a live observation)."""
        event = copy.deepcopy(event)
        evidence = event.get("evidence")
        if not isinstance(evidence, dict) or not isinstance(evidence.get("observation_id"), str):
            return None
        if origin:
            evidence["origin"] = origin
        else:
            evidence.pop("origin", None)
        identity = json.dumps(["openaidr-evidence-v1", self.sensor.config["sensor_id"], evidence["observation_id"]],
                              separators=(",", ":"))
        event.setdefault("id", str(uuid.uuid5(uuid.NAMESPACE_URL, identity)))
        event.setdefault("observed_at", now())
        event["host"] = dict(self.sensor.host, **{k: v for k, v in event.get("host", {}).items() if v})
        event.setdefault("agent", {}).setdefault("product", "unknown")
        redact_event(event, copy.deepcopy(self.sensor.capture))
        return None if validate_event(event) else event

    def append(self, home, product, stream_id, position, events, limit=False):
        """Queue one source record; returns its size."""
        record = {"stream": stream_id, "home": home, "product": product, "sequence": position, "events": events}
        if limit:
            record["limit"] = True
        self.queue.append(record)
        self.queued[(home, product)] = self.queued.get((home, product), 0) + len(events)
        if self.reader and self.reader.stream_id == stream_id:
            self.reader.queued = position
        return len(json.dumps(record, separators=(",", ":"))) + 1

    def close_reader(self):
        if self.reader:
            self.reader.close()
            self.reader = None

    def mark_complete(self, home):
        ready = self.progress.completable(home)
        for start in range(0, len(ready), PLAN_LIMIT):
            chunk = ready[start:start + PLAN_LIMIT]
            self.sensor.client.post("history/streams", {"streams": [
                {"product": row["product"], "stream_id": row["stream_id"], "complete": True} for row in chunk]})
            self.progress.complete([row["stream_id"] for row in chunk])

    # Uploading --------------------------------------------------------------

    def ship(self):
        """Upload one record-aligned batch; returns seconds until the next step."""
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
            reply = self.sensor.client.post("events", body)
        except httpx.HTTPStatusError as exc:
            code = exc.response.status_code
            with self.lock:
                if code == 409:
                    # The tenant turned history import off.
                    self.discard()
                    self.setting, self.lease, self.state, self.error, self.failure = None, None, "disabled", "", ""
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
            # The server stored these records even if the queue was discarded meanwhile.
            # Rejected events are retained by the server as evidence, not stored as activity.
            rejected = {item.get("index") for item in (reply or {}).get("rejected") or [] if isinstance(item, dict)}
            self.progress.acknowledge(records, rejected)
            if generation == self.generation:
                self.queue.ack(batch)
                for record in records:
                    key = (record["home"], record["product"])
                    self.queued[key] = max(0, self.queued.get(key, 0) - len(record["events"]))
            self.backoff, self.error = 1.0, ""
            rate = {**DEFAULT_RATE, **{key: value for key, value in (self.lease or {}).items()
                                       if key in DEFAULT_RATE and type(value) is int and value > 0}}
            size = len(json.dumps(body, separators=(",", ":")))
            self.retry_at = time.monotonic() + max(len(events) / rate["events_per_second"],
                                                   size / rate["bytes_per_second"])
        return 0.1

    def retry_later(self, error):
        """Keep queued records and retry with exponential backoff."""
        with self.lock:
            self.error = error
            self.retry_at = time.monotonic() + self.backoff * (1 + random.random() / 5)
            self.backoff = min(300, self.backoff * 2)
        return 1
