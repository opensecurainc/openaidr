"""Bounded, read-only observations for an explicitly dedicated tenant database."""

from collections import OrderedDict, deque
import asyncio
import json
import logging
from dataclasses import asdict
from datetime import datetime, timezone
import re
from threading import Lock
from time import monotonic

import psycopg
from psycopg import sql
from starlette.concurrency import run_in_threadpool

from . import query_history
from .version import __version__

WINDOW_SECONDS = 300
SAMPLE_SECONDS = 30
SOURCE_SAMPLE_SECONDS = 0.25
MAX_SAMPLED_SOURCES = 2048
QUERY_COUNTERS = ("calls", "total_exec_time", "shared_blks_hit", "shared_blks_read")
SCAN_COUNTERS = ("seq_scan", "seq_tup_read", "idx_scan")
TABLES = re.compile(r"^(?:agents|sensors|events(?:_[a-f0-9]{32}(?:_\d{8})?)?|"
                   r"telemetry_exports(?:_[a-f0-9]{32}(?:_\d{8})?)?|"
                   r"agent_sessions|session_investigation_jobs|findings)$")


def query_label(query):
    # Only fixed labels leave the collector. Even normalized SQL can contain
    # literals, comments, credentials, or captured action evidence.
    text = " ".join((query or "").lower().split())
    if text.startswith("update agents set") and "first_seen" in text and "last_seen" in text:
        return "Update agent statistics"
    if text.startswith("update events set risk=") and "risk_assessment_usage" in text:
        return "Claim risk assessment work"
    for verb, label in (("select", "Read"), ("insert", "Insert"), ("update", "Update"), ("delete", "Delete")):
        if text.startswith(verb + " "):
            return label + " query"
    return "Other statement"


def sampled_query_sources(active, before, after):
    sources = []
    for row in active:
        checkout = before.get(row["pid"])
        if row["query_id"] and checkout is not None and checkout is after.get(row["pid"]):
            sources.append((row["query_id"], checkout[1]))
    return sources


def sample_query_sources(st):
    if not st.query_sources.active():
        return []
    before = st.query_sources.checkouts.copy()
    if not before:
        return []
    # Reuse an idle connection and yield to queued work. The auth pool can
    # still have an idle connection when a single query occupies the data pool.
    for name in ("data", "auth"):
        pool = st.pools[name]
        stats = pool.get_stats()
        if stats["requests_waiting"]:
            return []
        if not stats["pool_available"]:
            continue
        try:
            with pool.connection(timeout=0.01) as conn, psycopg.Cursor(conn) as cur:
                cur.execute("SET LOCAL statement_timeout='100ms'")
                active = cur.execute("""SELECT pid, query_id::text AS query_id
                    FROM pg_catalog.pg_stat_activity
                    WHERE pid=ANY(%s) AND datname=current_database() AND usename=current_user
                      AND backend_type='client backend' AND state='active'
                      AND pid<>pg_backend_pid()""", (list(before),)).fetchall()
                return sampled_query_sources(active, before, st.query_sources.checkouts.copy())
        except psycopg.Error:
            # A failed probe must leave the ranking and application queries usable.
            return []
    return []


def snapshot(st, tenant):
    pool = st.pools["data"]
    with pool.connection(timeout=min(1, pool.timeout)) as conn:
        # PostgreSQL may cache activity on the first statistics access in a transaction.
        checkouts_before = st.query_sources.checkouts.copy()
        conn.execute("SET TRANSACTION READ ONLY")
        conn.execute("SET LOCAL statement_timeout='500ms'")
        conn.execute("SET LOCAL lock_timeout='100ms'")
        if conn.execute("SELECT EXISTS (SELECT 1 FROM tenants WHERE id<>%s) AS shared", (tenant,)).fetchone()["shared"]:
            return {"status": "disabled", "message": "Database diagnostics require a database dedicated to one tenant."}
        clock = conn.execute("""SELECT clock_timestamp() AS sampled_at,
            pg_postmaster_start_time() AS started_at,
            (SELECT stats_reset FROM pg_stat_database WHERE datname=current_database()) AS stats_reset,
            (SELECT oid FROM pg_database WHERE datname=current_database()) AS database_id,
            (SELECT oid FROM pg_roles WHERE rolname=current_user) AS role_id,
            current_setting('server_version_num')::integer / 10000 AS major_version,
            CASE WHEN has_function_privilege('pg_catalog.pg_control_system()', 'EXECUTE')
                 THEN (pg_catalog.pg_control_system()).system_identifier::text END AS cluster_id""").fetchone()
        active = conn.execute("""SELECT pid,query_id::text AS query_id,left(query,4096) AS query,
            greatest(0,extract(epoch FROM clock_timestamp()-query_start))::float8 AS seconds,
            wait_event_type,wait_event,count(*) OVER () AS total
            FROM pg_stat_activity WHERE datname=current_database() AND usename=current_user
              AND backend_type='client backend' AND state='active' AND pid<>pg_backend_pid()
            ORDER BY query_start,pid LIMIT 10""").fetchall()
        sampled_sources = sampled_query_sources(active, checkouts_before, st.query_sources.checkouts.copy())
        scans = conn.execute("""SELECT relid,relname,seq_scan,seq_tup_read,coalesce(idx_scan,0) AS idx_scan
            FROM pg_stat_user_tables WHERE schemaname=current_schema()
            ORDER BY relid LIMIT 1001""").fetchall()
        extension = conn.execute("""SELECT n.nspname FROM pg_extension e
            JOIN pg_namespace n ON n.oid=e.extnamespace WHERE e.extname='pg_stat_statements'""").fetchone()
        query_status, queries, epoch = "disabled", [], None
        if extension:
            try:
                with conn.transaction():
                    info = conn.execute(sql.SQL("SELECT stats_reset,dealloc FROM {}.pg_stat_statements_info").format(
                        sql.Identifier(extension["nspname"]))).fetchone()
                    queries = conn.execute(sql.SQL("""SELECT queryid::text AS query_id,
                        left(query,4096) AS query,calls,total_exec_time,shared_blks_hit,shared_blks_read
                        FROM {}.pg_stat_statements
                        WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database())
                          AND userid=(SELECT oid FROM pg_roles WHERE rolname=current_user) AND toplevel
                        ORDER BY queryid LIMIT 5001""").format(sql.Identifier(extension["nspname"]))).fetchall()
                    epoch = (info["stats_reset"], info["dealloc"])
                    query_status = "ok" if len(queries) <= 5000 else "limited"
            except (psycopg.errors.ObjectNotInPrerequisiteState, psycopg.errors.UndefinedTable,
                    psycopg.errors.UndefinedColumn, psycopg.errors.InsufficientPrivilege):
                query_status = "disabled"
        for row in queries + active:
            row["label"] = query_label(row.pop("query"))
        return {
            "status": "ok", "sampled_at": clock["sampled_at"].isoformat(),
            "identity": (clock["cluster_id"], clock["database_id"], clock["role_id"], clock["major_version"]) if clock["cluster_id"] else None,
            "epoch": (clock["started_at"], clock["stats_reset"], clock["database_id"], clock["role_id"], clock["major_version"]),
            "query_epoch": epoch, "query_status": query_status,
            "queries": {row["query_id"]: row for row in queries} if query_status == "ok" else {},
            "active": active, "active_total": active[0]["total"] if active else 0,
            "sampled_sources": sampled_sources,
            "scans": {row["relid"]: row for row in scans if TABLES.fullmatch(row["relname"])} if len(scans) <= 1000 else {},
            "scan_status": "ok" if len(scans) <= 1000 else "limited",
        }


def deltas(before, after, counters):
    result = []
    skipped = 0
    for key, row in after.items():
        previous = before.get(key)
        # A new/reset entry has no trusted baseline. Never substitute lifetime
        # totals for an observed interval or silently turn missing into zero.
        if previous is None or any(row[name] < previous[name] for name in counters):
            skipped += 1
            continue
        result.append({**row, **{name: row[name] - previous[name] for name in counters}})
    return result, skipped


class Diagnostics:
    def __init__(self, history_path=""):
        self.history_path = history_path
        self.history_start = None
        self.history_drop_count = 0
        self.history_resets = set()
        self.history_query_gap = False
        self.history_result = {"status": "warming" if history_path else "disabled"}
        self.lock = Lock()
        self.samples = deque(maxlen=WINDOW_SECONDS // SAMPLE_SECONDS + 1)
        self.sampled_sources = OrderedDict()
        self.sampled_at = 0
        self.result = None

    async def run(self, st, tenant, stop):
        self.samples.clear()
        self.sampled_sources.clear()
        self.history_start = None
        st.query_sources.clear()
        self.publish(None, 0)
        next_snapshot = monotonic()
        try:
            while not stop.is_set():
                if monotonic() >= next_snapshot:
                    await run_in_threadpool(self.collect, st, tenant)
                    next_snapshot = monotonic() + SAMPLE_SECONDS
                elif (self.samples and self.samples[-1][1]["query_status"] == "ok"
                      and st.query_sources.checkouts):
                    sources = await run_in_threadpool(sample_query_sources, st)
                    self.remember_sources(sources, monotonic())
                delay = max(0, next_snapshot - monotonic())
                if self.samples and self.samples[-1][1]["query_status"] == "ok":
                    delay = min(delay, SOURCE_SAMPLE_SECONDS)
                try:
                    await asyncio.wait_for(stop.wait(), timeout=delay)
                except TimeoutError:
                    pass
        finally:
            st.query_sources.clear()

    def remember_sources(self, sources, now):
        for key in sources:
            self.sampled_sources[key] = now
            self.sampled_sources.move_to_end(key)
        while len(self.sampled_sources) > MAX_SAMPLED_SOURCES:
            self.sampled_sources.popitem(last=False)

    def publish(self, result, sampled_at):
        with self.lock:
            self.result, self.sampled_at = result, sampled_at

    def read(self):
        with self.lock:
            if self.result is None:
                return {"status": "warming", "message": "Waiting for the first background sample."}
            age = monotonic() - self.sampled_at
            if self.result["status"] != "ok":
                return self.result
            if age > WINDOW_SECONDS:
                return {"status": "unavailable", "message": "No database diagnostics sample in the last five minutes.",
                        "checked_at": self.result["checked_at"]}
            return {**self.result, "stale": age > 2 * SAMPLE_SECONDS}

    def record_history(self, st, tenant, now, latest, continuous):
        if not self.history_path:
            return {"status": "disabled"}
        if not continuous or self.history_start is None or self.history_start[2] != tenant:
            self.history_start = (now, latest, tenant)
            self.history_resets.clear()
            self.history_query_gap = False
            st.query_sources.take_cancellations()
            self.history_drop_count = st.query_sources.dropped
            self.history_result = {"status": "warming"}
            return self.history_result
        started, first, _ = self.history_start
        last = self.samples[-1][1]
        if any(last[key] != latest[key] for key in ("epoch", "query_epoch", "query_status")):
            self.history_query_gap = True
        preceding = last["queries"]
        for ident, row in latest["queries"].items():
            if ident in first["queries"] and ident in preceding and any(row[k] < preceding[ident][k] for k in QUERY_COUNTERS):
                self.history_resets.add(ident)
        elapsed = now - started
        if elapsed < query_history.INTERVAL_SECONDS:
            return self.history_result
        self.history_start = (now, latest, tenant)
        counts = st.query_sources.take_cancellations()
        limited_sources = st.query_sources.dropped != self.history_drop_count
        self.history_drop_count = st.query_sources.dropped
        rows, skipped = [], 0
        query_status = "rebaselining" if self.history_query_gap else latest["query_status"]
        if query_status == "ok":
            before = {ident: row for ident, row in first["queries"].items() if ident not in self.history_resets}
            rows, skipped = deltas(before, latest["queries"], QUERY_COUNTERS)
        self.history_resets.clear()
        self.history_query_gap = False
        epoch = json.dumps([latest["epoch"], latest["query_epoch"]], default=str)
        # On restricted deployments a restart also restarts drift comparisons.
        identity = json.dumps(latest["identity"]) if latest["identity"] else epoch
        try:
            result = query_history.record(self.history_path, tenant, identity, epoch, __version__,
                                          first["sampled_at"], latest["sampled_at"], elapsed,
                                          rows, skipped, counts, query_status, limited_sources)
            old = {(item["kind"], item.get("query_id", item.get("source")))
                   for item in self.history_result.get("signals", ())}
            for item in result["signals"]:
                if (item["kind"], item.get("query_id", item.get("source"))) not in old:
                    message = dict(release=__version__, interval_end=latest["sampled_at"], **item)
                    logging.getLogger(__name__).warning("Database workload drift %s", json.dumps(message))
        except Exception:
            # Archive problems must never hide live database diagnostics.
            result = {"status": "unavailable", "message": "Could not archive the workload interval."}
            if self.history_result["status"] != "unavailable":
                logging.getLogger(__name__).warning("Database workload history is unavailable")
        self.history_result = result
        return result

    def collect(self, st, tenant):
        now = monotonic()
        try:
            latest = snapshot(st, tenant)
            if latest["status"] != "ok":
                self.samples.clear()
                self.sampled_sources.clear()
                st.query_sources.clear()
                self.publish(latest, now)
                return
            continuous = False
            if self.samples:
                last_sample, last = self.samples[-1]
                wall_delta = (datetime.fromisoformat(latest["sampled_at"]) - datetime.fromisoformat(last["sampled_at"])).total_seconds()
                continuous = (0 < now - last_sample <= SAMPLE_SECONDS * 2
                              and 0 < wall_delta <= SAMPLE_SECONDS * 2
                              and latest["identity"] == last["identity"])
            history = self.record_history(st, tenant, now, latest, continuous)
            if self.samples and any(self.samples[-1][1][key] != latest[key] for key in ("identity", "epoch", "query_epoch")):
                self.samples.clear()
                self.sampled_sources.clear()
            while self.samples and now - self.samples[0][0] > WINDOW_SECONDS:
                self.samples.popleft()
            self.samples.append((now, latest))
            started, first = self.samples[0]
            self.remember_sources(latest["sampled_sources"], now)
            while self.sampled_sources and next(iter(self.sampled_sources.values())) < started:
                self.sampled_sources.popitem(last=False)
            seconds = now - started
            query_status = latest["query_status"]
            scan_status = latest["scan_status"]
            queries, scans, skipped_queries, skipped_scans = [], [], 0, 0
            if seconds == 0 or first["epoch"] != latest["epoch"]:
                query_status = "warming" if query_status == "ok" else query_status
                scan_status = "warming" if scan_status == "ok" else scan_status
            else:
                if query_status == "ok":
                    if first["query_status"] == "ok" and first["query_epoch"] == latest["query_epoch"]:
                        queries, skipped_queries = deltas(first["queries"], latest["queries"], QUERY_COUNTERS)
                    else:
                        query_status = "warming"
                if scan_status == "ok":
                    if first["scan_status"] == "ok":
                        scans, skipped_scans = deltas(first["scans"], latest["scans"], SCAN_COUNTERS)
                    else:
                        scan_status = "warming"
            queries = sorted((row for row in queries if row["calls"] > 0), key=lambda row: row["total_exec_time"], reverse=True)[:10]
            for row in queries:
                row["sampled_sources"] = [asdict(source) for ident, source in self.sampled_sources
                                          if ident == row["query_id"]]
            scans = sorted((row for row in scans if any(row[key] for key in SCAN_COUNTERS)), key=lambda row: row["seq_tup_read"], reverse=True)
            result = {
                "status": "ok", "checked_at": latest["sampled_at"],
                "window_start": first["sampled_at"], "window_seconds": round(seconds, 1),
                "queries": {"status": query_status, "items": queries, "without_baseline": skipped_queries},
                "scans": {"status": scan_status, "items": scans[:10], "without_baseline": skipped_scans},
                "active": latest["active"], "active_total": latest["active_total"],
                "sources": st.query_sources.read(), "workload_history": history,
            }
        except Exception:
            # Database and pool failures must not stop the timer or expose SQL.
            self.samples.clear()
            self.sampled_sources.clear()
            st.query_sources.clear()
            result = {"status": "unavailable", "message": "Database diagnostics could not be collected.",
                      "checked_at": datetime.now(timezone.utc).isoformat()}
        self.publish(result, now)
