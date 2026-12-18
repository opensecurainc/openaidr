"""Tenant-local archive of disjoint database workload intervals."""

from contextlib import closing
from datetime import datetime
import json
import sqlite3
from statistics import median

INTERVAL_SECONDS = 300
RETENTION_SECONDS = 7 * 86400
MAX_INTERVALS = RETENTION_SECONDS // INTERVAL_SECONDS
MAX_SIGNALS = 20


def _rates(row, seconds):
    calls, elapsed, hits, reads = row
    return calls / seconds, (hits + reads) / calls, elapsed / (1000 * seconds)


def _signals(current, prior, recent, daily, same_epoch):
    # The previous interval must touch this one. Missing/reset data cannot
    # substantiate a sustained change, even when the query ID is the same.
    if prior is None or prior["end"] != current["start"]:
        return []
    signals = [dict(kind="cancellations", source=owner, current=count)
               for owner, count in sorted(current["cancellations"].items(), key=lambda item: -item[1])
               if min(count, prior["cancellations"].get(owner, 0)) >= 3]
    if not same_epoch:
        return signals
    recent = [item for item in recent if item["queries_status"] == "ok"]
    daily = [item for item in daily if item["queries_status"] == "ok"]
    for ident, row in current["queries"].items():
        previous = prior["queries"].get(ident)
        if previous is None or min(row[0], previous[0]) < 5:
            continue
        history = []
        for reference in (daily, recent):
            history = [_rates(sample["queries"][ident], sample["seconds"]) for sample in reference
                       if ident in sample["queries"] and sample["queries"][ident][0] >= 5]
            if len(history) >= 2:
                break
        rate, buffers, elapsed = _rates(row, current["seconds"])
        last_rate, last_buffers, last_elapsed = _rates(previous, prior["seconds"])
        if len(history) < 2:
            if (len(recent) >= 2 and all(ident not in sample["queries"] for sample in recent + daily)
                    and (min(elapsed, last_elapsed) >= 0.2 or min(rate * buffers, last_rate * last_buffers) >= 10000)):
                signals.append(dict(kind="new_material_query", query_id=ident, calls=row[0],
                                    buffers_per_call=round(buffers, 2), elapsed_ms=row[1]))
            continue
        base_rate = median(item[0] for item in history)
        base_buffers = median(item[1] for item in history)
        for kind, value, earlier, baseline, floor in (
            ("calls_per_second", rate, last_rate, base_rate, 1),
            ("buffers_per_call", buffers, last_buffers, base_buffers, 1000),
        ):
            if min(value, earlier) < max(baseline * 2, baseline + floor):
                continue
            if min(elapsed, last_elapsed) < 0.05 and min(rate * buffers, last_rate * last_buffers) < 1000:
                continue
            signals.append(dict(kind=kind, query_id=ident, current=round(value, 2),
                                baseline=round(baseline, 2), calls=row[0]))
    return signals


def record(path, tenant, identity, epoch, release, first, latest, seconds, queries, skipped, cancellations, queries_status, limited_sources):
    """Only completed, measurable query groups enter the archive. Store no SQL."""
    start = datetime.fromisoformat(first).timestamp()
    end = datetime.fromisoformat(latest).timestamp()
    rows = {row["query_id"]: [row["calls"], row["total_exec_time"], row["shared_blks_hit"], row["shared_blks_read"]]
            for row in queries if row["calls"] > 0}
    sample = dict(start=start, end=end, seconds=seconds, queries=rows, cancellations=cancellations,
                  queries_status=queries_status, limited_sources=limited_sources)
    with closing(sqlite3.connect(path, timeout=0.25)) as db, db:
        db.execute("PRAGMA cache_size=-1024")
        db.execute("CREATE TABLE IF NOT EXISTS source (tenant TEXT NOT NULL)")
        db.execute("""CREATE TABLE IF NOT EXISTS intervals (end REAL PRIMARY KEY, identity TEXT NOT NULL, epoch TEXT NOT NULL,
                      release TEXT NOT NULL, skipped INTEGER NOT NULL, observation TEXT NOT NULL)""")
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT tenant FROM source").fetchone() != (tenant,):
            db.execute("DELETE FROM intervals")
            db.execute("DELETE FROM source")
            db.execute("INSERT INTO source VALUES (?)", (tenant,))
        db.execute("DELETE FROM intervals WHERE end<=? OR end>?", (end - RETENTION_SECONDS, start))
        previous = db.execute("""SELECT release, epoch, observation FROM intervals
                                 WHERE identity=? ORDER BY end DESC LIMIT 8""", (identity,)).fetchall()
        old = [json.loads(observation) for _, _, observation in previous]
        daily = []
        for days_ago in (1, 2, 3):
            target = end - 86400 * days_ago
            daily.extend(db.execute("""SELECT release, observation FROM intervals WHERE identity=?
                                      AND end BETWEEN ? AND ? ORDER BY abs(end-?) LIMIT 2""",
                                    (identity, target - INTERVAL_SECONDS, target + INTERVAL_SECONDS, target)))
        references = sorted({item[0] for item in previous[1:]} | {item[0] for item in daily})
        signals = _signals(sample, old[0] if old else None, old[1:],
                           [json.loads(observation) for _, observation in daily],
                           bool(previous and previous[0][1] == epoch))
        db.execute("INSERT INTO intervals VALUES (?,?,?,?,?,?)",
                   (end, identity, epoch, release, skipped, json.dumps(sample, separators=(",", ":"), allow_nan=False)))
        db.execute("""DELETE FROM intervals WHERE end < (SELECT end FROM intervals
                      ORDER BY end DESC LIMIT 1 OFFSET ?)""", (MAX_INTERVALS - 1,))
    return dict(status="ok", interval_start=first, interval_end=latest, seconds=round(seconds, 1),
                release=release, reference_releases=references,
                query_groups=len(rows), queries_status=queries_status, without_baseline=skipped,
                cancellations=cancellations, limited_sources=limited_sources,
                signals=signals[:MAX_SIGNALS], omitted_signals=max(0, len(signals) - MAX_SIGNALS))
