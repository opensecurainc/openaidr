"""Correct legacy Codex estimates when the retained rollouts prove the old contribution."""

from itertools import groupby

from . import usage, usage_recovery_aliases


def replay(queue, history, stop, paused):
    size = usage.ROLLUP_SECONDS
    buckets = {row[0] for row in history.execute(f"""SELECT DISTINCT CAST(happened_at/{size} AS INTEGER)
        FROM history WHERE application='codex' AND cost<>previous_cost""")}
    if not buckets:
        return True
    with queue.lock, queue.db:
        usage_recovery_aliases.initialize(queue.db)
        queue.db.execute("""CREATE TEMP TABLE IF NOT EXISTS codex_price_replay (
            event_key TEXT PRIMARY KEY, happened_at REAL, model TEXT, effort TEXT, tokens INTEGER,
            cached INTEGER, incoming INTEGER, outgoing INTEGER, cost REAL, tier TEXT, previous_cost REAL
        ) WITHOUT ROWID""")
        queue.db.execute("""CREATE TEMP VIEW IF NOT EXISTS codex_price_matches AS
            SELECT p.*,coalesce(a.event_key,p.event_key) AS stored_key FROM codex_price_replay p
            LEFT JOIN usage_request_aliases a ON a.legacy_key=p.event_key AND a.partial=0
            WHERE a.event_key IS NULL OR EXISTS (
                SELECT 1 FROM usage_recovered r JOIN usage_sources s USING(event_key)
                WHERE r.event_key=a.event_key AND s.kind='legacy' AND r.application='codex'
                AND (r.happened_at,r.model,r.effort,r.tokens,r.cached_input_tokens,r.uncached_input_tokens,r.output_tokens)
                    IS (p.happened_at,p.model,p.effort,p.tokens,p.cached,p.incoming,p.outgoing)
            )""")
    rows = history.execute(f"""SELECT CAST(happened_at/{size} AS INTEGER),event_key,happened_at,
        model,effort,tokens,cached,incoming,outgoing,cost,tier,previous_cost
        FROM history WHERE application='codex' ORDER BY happened_at""")
    for bucket, group in groupby(rows, key=lambda row: row[0]):
        if stop.is_set() or paused():
            return False
        if bucket in buckets:
            with queue.lock, queue.db:
                queue.db.execute("BEGIN IMMEDIATE")
                queue.db.executemany("INSERT INTO codex_price_replay VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                                     (row[1:] for row in group))
                _correct_details(queue.db)
                _correct_rollups(queue.db, bucket * size)
                queue.db.execute("DELETE FROM codex_price_replay")
    return True


def _correct_details(db):
    # Start from the small replay batch and look up calls by key.
    rows = db.execute("""SELECT p.cost,u.rowid,p.tier,u.event_key FROM codex_price_matches p
        CROSS JOIN usage_calls u ON u.event_key=p.stored_key
        CROSS JOIN usage_tokens t ON t.scope=u.scope AND t.event_key=u.event_key
        CROSS JOIN usage_apps a ON a.scope=u.scope AND a.event_key=u.event_key
        WHERE a.application='codex'
        AND u.rowid=(SELECT min(v.rowid) FROM usage_calls v WHERE v.event_key=p.stored_key)
        AND (u.happened_at,u.model,u.effort,u.tokens,u.cost_usd,t.cached_input_tokens,t.uncached_input_tokens,t.output_tokens)
            IS (p.happened_at,p.model,p.effort,p.tokens,p.previous_cost,p.cached,p.incoming,p.outgoing)
        AND p.cost<>p.previous_cost""").fetchall()
    db.executemany("UPDATE usage_calls SET cost_usd=? WHERE rowid=?", (row[:2] for row in rows))
    db.executemany("UPDATE usage_recovered SET service_tier=? WHERE event_key=?", (row[2:] for row in rows))


def _correct_rollups(db, bucket):
    # Compaction has dropped the old per-call prices. Require all contributions
    # and the prior quote total to match before replacing the bucket's estimate.
    groups = db.execute("""SELECT p.model,p.effort,count(*),count(p.previous_cost),sum(p.tokens),
        sum(p.cached),sum(p.incoming),sum(p.outgoing),sum(p.previous_cost),sum(p.cost)
        FROM codex_price_matches p CROSS JOIN usage_compacted c ON c.event_key=p.stored_key
        AND c.happened_at=p.happened_at
        LEFT JOIN usage_recovered r ON r.event_key=p.stored_key
        WHERE r.event_key IS NULL OR r.cost_usd IS p.previous_cost
        GROUP BY p.model,p.effort
        HAVING sum(p.cost)<>sum(p.previous_cost)""").fetchall()
    for model, effort, calls, priced, tokens, cached, incoming, outgoing, old, new in groups:
        match = db.execute("""UPDATE usage_rollups SET cost_usd=?
            WHERE bucket=? AND application='codex' AND model=? AND effort=? AND unclassified_tokens=0
            AND (calls,priced_calls,tokens,cached_input_tokens,uncached_input_tokens,output_tokens) IS (?,?,?,?,?,?)
            AND abs(cost_usd-?)<=max(abs(?)*1e-12,1e-12)""",
            (new, bucket, model, effort, calls, priced, tokens, cached, incoming, outgoing, old, old))
        if match.rowcount:
            receipts = db.execute("""SELECT p.cost,p.tier,r.event_key FROM codex_price_matches p
                CROSS JOIN usage_compacted c ON c.event_key=p.stored_key
                CROSS JOIN usage_recovered r ON r.event_key=p.stored_key
                WHERE p.model=? AND p.effort=? AND c.happened_at=p.happened_at
                AND r.cost_usd IS p.previous_cost AND p.cost<>p.previous_cost""", (model, effort)).fetchall()
            db.executemany("UPDATE usage_recovered SET cost_usd=?,service_tier=? WHERE event_key=?", receipts)
