"""Durable mirror snapshots and bounded, tenant-scoped missing-quote recovery."""

from collections import defaultdict
from datetime import datetime, timezone

import httpx
from psycopg.types.json import Jsonb

from openaidr.core.agent_usage import codex_cost
from openaidr.core.model_pricing import Snapshot, close_intervals, fetch_snapshot
from .agent_costs import extract

TOKEN_COUNTS = ("input_tokens", "cache_read_tokens", "cache_write_tokens", "output_tokens")


def snapshot_from_row(row):
    if row["revision"] is None:
        return None
    return Snapshot(row["revision"], row["published_at"], row["rates"], {},
                    notice=row["license"], history=row["history"], generation=row["generation"])


def load(st):
    with st.transaction() as conn:
        row = conn.execute("SELECT * FROM agent_price_catalog WHERE singleton").fetchone()
    return snapshot_from_row(row), row["etag"]


def pin(conn, cached):
    # Hold the revision until the facts commit. FOR SHARE also waits for any
    # concurrent publisher, including the first catalog installed in this DB.
    row = conn.execute("SELECT generation FROM agent_price_catalog WHERE singleton FOR SHARE").fetchone()
    if row["generation"] == (cached.generation if cached else 0):
        return cached
    return snapshot_from_row(conn.execute("SELECT * FROM agent_price_catalog WHERE singleton").fetchone())


def refresh(st):
    base = st.one("SELECT generation,etag FROM agent_price_catalog WHERE singleton")
    with httpx.Client(timeout=10) as client:
        snapshot, current = fetch_snapshot(client, base["etag"])
    if snapshot is not None:
        with st.transaction() as conn:
            previous = conn.execute("SELECT * FROM agent_price_catalog WHERE singleton FOR UPDATE").fetchone()
            if previous["generation"] == base["generation"] and (current, snapshot.revision) != (previous["etag"], previous["revision"]):
                history = {}
                if previous["revision"] and snapshot.published_at >= previous["published_at"]:
                    history = close_intervals(previous["history"], previous["rates"], previous["published_at"].timestamp(),
                                              previous["revision"], snapshot.rows)
                conn.execute(
                    """UPDATE agent_price_catalog SET generation=generation+1,revision=%s,published_at=%s,etag=%s,rates=%s,
                       license=%s,history=%s WHERE singleton""",
                    (snapshot.revision, snapshot.published_at, current, Jsonb(snapshot.rows), snapshot.notice, Jsonb(history)),
                )
    return load(st)


def replay_missing(st, tenant_id, catalog, limit=50):
    """Recover only unpriced canonical records, including older retained exports."""
    if catalog is None:
        return 0
    with st.transaction() as conn:
        conn.execute("SET LOCAL statement_timeout='30s'")
        conn.execute("SET LOCAL lock_timeout='5s'")
        catalog = pin(conn, catalog)
        starts = {model: start for model, (start, _) in catalog.rows.items()}
        for model, intervals in catalog.history.items():
            earliest = min(interval[0] for interval in intervals)
            starts[model] = min(starts.get(model, earliest), earliest)
        rows = conn.execute(
            """SELECT r.* FROM unnest(%s::text[],%s::timestamptz[]) AS p(model,since)
               JOIN agent_cost_records r ON r.model=p.model AND r.happened_at>=p.since
               WHERE r.is_usage AND r.cost_usd IS NULL
                 AND (r.pricing_inputs IS NOT NULL OR r.export_id IS NOT NULL)
                 AND r.catalog_version IS DISTINCT FROM %s
                 AND (%s::uuid IS NULL OR r.tenant_id=%s)
               ORDER BY r.model,r.happened_at,r.tenant_id,r.event_key
               LIMIT %s FOR UPDATE OF r SKIP LOCKED""",
            (list(starts), [datetime.fromtimestamp(start, timezone.utc) for start in starts.values()],
             catalog.revision, tenant_id, tenant_id, limit),
        ).fetchall()
        needed = defaultdict(set)
        for row in rows:
            if row["pricing_inputs"] is None:
                needed[(row["tenant_id"], row["export_id"])].add(row["event_key"])
        retained = {}
        for key, event_keys in needed.items():
            raw = conn.execute(
                """SELECT id,sensor_id,received_at,payload FROM telemetry_exports
                   WHERE tenant_id=%s AND id=%s AND signal='logs'""", key,
            ).fetchone()
            if raw:
                for event in extract(raw):
                    if event["key"] in event_keys:
                        retained.setdefault((*key, event["key"]), event)
        updates = []
        for row in rows:
            attrs = row["pricing_inputs"]
            if attrs is None:
                event = retained.get((row["tenant_id"], row["export_id"], row["event_key"]))
                if (event and event["time"] == row["happened_at"] and event["model"] == row["model"]
                        and event["usage"] and all(event["usage"][name] == row[name] for name in TOKEN_COUNTS)):
                    attrs = event["pricing_inputs"]
            quote = None
            details = {}
            if attrs is not None:
                counts = tuple(row[name] for name in TOKEN_COUNTS)
                quote = codex_cost(row["model"], attrs, counts, row["happened_at"], catalog, provenance=details)
                if "catalog_version" not in details:
                    quote = None
            updates.append((row["tenant_id"], row["event_key"], quote, details.get("price_date"),
                            details.get("catalog_version", catalog.revision),
                            Jsonb(attrs) if attrs is not None else None))
        if updates:
            values = ",".join(["(%s::uuid,%s::text,%s::numeric,%s::date,%s::text,%s::jsonb)"] * len(updates))
            conn.execute(
                f"""UPDATE agent_cost_records r SET cost_usd=v.cost,
                    price_source=CASE WHEN v.cost IS NULL THEN r.price_source ELSE 'calculated' END,
                    price_date=coalesce(v.price_date,r.price_date),catalog_version=v.revision,pricing_inputs=v.inputs
                    FROM (VALUES {values}) v(tenant_id,event_key,cost,price_date,revision,inputs)
                    WHERE r.tenant_id=v.tenant_id AND r.event_key=v.event_key AND r.cost_usd IS NULL""",
                tuple(value for update in updates for value in update),
            )
        return len(rows)
