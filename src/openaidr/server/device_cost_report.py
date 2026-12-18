"""Workspace accounting for one enrolled device, shared by desktop and dashboard."""

from datetime import datetime, time, timedelta, timezone
import hashlib
import json
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .httpx import APIError, require
from .store import NotFound

DAYS = {"24h": 1, "30d": 30, "90d": 90}


def devices(st, tenant, page):
    rows, cursor = st._page("id,hostname,enrolled_at", "sensors",
                            ["tenant_id=$1", "deleted_at IS NULL"], [tenant],
                            page, "enrolled_at")
    return {"items": [{"id": row["id"], "hostname": row["hostname"]} for row in rows],
            "next_cursor": cursor}


def parameters(params):
    require(set(params) <= {"range", "time_zone", "until"}, "unknown device report parameter")
    period = params.get("range", "30d")
    require(isinstance(period, str) and period in DAYS, "range must be 24h, 30d, or 90d")
    name = params.get("time_zone", "UTC")
    require(isinstance(name, str) and 0 < len(name) <= 128, "invalid time zone")
    try:
        zone = ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise APIError(400, "invalid time zone") from None
    until = None
    if "until" in params:
        stamp = params["until"]
        require(isinstance(stamp, str) and len(stamp) <= 40 and "T" in stamp,
                "until must be a UTC timestamp")
        try:
            until = datetime.fromisoformat(stamp)
        except ValueError:
            raise APIError(400, "until must be a UTC timestamp") from None
        require(until.utcoffset() == timedelta(0), "until must be a UTC timestamp")
    return period, zone, until


def _buckets(since, until, hourly, zone):
    if hourly:
        start = since.replace(minute=0, second=0, microsecond=0)
        while start < until:
            yield start.isoformat(), start
            start += timedelta(hours=1)
    else:
        day = since.astimezone(zone).date()
        end = (until - timedelta(microseconds=1)).astimezone(zone).date()
        while day <= end:
            yield day.isoformat(), datetime.combine(day, time.min, zone).astimezone(timezone.utc)
            day += timedelta(days=1)


def report(st, tenant, sensor_id, params, *, sensor_request=False):
    period, zone, until = parameters(params)
    days = DAYS[period]
    hourly = days == 1
    with st.transaction() as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        conn.execute("SET LOCAL statement_timeout='10s'")
        device = conn.execute(
            """SELECT s.enrolled_at,s.disabled,t.status,now() AS clock FROM sensors s
               JOIN tenants t ON t.id=s.tenant_id
               WHERE s.tenant_id=%s AND s.id=%s AND s.deleted_at IS NULL""",
            (tenant, sensor_id),
        ).fetchone()
        if not device:
            raise NotFound("device not found")
        if sensor_request:
            require(not device["disabled"] and device["status"] == "active",
                    "device or workspace is inactive", 403)
        now = device["clock"].astimezone(timezone.utc)
        until = until or now.replace(second=0, microsecond=0)
        require(until <= now, "until cannot be in the future")
        # Leave one day at either calendar edge for the requested time zone.
        require(until >= datetime.min.replace(tzinfo=timezone.utc) + timedelta(days=days + 1),
                "until is outside the supported calendar range")
        since = until - timedelta(days=days)
        bucket = "date_trunc('hour',happened_at,'UTC')" if hourly else "(happened_at AT TIME ZONE %s)::date"
        args = ([] if hourly else [zone.key]) + [tenant, sensor_id, max(since, device["enrolled_at"]), until]
        rows = conn.execute(
            f"""SELECT {bucket} AS bucket,model,reasoning_effort,
                       count(*) AS calls,count(cost_usd) AS priced_calls,sum(cost_usd) AS cost_usd,
                       sum(tokens) AS tokens,sum(cache_read_tokens) AS cached_input_tokens,
                       sum(input_tokens)+sum(cache_write_tokens) AS uncached_input_tokens,
                       sum(output_tokens) AS output_tokens
                FROM agent_cost_records WHERE tenant_id=%s AND sensor_id=%s AND is_usage AND NOT demo
                  AND happened_at>=%s AND happened_at<%s
                GROUP BY GROUPING SETS ((), (bucket), (model), (reasoning_effort))""",
            args,
        ).fetchall()
        pending = conn.execute(
            """SELECT count(*) AS pending FROM telemetry_exports WHERE tenant_id=%s AND sensor_id=%s
               AND signal='logs' AND costs_processed_at IS NULL""", (tenant, sensor_id)
        ).fetchone()["pending"]

    empty = dict(calls=0, priced_calls=0, unpriced_calls=0, tokens=0, cached_input_tokens=0,
                 uncached_input_tokens=0, output_tokens=0, cost_usd=None)
    series = {date: dict(date=date, time=start.isoformat(), **empty)
              for date, start in _buckets(since, until, hourly, zone)}
    models, efforts = [], []
    summary = empty
    for row in rows:
        counts = {field: int(row[field] or 0) for field in
                  ("calls", "priced_calls", "tokens", "cached_input_tokens", "uncached_input_tokens", "output_tokens")}
        counts["unpriced_calls"] = counts["calls"] - counts["priced_calls"]
        counts["cost_usd"] = float(row["cost_usd"]) if row["cost_usd"] is not None else None
        if row["bucket"] is not None:
            stamp = row["bucket"].astimezone(timezone.utc) if hourly else row["bucket"]
            series[stamp.isoformat()].update(counts)
        elif row["model"] is not None:
            models.append(dict(name=row["model"], **counts))
        elif row["reasoning_effort"] is not None:
            efforts.append(dict(name=row["reasoning_effort"], **counts))
        else:
            summary = counts

    result = dict(version=1, source="workspace", tenant_id=str(tenant), sensor_id=str(sensor_id), range=period,
                  days=days, granularity="hour" if hourly else "day", timezone=zone.key,
                  enrolled_at=device["enrolled_at"].astimezone(timezone.utc).isoformat(),
                  since=since.isoformat(), until=until.isoformat(), pending_exports=pending,
                  summary=summary, series=list(series.values()),
                  model_count=len(models),
                  by_model=sorted(models, key=lambda r: (r["cost_usd"] is None, -(r["cost_usd"] or 0),
                                                         -r["calls"], r["name"]))[:25],
                  by_reasoning_effort=sorted(efforts, key=lambda r: r["name"]))
    # A device revision reveals changes only to that device's report.
    result["revision"] = hashlib.sha256(json.dumps(result, separators=(",", ":")).encode()).hexdigest()
    return result
