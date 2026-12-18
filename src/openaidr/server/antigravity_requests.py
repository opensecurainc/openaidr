"""Account for completed Antigravity responses from one active sensor enrollment."""

from datetime import date, datetime, timezone
import re

from openaidr.core.agent_usage import UNKNOWN, number
from .agent_cost_usage import key
from .httpx import APIError, require

COUNTERS = ("input_tokens", "cache_read_tokens", "cache_write_tokens", "output_tokens")
FIELDS = {"request_id", "happened_at", "model", *COUNTERS, "estimated_cost_usd", "price_date"}
UTC_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)")


def _request(item, device):
    require(isinstance(item, dict) and set(item) == FIELDS, "invalid Antigravity request fields")
    ident = item["request_id"]
    require(isinstance(ident, str) and re.fullmatch("[0-9a-f]{64}", ident), "invalid request_id")
    model = item["model"]
    require(isinstance(model, str) and 0 < len(model) <= 1024 and model.strip() == model
            and model.isprintable(), "invalid model")
    stamp = item["happened_at"]
    require(isinstance(stamp, str) and UTC_TIME.fullmatch(stamp), "happened_at must be a UTC timestamp")
    try:
        when = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError:
        raise APIError(400, "invalid happened_at") from None
    require(device["enrolled_at"] <= when <= device["clock"], "request outside current enrollment")
    counts = tuple(item[name] for name in COUNTERS)
    require(all(type(n) is int and 0 <= n <= 2**53 - 1 for n in counts) and sum(counts) > 0,
            "invalid request token counts")
    estimate = item["estimated_cost_usd"]
    cost = number(estimate)
    require(estimate is None or (type(estimate) in (int, float) and cost is not None), "invalid estimate")
    quote_date = item["price_date"]
    if quote_date is None:
        price_date = when.date()
    else:
        require(cost is not None and isinstance(quote_date, str)
                and re.fullmatch("[0-9]{4}-[0-9]{2}-[0-9]{2}", quote_date), "invalid price_date")
        try:
            price_date = date.fromisoformat(quote_date)
        except ValueError:
            raise APIError(400, "invalid price_date") from None
    ident = key(("antigravity.api_request", str(device["id"]), ident))
    return ident, (when, model, *counts), (cost, price_date)


def ingest(st, sensor, body):
    require(set(body) == {"requests"} and isinstance(body["requests"], list)
            and len(body["requests"]) <= 100, "expected at most 100 Antigravity requests")
    with st.transaction() as conn:
        device = conn.execute("""
            SELECT s.id,s.tenant_id,s.enrolled_at,s.username,now() AS clock FROM sensors s
            JOIN tenants t ON t.id=s.tenant_id WHERE s.id=%s AND s.tenant_id=%s
              AND s.deleted_at IS NULL AND NOT s.disabled AND t.status='active' FOR SHARE OF s,t
        """, (sensor["id"], sensor["tenant_id"])).fetchone()
        require(device is not None, "device or workspace is inactive", 403)
        rows = {}
        for item in body["requests"]:
            ident, facts, price = _request(item, device)
            if ident in rows:
                previous, previous_price = rows[ident]
                require(previous == facts, "conflicting request_id", 409)
                if previous_price[0] is not None:
                    continue
            rows[ident] = facts, price
        if rows:
            # Acquire conflicting keys in the same order even if simultaneous batches differ.
            values = ",".join(["(%s::text,%s::timestamptz,%s::text,%s::bigint,%s::bigint,%s::bigint,"
                               "%s::bigint,%s::numeric,%s::date)"] * len(rows))
            args = [value for ident, (facts, price) in sorted(rows.items()) for value in (ident, *facts, *price)]
            conn.execute(f"""
                INSERT INTO agent_cost_records
                    (tenant_id,sensor_id,user_name,project,activity,is_usage,is_prompt,demo,
                     export_record,direct_project,direct_activity,event_key,happened_at,model,tokens,
                     input_tokens,cache_read_tokens,cache_write_tokens,output_tokens,cost_usd,price_source,price_date)
                SELECT %s,%s,%s,%s,%s,true,false,false,0,'','',ident,stamp,model,incoming+cached+written+outgoing,
                    incoming,cached,written,outgoing,cost,CASE WHEN cost IS NULL THEN 'unpriced' ELSE 'calculated' END,price_date
                FROM (VALUES {values}) v(ident,stamp,model,incoming,cached,written,outgoing,cost,price_date)
                ORDER BY ident
                ON CONFLICT (tenant_id,event_key) DO UPDATE SET cost_usd=excluded.cost_usd,
                    price_source=excluded.price_source,price_date=excluded.price_date
                WHERE agent_cost_records.cost_usd IS NULL AND excluded.cost_usd IS NOT NULL
            """, (device["tenant_id"], device["id"], device["username"] or UNKNOWN, UNKNOWN, UNKNOWN, *args))
            # Verify after the upsert so even a concurrent first delivery cannot change
            # immutable request facts. Raising here rolls the whole batch back.
            existing = conn.execute("""
                SELECT event_key,happened_at,model,input_tokens,cache_read_tokens,cache_write_tokens,output_tokens
                FROM agent_cost_records WHERE tenant_id=%s AND event_key=ANY(%s)
            """, (device["tenant_id"], list(rows))).fetchall()
            require(all((row["happened_at"], row["model"], *(row[n] for n in COUNTERS)) == rows[row["event_key"]][0]
                        for row in existing), "conflicting request_id", 409)
    return dict(tenant_id=str(device["tenant_id"]), sensor_id=str(device["id"]),
                enrolled_at=device["enrolled_at"].astimezone(timezone.utc).isoformat(), accepted=len(body["requests"]))
