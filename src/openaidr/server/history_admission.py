"""Decide when sensors may import agent history, and how fast.

The tenant setting turns history import on, sets its lookback, and can pause
it. The heartbeat delivers the setting, each reported home's live-capture
boundary, and at most one import lease per source scope (device key and
home). History uploads pass a tenant-wide token bucket.
"""

import math
from datetime import datetime, timezone

from psycopg.types.json import Jsonb

from openaidr.core.event import HISTORY_PRODUCTS

from .history_import import device_key, device_key_sql
from .httpx import require
from .store import new_id

MAX_LOOKBACK_DAYS = 365
LEASE_SECONDS = 600
PAUSED_RETRY_SECONDS = 60
HOMES_LIMIT = 64
HOME_LENGTH = 512
# Import states a sensor reports, and the order the progress list shows them in.
STATES = ("failed", "running", "paused", "waiting", "pending", "complete", "disabled")
ERROR_LENGTH = 512
COUNT_LIMIT = 1 << 50
PROGRESS_LIMIT = 500
# Progress fields of sensors that import in later rounds after the scope total.
ROUND_FIELDS = {"round", "next_round_at"}
_DEFAULT = {"enabled": False, "lookback_days": 30, "paused": False, "version": 0, "updated_at": None}


class Throttled(Exception):
    """History uploads must wait; the response carries Retry-After."""

    def __init__(self, retry_after, message):
        super().__init__(message)
        self.retry_after = max(1, math.ceil(retry_after))
        self.message = message


def _stored(st, tenant_id, conn):
    rows = st.many(
        "SELECT enabled,lookback_days,paused,version,updated_at FROM tenant_history_import WHERE tenant_id=$1",
        tenant_id, conn=conn,
    )
    return rows[0] if rows else dict(_DEFAULT)


def max_lookback(st, tenant_id, conn=None):
    """The tenant's retention age, or 365 days when retention has no age limit."""
    rows = st.many("SELECT mode FROM tenant_telemetry_retention WHERE tenant_id=$1", tenant_id, conn=conn)
    mode = rows[0]["mode"] if rows else None
    return int(mode) if mode in ("7", "30", "90") else MAX_LOOKBACK_DAYS


def read(st, tenant_id, cfg, conn=None):
    current = _stored(st, tenant_id, conn)
    return {**current, "max_lookback_days": max_lookback(st, tenant_id, conn),
            "deployment_paused": cfg.history_import_paused}


def save(st, tenant_id, payload, actor, cfg):
    require(isinstance(payload, dict) and set(payload) == {"enabled", "lookback_days", "paused", "version"},
            "enabled, lookback_days, paused, and version are required")
    for name in ("enabled", "paused"):
        require(type(payload[name]) is bool, name + " must be a boolean")
    require(type(payload["version"]) is int and payload["version"] >= 0, "invalid version")
    with st.transaction() as conn:
        st.execute("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "history-import:" + tenant_id, conn=conn)
        current = read(st, tenant_id, cfg, conn)
        require(current["version"] == payload["version"], "History import settings changed. Refresh and try again.", 409)
        limit = current["max_lookback_days"]
        require(type(payload["lookback_days"]) is int and 1 <= payload["lookback_days"] <= limit,
                f"lookback_days must be an integer from 1 to {limit}, the telemetry retention period")
        updated = st.one(
            """INSERT INTO tenant_history_import(tenant_id,enabled,lookback_days,paused) VALUES($1,$2,$3,$4)
               ON CONFLICT(tenant_id) DO UPDATE SET enabled=EXCLUDED.enabled,lookback_days=EXCLUDED.lookback_days,
                 paused=EXCLUDED.paused,version=tenant_history_import.version+1,updated_at=clock_timestamp()
               RETURNING enabled,lookback_days,paused,version,updated_at""",
            tenant_id, payload["enabled"], payload["lookback_days"], payload["paused"], conn=conn,
        )
        if not updated["enabled"] or updated["paused"]:
            st.execute("DELETE FROM history_import_leases WHERE tenant_id=$1", tenant_id, conn=conn)
        before = {name: current[name] for name in ("enabled", "lookback_days", "paused")}
        st.execute(
            """INSERT INTO audit_log(id,tenant_id,actor_type,actor_id,actor_name,action,target_type,target_id,details)
               VALUES($1,$2,$3,$4,$5,'history_import.configure','history_import',$2,$6)""",
            new_id(), tenant_id, actor.get("type", "user"), actor.get("id", ""), actor.get("name", ""),
            Jsonb({"before": before, **{name: updated[name] for name in ("enabled", "lookback_days", "paused", "version")}}),
            conn=conn,
        )
    return {**updated, "max_lookback_days": limit, "deployment_paused": cfg.history_import_paused}


def _report(data):
    """The heartbeat's ``history_import`` report, or None from older sensors."""
    report = data.get("history_import")
    if report is None:
        return None
    require(isinstance(report, dict) and report.get("version") == 1
            and set(report) <= {"version", "homes", "lease", "status"},
            "history_import must be a version 1 object with homes, lease, and status")
    homes = report.get("homes", [])
    require(isinstance(homes, list) and len(homes) <= HOMES_LIMIT
            and all(isinstance(home, str) and 1 <= len(home) <= HOME_LENGTH and home.isprintable() for home in homes)
            and len(set(homes)) == len(homes),
            f"history_import.homes must list at most {HOMES_LIMIT} distinct printable paths")
    lease = report.get("lease")
    require(lease is None or lease in homes, "history_import.lease must be a reported home or null")
    return {"homes": homes, "lease": lease, "status": _status(report.get("status"), homes)}


def _count(value):
    return type(value) is int and 0 <= value < COUNT_LIMIT


def _moment(value):
    """A timezone-aware ISO time as UTC ``...Z``, None for null, or False when invalid."""
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 40:
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return False
        # Times at the ends of the range can overflow on conversion.
        return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except (ValueError, OverflowError):
        return False


def _status(status, homes):
    """Validated import progress, or None. Invalid progress is dropped and never
    affects the reported homes or the lease."""
    if not isinstance(status, dict) or not {"state"} <= set(status) <= {"state", "error", "queued_bytes", "scopes"}:
        return None
    error, queued, scopes = status.get("error", ""), status.get("queued_bytes", 0), status.get("scopes", [])
    if (status["state"] not in STATES or not isinstance(error, str) or not _count(queued)
            or not isinstance(scopes, list) or len(scopes) > len(homes) * len(HISTORY_PRODUCTS)):
        return None
    fields = {"home", "product", "files", "files_total", "events", "limited"}
    seen, clean = set(), []
    for scope in scopes:
        # Sensors with later rounds also report the round and when the next starts.
        if not isinstance(scope, dict) or set(scope) not in (fields, fields | ROUND_FIELDS):
            return None
        key = (scope["home"], scope["product"])
        if (scope["home"] not in homes or scope["product"] not in HISTORY_PRODUCTS or key in seen
                or not all(_count(scope[name]) for name in ("files", "files_total", "events"))
                or scope["files"] > scope["files_total"] or type(scope["limited"]) is not bool):
            return None
        item = {name: scope[name] for name in sorted(fields)}
        if "round" in scope:
            moment = _moment(scope["next_round_at"])
            if not _count(scope["round"]) or scope["round"] < 1 or moment is False:
                return None
            item.update(round=scope["round"], next_round_at=moment)
        seen.add(key)
        clean.append(item)
    error = "".join(char for char in error if char.isprintable())[:ERROR_LENGTH]
    return {"state": status["state"], "error": error, "queued_bytes": queued, "scopes": clean}


def heartbeat(st, sensor, data, cfg):
    """Record a sensor's reported homes and return its history import instructions.

    Older backends never send ``history_import``, so a sensor never imports
    history against a backend that cannot store it.
    """
    report = _report(data)
    tenant_id = str(sensor["tenant_id"])
    with st.transaction() as conn:
        setting = _stored(st, tenant_id, conn)
        if not setting["enabled"] or sensor.get("disabled"):
            return {"enabled": False}
        if report is not None:
            st.execute("DELETE FROM sensor_history_homes WHERE sensor_id=$1 AND NOT home=ANY($2::text[])",
                       sensor["id"], report["homes"], conn=conn)
            st.execute(
                """INSERT INTO sensor_history_homes(sensor_id,tenant_id,home)
                   SELECT $1,$2,home FROM unnest($3::text[]) home
                   ON CONFLICT(sensor_id,home) DO NOTHING""",
                sensor["id"], tenant_id, report["homes"], conn=conn,
            )
            if report["status"] is not None:
                status = report["status"]
                st.execute(
                    """INSERT INTO sensor_history_progress(sensor_id,tenant_id,state,error,queued_bytes,scopes)
                       VALUES($1,$2,$3,$4,$5,$6)
                       ON CONFLICT(sensor_id) DO UPDATE SET state=EXCLUDED.state,error=EXCLUDED.error,
                         queued_bytes=EXCLUDED.queued_bytes,scopes=EXCLUDED.scopes,reported_at=clock_timestamp()""",
                    sensor["id"], tenant_id, status["state"], status["error"], status["queued_bytes"],
                    Jsonb(status["scopes"]), conn=conn,
                )
        paused = setting["paused"] or cfg.history_import_paused
        wanted = report["lease"] if report is not None and not paused else None
        lease = _lease(st, sensor, tenant_id, wanted, cfg, conn)
        return {
            "enabled": True,
            "lookback_days": min(setting["lookback_days"], max_lookback(st, tenant_id, conn)),
            "paused": paused,
            "until": _boundaries(st, sensor, tenant_id, report["homes"], conn) if report else {},
            "lease": lease,
            # Sensors import only listed products; older sensors ignore the list.
            "products": list(HISTORY_PRODUCTS),
            # Sensors import later rounds after the scope total only from a
            # backend that admits each round's first record and its progress.
            "rounds": True,
        }


def _boundaries(st, sensor, tenant_id, homes, conn):
    """``until[home][product]``: the earliest live event for the product from
    any sensor on this device that reports the home. A product without one
    has no live capture yet, so its boundary is the current time."""
    if not homes:
        return {}
    rows = st.many(
        f"""SELECT h.home,p.product,min(p.first_live_at) AS until
            FROM sensors s
            JOIN sensor_history_homes h ON h.sensor_id=s.id
            JOIN sensor_live_products p ON p.sensor_id=s.id
            WHERE s.tenant_id=$1 AND {device_key_sql("s")}=$2
              AND h.home=ANY($3::text[])
            GROUP BY h.home,p.product""",
        tenant_id, device_key(st, sensor, conn), homes, conn=conn,
    )
    result = {}
    for row in rows:
        result.setdefault(row["home"], {})[row["product"]] = (
            row["until"].isoformat().replace("+00:00", "Z"))
    return result


def _lease(st, sensor, tenant_id, home, cfg, conn):
    """Grant or renew the lease for ``home``, or release the sensor's lease.

    A sensor holds at most one lease. A scope has at most one holder, and a
    tenant at most ``history_import_leases`` unexpired leases.
    """
    if home is None:
        st.execute("DELETE FROM history_import_leases WHERE sensor_id=$1", sensor["id"], conn=conn)
        return None
    # Serialize grants so the tenant limit and one holder per scope both hold.
    st.execute("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "history-lease:" + tenant_id, conn=conn)
    st.execute("DELETE FROM history_import_leases WHERE tenant_id=$1 AND expires_at<=clock_timestamp()",
               tenant_id, conn=conn)
    device = device_key(st, sensor, conn)
    st.execute("DELETE FROM history_import_leases WHERE sensor_id=$1 AND (device_key<>$2 OR home<>$3)",
               sensor["id"], device, home, conn=conn)
    holders = st.many(
        "SELECT sensor_id FROM history_import_leases WHERE tenant_id=$1 AND device_key=$2 AND home=$3",
        tenant_id, device, home, conn=conn,
    )
    if holders and str(holders[0]["sensor_id"]) != str(sensor["id"]):
        return None
    if not holders and st.scalar("SELECT count(*) FROM history_import_leases WHERE tenant_id=$1",
                                    tenant_id, conn=conn) >= cfg.history_import_leases:
        return None
    expires = st.scalar(
        """INSERT INTO history_import_leases(tenant_id,device_key,home,sensor_id,expires_at)
           VALUES($1,$2,$3,$4,clock_timestamp()+$5*interval '1 second')
           ON CONFLICT(tenant_id,device_key,home) DO UPDATE SET expires_at=EXCLUDED.expires_at
           RETURNING expires_at""",
        tenant_id, device, home, sensor["id"], LEASE_SECONDS, conn=conn,
    )
    return {"home": home, "expires_at": expires.isoformat().replace("+00:00", "Z"),
            "events_per_second": cfg.history_import_sensor_events,
            "bytes_per_second": cfg.history_import_sensor_bytes}


def admit_upload(st, sensor, count, cfg, capacity, recovered=0):
    """Charge ``count`` history and ``recovered`` events to the tenant's rate,
    before storing any.

    History raises 409 while history import is off and ``Throttled`` while it
    is paused. Recovered events need downtime recovery on (409 otherwise) and
    are not held by a history pause, but share the tenant rate, which raises
    ``Throttled`` when exhausted. ``capacity`` is at least the largest batch,
    so every batch can eventually pass.
    """
    if not count and not recovered:
        return
    from . import downtime_recovery

    tenant_id = str(sensor["tenant_id"])
    rate = cfg.history_import_tenant_rate
    capacity = max(rate, capacity)
    with st.transaction() as conn:
        if count:
            setting = _stored(st, tenant_id, conn)
            require(setting["enabled"], "history import is not enabled", 409)
            if setting["paused"] or cfg.history_import_paused:
                raise Throttled(PAUSED_RETRY_SECONDS, "history import is paused")
        downtime_recovery.admit(st, tenant_id, recovered, conn)
        count += recovered
        st.execute(
            """INSERT INTO history_import_rates(tenant_id,tokens,updated_at) VALUES($1,$2,clock_timestamp())
               ON CONFLICT DO NOTHING""",
            tenant_id, float(capacity), conn=conn,
        )
        row = st.one(
            """SELECT tokens,extract(epoch FROM clock_timestamp()-updated_at)::float8 AS elapsed
               FROM history_import_rates WHERE tenant_id=$1 FOR UPDATE""",
            tenant_id, conn=conn,
        )
        tokens = min(float(capacity), row["tokens"] + max(0.0, row["elapsed"]) * rate)
        if tokens < count:
            raise Throttled((count - tokens) / rate, "history import rate exceeded")
        st.execute("UPDATE history_import_rates SET tokens=$2,updated_at=clock_timestamp() WHERE tenant_id=$1",
                   tenant_id, tokens - count, conn=conn)


def progress(st, tenant_id):
    """Each sensor's latest reported import progress, with tenant totals.

    Sensors that report homes but no progress run a sensor version without
    progress reporting; they are listed as ``unreported``. The list shows the
    first ``PROGRESS_LIMIT`` sensors, failed and running first.
    """
    joined = "sensors s LEFT JOIN sensor_history_progress p ON p.sensor_id=s.id"
    listed = """s.tenant_id=$1 AND s.deleted_at IS NULL
        AND (p.sensor_id IS NOT NULL OR EXISTS (SELECT 1 FROM sensor_history_homes h WHERE h.sensor_id=s.id))"""
    rows = st.many(
        f"""SELECT s.id::text AS sensor_id,s.hostname,s.username,s.os,
                   coalesce((SELECT a.version FROM sensor_activity a WHERE a.sensor_id=s.id),'') AS version,
                   (SELECT a.last_heartbeat_at FROM sensor_activity a WHERE a.sensor_id=s.id) AS last_heartbeat_at,
                   coalesce(p.state,'unreported') AS state,coalesce(p.error,'') AS error,
                   coalesce(p.queued_bytes,0) AS queued_bytes,coalesce(p.scopes,'[]'::jsonb) AS scopes,
                   p.reported_at,
                   (SELECT jsonb_build_object('home',l.home,'expires_at',l.expires_at) FROM history_import_leases l
                     WHERE l.sensor_id=s.id AND l.expires_at>clock_timestamp()) AS lease
            FROM {joined} WHERE {listed}
            ORDER BY array_position($2::text[],coalesce(p.state,'unreported')),s.hostname,s.id
            LIMIT $3""",
        tenant_id, [*STATES, "unreported"], PROGRESS_LIMIT + 1,
    )
    states = {row["state"]: row["sensors"] for row in st.many(
        f"SELECT coalesce(p.state,'unreported') AS state,count(*) AS sensors FROM {joined} WHERE {listed} GROUP BY 1",
        tenant_id)}
    sums = st.one(
        f"""SELECT coalesce(sum((e->>'files')::bigint),0) AS files,
                   coalesce(sum((e->>'files_total')::bigint),0) AS files_total,
                   coalesce(sum((e->>'events')::bigint),0) AS events
            FROM {joined} CROSS JOIN LATERAL jsonb_array_elements(p.scopes) e WHERE {listed}""",
        tenant_id,
    )
    return {
        "sensors": [dict(row) for row in rows[:PROGRESS_LIMIT]],
        "truncated": len(rows) > PROGRESS_LIMIT,
        "totals": {"sensors": sum(states.values()), "states": states,
                   **{name: int(sums[name]) for name in ("files", "files_total", "events")}},
    }
