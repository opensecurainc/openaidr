"""Decide whether sensors recover activity they missed while stopped.

A sensor that was stopped reads the agent transcripts written during its
downtime window and uploads those records with ``evidence.origin:
"recovered"``. Recovery is off until an IT admin enables it.
The heartbeat tells the sensor whether to recover activity and report gaps.
"""

from psycopg.types.json import Jsonb

from .httpx import require
from .store import new_id

# Products whose hook or OTel capture a sensor recovers from transcripts.
# Collector products (Kiro, Cowork) recover through their own initial poll.
PRODUCTS = ("claude-code", "codex-cli", "workbuddy")
# A longer window is recovered only for its most recent part.
MAX_HOURS = 168
# Recovered activity that arrives later than this is no longer current, so
# its findings are historical and send no notifications.
STALE_HOURS = 24
WINDOW_LIMIT = 50
_DEFAULT = {"enabled": False, "version": 0, "updated_at": None}


def read(st, tenant_id, conn=None):
    rows = st.many("SELECT enabled,version,updated_at FROM tenant_downtime_recovery WHERE tenant_id=$1",
                   tenant_id, conn=conn)
    return dict(rows[0]) if rows else dict(_DEFAULT)


def save(st, tenant_id, payload, actor):
    require(isinstance(payload, dict) and set(payload) == {"enabled", "version"}, "enabled and version are required")
    require(type(payload["enabled"]) is bool, "enabled must be a boolean")
    require(type(payload["version"]) is int and payload["version"] >= 0, "invalid version")
    with st.transaction() as conn:
        st.execute("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "downtime-recovery:" + tenant_id, conn=conn)
        current = read(st, tenant_id, conn)
        require(current["version"] == payload["version"],
                "Downtime recovery settings changed. Refresh and try again.", 409)
        updated = st.one(
            """INSERT INTO tenant_downtime_recovery(tenant_id,enabled) VALUES($1,$2)
               ON CONFLICT(tenant_id) DO UPDATE SET enabled=EXCLUDED.enabled,
                 version=tenant_downtime_recovery.version+1,updated_at=clock_timestamp()
               RETURNING enabled,version,updated_at""",
            tenant_id, payload["enabled"], conn=conn,
        )
        st.execute(
            """INSERT INTO audit_log(id,tenant_id,actor_type,actor_id,actor_name,action,target_type,target_id,details)
               VALUES($1,$2,$3,$4,$5,'downtime_recovery.configure','downtime_recovery',$2,$6)""",
            new_id(), tenant_id, actor.get("type", "user"), actor.get("id", ""), actor.get("name", ""),
            Jsonb({"before": {"enabled": current["enabled"]}, "enabled": updated["enabled"],
                   "version": updated["version"]}),
            conn=conn,
        )
    return dict(updated)


def heartbeat(st, sensor):
    """The heartbeat's ``downtime_recovery`` instructions.

    A disabled sensor recovers nothing: activity while the backend had it
    disabled is never recovered."""
    setting = read(st, str(sensor["tenant_id"]))
    return {"enabled": bool(setting["enabled"] and not sensor.get("disabled")),
            "max_hours": MAX_HOURS, "products": list(PRODUCTS)}


def admit(st, tenant_id, count, conn):
    """Recovered uploads need the setting on; 409 tells the sensor to stop."""
    if count:
        require(read(st, tenant_id, conn)["enabled"], "downtime recovery is not enabled", 409)


def windows(st, tenant_id, sensor_id):
    """A sensor's most recent downtime windows, newest first."""
    require(st.scalar("SELECT EXISTS(SELECT 1 FROM sensors WHERE id=$1 AND tenant_id=$2)", sensor_id, tenant_id),
            "sensor not found", 404)
    rows = st.many(
        """SELECT covered_until,resumed_at,received_at FROM sensor_downtime_windows
           WHERE tenant_id=$1 AND sensor_id=$2 ORDER BY covered_until DESC LIMIT $3""",
        tenant_id, sensor_id, WINDOW_LIMIT,
    )
    return {"items": [dict(row) for row in rows], "limit": WINDOW_LIMIT}
