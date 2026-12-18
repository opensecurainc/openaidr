"""Analyst requests to investigate one ordinary session.

Risk-budget selection only considers recent, live sessions. An analyst can
ask for an investigation of any other ordinary session, such as one imported
from agent history. The request marks the session for finalization; the
detection worker then queues a job with routing reason ``analyst_request``.
Worker readiness, authorization, time, token, cost, credit, and concurrency
limits still apply.
"""

from psycopg.types.json import Jsonb

from . import session_aggregation as aggregation, session_ownership
from .httpx import require
from .store import new_id

OPEN_STATES = ("queued", "running")


def pending(st, tenant_id, session_id, conn):
    """True while a request has no job yet."""
    return bool(st.many(
        "SELECT 1 FROM analyst_investigation_requests WHERE tenant_id=$1 AND session_id=$2 AND job_id IS NULL",
        tenant_id, session_id, conn=conn,
    ))


def fulfilled(st, tenant_id, session_id, job_id, conn):
    st.execute(
        """UPDATE analyst_investigation_requests SET job_id=$3
           WHERE tenant_id=$1 AND session_id=$2 AND job_id IS NULL""",
        tenant_id, session_id, job_id, conn=conn,
    )


def _evidence_job(st, tenant_id, session_id, settings, conn):
    """The job for the session's current snapshot, unless its evidence changed since."""
    rows = st.many(
        """SELECT j.id FROM ordinary_session_detection d
           JOIN session_investigation_jobs j ON j.tenant_id=d.tenant_id AND j.session_id=d.session_id
             AND j.snapshot_id=d.snapshot_id AND j.detector_config_version=$3
           WHERE d.tenant_id=$1 AND d.session_id=$2 AND d.settings_version=$4
             AND j.state IN ('queued','running','completed')
             AND NOT EXISTS(SELECT 1 FROM ordinary_session_input_dirty i
                            WHERE i.tenant_id=d.tenant_id AND i.session_id=d.session_id)
           ORDER BY j.created_at DESC LIMIT 1""",
        tenant_id, session_id, settings["detector_config_version"], settings["version"], conn=conn,
    )
    return rows[0]["id"] if rows else None


def request(st, tenant_id, session_id, actor, *, customer=False):
    read = aggregation.get_settings
    if customer:
        from .investigation_settings import read
    with st.transaction() as conn:
        settings = read(st, tenant_id, conn)
        require(settings["enabled"], "session investigations are disabled for this tenant", 409)
        session = st.one("SELECT * FROM agent_sessions WHERE tenant_id=$1 AND id=$2 FOR UPDATE",
                         tenant_id, session_id, conn=conn)
        require(session["registration_id"] is None,
                "managed sessions are investigated through their registration", 409)
        st.one("""SELECT id FROM tenant_users WHERE tenant_id=$1 AND id=$2 AND status='active'
                  AND 'security_analyst'=ANY(roles) FOR SHARE""", tenant_id, actor.get("id"), conn=conn)
        session_ownership._active_sensor(st, {"tenant_id": tenant_id, "id": session["sensor_id"]}, conn)
        current = st.many(
            """SELECT r.requested_at,r.job_id,j.state FROM analyst_investigation_requests r
               LEFT JOIN session_investigation_jobs j ON j.id=r.job_id AND j.tenant_id=r.tenant_id
               WHERE r.tenant_id=$1 AND r.session_id=$2 FOR UPDATE OF r""",
            tenant_id, session_id, conn=conn,
        )
        if current and (current[0]["job_id"] is None or current[0]["state"] in OPEN_STATES):
            # Repeating a request while it is pending or running changes nothing.
            return {"session_id": session_id, "requested_at": current[0]["requested_at"],
                    "job_id": current[0]["job_id"]}
        existing = _evidence_job(st, tenant_id, session_id, settings, conn)
        if existing is not None:
            # The same evidence and detector configuration were already
            # investigated or are queued; a request never pays for them twice.
            return {"session_id": session_id,
                    "requested_at": current[0]["requested_at"] if current else None, "job_id": existing}
        row = st.one(
            """INSERT INTO analyst_investigation_requests(session_id,tenant_id,requested_by) VALUES($1,$2,$3)
               ON CONFLICT(session_id) DO UPDATE SET requested_by=EXCLUDED.requested_by,
                 requested_at=clock_timestamp(),job_id=NULL
               RETURNING requested_at,job_id""",
            session_id, tenant_id, actor["id"], conn=conn,
        )
        st.execute("INSERT INTO ordinary_session_input_dirty(tenant_id,session_id) VALUES($1,$2)",
                   tenant_id, session_id, conn=conn)
        st.execute(
            """INSERT INTO audit_log(id,tenant_id,actor_type,actor_id,actor_name,action,target_type,target_id,details)
               VALUES($1,$2,'user',$3,$4,'session-detection.investigation-request','session',$5,$6)""",
            new_id(), tenant_id, actor["id"], actor.get("name", ""), session_id,
            Jsonb({"history_only": session["history_only"]}), conn=conn,
        )
    return {"session_id": session_id, "requested_at": row["requested_at"], "job_id": row["job_id"]}
