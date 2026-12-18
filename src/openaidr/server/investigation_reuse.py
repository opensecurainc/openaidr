"""Coalesce identical authorized captured inputs before any paid submission."""

from datetime import timezone

from psycopg.types.json import Jsonb

from .model import public


def fingerprint(job, request, wire):
    value = dict(request)
    del value["request_id"], value["deadline_at"]
    target = value["target"] = dict(request["target"])
    snapshot = target.pop("snapshot_id")
    del target["revision"]
    history = value.get("history")
    if history is not None:
        # The captured records, coverage and session times must still match.
        # The original report retains its original finite context window.
        history = value["history"] = dict(history)
        del history["start_at"], history["end_at"]
        history["sessions"] = [
            {**session, "snapshot_id": None} if session["snapshot_id"] == snapshot else session
            for session in history["sessions"]
        ]
    scope = {key: public(job[key]) for key in ("sensor_id", "owner_user_id", "session_id",
        "registration_id", "configuration", "settings_version", "protocol_version")}
    # Stable across retries; reuse never spans more than one UTC calendar day.
    scope["day"] = job["created_at"].astimezone(timezone.utc).date().isoformat()
    return wire.digest(dict(version=1, scope=scope, input=value))


def resolve(st, c, connection, digest):
    """Return True for pending or reused work, False when a new submission is needed.

    Capture has already locked and checked all current evidence authority. The
    key also binds the exact same session, owner, sensor and history identities.
    Only a completed analysis is copied, with its original scope intact.
    """
    job, attempt, conn = c["job"], c["attempt"], c["conn"]
    rows = st.many("""SELECT a.id,a.report,a.state,j.state AS job_state
        FROM session_investigation_submissions b
        JOIN session_investigation_attempts a ON a.id=b.attempt_id AND a.tenant_id=b.tenant_id
        JOIN session_investigation_jobs j ON j.id=a.job_id AND j.tenant_id=a.tenant_id
        WHERE b.tenant_id=$1 AND b.origin=$2 AND b.dedup_sha256=$3 AND NOT b.dedup_retired""",
        job["tenant_id"], connection.origin, digest, conn=conn)
    if not rows:
        return False
    source = rows[0]
    if source["job_state"] in ("queued", "running"):
        return True
    if (source["job_state"] != "completed" or source["state"] != "completed"
            or (source["report"] or {}).get("status") not in ("finding", "no_finding")):
        # Keep the original binding and receipts. Release only the unique
        # input slot, in the same transaction that captures the retry.
        st.execute("""UPDATE session_investigation_submissions SET dedup_retired=true
            WHERE tenant_id=$1 AND attempt_id=$2""", job["tenant_id"], source["id"], conn=conn)
        return False
    result = Jsonb(dict(source_attempt_id=source["id"]))
    st.execute("""UPDATE session_investigation_attempts SET source_attempt_id=$2,state='released',
        report=$3,result=$4,completed_at=$5 WHERE id=$1 AND state='reserved' AND dispatched_at IS NULL""",
        attempt["id"], source["id"], Jsonb(source["report"]), result, c["now"], conn=conn)
    st.execute("""UPDATE session_investigation_jobs SET state='completed',result=$2,completed_at=$3,
        claim_token=NULL,lease_deadline=NULL WHERE id=$1""", job["id"], result, c["now"], conn=conn)
    return True
