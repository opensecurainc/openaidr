"""Queries for evaluating imported agent history apart from live detection.

The live detection cursor reads events in arrival order and skips imported
history. Here a second per-tenant cursor queues each session that received
history. Once no new history has arrived for a session for a settle period,
the engine replays the whole session: imported events in source order by
stream, sequence, and part, then live events in arrival order, so rule state
for a session that spans the live boundary includes its history.
"""

from . import _sql as sql

ORIGIN = "body->'evidence'->>'origin'='history'"
_ZERO = "00000000-0000-0000-0000-000000000000"


def queue_sessions(st, tenant_id, limit):
    """Queue sessions for up to ``limit`` newly arrived history events."""
    with st.transaction() as conn:
        rows = st.many("SELECT last_received_at,last_event_id FROM detect_history_cursors WHERE tenant_id=$1",
                       tenant_id, conn=conn)
        after = (rows[0]["last_received_at"], rows[0]["last_event_id"]) if rows else (None, _ZERO)
        events = st.many(
            f"""SELECT id,session_id,kind,received_at FROM events
                WHERE tenant_id=$1 AND {ORIGIN}
                  AND ($2::timestamptz IS NULL OR (received_at,id)>($2,$3::uuid))
                ORDER BY received_at,id LIMIT $4""",
            tenant_id, after[0], after[1], limit, conn=conn,
        )
        if not events:
            return 0
        latest = {}
        for event in events:
            if event["session_id"] and event["kind"] != "sensor":
                session = event["session_id"]
                latest[session] = max(latest.get(session, event["received_at"]), event["received_at"])
        for session_id, received in latest.items():
            st.execute(
                """INSERT INTO detect_history_sessions(tenant_id,session_id,last_received_at) VALUES($1,$2,$3)
                   ON CONFLICT(tenant_id,session_id) DO UPDATE SET
                     last_received_at=GREATEST(detect_history_sessions.last_received_at,EXCLUDED.last_received_at)""",
                tenant_id, session_id, received, conn=conn,
            )
        last = events[-1]
        st.execute(
            """INSERT INTO detect_history_cursors(tenant_id,last_received_at,last_event_id) VALUES($1,$2,$3)
               ON CONFLICT(tenant_id) DO UPDATE SET last_received_at=EXCLUDED.last_received_at,
                 last_event_id=EXCLUDED.last_event_id,updated_at=clock_timestamp()""",
            tenant_id, last["received_at"], last["id"], conn=conn,
        )
        return len(events)


def settled_sessions(st, tenant_id, settle_seconds, limit):
    return st.many(
        """SELECT session_id,last_received_at FROM detect_history_sessions
           WHERE tenant_id=$1 AND last_received_at<=clock_timestamp()-$2*interval '1 second'
           ORDER BY last_received_at,session_id LIMIT $3""",
        tenant_id, settle_seconds, limit,
    )


def history_page(st, tenant_id, session_id, after, limit):
    """Imported events in source order, after ``after`` (stream, sequence, part, time, id)."""
    return st.many(
        f"""SELECT {sql.eventColumns},evidence_stream,evidence_sequence,evidence_part FROM events
            WHERE tenant_id=$1 AND session_id=$2 AND kind<>'sensor' AND {ORIGIN}
              AND ($3::text IS NULL OR (evidence_stream COLLATE "C",evidence_sequence,evidence_part,time,id)
                   >($3 COLLATE "C",$4::bigint,$5::bigint,$6::timestamptz,$7::uuid))
            ORDER BY evidence_stream COLLATE "C",evidence_sequence,evidence_part,time,id LIMIT $8""",
        tenant_id, session_id, *(after or (None, None, None, None, None)), limit,
    )


def live_page(st, tenant_id, session_id, after, limit):
    """Live events in arrival order, after ``after`` (received_at, id)."""
    return st.many(
        f"""SELECT {sql.eventColumns} FROM events
            WHERE tenant_id=$1 AND session_id=$2 AND kind<>'sensor'
              AND ({ORIGIN}) IS NOT TRUE
              AND ($3::timestamptz IS NULL OR (received_at,id)>($3,$4::uuid))
            ORDER BY received_at,id LIMIT $5""",
        tenant_id, session_id, *(after or (None, None)), limit,
    )


def defer(st, tenant_id, session_id, queued_at):
    """Requeue a failure for another settle period unless new history already did so."""
    st.execute(
        """UPDATE detect_history_sessions SET last_received_at=clock_timestamp()
           WHERE tenant_id=$1 AND session_id=$2 AND last_received_at=$3""",
        tenant_id, session_id, queued_at,
    )


def finish(st, tenant_id, session_id, queued_at):
    """Remove a replayed session unless more history arrived meanwhile."""
    st.execute(
        "DELETE FROM detect_history_sessions WHERE tenant_id=$1 AND session_id=$2 AND last_received_at=$3",
        tenant_id, session_id, queued_at,
    )
