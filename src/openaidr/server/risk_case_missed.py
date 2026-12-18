"""Analyst-reported session cases without paid investigation admission."""

from psycopg.types.json import Jsonb

from .httpx import require, uuid_param
from .ingest_evidence import text_issue
from .store import new_id


FIELDS = """CASE WHEN missed.id IS NOT NULL THEN 'analyst_report' END AS source,
       to_jsonb(missed) AS analyst_report,"""
JOIN = """LEFT JOIN LATERAL (
    SELECT id,session_id,description,reporter_id,reporter_name,reported_at
    FROM risk_case_missed_reports WHERE tenant_id=c.tenant_id AND case_id=c.id
    ORDER BY reported_at DESC,id DESC LIMIT 1
) missed ON true"""


def report(st, tenant, data, actor):
    from .risk_cases import _archive, detail

    require(set(data) == {"session_id", "description"}, "provide session_id and description")
    session_id = uuid_param(data["session_id"], "session id")
    description = data["description"]
    require(isinstance(description, str) and 1 <= len(description) <= 2000
            and description.strip() and not text_issue(description),
            "description must be nonblank Unicode text of at most 2000 characters without null characters")
    with st.transaction() as conn:
        # Use the same subject as attach_risk_cases: managed jobs reference the
        # registration, ordinary jobs reference the session. Retain the session
        # while recording the report so deletion cannot leave an orphan case.
        session = st.one("""SELECT id,registration_id,product FROM agent_sessions
            WHERE tenant_id=$1 AND id=$2 FOR SHARE""", tenant, session_id, conn=conn)
        session_id = session["id"]
        candidate = new_id()
        case = st.one("""INSERT INTO risk_cases(id,tenant_id,kind,subject_key,identity_kind,identity_pending,product,opened_at)
            VALUES($1,$2,'sessions',$3,'unknown',true,$4,clock_timestamp())
            ON CONFLICT(tenant_id,kind,subject_key) WHERE outcome='review'
            DO UPDATE SET updated_at=risk_cases.updated_at RETURNING id,archived_at,version""",
            candidate, tenant, session["registration_id"] or session_id, session["product"], conn=conn)
        created = case["id"] == candidate
        if case["archived_at"] is not None:
            _archive(st, tenant, case, False, actor, conn)
        report_id = new_id()
        st.execute("""INSERT INTO risk_case_missed_reports(
            id,tenant_id,case_id,session_id,description,reporter_id,reporter_name)
            VALUES($1,$2,$3,$4,$5,$6,$7)""", report_id, tenant, case["id"], session_id,
            description, actor["id"], actor.get("name", ""), conn=conn)
        st.execute("""INSERT INTO audit_log(id,tenant_id,actor_type,actor_id,actor_name,action,target_type,target_id,details)
            VALUES($1,$2,'user',$3,$4,'risk-case.missed','risk_case',$5,$6)""",
            new_id(), tenant, actor["id"], actor.get("name", ""), case["id"],
            Jsonb(dict(report_id=report_id, session_id=session_id, description=description,
                       source="analyst_report", created=created)), conn=conn)

    return {**detail(st, tenant, case["id"]), "created": created, "report_id": report_id}
