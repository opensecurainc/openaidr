"""Read-only analyst queues over the existing retained session case rows."""

from datetime import timedelta
from itertools import pairwise
from uuid import UUID

from psycopg.types.json import Jsonb

from . import case_brief, risk_cases, risk_review
from .httpx import require, uuid_param
from .session_aggregation import get_settings
from .session_operator import _json_safe, _uuid


PENDING_PEAK_THRESHOLD = 80
COVERAGE_WINDOW_DAYS = 7
CLOSED_WINDOW_DAYS = 30
SEVERITIES = ("critical", "high", "medium", "low", "informational")


def _groups(st, tenant, rows, conn):
    if not rows:
        return []
    # Only identity and peak are needed by the shared repeat grouping. Keep the
    # original CASE_ROWS payloads, including fields added by other projections.
    population = """WITH filtered AS (
        SELECT c.*,p.peak FROM risk_cases c
        JOIN jsonb_to_recordset($2) AS p(id uuid,peak double precision) ON p.id=c.id
        WHERE c.tenant_id=$1)"""
    return st.many(risk_cases._repeat_members(population) + """
        SELECT id,repeat_id,repeat_rank,occurrence_count,first_opened_at,last_opened_at FROM members""",
        tenant, Jsonb([dict(id=str(r["id"]), peak=r["peak"]) for r in rows]), conn=conn)


def _severity(st, tenant, rows, conn):
    by_id = {r["id"]: r for r in rows}
    for row in rows:
        row["severity"] = None
    for item in st.many("""SELECT cj.case_id,array_agg(DISTINCT f->>'severity') AS severities
        FROM risk_case_jobs cj JOIN session_investigation_jobs j
            ON j.id=cj.job_id AND j.tenant_id=cj.tenant_id
        JOIN LATERAL (SELECT state,report FROM session_investigation_attempts a
            WHERE a.job_id=j.id AND a.tenant_id=j.tenant_id ORDER BY ordinal DESC LIMIT 1) a ON true
        CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(a.report->'findings')='array'
            THEN a.report->'findings' ELSE '[]'::jsonb END) f
        WHERE cj.tenant_id=$1 AND cj.case_id=ANY($2::uuid[]) AND j.state='completed' AND a.state='completed'
        GROUP BY cj.case_id""", tenant, list(by_id), conn=conn):
        by_id[item["case_id"]]["severity"] = next((s for s in SEVERITIES if s in item["severities"]), None)


def _coverage(st, tenant, until, conn):
    row = st.one("""WITH selected AS (
        SELECT COALESCE(j.session_id,s.id,j.registration_id) AS subject,
            j.state='completed' AND a.state='completed' AND a.report IS NOT NULL AS investigated
        FROM session_investigation_jobs j
        LEFT JOIN agent_sessions s ON s.registration_id=j.registration_id AND s.tenant_id=j.tenant_id
        LEFT JOIN LATERAL (SELECT state,report FROM session_investigation_attempts a
            WHERE a.job_id=j.id AND a.tenant_id=j.tenant_id ORDER BY ordinal DESC LIMIT 1) a ON true
        WHERE j.tenant_id=$1 AND j.created_at >= $2 AND j.created_at <= $3
    ), sessions AS (SELECT subject,bool_or(investigated) AS investigated FROM selected GROUP BY subject)
    SELECT count(*) AS flagged_sessions,count(*) FILTER(WHERE investigated) AS investigated_sessions,
        count(*) FILTER(WHERE NOT COALESCE(investigated,false)) AS waiting_sessions,
        count(*) FILTER(WHERE subject IS NULL) AS unknown FROM sessions""",
        tenant, until - timedelta(days=COVERAGE_WINDOW_DAYS), until, conn=conn)
    return None if row.pop("unknown") else dict(window_days=COVERAGE_WINDOW_DAYS, **row)


def _matches(row, search):
    text = " ".join(str(row.get(key) or "") for key in ("title", "summary", "reported_user", "hostname"))
    text += " " + " ".join(row["accounts"])
    number = row.get("number")
    return (search in text.lower() or number is not None
            and str(number) == search.removeprefix("c-"))


def _integer(value, name, maximum):
    require(isinstance(value, str) and value.isascii() and value.isdigit(), "invalid " + name)
    value = value.lstrip("0") or "0"
    require(len(value) <= len(str(maximum)), "invalid " + name)
    result = int(value)
    require(result <= maximum, "invalid " + name)
    return result


def _order(row):
    severity = row.get("severity")
    return (SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES),
            -(row["peak"] if row["peak"] is not None else -1),
            -(row.get("last_opened_at") or row["opened_at"]).timestamp(), str(row["id"]))


def listing(st, tenant, query):
    require(set(query) <= {"queue", "q", "severity", "offset", "limit", "repeat_of", "after"}, "unknown queue parameter")
    queue = query.get("queue", "attention")
    require(queue in ("attention", "investigating", "closed"), "invalid queue")
    search = query.get("q", "")
    require(isinstance(search, str) and len(search) <= 200, "search must be at most 200 characters")
    severity = query.get("severity")
    require("severity" not in query or severity in SEVERITIES, "invalid severity")
    offset = _integer(query.get("offset", "0"), "offset", 1000000)
    limit = _integer(query.get("limit", "20"), "limit", 50)
    require(limit >= 1, "invalid limit")
    repeat_of = _uuid(query["repeat_of"]) if "repeat_of" in query else None
    require(not repeat_of or queue == "attention", "repeat_of requires the attention queue")
    after = str(UUID(uuid_param(query["after"], "case id"))) if "after" in query else None
    with risk_cases._read(st) as conn:
        until = st.scalar("SELECT now()", conn=conn)
        since = until - timedelta(days=CLOSED_WINDOW_DAYS)
        rows = st.many(risk_cases.CASE_ROWS + """ AND c.kind='sessions' AND c.archived_at IS NULL
            AND (c.outcome='review' OR c.closed_at >= $2) AND c.opened_at <= $3""",
            tenant, since, until, conn=conn)
        risk_review.decorate(st, tenant, rows, conn)
        _severity(st, tenant, rows, conn)
        opened = [r for r in rows if r["outcome"] == "review"]
        expected = [r for r in opened if r["routing_status"] == "confirmed"
                    and r["review_routing"]["kind"] == "expected_test"]
        expected_ids = {r["id"] for r in expected}
        attention = [r for r in opened if r["id"] not in expected_ids and
                     (r["workflow_state"] == "review" or r["workflow_state"] == "investigating"
                      and r["peak"] is not None and r["peak"] >= PENDING_PEAK_THRESHOLD)]
        investigating = [r for r in opened if r["workflow_state"] == "investigating"]
        closed = [r for r in rows if r["outcome"] in ("tp", "fp") and since <= r["closed_at"] <= until]
        members = _groups(st, tenant, attention, conn)
        counts = dict(attention=sum(m["repeat_rank"] == 1 for m in members), investigating=len(investigating),
                      expected_test_cases=len(expected), expected_test_runs=len({r["review_routing"]["run"] for r in expected}),
                      closed=len(closed), closed_tp=sum(r["outcome"] == "tp" for r in closed),
                      closed_fp=sum(r["outcome"] == "fp" for r in closed))
        selected = {"attention": attention, "investigating": investigating, "closed": closed}[queue]
        selected = [r for r in selected if (not severity or r["severity"] == severity)
                    and (not search or _matches(r, search.lower()))]
        result = {}
        if queue == "attention":
            if search or severity:
                members = _groups(st, tenant, selected, conn)
            anchor = next((m["repeat_id"] for m in members if str(m["id"]) == repeat_of), None) if repeat_of else None
            require(not repeat_of or anchor is not None, "Case is not in the selected review queue.", 404)
            metadata = {m["id"]: m for m in members if (m["repeat_id"] == anchor if repeat_of else m["repeat_rank"] == 1)}
            if after and not repeat_of:
                group = next((m["repeat_id"] for m in members if str(m["id"]) == after), None)
                after = next((str(m["id"]) for m in metadata.values() if m["repeat_id"] == group), after)
            case_total = len(selected)
            selected = [{**r, **{k: metadata[r["id"]][k] for k in
                         ("occurrence_count", "first_opened_at", "last_opened_at")}}
                        for r in selected if r["id"] in metadata]
            result.update(grouped=repeat_of is None, case_total=len(selected) if repeat_of else case_total)
            if repeat_of:
                result["repeat_of"] = repeat_of
        selected.sort(key=(lambda r: (-r["closed_at"].timestamp(), str(r["id"]))) if queue == "closed" else _order)
        if after:
            next_row = next((following for row, following in pairwise(selected) if str(row["id"]) == after), None)
            return {"next_case_id": str(next_row["id"]) if next_row else None}
        settings = get_settings(st, tenant, conn)
        items = selected[offset:offset + limit]
        case_brief.attach_short(st, tenant, items, conn)
        for row in items:
            row["pending"] = row["workflow_state"] == "investigating"
            risk_cases._waiting(st, tenant, row, settings, conn)
        return _json_safe(dict(queue=queue, items=items, total=len(selected), offset=offset, limit=limit,
                               counts=counts, coverage=_coverage(st, tenant, until, conn),
                               since=since, until=until, **result))
