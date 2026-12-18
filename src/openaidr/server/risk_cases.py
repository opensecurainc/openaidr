"""Analyst cases over retained investigation snapshots and reported identities."""

from .customer_views import investigation_report

from contextlib import contextmanager
from datetime import date, datetime, time, timedelta, timezone
from hashlib import sha256
from html import escape
import json
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from psycopg.types.json import Jsonb

from . import risk_activity, detection_selection, investigation_admission, detection_eligibility, case_brief, case_activity, risk_case_verdicts
from .httpx import require
from . import risk_case_missed
from .risk_case_numbers import search_number
from .session_aggregation import get_settings
from .session_operator import _json_safe, _read as _read_snapshot, _uuid
from .store import Conflict, new_id

OUTCOMES = {"review": "Under review", "tp": "True positive", "fp": "False positive"}
PAGE_SIZE = 5
ARCHIVE_ELIGIBLE = """NOT EXISTS (SELECT 1 FROM risk_case_missed_reports m
    WHERE m.case_id=c.id AND m.tenant_id=c.tenant_id)
    AND EXISTS (SELECT 1 FROM risk_case_jobs cj
        WHERE cj.case_id=c.id AND cj.tenant_id=c.tenant_id)
    AND NOT EXISTS (SELECT 1 FROM risk_case_jobs cj
        JOIN session_investigation_jobs j ON j.id=cj.job_id AND j.tenant_id=cj.tenant_id
        WHERE cj.case_id=c.id AND cj.tenant_id=c.tenant_id AND j.state NOT IN ('inconclusive','superseded'))
    AND NOT EXISTS (SELECT 1 FROM risk_case_jobs cj JOIN findings f
        ON f.investigation_job_id=cj.job_id AND f.tenant_id=cj.tenant_id
        WHERE cj.case_id=c.id AND cj.tenant_id=c.tenant_id)
    AND NOT EXISTS (SELECT 1 FROM risk_case_jobs cj
        JOIN session_investigation_attempts a ON a.job_id=cj.job_id AND a.tenant_id=cj.tenant_id
        JOIN findings f ON f.investigation_attempt_id=a.source_attempt_id AND f.tenant_id=cj.tenant_id
        WHERE cj.case_id=c.id AND cj.tenant_id=c.tenant_id)"""

# Scores always come from the case's retained snapshots, never today's live
# session aggregate. User cases collect reports; they do not invent a new model
# conclusion or grant the investigator access to another user's evidence.
CASE_ROWS = f"""
SELECT c.id,c.number,c.kind,c.identity_kind,c.reported_user,c.hostname,c.product,c.accounts,c.outcome,
       c.fp_reason,c.verdict_note,
       c.opened_at,c.updated_at,c.closed_at,c.version,c.archived_at,c.review_routing,
       {risk_case_missed.FIELDS}
       totals.routing_inputs,totals.routing_conflict,
       ({ARCHIVE_ELIGIBLE}) AS archive_eligible,
       totals.peak::double precision AS peak,totals.session_count,totals.history_sessions,totals.device_count,totals.report_count,
       CASE WHEN c.archived_at IS NOT NULL THEN 'archived' WHEN c.outcome<>'review' THEN 'closed'
            WHEN totals.pending>0 AND NOT totals.incident AND NOT totals.incomplete AND NOT totals.urgent AND totals.finished=0
            THEN 'investigating' ELSE 'review' END AS workflow_state,
       CASE WHEN totals.active>0 AND totals.expected=totals.active AND NOT totals.incident AND NOT totals.incomplete THEN 'expected_test'
            WHEN totals.test_clues>0 THEN 'possible_test' ELSE 'unknown' END AS exercise_assessment,
       totals.incomplete AS investigation_incomplete,totals.queued_jobs,
       CASE WHEN totals.running>0 THEN 'running' ELSE NULL END AS waiting_reason,
       COALESCE(NULLIF(latest.report->>'title',''),latest.report->'findings'->0->>'title',
                CASE WHEN missed.id IS NOT NULL THEN 'Analyst-reported incident' ELSE 'Session investigation' END) AS title,
       COALESCE(latest.report->>'summary',missed.description,'Investigation has not produced a report yet.') AS summary
FROM risk_cases c
{risk_case_missed.JOIN}
JOIN LATERAL (
    SELECT max(s.risk_max) AS peak,
           greatest(count(DISTINCT COALESCE(j.session_id,j.registration_id)),CASE WHEN missed.id IS NULL THEN 0 ELSE 1 END) AS session_count,
           count(DISTINCT hs.id) AS history_sessions,
           greatest(count(DISTINCT j.sensor_id),CASE WHEN missed.id IS NULL THEN 0 ELSE 1 END) AS device_count,count(*) AS report_count,
           count(*) FILTER(WHERE j.state<>'superseded') AS active,
           count(*) FILTER(WHERE j.state IN ('queued','running')) AS pending,
           count(*) FILTER(WHERE j.state='completed') AS finished,
           count(*) FILTER(WHERE j.state='running') AS running,
           COALESCE(bool_or(j.state<>'superseded' AND a.report->>'status'='finding' OR EXISTS(SELECT 1 FROM findings f WHERE f.tenant_id=j.tenant_id
               AND (f.investigation_job_id=j.id OR f.investigation_attempt_id=a.source_attempt_id))),false) AS incident,
           COALESCE(bool_or(j.state='inconclusive' OR (j.state='completed' AND
               (a.report IS NULL OR a.report->>'status'='inconclusive'))),false) AS incomplete,
           COALESCE(bool_or(j.state IN ('queued','running') AND j.routing_reason='urgent_risk'),false) AS urgent,
           count(*) FILTER(WHERE j.state='completed' AND a.report->>'status'='no_finding'
               AND a.report->>'verdict'='true_positive_non_malicious'
               AND a.report->'exercise_context'->>'assessment'='expected_test'
               AND a.report->'exercise_context'->>'scope'='matched'
               AND a.report->'gaps'='[]'::jsonb AND a.report->'findings'='[]'::jsonb) AS expected,
           count(*) FILTER(WHERE j.state<>'superseded'
               AND a.report->'exercise_context'->>'assessment' IN ('expected_test','possible_test')) AS test_clues,
           COALESCE(jsonb_agg(j.id) FILTER(WHERE j.state='queued'),'[]'::jsonb) AS queued_jobs,
           jsonb_agg(jsonb_build_array(j.id,j.snapshot_id,CASE WHEN a.report IS NOT NULL THEN a.id END,
               encode(sha256(convert_to(a.report::text,'UTF8')),'hex'),
               (SELECT encode(sha256(convert_to(COALESCE(jsonb_agg(to_jsonb(f) ORDER BY f.id),'[]'::jsonb)::text,'UTF8')),'hex')
                FROM findings f WHERE f.tenant_id=j.tenant_id
                  AND (f.investigation_job_id=j.id OR f.investigation_attempt_id=a.source_attempt_id))) ORDER BY j.id) AS routing_inputs,
           COALESCE(bool_or(a.report->'exercise_context'->>'scope'='outside_scope'
               OR CASE WHEN jsonb_typeof(a.report->'exercise_context'->'counter_evidence_indices')='array'
                   THEN jsonb_array_length(a.report->'exercise_context'->'counter_evidence_indices')>0
                   ELSE a.report->'exercise_context' ? 'counter_evidence_indices' END),false) AS routing_conflict
    FROM risk_case_jobs cj JOIN session_investigation_jobs j ON j.id=cj.job_id AND j.tenant_id=cj.tenant_id
    JOIN session_snapshots s ON s.id=j.snapshot_id AND s.tenant_id=j.tenant_id
    -- Imported history is never investigated automatically; managed jobs have no session_id.
    LEFT JOIN agent_sessions hs ON hs.id=j.session_id AND hs.tenant_id=j.tenant_id AND hs.history_only
    LEFT JOIN LATERAL (SELECT id,report,source_attempt_id FROM session_investigation_attempts a
        WHERE a.job_id=j.id AND a.tenant_id=j.tenant_id ORDER BY ordinal DESC LIMIT 1) a ON true
    WHERE cj.case_id=c.id AND cj.tenant_id=c.tenant_id
    HAVING count(*)>0 OR missed.id IS NOT NULL
) totals ON true
LEFT JOIN LATERAL (
    SELECT a.report FROM risk_case_jobs cj
    JOIN session_investigation_jobs j ON j.id=cj.job_id AND j.tenant_id=cj.tenant_id
    JOIN session_snapshots s ON s.id=j.snapshot_id AND s.tenant_id=j.tenant_id
    LEFT JOIN LATERAL (SELECT report FROM session_investigation_attempts a
        WHERE a.job_id=j.id AND a.tenant_id=j.tenant_id ORDER BY ordinal DESC LIMIT 1) a ON true
    WHERE cj.case_id=c.id AND cj.tenant_id=c.tenant_id
    ORDER BY s.risk_max DESC NULLS LAST,j.created_at DESC,j.id DESC LIMIT 1
) latest ON true
WHERE c.tenant_id=$1
"""


@contextmanager
def _read(st):
    with _read_snapshot(st) as conn:
        # Compilation dominates these bounded dashboard reads at high estimates.
        conn.execute("SET LOCAL jit=off")
        yield conn


def _offset(value):
    require(isinstance(value, str) and value.isascii() and value.isdigit(), "invalid offset")
    result = int(value)
    require(0 <= result <= 1000000, "invalid offset")
    return result


def _repeat_members(population):
    return population + """,
        keyed AS (
            SELECT c.*,CASE WHEN c.identity_kind='os_user' AND c.reported_user<>''
                AND c.hostname<>'' AND c.product<>'' AND context.state='completed'
                AND prompts.valid AND signals.valid AND NOT EXISTS (
                    SELECT 1 FROM risk_case_jobs cj JOIN session_investigation_jobs j
                      ON j.id=cj.job_id AND j.tenant_id=cj.tenant_id
                    WHERE cj.tenant_id=$1 AND cj.case_id=c.id AND j.state IN ('queued','running'))
                THEN encode(sha256(convert_to(jsonb_build_array(context.sensor_id,context.owner_user_id,c.reported_user,
                    c.hostname,c.product,c.accounts,context.detector_config_version,
                    prompts.texts,signals.items)::text,'UTF8')),'hex') ELSE c.id::text END AS repeat_key
            FROM filtered c
            LEFT JOIN LATERAL (
                SELECT j.sensor_id,j.owner_user_id,j.snapshot_id,j.detector_config_version,j.state,a.report
                FROM risk_case_jobs cj JOIN session_investigation_jobs j
                  ON j.id=cj.job_id AND j.tenant_id=cj.tenant_id
                LEFT JOIN LATERAL (SELECT report FROM session_investigation_attempts a
                    WHERE a.job_id=j.id AND a.tenant_id=j.tenant_id ORDER BY ordinal DESC LIMIT 1) a ON true
                WHERE cj.tenant_id=$1 AND cj.case_id=c.id
                ORDER BY j.created_at DESC,j.id DESC LIMIT 1
            ) context ON true
            LEFT JOIN LATERAL (
                SELECT jsonb_agg(i.body->>'text' ORDER BY i.ordinal) AS texts,
                    bool_and(COALESCE(jsonb_typeof(i.body->'text')='string'
                        AND btrim(i.body->>'text')<>'',false)) AS valid
                FROM session_snapshot_items i WHERE i.snapshot_id=context.snapshot_id
                    AND i.kind='observation' AND i.body->>'kind'='prompt'
            ) prompts ON true
            LEFT JOIN LATERAL (
                SELECT jsonb_agg(DISTINCT jsonb_build_array(f->>'category',f->>'severity')
                        ORDER BY jsonb_build_array(f->>'category',f->>'severity')) AS items,
                    bool_and(COALESCE(f->>'category','')<>'' AND COALESCE(f->>'severity','')<>'') AS valid
                FROM jsonb_array_elements(CASE WHEN jsonb_typeof(context.report->'findings')='array'
                    THEN context.report->'findings' ELSE '[]'::jsonb END) f
            ) signals ON true
        ), anchored AS (
            SELECT *,min(opened_at) OVER (PARTITION BY repeat_key) AS repeat_anchor FROM keyed
        ), windows AS (
            SELECT *,floor(extract(epoch FROM (opened_at-repeat_anchor))/86400)::bigint AS repeat_window
            FROM anchored
        ), members AS (
            SELECT *,first_value(id) OVER scope AS repeat_id,count(*) OVER scope AS occurrence_count,
                min(opened_at) OVER scope AS first_opened_at,max(opened_at) OVER scope AS last_opened_at,
                row_number() OVER (PARTITION BY repeat_key,repeat_window
                    ORDER BY peak DESC NULLS LAST,opened_at DESC,id) AS repeat_rank
            FROM windows WINDOW scope AS (PARTITION BY repeat_key,repeat_window ORDER BY opened_at,id
                ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING)
        )"""


def _repeat_page(st, population, args, repeat_of, conn):
    rows = st.one(_repeat_members(population) + """, selected AS (
            SELECT * FROM members WHERE ($12::uuid IS NULL AND repeat_rank=1)
                OR ($12::uuid IS NOT NULL AND repeat_id=(SELECT repeat_id FROM members WHERE id=$12))
        ), page AS (
            SELECT * FROM selected ORDER BY last_opened_at DESC,id DESC LIMIT $9 OFFSET $10
        )
        SELECT (SELECT count(*) FROM selected) AS total,
            (SELECT count(*) FROM filtered) AS case_total,
            ($12::uuid IS NULL OR EXISTS (SELECT 1 FROM members WHERE id=$12)) AS found,
            COALESCE((SELECT jsonb_agg(to_jsonb(page)-ARRAY['repeat_key','repeat_anchor','repeat_window',
                    'repeat_id','repeat_rank','routing_inputs','routing_conflict','review_routing'] ORDER BY last_opened_at DESC,id DESC)
                FROM page),'[]'::jsonb) AS items""", *args, repeat_of, conn=conn)
    require(rows.pop("found"), "Case is not in the selected review queue.", 404)
    if repeat_of:
        rows["case_total"] = rows["total"]
        rows["repeat_of"] = repeat_of
    return {**rows, "grouped": repeat_of is None}


def _waiting(st, tenant_id, row, settings, conn):
    jobs = row.pop("queued_jobs", [])
    if not jobs or row.get("waiting_reason") == "running":
        return row
    reasons = set()
    credit = investigation_admission.credit_status(st, tenant_id, conn)
    for job in st.many("SELECT * FROM session_investigation_jobs WHERE tenant_id=$1 AND id=ANY($2::uuid[])",
                       tenant_id, jobs, conn=conn):
        if not settings["enabled"]:
            reasons.add("tenant_disabled")
        elif job["protocol_version"] != 4:
            reasons.add("worker_unavailable")
        elif credit["status"] == "blocked":
            reasons.add(credit["reason"])
        elif settings["selection_policy"] == "risk_budget":
            selection = detection_selection.admission_status(st, job, settings, conn)
            reasons.add(selection["reason"] if not selection["allowed"] else
                detection_eligibility.availability(st, tenant_id, conn, settings, customer=True)["reason"])
        else:
            reasons.add(detection_eligibility.availability(st, tenant_id, conn, settings, customer=True)["reason"])
    reasons.discard("ready")
    row["waiting_reason"] = next(iter(reasons)) if len(reasons) == 1 else "queued"
    return row


def listing(st, tenant_id, query):
    view = query.get("view", "cases")
    require(view in ("cases", "activity"), "view must be cases or activity")
    outcome, search, day = query.get("outcome", "all"), query.get("q", ""), query.get("day", "")
    workflow = query.get("workflow", "all")
    require(workflow in ("all", "review", "investigating", "expected_tests"), "invalid case workflow")
    require(workflow == "all" or (view == "cases" and outcome == "review"), "workflow requires the review population")
    require(view == "cases" or (outcome == "all" and not day), "case filters require the cases view")
    require(outcome in ("all", "closed", "archived") or outcome in OUTCOMES, "invalid case outcome")
    group_repeats = query.get("group_repeats", "false")
    require(group_repeats in ("true", "false"), "group_repeats must be true or false")
    repeat_of = _uuid(query["repeat_of"]) if query.get("repeat_of") else None
    require(not repeat_of or group_repeats == "true", "repeat_of requires group_repeats")
    require(group_repeats == "false" or (view == "cases" and outcome == "review"),
            "repeat grouping requires the review queue")
    require(len(search) <= 200, "search must be at most 200 characters")
    zone_name = query.get("time_zone", "UTC")
    try:
        zone = ZoneInfo(zone_name)
    except (ZoneInfoNotFoundError, ValueError):
        require(False, "invalid time zone")
    offsets = {kind: _offset(query.get(kind + "_offset", "0")) for kind in ("sessions", "users")}
    if day:
        try:
            require(date.fromisoformat(day).isoformat() == day, "invalid opening date")
        except ValueError:
            require(False, "invalid opening date")
    if view == "activity":
        risk_activity.request_snapshot(st, tenant_id, zone_name)
    with _read(st) as conn:
        until = st.scalar("SELECT now()", conn=conn)
        today = until.astimezone(zone).date()
        start = today - timedelta(days=29)
        since = datetime.combine(start, time.min, zone).astimezone(timezone.utc)
        settings = get_settings(st, tenant_id, conn)
        result = {"view": view, "since": since, "until": until, "time_zone": zone_name, "groups": {}, "charts": {},
                  "selection_policy": settings["selection_policy"],
                  "detection_threshold": settings["action_risk_threshold"] if settings["selection_policy"] == "risk_budget" else None}
        if view == "cases":
            for kind in ("sessions", "users"):
                # Open cases stay reachable even when opened before the chart window.
                population = f"""WITH population AS MATERIALIZED ({CASE_ROWS}
                        AND c.kind=$2 AND (c.opened_at>=$3 OR c.outcome='review') AND c.opened_at<=$4),
                    filtered AS (
                        SELECT * FROM population WHERE (
                          ($5='archived' AND archived_at IS NOT NULL) OR
                          ($5<>'archived' AND archived_at IS NULL AND
                            ($5='all' OR outcome=$5 OR ($5='closed' AND outcome<>'review'))))
                        AND ($6='' OR number=$11 OR position(lower($6) in lower(concat_ws(' ',title,summary,reported_user,hostname,array_to_string(accounts,' '))))>0)
                        AND ($7='' OR to_char(opened_at AT TIME ZONE $8,'YYYY-MM-DD')=$7)
                    )"""
                if workflow != "all":
                    condition = ("exercise_assessment='expected_test'" if workflow == "expected_tests"
                                 else "workflow_state='" + workflow + "'")
                    population = population[:-1] + " AND " + condition + ")"
                args = (tenant_id, kind, since, until, outcome, search, day, zone_name, PAGE_SIZE, offsets[kind],
                        search_number(search))
                if group_repeats == "true" and kind == "sessions":
                    rows = _repeat_page(st, population, args, repeat_of, conn)
                else:
                    rows = st.one(population + """, page AS (SELECT * FROM filtered ORDER BY opened_at DESC,id DESC
                        LIMIT $9 OFFSET $10)
                    SELECT (SELECT count(*) FROM filtered) AS total,
                        COALESCE((SELECT jsonb_agg(to_jsonb(page)-ARRAY['routing_inputs','routing_conflict','review_routing']
                            ORDER BY opened_at DESC,id DESC)
                            FROM page),'[]'::jsonb) AS items""",
                        *args, conn=conn)
                rows["workflow_counts"] = st.one(f"""WITH population AS MATERIALIZED ({CASE_ROWS}
                    AND c.kind=$2 AND (c.opened_at>=$3 OR c.outcome='review') AND c.opened_at<=$4)
                    SELECT count(*) FILTER(WHERE workflow_state='review') AS review,
                        count(*) FILTER(WHERE workflow_state='investigating') AS investigating,
                        count(*) FILTER(WHERE outcome='review' AND archived_at IS NULL
                            AND exercise_assessment='expected_test') AS expected_tests
                    FROM population WHERE ($5='' OR number=$8 OR position(lower($5) in lower(concat_ws(' ',title,summary,
                        reported_user,hostname,array_to_string(accounts,' '))))>0)
                        AND ($6='' OR to_char(opened_at AT TIME ZONE $7,'YYYY-MM-DD')=$6)""",
                    tenant_id, kind, since, until, search, day, zone_name, search_number(search), conn=conn)
                rows["items"] = [_waiting(st, tenant_id, row, settings, conn) for row in rows["items"]]
                case_brief.attach_short(st, tenant_id, rows["items"], conn)
                result["groups"][kind] = {**rows, "offset": offsets[kind], "limit": PAGE_SIZE}
        daily = st.many(
            """SELECT c.kind,to_char(c.opened_at AT TIME ZONE $4,'YYYY-MM-DD') AS day,
                count(*) FILTER(WHERE c.outcome='review' AND c.archived_at IS NULL) AS review,
                count(*) FILTER(WHERE c.outcome='tp') AS tp,count(*) FILTER(WHERE c.outcome='fp') AS fp,
                count(*) FILTER(WHERE c.archived_at IS NOT NULL) AS archived
            FROM risk_cases c WHERE c.tenant_id=$1 AND c.opened_at>=$2 AND c.opened_at<=$3
                AND (EXISTS (SELECT 1 FROM risk_case_missed_reports m WHERE m.case_id=c.id AND m.tenant_id=c.tenant_id) OR EXISTS (
                    SELECT 1 FROM risk_case_jobs cj
                    JOIN session_investigation_jobs j ON j.id=cj.job_id AND j.tenant_id=cj.tenant_id
                    JOIN session_snapshots s ON s.id=j.snapshot_id AND s.tenant_id=j.tenant_id
                    WHERE cj.case_id=c.id AND cj.tenant_id=c.tenant_id
                ))
            GROUP BY 1,2""",
            tenant_id, since, until, zone_name, conn=conn,
        )
        for kind in ("sessions", "users"):
            bins = {row["day"]: {key: value for key, value in row.items() if key != "kind"}
                    for row in daily if row["kind"] == kind}
            result["charts"][kind] = [bins.get((start + timedelta(days=n)).isoformat(), {
                "day": (start + timedelta(days=n)).isoformat(), "review": 0, "tp": 0, "fp": 0, "archived": 0,
            }) for n in range(30)]
        if view == "activity":
            result["groups"], result["activity_snapshot"] = risk_activity.listing(
                st, tenant_id, zone_name, search, offsets, PAGE_SIZE, conn)
        return _json_safe(result)


def _reports(st, tenant_id, case_id, conn, offset=0, limit=20):
    rows = st.many(
        """SELECT j.id AS job_id,j.snapshot_id,COALESCE(j.session_id,sess.id) AS session_id,
            j.created_at,j.state,s.risk_max::double precision AS peak,a.id AS attempt_id,a.report,
            a.result->'input_upload' AS input_upload,
            CASE WHEN source.id IS NOT NULL THEN jsonb_build_object('job_id',source.job_id,
                'attempt_id',source.id,'snapshot_id',source_job.snapshot_id) END AS reused_from
        FROM risk_case_jobs cj
        JOIN session_investigation_jobs j ON j.id=cj.job_id AND j.tenant_id=cj.tenant_id
        JOIN session_snapshots s ON s.id=j.snapshot_id AND s.tenant_id=j.tenant_id
        LEFT JOIN agent_sessions sess ON sess.registration_id=j.registration_id AND sess.tenant_id=j.tenant_id
        LEFT JOIN LATERAL (SELECT id,report,result,source_attempt_id FROM session_investigation_attempts a
            WHERE a.job_id=j.id AND a.tenant_id=j.tenant_id ORDER BY ordinal DESC LIMIT 1) a ON true
        LEFT JOIN session_investigation_attempts source ON source.id=a.source_attempt_id AND source.tenant_id=j.tenant_id
        LEFT JOIN session_investigation_jobs source_job ON source_job.id=source.job_id AND source_job.tenant_id=j.tenant_id
        WHERE cj.tenant_id=$1 AND cj.case_id=$2
        ORDER BY s.risk_max DESC NULLS LAST,j.created_at DESC,j.id DESC LIMIT $3 OFFSET $4""",
        tenant_id, case_id, limit, offset, conn=conn,
    )

    return [{**row, "report": investigation_report(row["report"])} for row in rows]


def _review_context(case, reports, offset):
    return _json_safe({
        "schema_version": 1, "case_id": case["id"], "case_version": case["version"],
        "scope": "displayed_page", "offset": offset, "report_count": case["report_count"],
        **({"analyst_report_id": case["analyst_report"]["id"]} if case.get("analyst_report") else {}),
        "routing_sha256": sha256(json.dumps(_json_safe(case["routing_inputs"]),
            sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "reports": [{key: item[key] for key in ("job_id", "snapshot_id", "attempt_id", "state")} | {
            "report_sha256": sha256(json.dumps(item["report"], sort_keys=True, separators=(",", ":"),
                                                ensure_ascii=False).encode()).hexdigest()
            if item["report"] is not None else None,
        } for item in reports],
    })


def _review_binding(st, tenant_id, case_id, version, supplied, conn):
    require(isinstance(supplied, dict) and type(supplied.get("schema_version")) is int
            and supplied["schema_version"] == 1 and type(supplied.get("offset")) is int
            and 0 <= supplied["offset"] <= 1000000 and isinstance(supplied.get("reports"), list)
            and 0 <= len(supplied["reports"]) <= 20
            and all(isinstance(item, dict) for item in supplied["reports"]), "invalid review context")
    offset = supplied["offset"]
    job_ids = [_uuid(item.get("job_id")) for item in supplied["reports"]]
    # Investigation writers lock the job before changing its attempt. Hold the
    # same lock while validating and recording the exact displayed report.
    st.many("""SELECT j.id FROM session_investigation_jobs j JOIN risk_case_jobs cj
            ON cj.job_id=j.id AND cj.tenant_id=j.tenant_id
            WHERE cj.tenant_id=$1 AND cj.case_id=$2 AND j.id=ANY($3::uuid[])
            ORDER BY j.id FOR UPDATE OF j""", tenant_id, case_id, job_ids, conn=conn)
    case = st.one(CASE_ROWS + " AND c.id=$2", tenant_id, case_id, conn=conn)
    reports = _reports(st, tenant_id, case_id, conn, offset)
    expected = _review_context(case, reports, offset)
    reportless = case["source"] == "analyst_report" and case["report_count"] == 0 and offset == 0
    require(supplied["reports"] or reportless, "invalid review context")
    require(version == case["version"] and (reports or reportless) and supplied == expected,
            "Case reports changed. Refresh before saving your verdict.", 409)
    gaps = []
    if offset or len(reports) != case["report_count"]:
        gaps.append("partial_case")
    if reportless or any(item["report"] is None for item in reports):
        gaps.append("missing_report")
    if any(item["report"] is not None and (item["report"].get("gaps")
           or item["report"].get("status") == "inconclusive") for item in reports):
        gaps.append("report_gaps")
    return expected, gaps


def detail(st, tenant_id, case_id, offset="0"):
    case_id, position = _uuid(case_id), _offset(offset)
    with _read(st) as conn:
        case = st.one(CASE_ROWS + " AND c.id=$2", tenant_id, case_id, conn=conn)
        case = _waiting(st, tenant_id, case, get_settings(st, tenant_id, conn), conn)
        reports = _reports(st, tenant_id, case_id, conn, position)
        context = _review_context(case, reports, position)
        from .risk_review import decorate
        decorate(st, tenant_id, [case], conn)
        case["brief"] = case_brief.full(st, tenant_id, case_id, conn)
        activity = case_activity.build(st, tenant_id, case_id, case["brief"], conn)
        return _json_safe({"case": case, "activity": activity, "reports": reports, "offset": position,
                           "review_context": context,
                           "has_more": position + len(reports) < case["report_count"]})


def update(st, tenant_id, case_id, data, actor):
    case_id = _uuid(case_id)
    if "review_routing" in data:
        from .risk_review import route
        route(st, tenant_id, case_id, data, actor)
        return detail(st, tenant_id, case_id)
    if set(data) == {"archived", "version"}:
        require(type(data["archived"]) is bool, "archived must be a boolean")
        require(type(data["version"]) is int and data["version"] > 0, "invalid case version")
        with st.transaction() as conn:
            row = st.one("SELECT * FROM risk_cases WHERE tenant_id=$1 AND id=$2 FOR UPDATE", tenant_id, case_id, conn=conn)
            require(row["version"] == data["version"], "Case changed. Refresh before archiving or restoring.", 409)
            _archive(st, tenant_id, row, data["archived"], actor, conn)
        return detail(st, tenant_id, case_id)
    feedback = risk_case_verdicts.feedback(data)
    require(isinstance(data["outcome"], str) and data["outcome"] in OUTCOMES, "invalid case outcome")
    require(type(data["version"]) is int and data["version"] > 0, "invalid case version")
    try:
        with st.transaction() as conn:
            row = st.one("SELECT * FROM risk_cases WHERE tenant_id=$1 AND id=$2 FOR UPDATE", tenant_id, case_id, conn=conn)
            require(row["version"] == data["version"], "Case changed. Refresh before saving your verdict.", 409)
            require(row["archived_at"] is None, "Restore the archived case before setting a verdict.", 409)
            context, gaps = None, ["legacy_unbound"]
            if "review_context" in data:
                context, gaps = _review_binding(st, tenant_id, case_id, row["version"], data["review_context"], conn)
            if row["outcome"] != data["outcome"] or context is not None or any(row[k] != v for k, v in feedback.items()):
                st.execute(
                    """UPDATE risk_cases SET outcome=$3,closed_at=CASE WHEN $3='review' THEN NULL
                        ELSE COALESCE(closed_at,clock_timestamp()) END,version=version+1,updated_at=clock_timestamp(),
                        fp_reason=$4,verdict_note=$5 WHERE tenant_id=$1 AND id=$2""",
                    tenant_id, case_id, data["outcome"], feedback["fp_reason"], feedback["verdict_note"], conn=conn,
                )
                st.execute(
                    """INSERT INTO audit_log(id,tenant_id,actor_type,actor_id,actor_name,action,target_type,target_id,details)
                       VALUES($1,$2,'user',$3,$4,'risk-case.outcome','risk_case',$5,$6)""",
                    new_id(), tenant_id, actor["id"], actor.get("name", ""), case_id,
                    Jsonb({"before": row["outcome"], "after": data["outcome"], "version": row["version"] + 1,
                           **feedback}), conn=conn,
                )
                st.execute(
                    """INSERT INTO risk_case_review_revisions(case_id,tenant_id,revision,case_version,
                              outcome,reviewer_id,reviewer_name,review_context,completeness)
                        SELECT $1,$2,COALESCE(max(revision),0)+1,$3,$4,$5,$6,$7,$8
                        FROM risk_case_review_revisions WHERE case_id=$1 AND tenant_id=$2""",
                    case_id, tenant_id, row["version"], data["outcome"], actor["id"], actor.get("name", ""),
                    Jsonb(context) if context is not None else None, gaps, conn=conn,
                )
    except Conflict:
        require(False, "A newer open case exists for this subject. Review that case instead.", 409)
    return detail(st, tenant_id, case_id)


def _archive(st, tenant_id, row, archived, actor, conn):
    if (row["archived_at"] is not None) == archived:
        return
    if archived:
        st.many("""SELECT j.id FROM session_investigation_jobs j JOIN risk_case_jobs cj
            ON cj.job_id=j.id AND cj.tenant_id=j.tenant_id
            WHERE cj.tenant_id=$1 AND cj.case_id=$2 ORDER BY j.id FOR UPDATE OF j""",
            tenant_id, row["id"], conn=conn)
        require(row["outcome"] == "review" and st.scalar(
            f"SELECT {ARCHIVE_ELIGIBLE} FROM risk_cases c WHERE c.tenant_id=$1 AND c.id=$2",
            tenant_id, row["id"], conn=conn,
        ), "Only incomplete cases without active jobs, findings or analyst reports can be archived.", 409)
    st.execute("""UPDATE risk_cases SET archived_at=CASE WHEN $3 THEN clock_timestamp() ELSE NULL END,
        version=version+1,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2""",
        tenant_id, row["id"], archived, conn=conn)
    st.execute("""INSERT INTO audit_log(id,tenant_id,actor_type,actor_id,actor_name,action,target_type,target_id,details)
        VALUES($1,$2,'user',$3,$4,'risk-case.archive','risk_case',$5,$6)""",
        new_id(), tenant_id, actor["id"], actor.get("name", ""), row["id"],
        Jsonb({"archived": archived, "version": row["version"] + 1}), conn=conn)


def archive_incomplete(st, tenant_id, data, actor):
    require(data == {}, "no archive parameters are supported")
    with st.transaction() as conn:
        rows = st.many(f"""SELECT c.* FROM risk_cases c WHERE c.tenant_id=$1 AND c.kind='sessions'
            AND c.outcome='review' AND c.archived_at IS NULL AND ({ARCHIVE_ELIGIBLE})
            ORDER BY c.id LIMIT 100 FOR UPDATE OF c SKIP LOCKED""", tenant_id, conn=conn)
        for row in rows:
            _archive(st, tenant_id, row, True, actor, conn)
    return {"archived": len(rows)}


def download(st, tenant_id, case_id):
    """A standalone, script-free report with retained evidence and customer reports."""
    case_id = _uuid(case_id)
    with _read(st) as conn:
        case = st.one(CASE_ROWS + " AND c.id=$2", tenant_id, case_id, conn=conn)
        e = lambda value: escape(str(value))
        chunks = ['<!doctype html><html lang="en"><meta charset="utf-8">'
                  '<meta name="viewport" content="width=device-width, initial-scale=1">'
                  '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
                  '<title>OpenAIDR case report</title><style>body{max-width:900px;margin:32px auto;padding:0 16px;'
                  'font:14px/1.6 system-ui;color:#1c2230}pre{white-space:pre-wrap;overflow-wrap:anywhere}'
                  'section{border-top:1px solid #ddd;margin-top:24px}dt{font-weight:600}dd{margin:0 0 8px}'
                  '</style><h1>OpenAIDR case report</h1>',
                  f'<dl><dt>Case number</dt><dd>C-{e(case["number"])}</dd><dt>Case</dt><dd>{e(case_id)}</dd>'
                  f'<dt>Reported identity</dt><dd>{e(case["reported_user"] or case["identity_kind"])}</dd>'
                  f'<dt>Reported agent accounts</dt><dd>{e(", ".join(case["accounts"]) or "Not reported")}</dd>'
                  f'<dt>Opened (UTC)</dt><dd>{e(case["opened_at"])}</dd><dt>Analyst outcome</dt><dd>{OUTCOMES[case["outcome"]]}</dd>'
                  + risk_case_verdicts.feedback_html(case) +
                  f'<dt>Archived (UTC)</dt><dd>{e(case["archived_at"] or "Not archived")}</dd>'
                  f'<dt>Highest observed action risk</dt><dd>{e(case["peak"] if case["peak"] is not None else "Unavailable")}</dd></dl>',
                  '<p>Analyst outcomes are independent of model conclusions. Reports cover retained snapshots and stated gaps. '
                  'Reported identities do not verify who initiated an action. User reports collect the contributing session reports; '
                  'they are not an additional model assessment. Session and user verdicts are independent.</p>']
        size = sum(len(chunk.encode()) for chunk in chunks)
        for offset in range(0, case["report_count"], 20):
            for item in _reports(st, tenant_id, case_id, conn, offset):
                report = item["report"]
                title = (report or {}).get("title") or "Session investigation"
                chunk = (f'<section><h2>{e(title)}</h2><p>Job: {e(item["job_id"])} · Snapshot: {e(item["snapshot_id"])}'
                         f' · Attempt: {e(item["attempt_id"] or "Not recorded")} · State: {e(item["state"])}</p>'
                         f'<p>{e((report or {}).get("summary") or "No completed report is available.")}</p>'
                         f'<pre>{e(json.dumps(_json_safe(report), ensure_ascii=False, indent=2))}</pre></section>')
                size += len(chunk.encode())
                require(size <= 10 * 1024 * 1024, "Case report exceeds the 10 MiB download limit. Open its individual reports.", 413)
                chunks.append(chunk)
        return "".join(chunks) + "</html>"
