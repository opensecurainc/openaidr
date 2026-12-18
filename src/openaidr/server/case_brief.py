"""Read-time case summaries over retained reports, without inference or writes."""

from psycopg.types.json import Jsonb


# Execution is independent of authorization or a policy's evaluated decision.
EXECUTION_RANK = {"not_executed": 1, "failed": 2, "attempted": 2, "succeeded": 3,
                  "uncertain": None, "unknown": None}
EFFECTS = ("unknown", "blocked", "attempted", "succeeded")

# Match _reports: only the latest attempt is current, and retained peak risk
# precedes job recency. Choose IDs before projecting any report bodies.
_SELECTED = """WITH selected AS MATERIALIZED (
    SELECT c.id AS case_id,chosen.* FROM risk_cases c
    JOIN LATERAL (
        SELECT j.id AS job_id,j.snapshot_id,a.id AS attempt_id
        FROM risk_case_jobs cj
        JOIN session_investigation_jobs j ON j.id=cj.job_id AND j.tenant_id=cj.tenant_id
        JOIN session_snapshots s ON s.id=j.snapshot_id AND s.tenant_id=j.tenant_id
        JOIN LATERAL (SELECT id,report IS NOT NULL AS has_report
            FROM session_investigation_attempts a WHERE a.job_id=j.id AND a.tenant_id=j.tenant_id
            ORDER BY ordinal DESC LIMIT 1) a ON a.has_report
        WHERE cj.case_id=c.id AND cj.tenant_id=c.tenant_id AND j.state IN ('completed','inconclusive')
        ORDER BY s.risk_max DESC NULLS LAST,j.created_at DESC,j.id DESC LIMIT 1
    ) chosen ON true
    WHERE c.tenant_id=$1 AND c.id=ANY($2::uuid[])
)
"""

# Fixed-size SQL projection: no evidence, narratives, or report JSON cross the
# list boundary. LEFT JOIN retains empty/malformed outcome arrays as unknown.
SHORT_QUERY = _SELECTED + """SELECT selected.case_id,
    CASE WHEN outcomes.rank>1 OR outcomes.complete
        THEN (ARRAY['blocked','attempted','succeeded'])[outcomes.rank] ELSE 'unknown' END AS effect,
    outcomes.complete AS effect_complete,
    CASE WHEN a.report->>'confidence' IN ('high','medium','low')
        THEN a.report->>'confidence' END AS confidence,
    CASE WHEN a.report->'exercise_context'->>'assessment' IN ('expected_test','possible_test')
        THEN a.report->'exercise_context'->>'assessment' ELSE 'unknown' END AS test
    FROM selected JOIN session_investigation_attempts a ON a.id=selected.attempt_id AND a.tenant_id=$1
    CROSS JOIN LATERAL (
        SELECT max(rank) AS rank,COALESCE(bool_and(rank IS NOT NULL),false) AS complete
        FROM jsonb_array_elements(CASE WHEN jsonb_typeof(a.report->'findings')='array'
            THEN a.report->'findings' ELSE '[]'::jsonb END) f
        LEFT JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(f.value->'action_outcomes')='array'
            THEN f.value->'action_outcomes' ELSE '[]'::jsonb END) o ON true
        CROSS JOIN LATERAL (SELECT ($3::jsonb->>(CASE
            WHEN jsonb_typeof(o.value->'execution')='object' THEN o.value->'execution'->>'status'
            ELSE o.value->>'execution' END))::integer AS rank) r
    ) outcomes
"""


def _object(value):
    return value if isinstance(value, dict) else {}


def _array(value):
    return value if isinstance(value, list) else []


def _text(value):
    return value if isinstance(value, str) else None


def _texts(value):
    return [item for item in _array(value) if isinstance(item, str)]


def _choice(value, choices, default=None):
    return value if isinstance(value, str) and value in choices else default


def _effect(report):
    ranks = []
    for finding in _array(_object(report).get("findings")):
        outcomes = _array(_object(finding).get("action_outcomes"))
        if not outcomes:
            ranks.append(None)
        for outcome in outcomes:
            execution = _object(outcome).get("execution")
            if isinstance(execution, dict):
                execution = execution.get("status")
            ranks.append(EXECUTION_RANK.get(_text(execution)))
    complete = bool(ranks) and None not in ranks
    rank = max((rank or 0 for rank in ranks), default=0)
    return dict(effect=EFFECTS[rank if rank > 1 or complete else 0], effect_complete=complete)


def attach_short(st, tenant_id, rows, conn):
    """Attach brief to a page of case rows in its existing read transaction.

    Queue callers can use the same hook after pagination. One query handles
    the page; each returned row contains only effect, completeness, confidence, and test.
    """
    if not rows:
        return
    briefs = {str(row["case_id"]): {
        "effect": row["effect"],
        "effect_complete": row["effect_complete"],
        "confidence": _choice(row["confidence"], ("high", "medium", "low")),
        "test": _choice(row["test"], ("expected_test", "possible_test"), "unknown"),
    } for row in st.many(SHORT_QUERY, tenant_id, list({row["id"] for row in rows}),
                         Jsonb(EXECUTION_RANK), conn=conn)}
    for row in rows:
        row["brief"] = briefs.get(str(row["id"]))


def full(st, tenant_id, case_id, conn):
    rows = st.many(_SELECTED + """SELECT a.report,
        COALESCE(source_job.id,selected.job_id) AS job_id,
        COALESCE(source.id,selected.attempt_id) AS attempt_id,
        COALESCE(source_job.snapshot_id,selected.snapshot_id) AS snapshot_id
        FROM selected JOIN session_investigation_attempts a ON a.id=selected.attempt_id AND a.tenant_id=$1
        LEFT JOIN session_investigation_attempts source ON source.id=a.source_attempt_id AND source.tenant_id=$1
        LEFT JOIN session_investigation_jobs source_job ON source_job.id=source.job_id AND source_job.tenant_id=$1
        """, tenant_id, [case_id], conn=conn)
    if not rows:
        return None
    row = rows[0]
    report = _object(row["report"])
    test = _object(report.get("exercise_context"))
    impact = _object(report.get("impact"))
    return {
        **_effect(report),
        "confidence": _choice(report.get("confidence"), ("high", "medium", "low")),
        "test": {
            "assessment": _choice(test.get("assessment"), ("expected_test", "possible_test"), "unknown"),
            "scope": _choice(test.get("scope"), ("matched", "outside_scope"), "unknown"),
            "rationale": _text(test.get("rationale")),
            "missing_evidence": _texts(test.get("missing_evidence")),
        },
        "happened": _text(report.get("summary")) or _text(report.get("conclusion")),
        "impact": {key: _text(impact.get(key)) for key in ("observed", "potential")},
        "unknowns": _texts(report.get("limitations")) + _texts(report.get("gaps")),
        "next_steps": [{key: _text(item.get(key)) for key in ("action", "rationale", "priority")}
                       for item in _array(report.get("recommendations")) if isinstance(item, dict)],
        "supports": [finding["title"] for finding in _array(report.get("findings"))
                     if isinstance(finding, dict) and isinstance(finding.get("title"), str)],
        "counters": _texts(report.get("alternative_explanations")),
        "steps": [{"description": _text(item.get("description")),
                   "evidence_indices": [index for index in _array(item.get("evidence_indices"))
                                        if type(index) is int and index >= 0]}
                  for item in _array(report.get("timeline")) if isinstance(item, dict)],
        "report": {key: row[key] for key in ("job_id", "attempt_id", "snapshot_id")},
    }
