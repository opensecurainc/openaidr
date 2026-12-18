"""Public worker report validation and score reconciliation."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys

import httpx
import pytest
from openaidr_api_client.contracts.errors import APIError

from openaidr.server import service_skill_scan, skill_reports, skill_worker


REPORT = {"complete": False, "mode": "static", "score": 17, "scanner_version": "2.12.0", "issues": []}


def test_invalid_optional_scanner_detail_never_discards_findings():
    for issue, coverage in (
        ({"confidence": None, "category": 7, "evidence": {"llm_review_outcome": "new", "llm_review_confidence": None}},
         {"fully_inspected_files": None, "total_components": "2", "coverage_percent": None}),
        ({"confidence": 1.5, "pattern": "a\0b", "evidence": {"llm_review_outcome": [], "llm_review_confidence": -1}},
         {"fully_inspected_files": 3, "total_components": 2, "coverage_percent": 101}),
        ({"confidence": True, "evidence": "text"}, {"fully_inspected_files": True, "coverage_percent": float("nan")}),
    ):
        raw = {"execution_successful": True, "metadata": {"skillspector_version": "2.12.0"},
               "analysis_completeness": {"is_complete": True, **coverage}, "risk_assessment": {"score": 50},
               "issues": [{"id": "SDI-2", "severity": "CRITICAL", "finding": "Evidence", **issue}]}
        report = skill_reports.validate_report(skill_worker.normalize(raw, {"complete": True}, "static"))
        assert report["score"] == 50 and report["coverage"] == {"reasons": [], "truncated": False}
        assert report["issues"] == [{"severity": "CRITICAL", "rule": "SDI-2", "title": "Evidence", "description": "",
                                     "file": "", "remediation": "", "line": 0}]


def test_optional_detail_bounds_and_missing_values():
    raw = {"execution_successful": True, "metadata": {"skillspector_version": "2.12.0"},
           "analysis_completeness": {"is_complete": True}, "risk_assessment": {"score": 0},
           "issues": [{"id": "unknown", "severity": "INFO", "finding": "Evidence", "pattern": "x" * 513,
                       "category": None, "confidence": 0}]}
    report = skill_worker.normalize(raw, {"complete": True}, "static")
    issue, = report["issues"]
    assert issue["pattern"] == "x" * 512 and report["finding_text_truncated"] and issue["confidence"] == 0
    assert {"rule_name", "category", "review", "review_confidence"}.isdisjoint(issue)
    assert report["coverage"] == {"reasons": [], "truncated": False}
    for key, value in (("rule_name", []), ("category", "x" * 129), ("pattern", "x" * 513),
                       ("confidence", True), ("confidence", float("nan")), ("review_confidence", 1.01),
                       ("review", "disputed"), ("review", [])):
        with pytest.raises(APIError, match="invalid finding"):
            skill_reports.validate_report({**report, "issues": [{**issue, key: value}]})
    for invalid in ({"scope": "all"}, {"files_scanned": True}, {"files_total": 2.5}, {"files_scanned": -1},
                    {"files_total": 10_000_001}, {"files_scanned": 2, "files_total": 1},
                    {"percent": "97"}, {"percent": float("inf")}, {"percent": 101}):
        with pytest.raises(APIError, match="invalid coverage"):
            skill_reports.validate_report({**report, "coverage": {**report["coverage"], **invalid}})


@pytest.mark.parametrize("room", [0, 100])
def test_completion_preserves_legacy_findings_at_the_wire_limit(monkeypatch, room):
    legacy = {**REPORT, "issues": [{"rule": "SDI-2", "severity": "HIGH", "title": "Example"}]}
    received = []

    def receive(request):
        received.append(request)
        return httpx.Response(200)

    with httpx.Client(base_url="http://localhost", transport=httpx.MockTransport(receive)) as client:
        expected = client.build_request("POST", "/internal/v1/skill-scans/complete", json={"report": legacy}).content
        monkeypatch.setattr(skill_worker, "MAX_WORKER_REQUEST_BYTES", len(expected) + room)
        issue = {**legacy["issues"][0], "pattern": "x" * 512, "confidence": .97}
        skill_worker.submit_result(client, {"report": {**legacy, "issues": [issue]}})
    request, = received
    assert len(request.content) <= len(expected) + room
    if room:
        assert json.loads(request.content)["report"] == {
            **legacy, "issues": [{**legacy["issues"][0], "confidence": .97}], "finding_text_truncated": True}
    else:
        assert request.content == expected


def test_static_tp4_keeps_scanner_severity_and_ai_review_provenance_is_bounded():
    raw = {"execution_successful": True, "analysis_completeness": {"is_complete": True},
           "metadata": {"skillspector_version": "2.12.0"}, "risk_assessment": {"score": 30},
           "issues": [{"id": "TP4", "severity": "HIGH", "finding": "Supporting code"}]}
    report = skill_worker.normalize(raw, {"complete": True}, "static")
    issue, = report["issues"]
    assert (issue["severity"], report["score"], report["needs_attention"]) == ("HIGH", 30, True)
    assert "original_severity" not in issue
    with pytest.raises(APIError, match="invalid original finding severity"):
        skill_reports.validate_report({**report, "mode": "llm", "issues": [
            {**issue, "severity": "MEDIUM", "original_severity": "arbitrary scanner text"}]})


@pytest.mark.parametrize("mode,completed", [("llm", True), ("llm", False), ("llm", 1), ("llm", "true"), ("static", True)])
def test_ai_review_completion_is_an_explicit_llm_boolean(mode, completed):
    report = {**REPORT, "mode": mode, "ai_review_completed": completed}
    if mode == "llm" and type(completed) is bool:
        retained = skill_reports.validate_report(report)
        assert retained["ai_review_completed"] is completed and retained["complete"] is False
    else:
        with pytest.raises(APIError, match="invalid AI review completion"):
            skill_reports.validate_report(report)


@pytest.mark.parametrize("stamp,expected", [
    ("2026-10-29T00:00:00Z", "2026-10-29T00:00:00+00:00"),
    ("2026-10-29T08:00:00+08:00", "2026-10-29T00:00:00+00:00"),
    ("2026-10-30T00:00:00+00:00", "2026-10-30T00:00:00+00:00"),
    ("2026-10-30T00:00:00.000001+00:00", None),
    ("2026-10-29T00:00:00", None),
    ("invalid", None),
])
def test_report_expiry_preserves_utc_conversion_and_one_day_boundary(monkeypatch, stamp, expected):
    class FixedTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 10, 29, tzinfo=timezone.utc)

    monkeypatch.setattr(skill_reports, "datetime", FixedTime)
    if expected is None:
        with pytest.raises(APIError) as error:
            skill_reports.validate_report({**REPORT, "intel_expires_at": stamp})
        assert error.value.status == 400 and error.value.message == "invalid intelligence expiry"
    else:
        assert skill_reports.validate_report({**REPORT, "intel_expires_at": stamp})["intel_expires_at"] == expected


def test_worker_report_evidence_and_retained_metadata_load_without_storage():
    source = str(Path(__file__).resolve().parents[1] / "src")
    installed = bool(os.environ.get("OPENAIDR_TEST_INSTALLED_TENANT"))
    code = "import sys; from pathlib import Path; "
    if not installed:
        code += f"sys.path.insert(0, {source!r}); "
    code += "from openaidr.server import skill_reports, skill_worker; "
    if installed:
        code += ("assert all(Path(m.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()) "
                 "for m in (skill_reports, skill_worker)); ")
    code += "assert 'openaidr.server.store' not in sys.modules"
    subprocess.run([sys.executable, "-I", "-c", code], check=True, capture_output=True, text=True)
    text = "Captured Jev evidence remains unchanged."
    usage = {"usage_source": "provider_response", "provider": "retained-provider", "model": "retained-model",
             "prompt_tokens": 12}
    raw = {"execution_successful": True, "risk_assessment": {"score": 17},
        "metadata": {"skillspector_version": "2.12.0", "llm_requested": True, "llm_available": True,
                     "inference_usage": [usage]},
        "analysis_completeness": {"is_complete": False, "limitations": [text]},
        "issues": [{"severity": "HIGH", "finding": text, "explanation": text}]}
    report = skill_worker.normalize(raw, {"complete": True}, "llm", model="retained-model")
    assert not report["complete"] and report["needs_attention"]
    assert report["issues"][0]["title"] == report["issues"][0]["description"] == text
    assert report["coverage"]["reasons"][0]["message"] == text
    assert report["model"] == "retained-model" and report["inference_usage"] == [usage]
    assert skill_reports.validate_report(report) == report


def test_review_scoring_preserves_evidence_and_excludes_only_unscored_matches(monkeypatch):
    def issue(rule, severity):
        return dict(id=rule, finding_id=rule.lower(), severity=severity, finding=rule,
                    location={"file": "SKILL.md"}, evidence={"local": True})

    originals = [issue("P1", "HIGH"), issue("P2", "CRITICAL"), issue("SC9", "HIGH"),
                 issue("TP4", "HIGH"), issue("AE1", "MEDIUM")]
    reviewed = [{**row, "finding": "redacted", "evidence": {
        "llm_review_outcome": "confirmed" if row["id"] == "TP4" else "disagreed",
        "llm_review_confidence": .9,
    }} for row in originals]
    payloads = []

    def score(command, *, input, **kwargs):
        payloads.append(json.loads(input))
        return subprocess.CompletedProcess(command, 0, b'{"score":42}')

    monkeypatch.setattr(service_skill_scan.subprocess, "run", score)
    merged = service_skill_scan.merge({"issues": originals, "components": []},
        {"issues": reviewed, "risk_assessment": {}}, binary="/unused/scanner", names={})
    assert [(row["id"], row["severity"]) for row in payloads[0]["issues"]] == [
        ("P2", "CRITICAL"), ("SC9", "HIGH"), ("TP4", "MEDIUM")]
    assert merged["risk_assessment"]["score"] == 42
    assert [row["finding"] for row in merged["issues"]] == [row["id"] for row in originals]
    assert all(row["evidence"]["local"] for row in merged["issues"])
    assert [row["id"] for row in merged["issues"] if row.get("scored") is False] == ["P1", "AE1"]
    assert merged["issues"][3]["evidence"]["original_severity"] == "HIGH"
    assert originals[3]["severity"] == "HIGH"
