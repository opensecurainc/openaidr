"""Optional analyst feedback stored with a false-positive verdict."""

from html import escape

from .httpx import require
from .ingest_evidence import text_issue


def feedback(data):
    required = {"outcome", "version"}
    optional = {"review_context", "fp_reason", "note"}
    require(required <= set(data) <= required | optional,
            "provide outcome and version, with optional review context and false-positive feedback")
    if {"fp_reason", "note"} & set(data):
        require(data["outcome"] == "fp", "fp_reason and note require outcome fp")
    if "fp_reason" in data:
        require(isinstance(data["fp_reason"], str)
                and data["fp_reason"] in ("expected_test", "benign", "detection_error"), "invalid fp_reason")
    if "note" in data:
        require(isinstance(data["note"], str) and len(data["note"]) <= 2000
                and not text_issue(data["note"]),
                "note must be valid Unicode text of at most 2000 characters without null characters")
    return {"fp_reason": data.get("fp_reason"), "verdict_note": data.get("note")}


def feedback_html(case):
    return (f'<dt>False-positive reason</dt><dd>{escape(case["fp_reason"] or "Not provided")}</dd>'
            f'<dt>Verdict note</dt><dd><pre>{escape(case["verdict_note"] or "Not provided")}</pre></dd>')
