"""Masking credentials that the database already stores."""

import json

import pytest

from openaidr.core.event import new_id, now
from openaidr.server import credential_cleanup as cleanup, evidence_masking, ingest_evidence
from test_store import db as db, sensor, tenant

SECRET = "synthetic-stored-secret-90ab"


def stored_text(db, tenant_id):
    return "".join(db.scalar(query, tenant_id) or "" for query in (
        "SELECT string_agg(body::text||coalesce(command_text,''),'') FROM events WHERE tenant_id=$1",
        "SELECT string_agg(payload::text,'') FROM telemetry_exports WHERE tenant_id=$1",
        "SELECT string_agg(encode(payload,'escape'),'') FROM retained_ingest_evidence WHERE tenant_id=$1",
        "SELECT string_agg(title||summary,'') FROM findings WHERE tenant_id=$1",
    ))


def test_cleanup_masks_records_stored_before_arrival_masking(db, monkeypatch):
    own = tenant(db)
    device, _, _ = sensor(db, own["id"])
    event = {"id": new_id(), "time": now(), "kind": "command", "agent": {"product": "claude-code"},
             "session": {"id": "stored-session"}, "command": {"text": "deploy password=" + SECRET, "cwd": "/srv/app"},
             "tool": {"name": "Bash", "call_id": "call-1", "input": {"api_key": SECRET, "sessionId": "kept-id"}}}
    export = {"resourceLogs": [{"resource": {"attributes": []}, "scopeLogs": [{"logRecords": [
        {"body": {"stringValue": "password=" + SECRET}}]}]}]}
    with monkeypatch.context() as legacy:
        # Records stored before the backend masked content on arrival.
        legacy.setattr(evidence_masking, "mask_event", lambda value: value)
        legacy.setattr(evidence_masking, "mask_export", lambda signal, value: value)
        db.ingest_batch(device, [event])
        assert db.ingest_telemetry(device, "logs", new_id(), export, 1)
        ingest_evidence.retain(db, device, "events", "sha256:" + "0" * 64,
                               {"id": new_id(), "tool": {"output": "password=" + SECRET}}, "invalid_event")
    db.insert_finding({"tenant_id": own["id"], "rule_id": "destructive-command", "category": "destructive",
                       "severity": "high", "title": "placeholder", "summary": "", "sensor_id": device["id"],
                       "primary_event_id": event["id"], "event_ids": [event["id"]], "first_event_at": event["time"]})
    db.execute("UPDATE findings SET title=$2 WHERE tenant_id=$1", own["id"], "Ran deploy password=" + SECRET)
    assert SECRET in stored_text(db, own["id"])

    plan = cleanup.preview(db, own["id"])
    assert SECRET not in json.dumps(plan)
    assert {name: table["changed"] for name, table in plan["tables"].items()} == {
        "events": 1, "telemetry_exports": 1, "retained_ingest_evidence": 1, "findings": 1}
    with pytest.raises(ValueError):
        cleanup.execute(db, own["id"], "0" * 64, new_id())
    request = new_id()
    result = cleanup.execute(db, own["id"], plan["sha256"], request)
    assert result["tables"] == plan["tables"]

    assert SECRET not in stored_text(db, own["id"])
    body = db.get_event(own["id"], event["id"])["body"]
    assert (body["id"], body["session"], body["tool"]["call_id"], body["command"]["cwd"]) == (
        event["id"], event["session"], "call-1", "/srv/app")
    assert body["tool"]["input"]["sessionId"] == "kept-id" and body["redacted"] is True
    audit = db.one("SELECT details FROM audit_log WHERE tenant_id=$1 AND action='credentials.mask'", own["id"])
    assert audit["details"]["request_id"] == request and SECRET not in json.dumps(audit)
    again = cleanup.preview(db, own["id"])
    assert all(table["changed"] == 0 for table in again["tables"].values())
    assert cleanup.execute(db, own["id"], again["sha256"], request)["tables"] == again["tables"]


def test_cleanup_leaves_hook_checks_and_other_tenants_unchanged(db):
    own, other = tenant(db), tenant(db)
    device, _, _ = sensor(db, own["id"])
    peer, _, _ = sensor(db, other["id"])
    payload = {"input": {"password": SECRET}}
    request = new_id()
    hook = ingest_evidence.retain(db, device, "hook-checks", request, payload, "invalid_event")
    ingest_evidence.retain(db, peer, "events", new_id(), payload, "invalid_event")
    plan = cleanup.preview(db, own["id"])
    assert plan["tables"]["retained_ingest_evidence"] == {"rows": 0, "changed": 0}
    cleanup.execute(db, own["id"], plan["sha256"], new_id())
    retry = ingest_evidence.retain(db, device, "hook-checks", request, payload, "invalid_event")
    assert retry["id"] == hook["id"]
    assert SECRET in stored_text(db, other["id"])
