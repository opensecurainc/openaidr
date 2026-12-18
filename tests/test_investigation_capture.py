"""Short investigation authority locks and immutable polling against PostgreSQL."""

import base64
from dataclasses import replace
import gzip
from datetime import timedelta
import json
from unittest.mock import patch

import pytest
from psycopg.types.json import Jsonb

from openaidr_api_client.client import Connection
from openaidr.server import detection_eligibility as eligibility, detection_selection, investigation_admission as admission
from openaidr.server import investigation_evidence as evidence, investigation_recovery as recovery
from openaidr.server import investigation_reuse as reuse
from openaidr.server import investigation_submissions as submissions, raw_retention
from openaidr.server import session_aggregation as aggregation, session_investigator as inv
from openaidr.server.store import new_id
from test_store import db as db, sensor, tenant


@pytest.fixture
def account(db, intelligence_key):
    tid = tenant(db)["id"]
    sid = sensor(db, tid)[0]["id"]
    owner = db.create_user(tid, "owner@example.invalid", "Owner", "hash", "owner")["id"]
    aggregation.save_settings(db, tid, dict(enabled=True, model="test-model", risk_threshold="1",
        idle_seconds=30, delivery_grace_seconds=0, gap_policy="retain", gap_wait_seconds=0,
        max_runtime_seconds=120, max_tokens_per_attempt=100, max_cost_usd_per_attempt="1",
        max_attempts=1, max_concurrent=1, hourly_attempts=10, hourly_tokens=100,
        hourly_cost_usd="1", retry_delay_seconds=0), dict(id=owner, type="user"))
    db.execute("""UPDATE tenant_session_detection_settings SET max_credits_per_attempt_microcredits=2500000,
        hourly_credits_microcredits=4000000,weekly_credits_microcredits=4000000 WHERE tenant_id=$1""", tid)
    agent = new_id()
    db.execute("INSERT INTO agents(id,tenant_id,sensor_id,product) VALUES($1,$2,$3,'codex-cli')", agent, tid, sid)
    return Connection("https://api.opensecura.ai", intelligence_key, tid), sid, owner, agent


def claim(db, account):
    connection, sid, owner, agent = account
    tid = connection.tenant_id
    session, snapshot, job = [new_id() for _ in range(3)]
    db.execute("""INSERT INTO agent_sessions(id,tenant_id,agent_id,sensor_id,external_id,product,started_at,last_event_at)
        VALUES($1,$2,$3,$4,$5,'codex-cli',now()-interval '1 minute',now())""", session, tid, agent, sid, session)
    db.execute("""INSERT INTO session_detection_owners(session_id,tenant_id,owner_user_id,verified_by_user_id)
        VALUES($1,$2,$3,$3)""", session, tid, owner)
    settings = aggregation.get_settings(db, tid)
    db.execute("""INSERT INTO session_snapshots(id,tenant_id,sensor_id,session_id,owner_user_id,revision,input_version,
        lifecycle,coverage,counts,item_count) VALUES($1,$2,$3,$4,$5,1,1,'incomplete',$6,'{}',1)""",
        snapshot, tid, sid, session, owner, Jsonb(dict(status="complete", gaps=[])))
    db.execute("""INSERT INTO session_snapshot_items(snapshot_id,ordinal,kind,source_id,body)
        VALUES($1,1,'observation',$2,'{}')""", snapshot, new_id())
    db.execute("UPDATE session_snapshots SET sealed_at=clock_timestamp() WHERE id=$1", snapshot)
    config = {**aggregation._stored(settings), "history_owner_user_id": owner}
    db.execute("""INSERT INTO session_investigation_jobs(id,tenant_id,sensor_id,session_id,owner_user_id,snapshot_id,
        detector_config_version,settings_version,configuration,routing_reason,protocol_version)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'urgent_risk',4)""", job, tid, sid, session, owner, snapshot,
        settings["detector_config_version"], settings["version"], Jsonb(config))
    db.execute("""INSERT INTO ordinary_session_detection(session_id,tenant_id,input_version,revision,snapshot_id,
        settings_version,state) VALUES($1,$2,1,1,$3,$4,'{"lifecycle":"incomplete"}')""",
        session, tid, snapshot, settings["version"])
    db.execute("DELETE FROM ordinary_session_input_dirty WHERE session_id=$1", session)
    with db.transaction() as conn:
        detection_selection.record(db, tid, session, settings, 100, 5, "signal", conn)
        return admission.claim(db, job, connection, "test", expected_rate_version="test-rate", conn=conn)


def test_only_queued_complete_jobs_report_a_credit_block(db, account):
    tenant_id = account[0].tenant_id
    settings = aggregation.get_settings(db, tenant_id)
    now = db.scalar("SELECT clock_timestamp()")
    row = dict(stored={"routing": {"status": "queued"}}, sensor_disabled=False, deleted_at=None,
               registration_id=None, finalization_error=None, dirty=False, settings_version=settings["version"],
               next_evaluation_at=None, evaluated_at=now, owner_id=None, job_id=new_id(), job_state="queued", job_protocol=4)

    def reason(**changes):
        with db.transaction() as conn:
            budget = eligibility._Budget(db, tenant_id, conn)
            return eligibility._assessment({**row, **changes}, settings, now, budget)["reason"]

    assert reason() == "queued"
    assert claim(db, account)
    assert reason() == "credit_limited"
    assert reason(job_state="running") == "running"
    assert reason(job_protocol=3) == "queued"


@pytest.mark.parametrize("large,base,seconds", [
    (False, 120, 120), (True, 120, 3600), (False, 7200, 7200), (True, 7200, 7200),
])
def test_large_targets_get_time_without_raising_the_reservation(db, account, monkeypatch, large, base, seconds):
    wire = submissions._contracts()
    if large:
        # Simulate many small batches with the real serializer and SQL size estimate.
        monkeypatch.setattr(wire, "MAX_INPUT", 2)
        monkeypatch.setattr(wire, "BATCH_BYTES", 1)
    tenant_id = account[0].tenant_id
    db.execute("UPDATE tenant_session_detection_settings SET max_runtime_seconds=$1 WHERE tenant_id=$2", base, tenant_id)
    assert admission.credit_status(db, tenant_id)["status"] == "available"
    start = db.scalar("SELECT clock_timestamp()")
    work = claim(db, account)
    assert start + timedelta(seconds=seconds) <= work["deadline_at"] <= db.scalar(
        "SELECT clock_timestamp()") + timedelta(seconds=seconds)
    assert db.scalar("SELECT reserved_credits_microcredits FROM session_investigation_attempts WHERE id=$1",
                     work["attempt_id"]) == 2500000
    assert admission.credit_status(db, tenant_id) == {
        "status": "blocked", "reason": "weekly_credits", "available_at": None}


@pytest.mark.parametrize("revoke", [False, True])
def test_sensor_updates_while_paging_and_authority_is_rechecked(db, account, monkeypatch, revoke):
    connection, sid, _, _ = account
    work = claim(db, account)
    original = evidence._snapshot
    pages = []

    def page(*args):
        pages.append(args[3]["id"])
        with db.transaction() as heartbeat:
            heartbeat.execute("SET LOCAL lock_timeout='400ms'")
            db.execute("UPDATE sensors SET serial_number='reported',disabled=$2 WHERE id=$1",
                       sid, revoke, conn=heartbeat)
            db.execute("UPDATE session_investigation_jobs SET next_attempt_at=clock_timestamp() WHERE id=$1",
                       work["job_id"], conn=heartbeat)
        return original(*args)

    monkeypatch.setattr(evidence, "_snapshot", page)
    if revoke:
        with pytest.raises(inv.InvestigationStopped, match="scope_unavailable"):
            evidence.prepare(db, work, connection)
        assert not db.scalar("SELECT count(*) FROM session_investigation_submissions")
        assert db.scalar("SELECT state FROM session_investigation_attempts") == "reserved"
    else:
        assert evidence.prepare(db, work, connection)["attempt_id"] == work["attempt_id"]
        assert pages == [work["snapshot_id"]]


def test_capture_validates_the_exact_persisted_request(db, account):
    work = claim(db, account)
    model = submissions._contracts().InvestigationCreate
    with patch.object(model, "model_validate", wraps=model.model_validate) as validate:
        row = evidence.prepare(db, work, account[0])
    request = json.loads(row["request"])
    assert request["max_credits"] == "2.5"
    assert request["request_id"] == work["attempt_id"]
    validate.assert_called_once_with(request, context={"batched_input": True})


def test_reuse_binds_the_input_authority_and_day(db, account):
    work = claim(db, account)
    row = evidence.prepare(db, work, account[0])
    request = json.loads(row["request"])
    job = db.one("SELECT * FROM session_investigation_jobs WHERE id=$1", work["job_id"])
    digest = db.scalar("SELECT dedup_sha256 FROM session_investigation_submissions WHERE attempt_id=$1", work["attempt_id"])
    wire = submissions._contracts()
    assert digest and reuse.fingerprint(job, request, wire) == digest
    retry = {**request, "request_id": new_id(), "deadline_at": "2030-01-01T00:00:00Z"}
    assert reuse.fingerprint(job, retry, wire) == digest
    for key in ("sensor_id", "owner_user_id", "session_id"):
        assert reuse.fingerprint({**job, key: new_id()}, retry, wire) != digest
    assert reuse.fingerprint({**job, "created_at": job["created_at"] + timedelta(days=1)}, retry, wire) != digest
    assert reuse.fingerprint({**job, "settings_version": job["settings_version"] + 1}, retry, wire) != digest
    retry["target"]["items"][0]["body"] = {"changed": True}
    assert reuse.fingerprint(job, retry, wire) != digest


@pytest.mark.parametrize("complete", [False, True])
def test_repeated_capture_reuses_only_a_completed_analysis(db, account, complete):
    connection = account[0]
    tid = connection.tenant_id
    db.execute("""UPDATE tenant_session_detection_settings SET hourly_credits_microcredits=10000000,
        weekly_credits_microcredits=10000000 WHERE tenant_id=$1""", tid)
    first = claim(db, account)
    evidence.prepare(db, first, connection)
    original = first["attempt_id"]
    if complete:
        db.execute("""UPDATE session_investigation_attempts SET state='completed',completed_at=now(),
            report='{"status":"no_finding"}' WHERE id=$1""", original)
        db.execute("""UPDATE session_investigation_jobs SET state='completed',completed_at=now(),
            claim_token=NULL,lease_deadline=NULL WHERE id=$1""", first["job_id"])
        db.execute("""UPDATE session_investigation_submissions SET closed_at=now(),publication='{"state":"completed"}'
            WHERE attempt_id=$1""", original)
    else:
        recovery._stop(db, recovery._row(db, tid, original), "service_unavailable")

    # Capture the same session, configuration and evidence in a fresh revision.
    snapshot, job = new_id(), new_id()
    db.execute("""INSERT INTO session_snapshots(id,tenant_id,sensor_id,session_id,owner_user_id,revision,input_version,
        lifecycle,coverage,counts,item_count) SELECT $1,tenant_id,sensor_id,session_id,owner_user_id,2,2,
        lifecycle,coverage,counts,item_count FROM session_snapshots WHERE id=$2""", snapshot, first["snapshot_id"])
    db.execute("""INSERT INTO session_snapshot_items(snapshot_id,ordinal,kind,source_id,body)
        SELECT $1,ordinal,kind,source_id,body FROM session_snapshot_items WHERE snapshot_id=$2""", snapshot, first["snapshot_id"])
    db.execute("""UPDATE session_snapshots SET sealed_at=(SELECT sealed_at FROM session_snapshots WHERE id=$2)
        WHERE id=$1""", snapshot, first["snapshot_id"])
    db.execute("""INSERT INTO session_investigation_jobs(id,tenant_id,sensor_id,session_id,owner_user_id,snapshot_id,
        detector_config_version,settings_version,configuration,routing_reason,protocol_version,created_at)
        SELECT $1,tenant_id,sensor_id,session_id,owner_user_id,$2,detector_config_version,settings_version,configuration,
        routing_reason,protocol_version,created_at FROM session_investigation_jobs WHERE id=$3""", job, snapshot, first["job_id"])
    db.execute("""UPDATE ordinary_session_detection SET snapshot_id=$1,revision=2,input_version=2
        WHERE snapshot_id=$2""", snapshot, first["snapshot_id"])
    with db.transaction() as conn:
        retry = admission.claim(db, job, connection, "retry", expected_rate_version="test-rate", conn=conn)
    row = evidence.prepare(db, retry, connection)
    attempt = db.one("SELECT * FROM session_investigation_attempts WHERE id=$1", retry["attempt_id"])
    if complete:
        assert row is None
        assert attempt["source_attempt_id"] == original and attempt["report"]["status"] == "no_finding"
        assert attempt["state"] == "released" and attempt["dispatched_at"] is None
    else:
        assert row and row["attempt_id"] == retry["attempt_id"]
        assert attempt["source_attempt_id"] is None and attempt["report"] is None
        assert db.scalar("SELECT count(DISTINCT dedup_sha256) FROM session_investigation_submissions") == 1
        assert db.scalar("SELECT attempt_id FROM session_investigation_submissions WHERE NOT dedup_retired") == retry["attempt_id"]


def test_batched_upload_reconstructs_the_bound_request_without_extending_its_grant(db, account, monkeypatch):
    wire = submissions._contracts()
    connection = account[0]
    work = claim(db, account)
    row = evidence.prepare(db, work, connection)
    monkeypatch.setattr(wire, "MAX_INPUT", 256)
    monkeypatch.setattr(wire, "BATCH_BYTES", 128)
    binding = submissions.poll_binding(db, row, connection)
    assert len(binding.batch_hashes) > 1
    chunks = []
    for index in range(len(binding.batch_hashes)):
        packet = submissions.input_batch(db, row, binding, index)
        assert packet["index"] == index
        assert packet["request_id"] == work["attempt_id"]
        assert wire.stamp(packet["deadline_at"]) == work["deadline_at"].timestamp()
        assert packet["max_credits"] == "2.5"
        chunks.append(gzip.decompress(base64.b64decode(packet["data"], validate=True)))
    assert b"".join(chunks) == row["request"].encode()
    for index in (-1, len(chunks)):
        with pytest.raises(ValueError, match="binding mismatch"):
            submissions.input_batch(db, row, binding, index)
    with pytest.raises(ValueError, match="binding mismatch"):
        submissions.input_batch(db, row, replace(binding, batch_hashes=(b"wrong",)), 0)


def test_repeat_poll_uses_only_validated_metadata(db, account, monkeypatch):
    connection = account[0]
    work = claim(db, account)
    evidence.prepare(db, work, connection)
    row = recovery._row(db, connection.tenant_id, work["attempt_id"])
    assert "request" not in row
    binding = submissions.poll_binding(db, row, connection)
    assert submissions._contracts().stamp(binding.deadline_at) == work["deadline_at"].timestamp()
    monkeypatch.setattr(submissions, "_load", lambda *args, **kwargs: pytest.fail("Read request during warm poll"))
    assert submissions.poll_binding(db, row, connection) == binding
    with pytest.raises(ValueError, match="binding mismatch"):
        submissions.poll_binding(db, row, replace(connection, origin="https://other.example.test"))


@pytest.mark.parametrize("sent", [False, True])
@pytest.mark.parametrize("weekly", [False, True])
def test_admission_after_closed_submission_expires(db, account, monkeypatch, sent, weekly):
    connection = account[0]
    db.execute("""UPDATE tenant_session_detection_settings SET hourly_credits_microcredits=$2,
        weekly_credits_microcredits=$3 WHERE tenant_id=$1""", connection.tenant_id,
        10000000 if weekly else 4000000, 4000000 if weekly else None)
    work = claim(db, account)
    evidence.prepare(db, work, connection)
    if sent:
        db.execute("UPDATE session_investigation_submissions SET create_started_at=clock_timestamp()")
    recovery._stop(db, recovery._row(db, connection.tenant_id, work["attempt_id"]), "cancelled")
    cutoff = work["deadline_at"] + timedelta(days=1)
    monkeypatch.setattr(raw_retention, "cutoff", lambda *args: cutoff)
    assert raw_retention.cleanup(db, connection.tenant_id) > 0
    assert not db.scalar("SELECT count(*) FROM session_investigation_submissions")
    status = admission.credit_status(db, connection.tenant_id)
    assert status["status"] == ("blocked" if sent else "available")
    assert bool(claim(db, account)) is (not sent)
