"""Skill rescan authorization, accounting holds, and worker backoff."""

from types import SimpleNamespace

from psycopg.types.json import Jsonb
import pytest
from openaidr_api_client.client import Connection

from openaidr.server import service_skill_worker as worker, skill_labels, skill_llm, skill_scanning
from openaidr.server.guardrail import calls
from openaidr.server.intelligence import ORIGINS
from openaidr.server.service_operations import ServiceOperation
from test_app_inventory_server import inventory  # noqa: F401
from skill_inventory_fixtures import API, WORKER, bundle, snapshot, headers, upload, enabled, report, finish


@pytest.fixture
def receiver(inventory, intelligence_key):
    st, cfg, client, token = enabled(inventory)
    cfg.intelligence_origin = ORIGINS[0]
    cfg.intelligence_api_key = intelligence_key
    client.app.state.service.customer = True
    data = bundle()
    snap = snapshot(data)
    assert client.post("/ingest/v1/inventory/snapshots", headers=headers(token), json=snap).status_code == 200
    upload(client, token, snap, data)
    return SimpleNamespace(st=st, tenant=cfg.tenant_id, client=client, cfg=cfg, data=data, snap=snap, token=token,
                           buffer=client.app.state.service.skill_content)


def heartbeat(r):
    request = dict(profile="static-fixture", llm_profile=worker.scanner_profile("llm") + ":metered-1",
                   intelligence_credentials=True, model_protocol=worker.PROTOCOL)
    response = r.client.post(WORKER + "claim", headers=headers(r.cfg.skill_scanner_token), json=request)
    assert response.status_code == 200, response.text
    return response.json()["job"]


def test_admin_rescan_confirms_count_and_preserves_previous_assessment(receiver):
    r = receiver
    path = API + "/llm"
    csrf = {"X-OpenAIDR-CSRF": "1"}
    body = {"action": "rescan", "count": 1}
    r.st.execute("UPDATE tenant_users SET roles=ARRAY['security_analyst'] WHERE tenant_id=$1", r.tenant)
    assert r.client.get(path + "?action=rescan").status_code == 403
    assert r.client.put(path, json=body, headers=csrf).status_code == 403
    r.st.execute("UPDATE tenant_users SET roles=ARRAY['it_admin'] WHERE tenant_id=$1", r.tenant)
    assert r.client.put(path, json=body, headers=csrf).status_code == 409
    job = heartbeat(r)
    assert finish(r.client, r.cfg, job, {"report": report(True)}).is_success
    row = r.st.one(skill_scanning.BASE + """SELECT g.name,g.description,g.agents,b.manifest,b.report
        FROM grouped g JOIN skill_bundles b ON b.tenant_id=$1 AND b.sha256=g.id WHERE g.id=$2""",
                   r.tenant, job["sha256"])
    _, digest = skill_labels.build(row)
    label = {"version": "skill-label.2", "headline": "Review the upload."}
    r.st.execute("""INSERT INTO skill_labels(tenant_id,sha256,input_hash,status,label)
        VALUES($1,$2,$3,'complete',$4)""", r.tenant, job["sha256"], digest, Jsonb(label))
    assert r.client.get(path + "?action=rescan").json() == {"count": 1}
    assert r.client.put(path, json={**body, "count": 0}, headers=csrf).status_code == 409
    assert r.client.put(path, json=body).status_code == 403
    for _ in range(2):
        queued = r.client.put(path, json=body, headers=csrf)
        assert queued.status_code == 200, queued.text
        assert queued.json()["mode"] == "automatic" and queued.json()["pending"] == 1
    assert heartbeat(r) is None
    upload(r.client, r.token, r.snap, r.data)
    assert heartbeat(r)["llm"]
    assert r.client.get(API).json()["items"][0]["risk_score"] == 75
    assert r.client.get(API + "/" + job["sha256"]).json()["report"]["label"] == label
    assert r.client.get(path + "?action=rescan").json() == {"count": 0}
    assert r.st.scalar("SELECT count(*) FROM skill_llm_jobs WHERE rescan") == 1
    audit = r.st.one("""SELECT details FROM audit_log
        WHERE action='skill_scanning.llm.rescan' AND details->>'queued'='1'""")["details"]
    assert audit == {"previous_mode": "off", "mode": "automatic", "queued": 1}


def test_automatic_scanner_backs_off_after_an_empty_pass(receiver):
    r = receiver
    job = heartbeat(r)
    assert finish(r.client, r.cfg, job, {"report": report()}).status_code == 200
    skill_llm.save(r.st, r.tenant, r.cfg, r.buffer, {"mode": "automatic"}, {}, customer=True)
    r.st.execute("CREATE TABLE schedule_passes (id integer)")
    r.st.execute("""CREATE FUNCTION count_schedule_pass() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN INSERT INTO schedule_passes VALUES (1); RETURN NULL; END $$""")
    r.st.execute("""CREATE TRIGGER count_schedule BEFORE INSERT ON skill_llm_jobs
                    FOR EACH STATEMENT EXECUTE FUNCTION count_schedule_pass()""")
    # A productive pass queues the existing bundle. The next pass finds it already queued.
    heartbeat(r)
    heartbeat(r)
    assert r.st.scalar("SELECT count(*) FROM schedule_passes") == 2
    heartbeat(r)
    assert r.st.scalar("SELECT count(*) FROM schedule_passes") == 2
    r.buffer.next_schedule = 0
    heartbeat(r)
    assert r.st.scalar("SELECT count(*) FROM schedule_passes") == 3


@pytest.mark.parametrize("state", ["running", "leased", "unknown", "pending_receipt", "held"])
def test_rescan_skips_active_and_unresolved_attempts_across_profiles(receiver, state):
    r = receiver
    job = heartbeat(r)
    assert finish(r.client, r.cfg, job, {"report": report()}).is_success
    lease = job["lease_id"]
    r.st.execute("""INSERT INTO skill_llm_jobs(id,tenant_id,sha256,profile,status,lease_id,lease_until)
        VALUES(gen_random_uuid(),$1,$2,'previous',$3,$4,CASE WHEN $5 THEN now()+interval '1 minute' END)""",
        r.tenant, job["sha256"], "running" if state == "running" else "failed", lease, state == "leased")
    if state in ("unknown", "pending_receipt", "held"):
        op = ServiceOperation(r.st, r.tenant, "skill_assessment",
                              Connection(r.cfg.intelligence_origin, r.cfg.intelligence_api_key, r.tenant))
        calls.begin(op, lease, {"task": "fixture"}, "")
        if state != "unknown":
            op.capture(dict(request_id=op.id, service="skill_assessment", state="settled" if state == "held" else "pending",
                            credits_reserved="1", credits_charged="1" if state == "held" else None, rate_version="fixture"))
            calls.finish(op, failed=False)
        if state == "held":
            r.st.execute("UPDATE skill_bundles SET status='failed'")
        else:
            r.st.execute("UPDATE skill_bundles SET lease_id=NULL")
    def history():
        return [r.st.many("SELECT * FROM " + table) for table in
                ("skill_llm_jobs", "skill_bundles", "service_call_intents", "service_credit_receipts")]
    before = history()
    assert skill_llm.rescan_count(r.st, r.tenant, customer=True) == 0
    skill_llm.save(r.st, r.tenant, r.cfg, r.buffer, {"action": "rescan", "count": 1},
                   {"type": "system"}, customer=True)
    assert history() == before
    assert skill_llm.read(r.st, r.tenant, r.cfg, r.buffer, customer=True)["mode"] == "off"
    assert heartbeat(r) is None
    assert history() == before


@pytest.mark.parametrize("count", [0, 1])
@pytest.mark.parametrize("mode", ["off", "pilot"])
def test_empty_rescan_preserves_mode_when_eligibility_changes(receiver, count, mode):
    r = receiver
    job = heartbeat(r)
    assert finish(r.client, r.cfg, job, {"report": report()}).is_success
    r.st.execute("UPDATE sensors SET deleted_at=now() WHERE tenant_id=$1", r.tenant)
    r.st.execute("""INSERT INTO tenant_skill_llm_settings(tenant_id,mode) VALUES($1,$2)
        ON CONFLICT (tenant_id) DO UPDATE SET mode=$2""", r.tenant, mode)
    assert skill_llm.rescan_count(r.st, r.tenant, customer=True) == 0
    result = skill_llm.save(r.st, r.tenant, r.cfg, r.buffer, {"action": "rescan", "count": count},
                            {"type": "system"}, customer=True)
    assert result["mode"] == mode and result["pending"] == 0
    audit = r.st.one("SELECT details FROM audit_log WHERE action='skill_scanning.llm.rescan'")["details"]
    assert audit == {"previous_mode": mode, "mode": mode, "queued": 0}
