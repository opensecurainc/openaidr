"""Skill review decisions, scan recovery, search, and scoped list data."""

import base64
from uuid import uuid4

from psycopg.types.json import Jsonb

import pytest
import httpx

from openaidr.core.skill_bundle import validate_manifest
from openaidr.server import skill_labels, skill_scanning
from openaidr.server.auth import CONSOLE_COOKIE
from openaidr.server.skill_content import ContentBuffer
from test_app_inventory_server import inventory  # noqa: F401
from skill_inventory_fixtures import (
    API, CONTENT, bundle, snapshot, headers, upload, enabled, report, claim, finish,
)


def test_skill_default_review_tracks_score_without_saving_human_decisions(inventory):
    st, cfg, client, token = enabled(inventory)
    data = bundle()
    snap = snapshot(data)
    assert client.post("/ingest/v1/inventory/snapshots", headers=headers(token), json=snap).status_code == 200
    upload(client, token, snap, data)
    ident = data["sha256"]
    assert client.get(API).json()["items"][0]["approval_status"] == "none"
    job = claim(client, cfg)["job"]
    assert finish(client, cfg, job, {"report": report()}).status_code == 200
    for score, complete, expired, status in (
        (0, True, False, "none"), (50, True, False, "none"),
        (51, True, False, "monitoring"), (80, True, False, "monitoring"),
        (81, True, False, "monitoring"), (100, False, False, "monitoring"),
        (51, True, True, "monitoring"), (50, True, False, "none"),
    ):
        result = {**report(complete=complete), "score": score, "needs_attention": score == 50}
        st.execute("""UPDATE skill_bundles SET report=$3,completed_at=now()-$4::interval
            WHERE tenant_id=$1 AND sha256=$2""", cfg.tenant_id, ident, Jsonb(result),
                   "2 days" if expired else "0 seconds")
        current, = client.get(API, params={"review": status}).json()["items"]
        assert current["approval_status"] == status
        assert current["approval_updated_at"] is None
        assert client.get(f"{API}/{ident}").json()["approval_status"] == status
        assert client.get(API, params={"review": "unapproved"}).json()["total"] == 0
        assert client.get(API, params={"review": "approved"}).json()["total"] == 0
    st.execute("UPDATE skill_bundles SET status='failed',report=$3 WHERE tenant_id=$1 AND sha256=$2",
               cfg.tenant_id, ident, Jsonb({**report(), "score": 100}))
    assert client.get(API).json()["items"][0]["approval_status"] == "monitoring"
    assert st.scalar("SELECT count(*) FROM skill_reviews") == 0
    assert st.scalar("SELECT count(*) FROM audit_log WHERE action='skill.approval'") == 0
    st.execute("UPDATE tenant_users SET roles=ARRAY['it_admin'] WHERE tenant_id=$1", cfg.tenant_id)
    for decision, status in ((True, "approved"), (False, "unapproved"), (None, "monitoring")):
        assert client.put(f"{API}/{ident}/approval", headers={"X-OpenAIDR-CSRF": "1"},
                          json={"approved": decision, "sha256": ident}).status_code == 200
        for score in (0, 100):
            st.execute("UPDATE skill_bundles SET report=$3 WHERE tenant_id=$1 AND sha256=$2",
                       cfg.tenant_id, ident, Jsonb({**report(), "score": score}))
            assert client.get(API).json()["items"][0]["approval_status"] == status


def test_skill_recovery_reads_only_the_authenticated_tenants_buffered_contents(inventory):
    st, cfg, client, token = enabled(inventory)
    # Without a fixed tenant, ingestion and dashboard sessions share the same
    # process-local buffer across tenants.
    cfg.tenant_id = None
    data = bundle()
    first = snapshot(data, names=("default-copy",))
    assert client.post("/ingest/v1/inventory/snapshots", headers=headers(token), json=first).status_code == 200
    upload(client, token, first, data, "default-copy")
    sensor, other_token, session = inventory[3][1]
    assert sensor["tenant_id"] != cfg.tenant_id
    second = snapshot(data, names=("other-copy",))
    assert client.post("/ingest/v1/inventory/snapshots", headers=headers(other_token), json=second).status_code == 200
    upload(client, other_token, second, data, "other-copy", content=False)
    client.cookies.set(CONSOLE_COOKIE, session)

    def recovery(expected):
        item, = client.get(API).json()["items"]
        detail = client.get(API + "/" + item["id"]).json()
        assert item["name"] == detail["name"] == "other-copy"
        assert {row["sensor_id"] for row in detail["installations"]} == {sensor["id"]}
        assert item["risk_score"] is None
        assert item["recovery"] == detail["recovery"]
        assert item["recovery"]["code"] == expected
        return item["recovery"]

    # Identical contents in the default tenant do not satisfy this tenant's upload.
    recovery("awaiting_upload")
    upload(client, other_token, second, data, "other-copy")
    recovery("awaiting_scanner")
    buffer = client.app.state.service.skill_content
    with buffer.lock:
        key = (sensor["tenant_id"], data["sha256"])
        _, size, files = buffer.items[key]
        buffer.items[key] = (0, size, files)
    # Expired contents in this tenant cannot fall back to another tenant's copy.
    recovery("awaiting_upload")
    # A foreign profile is unknown for this tenant. It proves neither that the
    # current attempt limit applies nor that a fresh attempt is available.
    skill_scanning.claim(st, inventory[3][0][0]["tenant_id"], "default-tenant-v2", buffer)
    st.execute("""UPDATE skill_bundles SET status='failed',attempts=3,scanner_profile='other-tenant-v1'
        WHERE tenant_id=$1 AND sha256=$2""", sensor["tenant_id"], data["sha256"])
    unknown = recovery("awaiting_scanner_profile")
    assert unknown["owner"] == "system" and "No retry is scheduled." in unknown["message"]
    assert skill_scanning.details(st, sensor["tenant_id"], data["sha256"], buffer=None)["recovery"] == unknown
    # The missing-buffer case has no profile evidence either.
    client.app.state.service.skill_content = ContentBuffer()
    recovery("awaiting_scanner_profile")
    # A check-in for this tenant confirms whether the recorded limit applies.
    buffer = client.app.state.service.skill_content
    skill_scanning.claim(st, sensor["tenant_id"], "other-tenant-v1", buffer)
    recovery("attempt_limit")
    skill_scanning.claim(st, sensor["tenant_id"], "other-tenant-v2", buffer)
    recovery("awaiting_upload")


def test_skill_recovery_distinguishes_service_holds_and_never_promises_paid_retries(inventory):
    st, cfg, client, token = enabled(inventory)
    data = bundle()
    snap = snapshot(data)
    client.post("/ingest/v1/inventory/snapshots", headers=headers(token), json=snap)
    upload(client, token, snap, data)
    job = claim(client, cfg)["job"]
    tenant, request = cfg.tenant_id, str(uuid4())
    st.execute("""UPDATE skill_bundles SET worker_protocol='skills-service-v1',
        lease_until=now()-interval '1 day' WHERE tenant_id=$1""", tenant)
    st.execute("""INSERT INTO service_call_intents
        (tenant_id,request_id,service,origin,api_tenant_id,request_sha256,scope_id,attempt)
        VALUES($1,$2,'skill_assessment','https://intelligence.example.test',$1,$3,$4,1)""",
        tenant, request, "a" * 64, job["lease_id"])

    def recovery(expected):
        item = client.get(API).json()["items"][0]
        detail = client.get(API + "/" + item["id"]).json()
        assert item["recovery"] == detail["recovery"]
        assert item["recovery"]["code"] == expected
        assert item["risk_score"] is None
        assert set(item["recovery"]) == {"code", "message", "owner"}
        return item["recovery"]

    assert recovery("service_confirmation_needed")["owner"] == "engineering"
    st.execute("""UPDATE service_call_intents SET outcome='completed',completed_at=now()
        WHERE tenant_id=$1 AND request_id=$2""", tenant, request)
    recovery("service_confirmation_needed")
    # A matching request ID in another tenant cannot settle this tenant's hold.
    other = inventory[3][1][0]["tenant_id"]
    st.execute("""INSERT INTO service_credit_receipts
        (tenant_id,request_id,origin,api_tenant_id,service,state)
        VALUES($1,$2,'https://intelligence.example.test',$3,'skill_assessment','disabled')""", other, request, tenant)
    recovery("service_confirmation_needed")
    st.execute("""INSERT INTO service_credit_receipts
        (tenant_id,request_id,origin,api_tenant_id,service,state)
        VALUES($1,$2,'https://intelligence.example.test',$1,'skill_assessment','disabled')""", tenant, request)
    assert recovery("service_result_missing")["owner"] == "engineering"
    st.execute("UPDATE skill_bundles SET status='complete',report=$2,completed_at=now() WHERE tenant_id=$1",
               tenant, Jsonb(skill_scanning.validate_report(report(complete=False))))
    recovery("analysis_incomplete")
    # A known partial report is still incomplete when its diagnostic is informational.
    st.execute("UPDATE skill_bundles SET report=$2 WHERE tenant_id=$1", tenant,
               Jsonb({**skill_scanning.validate_report(report(complete=False)), "coverage": {
                   "reasons": [{"code": "text_service_scope", "message": "Cloud AI reviewed redacted text.", "file": "", "analyzer": ""}], "truncated": False}}))
    recovery("analysis_incomplete")
    st.execute("UPDATE skill_bundles SET worker_protocol='skills-assess-v1',status='failed',attempts=3 WHERE tenant_id=$1", tenant)
    recovery("attempt_limit")
    cfg.skill_scanner_token = ""
    assert recovery("scanning_disabled")["owner"] == "engineering"


def test_full_queue_does_not_occupy_another_tenants_slot(inventory):
    st, cfg, client, token = enabled(inventory)
    first, second = bundle(), bundle("print('second')\n")
    snap = snapshot(first, names=("review", "second"))
    for sensor, sensor_token, _ in inventory[3]:
        cfg.tenant_id = sensor["tenant_id"]
        assert client.post("/ingest/v1/inventory/snapshots", headers=headers(sensor_token), json=snap).status_code == 200
        upload(client, sensor_token, snap, first)
    assert len(client.app.state.service.skill_content.items) == 2
    cfg.tenant_id = inventory[3][0][0]["tenant_id"]
    _, request = upload(client, token, snap, second, "second", content=False)
    assert client.post(CONTENT, json={**request, "files": second["files"]}, headers=headers(token)).status_code == 429
    assert claim(client, cfg)["job"]["sha256"] == first["sha256"]
    assert client.post(CONTENT, json={**request, "files": second["files"]}, headers=headers(token)).status_code == 200
    assert len(client.app.state.service.skill_content.items) == 2
    other = inventory[3][1][0]["tenant_id"]
    assert (other, first["sha256"]) in client.app.state.service.skill_content.items


def test_full_queue_keeps_sensor_upload_pending_until_worker_claims(inventory, tmp_path, monkeypatch):
    from openaidr.sensor import inventory_service
    from openaidr.sensor.config import Config

    st, cfg, client, token = enabled(inventory)
    first, second = bundle(), bundle("print('second')\n")
    snap = snapshot(first, names=("review", "second"))
    for component, data in zip(snap["roots"][0]["components"], (first, second), strict=True):
        root = tmp_path / component["name"]
        for name, encoded in data["files"].items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(base64.b64decode(encoded))
        component["path"] = str(root / "SKILL.md")
    monkeypatch.setattr(inventory_service.sys, "platform", "darwin")
    monkeypatch.setattr(inventory_service.component_inventory, "collect_inventory", lambda *a, **k: snap)
    contents = []

    class SensorClient:
        def post(self, path, body):
            reply = client.post("/ingest/v1/" + path, json=body, headers=headers(token))
            if path == "inventory/skills/content":
                contents.append((body["sha256"], reply.status_code))
            reply = httpx.Response(reply.status_code, json=reply.json(),
                                   request=httpx.Request("POST", "https://tenant.example/ingest/v1/" + path))
            reply.raise_for_status()
            return reply.json()

    config = Config(tmp_path / "sensor.yaml", server_url="https://tenant.example",
                    sensor_id=inventory[3][0][0]["id"], data_dir=str(tmp_path / "data"))
    config["inventory"] = {"components": {"include_default_roots": False}}
    service = inventory_service.InventoryService(config, SensorClient(), components=True)
    with pytest.raises(httpx.HTTPStatusError) as error:
        service.sync_once()
    assert error.value.response.status_code == 429
    assert service.state["acknowledged"] and not service.state.get("bundles_sent")
    assert len(client.app.state.service.skill_content.items) == 1
    first_job = claim(client, cfg)["job"]
    assert first_job["sha256"] == first["sha256"]
    # The existing sensor retries without collecting another inventory. The
    # running bundle is not uploaded or dispatched again.
    service.sync_once()
    assert service.state["bundles_sent"]
    assert contents == [(first["sha256"], 200), (second["sha256"], 429), (second["sha256"], 200)]
    assert len(client.app.state.service.skill_content.items) == 1
    assert finish(client, cfg, first_job, {"report": report()}).status_code == 200
    second_job = claim(client, cfg)["job"]
    assert second_job["sha256"] == second["sha256"]
    assert finish(client, cfg, second_job, {"report": report()}).status_code == 200
    assert st.scalar("SELECT count(*) FROM skill_bundles WHERE status='complete'") == 2
    assert not client.app.state.service.skill_content.items


def label_inputs(st, tenant, sha):
    row = st.one(skill_scanning.BASE + """SELECT g.name,g.description,g.agents,b.manifest,b.report
        FROM grouped g JOIN skill_bundles b ON b.tenant_id=$1 AND b.sha256=g.id WHERE g.id=$2""",
                 tenant, sha)
    return skill_labels.build(row)


def test_critical_filter_and_critical_first_order_span_pages(inventory):
    st, cfg, client, token = enabled(inventory)
    snap = snapshot(bundle(), names=tuple(f"skill-{n}" for n in range(57)))
    assert client.post("/ingest/v1/inventory/snapshots", headers=headers(token), json=snap).status_code == 200
    scores = {}
    for n in range(54):
        data = bundle(f"print({n})")
        upload(client, token, snap, data, f"skill-{n}", content=False)
        scores[data["sha256"]] = 85 if n == 0 else 47 if n == 1 else 81 + n // 3 if n % 9 == 0 else n % 4 * 25
        st.execute(
            "UPDATE skill_bundles SET status='complete',completed_at=now(),report=$3 WHERE tenant_id=$1 AND sha256=$2",
            cfg.tenant_id, data["sha256"], Jsonb(skill_scanning.validate_report({**report(), "score": scores[data["sha256"]]})),
        )
    # A complete fact label never sets the level: the score band does, in either direction.
    by_score = {score: sha for sha, score in scores.items()}
    for score, level in ((47, "critical"), (85, "low")):
        _, digest = label_inputs(st, cfg.tenant_id, by_score[score])
        st.execute("INSERT INTO skill_labels(tenant_id,sha256,input_hash,status,label) VALUES($1,$2,$4,'complete',$3)",
                   cfg.tenant_id, by_score[score], Jsonb({"level": level, "headline": "Label headline."}), digest)
    critical = {sha for sha, score in scores.items() if score > 80}
    assert len(critical) == 6 and by_score[85] in critical
    medium = {item["id"]: item["label_level"] for item in client.get(API, params={"risk": "medium"}).json()["items"]}
    assert medium[by_score[47]] == "critical" and by_score[85] not in medium

    only = client.get(API, params={"risk": "critical", "sort": "critical_first"}).json()
    assert only["total"] == 6 and {item["id"] for item in only["items"]} == critical
    assert [item["risk_score"] for item in only["items"]] == sorted((scores[sha] for sha in critical), reverse=True)
    # Counts for the whole tenant accompany every filtered page.
    assert only["summary"]["installed"] == only["decisions"]["total"] == 57 and only["summary"]["assessed"] == 54
    assert not only["next_cursor"]

    cleared = client.get(API, params={"status": "no_action_needed"}).json()
    assert cleared["total"] == 48 and {row["id"] for row in cleared["items"]} == scores.keys() - critical
    assert client.get(API, params={"status": "fix_needed", "risk": "medium"}).json()["total"] == 0
    assert client.get(API, params={"status": "fix_needed", "risk": "high"}).json()["total"] == len(critical)

    first = client.get(API, params={"sort": "critical_first"}).json()
    assert first["next_cursor"].startswith("critical_first:")
    second = client.get(API, params={"sort": "critical_first", "cursor": first["next_cursor"]}).json()
    items = first["items"] + second["items"]
    assert len(first["items"]) == 50 and len(items) == len({item["id"] for item in items}) == 57
    assert first["total"] == second["total"] == 57 and not second["next_cursor"]
    assert [item["id"] for item in items[:6]] == [item["id"] for item in only["items"]]
    rest = items[6:]
    assert [item["risk_score"] for item in rest[-3:]] == [None] * 3
    assert [(-item["risk_score"], item["id"]) for item in rest[:-3]] == sorted((-item["risk_score"], item["id"]) for item in rest[:-3])
    assert rest[0]["risk_score"] == 75
    assert [item["id"] for item in rest[-3:]] == sorted(item["id"] for item in rest[-3:])
    for params in ({"sort": "critical_first", "cursor": "risk_desc:0:abc"}, {"sort": "critical_first", "cursor": "critical_first:1001:abc"}):
        assert client.get(API, params=params).status_code == 400


def test_skill_list_options_page_boundaries_and_coverage(inventory):
    st, cfg, client, token = enabled(inventory)
    names = [f"source-{i}" for i in range(53)]
    snap = snapshot(bundle(), names=names)
    # Delimiters, multibyte text, long sort keys and case-insensitive ties.
    for i, component in enumerate(snap["roots"][0]["components"]):
        component["name"] = ("x:" + "Ω" * 900 if i % 3 == 0 else "A:b" if i % 3 == 1 else "a:B")
    assert client.post("/ingest/v1/inventory/snapshots", headers=headers(token), json=snap).status_code == 200
    expected = {}
    for i in range(51):
        data = bundle(f"print({i})")
        upload(client, token, snap, data, names[i], content=False)
        status = "failed" if i == 0 else "partial" if i < 28 else "complete"
        result = report(complete=status != "partial")
        result["issues"] = report(attention=True)["issues"] * (i % 4)
        percent = (37.625 if i % 2 else 80.5) if i not in (27, 50) else None
        if percent is not None:
            result["coverage"] = {"percent": percent, "reasons": [], "truncated": False}
        st.execute("""UPDATE skill_bundles SET status=$3,report=$4,completed_at=now()
            WHERE tenant_id=$1 AND sha256=$2""", cfg.tenant_id, data["sha256"],
            "failed" if status == "failed" else "complete", Jsonb(result))
        # Within incomplete and complete rows sort by measured percentage.
        fallback = {"failed": 0, "partial": 101, "complete": 100}
        coverage = percent if percent is not None and status != "failed" else fallback[status]
        expected[data["sha256"]] = (int(status == "complete"), coverage)
    keys = {
        "id": lambda row: row["id"],
        "name": lambda row: (row["name"].lower(), row["id"]),
        "findings": lambda row: (-row["matches"], row["id"]),
        "coverage": lambda row: (*expected.get(row["id"], (2, 0)), row["id"]),
    }
    for order, key in keys.items():
        params = {"sort": order, "limit": 20}
        items = []
        for size in (20, 20, 13):
            page = client.get(API, params=params).json()
            assert page["total"] == 53 and page["summary"]["incomplete"] == 28
            assert len(page["items"]) == size
            items.extend(page["items"])
            params["cursor"] = page["next_cursor"]
            assert bool(params["cursor"]) == (size == 20)
        assert len({row["id"] for row in items}) == 53
        assert items == sorted(items, key=key)
    default = client.get(API).json()
    assert default == client.get(API, params={"limit": 50, "sort": "id", "coverage": "all"}).json()
    assert len(default["items"]) == 50 and default["next_cursor"] == default["items"][-1]["id"]
    filtered = client.get(API, params={"coverage": "incomplete", "status": "pending", "decision": "none",
                                        "risk": "unknown", "agent": "Unknown agent", "limit": 20}).json()
    assert filtered["total"] == 28 and {row["scan_status"] for row in filtered["items"]} <= {"failed", "partial"}
    empty = client.get(API, params={"coverage": "incomplete", "status": "assessed"}).json()
    assert empty["total"] == 0 and empty["summary"]["incomplete"] == 28 and not empty["next_cursor"]
    for params in ({"limit": 19}, {"limit": 51}, {"limit": "20.5"}, {"limit": ""},
                   {"coverage": "stale"}, {"sort": "name", "cursor": "name:AA==:abc"},
                   {"sort": "coverage", "cursor": "coverage:NaN:abc"},
                   {"sort": "findings", "cursor": "coverage:0:abc"}):
        assert client.get(API, params=params).status_code == 400


def test_skill_list_matches_rules_search_and_agent_locations(inventory):
    st, cfg, client, token = enabled(inventory)
    data = bundle()
    enrollment = st.create_enrollment_token(cfg.tenant_id)
    _, second, _ = st.enroll_sensor({"enrollment_token": enrollment["token"], "hostname": "second", "os": "linux"})
    for index, sensor_token in enumerate((token, second)):
        snap = snapshot(data, names=("shared", "extra", "pending"))
        for component in snap["roots"][0]["components"]:
            name = component["name"]
            agent = ".claude" if name == "extra" and index == 0 else ".codex"
            component.update(path=f"/test/{agent}/{name}/SKILL.md", publisher="Sample author" if index else "Alpha publisher")
        assert client.post("/ingest/v1/inventory/snapshots", headers=headers(sensor_token), json=snap).status_code == 200
        for name in ("shared", "extra"):
            upload(client, sensor_token, snap, data, name, content=False)
    st.execute("""UPDATE inventory_components SET metadata=metadata || '{"author":"Declared creator"}'
        WHERE tenant_id=$1 AND name='shared'""", cfg.tenant_id)
    raw = report()
    issue = report(attention=True)["issues"][0]
    raw["issues"] = [
        {**issue, "rule": "R2", "title": "Secondary", "severity": "LOW"},
        {**issue, "rule": "AE1", "title": "Coverage gap", "severity": "INFO"},
        {**issue, "rule": "R1", "title": "Excluded from score", "severity": "CRITICAL", "scored": False},
        {**issue, "rule": "R2", "title": "Secondary"},
        {**issue, "rule": "R2", "title": "Different title"},
        *[{**issue, "rule": f"EXTRA-{i}", "title": f"Note {i}", "severity": "INFO"} for i in range(11)],
    ]
    st.execute("UPDATE skill_bundles SET report=$2,status='complete',completed_at=now() WHERE tenant_id=$1",
               cfg.tenant_id, Jsonb(skill_scanning.validate_report(raw)))
    listing = client.get(API, params={"sort": "findings"}).json()
    row, *pending = listing["items"]
    assert (row["matches"], row["locations"], row["devices"], row["installations"]) == (16, 3, 2, 4)
    assert all(item["users"] is None for item in listing["items"])
    assert row["finding"] == {"title": "Secondary", "remediation": issue["remediation"]}
    pairs = [("R1", "Excluded from score"), ("R2", "Secondary"), ("R2", "Different title")]
    assert row["match_rules"] == [{"rule": r, "title": t} for r, t in pairs + [(f"EXTRA-{i}", f"Note {i}") for i in range(9)]]
    assert row["match_rules_more"] == 2
    assert len(pending) == 2
    assert all((p["locations"], p["matches"], p["match_rules"], p["match_rules_more"], p["finding"])
               == (1, 0, [], 0, None) for p in pending)
    for query in ("extra-10", "cLuDeD fRoM sCoRe", "AE1", "note 10"):
        result = client.get(API, params={"q": query}).json()
        assert result["total"] == 1 and result["items"][0]["id"] == row["id"]
    for query in ("sample AUTHOR", "alpha PUB", "declared CREATOR"):
        scoped = client.get(API, params={"q": query, "status": "assessed", "agent": "Codex"}).json()
        assert scoped["total"] == 1
        assert scoped["items"][0]["devices"] == scoped["items"][0]["locations"] == 2
    assert client.get(API, params={"agent": "Claude Code"}).json()["items"][0]["locations"] == 1
    cfg.tenant_id = inventory[3][1][0]["tenant_id"]
    client.cookies.set(CONSOLE_COOKIE, inventory[3][1][2])
    foreign = client.get(API, params={"q": "extra-10"}).json()
    assert foreign["total"] == foreign["summary"]["installed"] == 0 and not foreign["items"]
    cfg.tenant_id = inventory[3][0][0]["tenant_id"]
    client.cookies.set(CONSOLE_COOKIE, inventory[3][0][2])
    # A replacement report retires the previous rule/title from search and previews.
    st.execute("UPDATE skill_bundles SET report=$2 WHERE tenant_id=$1", cfg.tenant_id, Jsonb(report()))
    assert client.get(API, params={"q": "extra-10"}).json()["total"] == 0

    partial = bundle()
    partial["manifest"]["complete"] = False
    partial["manifest"]["files"].append({"path": "skipped", "skip": "privacy"})
    partial["sha256"] = validate_manifest(partial["manifest"])[0]
    snap = snapshot(partial, names=("first", "copy"), offset=1)
    assert client.post("/ingest/v1/inventory/snapshots", headers=headers(token), json=snap).status_code == 200
    for name in ("first", "copy"):
        upload(client, token, snap, partial, name, content=False)
    st.execute("UPDATE skill_bundles SET report=$3,status='complete' WHERE tenant_id=$1 AND sha256=$2",
               cfg.tenant_id, partial["sha256"], Jsonb({**raw, "complete": False}))
    copies = client.get(API, params={"q": "extra-10", "coverage": "incomplete"}).json()
    assert copies["total"] == 2 and len({copy["id"] for copy in copies["items"]}) == 2
    assert all(copy["matches"] == 16 and copy["match_rules"] == row["match_rules"] for copy in copies["items"])


def test_skill_list_user_count_matches_detail_in_agent_scope(inventory):
    st, cfg, client, _ = enabled(inventory)
    data = bundle()
    computers = ((".codex", "enrolled", "Case.User"), (".codex", "Case.User", ""),
                 (".claude", "case.user", ""), (".kiro", "", ""))
    for index, (agent, enrolled_user, root_user) in enumerate(computers):
        enrollment = st.create_enrollment_token(cfg.tenant_id)
        sensor, token, _ = st.enroll_sensor(dict(
            enrollment_token=enrollment["token"], hostname=f"computer-{index}", os="linux", user=enrolled_user))
        snap = snapshot(data)
        snap["roots"][0]["user"] = root_user
        snap["roots"][0]["components"][0]["path"] = f"/{agent}/skills/review/SKILL.md"
        assert client.post("/ingest/v1/inventory/snapshots", headers=headers(token), json=snap).status_code == 200
        upload(client, token, snap, data, content=False)
        if agent == ".claude":
            st.execute("UPDATE sensors SET disabled=true WHERE id=$1", sensor["id"])

    for agent, users, devices, locations in (
        ("", 2, 4, 3), ("Codex", 1, 2, 1), ("Claude Code", 1, 1, 1), ("Kiro", None, 1, 1),
    ):
        params = {"agent": agent} if agent else {}
        row, = client.get(API, params=params).json()["items"]
        detail = client.get(f"{API}/{data['sha256']}", params=params).json()
        assert detail["users"] == (users or 0)
        assert row["users"] == (detail["users"] or None)
        assert (row["id"], row["installations"], row["devices"], row["locations"]) == (
            data["sha256"], 4, devices, locations)


def test_skill_agent_facets_filters_and_action_queue_cover_all_versions(inventory):
    st, cfg, client, token = enabled(inventory)
    data = bundle()
    names = tuple(f"skill-{i:02}" for i in range(55))
    snap = snapshot(data, names=names)
    assert client.post("/ingest/v1/inventory/snapshots", headers=headers(token), json=snap).status_code == 200
    # Uncollected copies keep independent identities. Paths are evidence for
    # attribution, never proof of use; shared/custom roots remain unknown.
    tenant = cfg.tenant_id
    st.execute("UPDATE inventory_components SET path='/Users/test/.claude/skills/'||name WHERE tenant_id=$1", tenant)
    st.execute("UPDATE inventory_components SET path='C:\\Users\\test\\.workbuddy-ai\\skills\\'||name WHERE tenant_id=$1 AND name='skill-01'", tenant)
    st.execute("UPDATE inventory_components SET path='/Users/test/.agents/skills/'||name WHERE tenant_id=$1 AND name='skill-02'", tenant)
    first = client.get(API).json()
    assert first["total"] == first["decisions"]["total"] == 55
    assert len(first["items"]) == 50 and first["next_cursor"]
    assert first["decisions"]["approved"] == 0 and first["decisions"]["none"] == 55
    assert first["decisions"]["checked_at"] is None
    assert {r["agent"]: r["total"] for r in first["agents"]} == {"Claude Code": 53, "WorkBuddy": 1, "Unknown agent": 1}
    assert len(client.get(API, params={"cursor": first["next_cursor"]}).json()["items"]) == 5
    action_page = client.get(API, params={"sort": "action"}).json()
    action_next = client.get(API, params={"sort": "action", "cursor": action_page["next_cursor"]}).json()
    assert len(action_next["items"]) == 5
    assert len({item["id"] for item in action_page["items"] + action_next["items"]}) == 55
    scoped = client.get(API, params={"agent": "WorkBuddy", "decision": "none", "risk": "unknown"}).json()
    assert scoped["total"] == 1 and scoped["items"][0]["name"] == "skill-01"
    assert scoped["agents"] == first["agents"]  # Counts do not shrink with filters.
    assert client.get(API, params={"risk": "action", "sort": "action"}).json()["total"] == 0
    for param in ({"risk": "invented"}, {"decision": "blocked"}):
        assert client.get(API, params=param).status_code == 400
    # A shared complete version appears once in All and in both agent facets.
    st.execute("UPDATE inventory_components SET publisher='Fixture author' WHERE tenant_id=$1 AND name='skill-01'", tenant)
    upload(client, token, snap, data, "skill-00")
    upload(client, token, snap, data, "skill-01")
    job = claim(client, cfg)["job"]
    assert finish(client, cfg, job, {"report": report()}).status_code == 200
    ident = data["sha256"]
    st.execute("UPDATE skill_bundles SET report=$3 WHERE tenant_id=$1 AND sha256=$2", tenant, ident,
               Jsonb({**report(attention=True), "score": 85, "needs_attention": True}))
    queue = client.get(API, params={"risk": "action", "sort": "action"}).json()
    assert queue["total"] == 1
    assert queue["items"][0]["publisher"] == "Fixture author"
    assert {row["agent"] for row in client.get(f"{API}/{ident}").json()["installations"]} == {"Claude Code", "WorkBuddy"}
    assert queue["items"][0]["agents"] == ["Claude Code", "WorkBuddy"]
    assert queue["items"][0]["finding"] is not None
    assert queue["decisions"]["total"] == 54 and queue["decisions"]["checked_at"]
    st.execute("UPDATE tenant_users SET roles=ARRAY['it_admin'] WHERE tenant_id=$1", tenant)
    for decision, total in ((True, 0), (None, 1), (False, 1)):
        assert client.put(f"{API}/{ident}/approval", headers={"X-OpenAIDR-CSRF": "1"},
                          json={"approved": decision, "sha256": ident}).status_code == 200
        assert client.get(API, params={"risk": "action", "sort": "action"}).json()["total"] == total
        assert client.get(API, params={"agent": "WorkBuddy", "decision": "approved"}).json()["total"] == (1 if decision else 0)
    # The same query under the other tenant cannot expose facets or findings.
    other = skill_scanning.overview(st, inventory[3][1][0]["tenant_id"], {}, True)
    assert other["agents"] == [] and other["decisions"]["total"] == 0


def test_skill_action_sort_and_cursor_use_agent_scoped_computers(inventory):
    st, cfg, client, token = enabled(inventory)
    versions = {f"skill-{i:02}": bundle(f"print({i})") for i in range(52)}
    ordered = sorted(versions, key=lambda name: versions[name]["sha256"])
    a_name, b_name = ordered[-1], ordered[0]
    sensor_tokens = [token]
    for i in range(2):
        enrollment = st.create_enrollment_token(cfg.tenant_id)
        _, extra_token, _ = st.enroll_sensor(dict(
            enrollment_token=enrollment["token"], hostname=f"extra-{i}", os="linux"))
        sensor_tokens.append(extra_token)
    # A has three computers overall, but only one Codex installation. B has
    # two computers, both Codex. A sorts onto page two within Codex, so an
    # unscoped cursor comparison would wrongly omit it.
    for i, sensor_token in enumerate(sensor_tokens):
        names = tuple(versions) if i == 0 else (a_name, b_name) if i == 1 else (a_name,)
        snap = snapshot(versions[a_name], names=names)
        for component in snap["roots"][0]["components"]:
            agent = ".claude" if i and component["name"] == a_name else ".codex"
            component["path"] = f"/skills/{agent}/skills/{component['name']}/SKILL.md"
        assert client.post("/ingest/v1/inventory/snapshots", headers=headers(sensor_token), json=snap).status_code == 200
        for name in names:
            upload(client, sensor_token, snap, versions[name], name, content=False)
    st.execute("UPDATE skill_bundles SET status='complete',report=$2,completed_at=now() WHERE tenant_id=$1",
               cfg.tenant_id, Jsonb({**report(attention=True), "needs_attention": True}))
    a, b = (versions[name]["sha256"] for name in (a_name, b_name))
    for agent, leading, counts in (("", [a, b], {a: 3, b: 2}), ("Codex", [b], {b: 2})):
        query = {"sort": "action", "risk": "action", "agent": agent}
        first = client.get(API, params=query).json()
        assert [row["id"] for row in first["items"][:len(leading)]] == leading
        assert first["next_cursor"] == f"action:-{first['items'][-1]['devices']}:{first['items'][-1]['id']}"
        second = client.get(API, params={**query, "cursor": first["next_cursor"]}).json()
        rows = first["items"] + second["items"]
        expected = sorted((item["sha256"] for item in versions.values()), key=lambda ident: (-counts.get(ident, 1), ident))
        assert [row["id"] for row in rows] == expected
        assert [row["devices"] for row in rows] == [counts.get(ident, 1) for ident in expected]
        assert len(first["items"]) == 50 and len(second["items"]) == 2 and not second["next_cursor"]


def test_retained_skill_label_follows_the_exact_report_and_tenant(inventory):
    st, cfg, client, token = enabled(inventory)
    client.app.state.service.customer = True
    data = bundle()
    snap = snapshot(data)
    assert client.post("/ingest/v1/inventory/snapshots", headers=headers(token), json=snap).status_code == 200
    upload(client, token, snap, data, content=False)
    sha = data["sha256"]
    st.execute("""UPDATE skill_bundles SET report=$3,status='complete',completed_at=now()
        WHERE tenant_id=$1 AND sha256=$2""",
               cfg.tenant_id, sha, Jsonb(skill_scanning.validate_report(report(True))))
    detail = f"{API}/{sha}"
    assert "label" not in client.get(detail).json()["report"]
    page, digest = label_inputs(st, cfg.tenant_id, sha)
    label = dict(version="skill-label.2", level="high", headline="Sends data", action="Review access.",
                 notice="Check what this skill uploads.")
    st.execute("""INSERT INTO skill_labels(tenant_id,sha256,input_hash,status,label,owner,audience)
        VALUES($1,$2,$3,'complete',$4,'IT','Developers')""", cfg.tenant_id, sha, digest, Jsonb(label))
    assert skill_labels.published(st, str(uuid4()), [sha]) == {}
    current, = client.get(API).json()["items"]
    assert current["label_headline"] == label["headline"] and current["label_owner"] == "IT"
    assert client.get(detail).json()["report"]["label"] == label
    legacy = {**label, "version": "skill-label.1"}
    st.execute("""UPDATE skill_labels SET label=$3,input_hash=$4 WHERE tenant_id=$1 AND sha256=$2""",
               cfg.tenant_id, sha, Jsonb(legacy), skill_labels.input_hash(page, skill_labels.V1_INPUT_VERSION))
    assert client.get(detail).json()["report"]["label"] == legacy
    st.execute("UPDATE skill_bundles SET report=$3 WHERE tenant_id=$1 AND sha256=$2",
               cfg.tenant_id, sha, Jsonb(report()))
    assert "label" not in client.get(detail).json()["report"]
    assert client.get(API).json()["items"][0]["label_headline"] is None
