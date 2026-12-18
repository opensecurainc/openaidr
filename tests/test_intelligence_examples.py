"""Exercise Settings examples against the installed SDK with an offline transport."""

from contextlib import closing
import json

from fastapi.testclient import TestClient
import httpx
import pytest

from openaidr_api_client.client import IntelligenceClient
from openaidr_api_client.contracts.capabilities import CAPABILITIES
from openaidr.server import auth, intelligence, intelligence_examples as examples
from openaidr.server.app import create_app
from openaidr.server.config import Config
from openaidr.server.store import new_id
from test_store import db, tenant  # noqa: F401

PATH = "/api/v1/settings/intelligence/example"
ORIGIN = "https://intelligence.example.test"
SAMPLE = {"origin": ORIGIN, "version": 0, "capability": "guardrail"}


@pytest.fixture
def workspace(db, intelligence_key, monkeypatch):
    tid = tenant(db)["id"]
    cfg = Config(database_url=db.url, tenant_id=tid, intelligence_origin=ORIGIN, intelligence_api_key=intelligence_key)
    cfg.set_services("api")
    app = create_app(cfg, db, customer=True)
    capability = dict(tenant_id=tid, build="example", capabilities=dict.fromkeys(CAPABILITIES, "configured"),
                      provider_access="not_checked", investigation_worker="not_checked")
    requests = []

    async def response(request):
        assert request.url.host == "intelligence.example.test"
        assert request.headers["X-OpenSecura-Tenant-ID"] == tid
        if request.url.path == "/v1/capabilities":
            return httpx.Response(200, json=capability)
        if "latency" in request.url.path:
            return httpx.Response(204)
        requests.append(request)
        if request.url.path == "/v1/services/guardrail/assess":
            return httpx.Response(200, json={
                "profile": "guardrail.1", "status": "scored", "score": 0, "level": "info", "category": "none",
                "confidence": 1, "category_confidence": 1, "assessed_at": "2026-11-01T00:00:00Z",
                "billing": dict(request_id=request.headers["Idempotency-Key"], service="guardrail", state="disabled",
                                credits_reserved=None, credits_charged=None, rate_version=None),
            })
        return httpx.Response(402, json={"error": "private error text"})

    monkeypatch.setattr(IntelligenceClient, "from_connection", classmethod(
        lambda cls, connection: cls(connection.origin, connection.api_key, connection.tenant_id, httpx.MockTransport(response))))
    with closing(TestClient(app, headers={auth.CSRF_HEADER: "1"})) as client:
        def sign_in(role):
            user = db.create_user(tid, new_id() + "@example.test", "User", "unused", role)
            client.cookies.set(auth.CONSOLE_COOKIE, db.create_session(user["id"], tid))
        sign_in("owner")
        yield client, capability, requests, sign_in


def events(response):
    assert response.status_code == 200, response.text
    assert "no-store" in response.headers["cache-control"]
    return [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: ")]


def test_examples_require_current_selection_admin_and_fixed_input(workspace):
    client, _, requests, sign_in = workspace
    for overrides, status in (({"origin": "https://other.example.test"}, 409), ({"version": 1}, 409),
                              ({"version": True}, 400), ({"capability": "rule_generation"}, 400),
                              ({"input": "custom"}, 400), ({"input": "x" * 4096}, 413)):
        assert client.post(PATH, json={**SAMPLE, **overrides}).status_code == status
    sign_in("viewer")
    assert client.post(PATH, json=SAMPLE).status_code == 403
    client.cookies.clear()
    assert client.post(PATH, json=SAMPLE).status_code == 401
    assert not requests


def test_guardrail_example_checks_tenant_and_persists_receipt(workspace, db):
    client, capability, requests, _ = workspace
    started, result = events(client.post(PATH, json=SAMPLE))
    assert started == {"type": "started", "example": examples.EXAMPLES["guardrail"]}
    assert result["status"] == "passed" and "Risk 0/100" in result["detail"]
    assert len(requests) == 1 and b"README.md" in requests[0].content
    assert db.scalar("SELECT count(*) FROM service_credit_receipts WHERE request_id=$1",
                     requests[0].headers["Idempotency-Key"]) == 1
    capability["capabilities"]["guardrail"] = "provider_unconfigured"
    assert events(client.post(PATH, json=SAMPLE))[-1]["status"] == "failed"
    capability["tenant_id"] = new_id()
    assert "another workspace" in events(client.post(PATH, json=SAMPLE))[-1]["detail"]
    assert len(requests) == 1


def test_sample_requests_reach_only_the_selected_service_and_hide_error_bodies(workspace):
    client, _, requests, _ = workspace
    for name in examples.EXAMPLES.keys() - {"guardrail"}:
        requests.clear()
        response = client.post(PATH, json={**SAMPLE, "capability": name})
        assert events(response)[-1]["status"] == "failed", name
        assert requests and "private error text" not in response.text, name
    assert not examples._workspaces


def test_busy_examples_do_not_dispatch(workspace, monkeypatch):
    client, _, requests, _ = workspace
    monkeypatch.setattr(intelligence, "EXAMPLE_CONCURRENCY", 0)
    result, = events(client.post(PATH, json=SAMPLE))
    assert result["status"] == "failed" and "busy" in result["detail"]
    assert not requests and not examples._workspaces
