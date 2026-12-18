"""Conditional decisions preserve concurrent edits and the existing API contract."""

from concurrent.futures import ThreadPoolExecutor

from openaidr.server.auth import CONSOLE_COOKIE
from test_app_inventory_server import inventory, app, snapshot, post  # noqa: F401

REVIEW = "/api/v1/inventory/application-review"
HEADERS = {"X-OpenAIDR-CSRF": "1"}


def test_conditional_decisions_are_atomic_scoped_and_audited(inventory):
    st, _, client, identities = inventory
    sensor, token, session = identities[0]
    other, other_token, other_session = identities[1]
    for current_token in (token, other_token):
        assert post(client, current_token, snapshot([app("com.openai.codex") | {"name": "Codex"}])).status_code == 200
    path = REVIEW + "/codex/approval"
    body = {"approved": True, "expected_updated_at": None}
    assert client.get(REVIEW).json()["approval_preconditions_supported"] is True
    assert client.get(REVIEW).json()["items"][0]["device_names"] == ["first"]
    assert client.put(path, json=body, headers=HEADERS).status_code == 403
    st.execute("UPDATE tenant_users SET roles=ARRAY['it_admin']::text[] WHERE tenant_id=$1", sensor["tenant_id"])
    assert client.put(path, json=body).status_code == 403
    for invalid in (True, 123, "bad", "2026-01-01", []):
        assert client.put(path, json=body | {"expected_updated_at": invalid}, headers=HEADERS).status_code == 400
    # Exactly one competing decision can consume the initial revision.
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: client.put(path, json=body, headers=HEADERS), range(2)))
    assert sorted(result.status_code for result in results) == [200, 409]
    revision = next(result.json()["approval_updated_at"] for result in results if result.status_code == 200)
    undone = client.put(path, json={"approved": None, "expected_updated_at": revision}, headers=HEADERS)
    assert undone.status_code == 200 and undone.json()["approved"] is None
    assert client.put(path, json={"approved": False, "expected_updated_at": revision}, headers=HEADERS).status_code == 409
    assert st.scalar("SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='ai-application.approval'", sensor["tenant_id"]) == 2
    # Legacy callers remain compatible and invalidate an outstanding Undo.
    assert client.put(path, json={"approved": False}, headers=HEADERS).status_code == 200
    assert client.put(path, json={"approved": True, "expected_updated_at": undone.json()["approval_updated_at"]}, headers=HEADERS).status_code == 409
    client.cookies.set(CONSOLE_COOKIE, other_session)
    st.execute("UPDATE tenant_users SET roles=ARRAY['it_admin']::text[] WHERE tenant_id=$1", other["tenant_id"])
    assert client.put(path, json=body, headers=HEADERS).status_code == 200
    client.cookies.set(CONSOLE_COOKIE, session)
    assert client.get(REVIEW).json()["items"][0]["approval_status"] == "unapproved"


def test_risk_override_is_role_scoped_tenant_scoped_and_reversible(inventory):
    st, _, client, identities = inventory
    sensor, token, session = identities[0]
    other, other_token, other_session = identities[1]
    for current_token in (token, other_token):
        assert post(client, current_token, snapshot([app("com.openai.codex") | {"name": "Codex"}])).status_code == 200
    path = REVIEW + "/codex/risk"
    body = {"level": "high", "reason": "  Unvetted plugins  "}
    assert client.get(REVIEW).json()["risk_override_supported"] is True
    assert client.put(path, json=body, headers=HEADERS).status_code == 403
    st.execute("UPDATE tenant_users SET roles=ARRAY['it_admin']::text[] WHERE tenant_id=$1", sensor["tenant_id"])
    assert client.put(path, json=body).status_code == 403
    for invalid in ({}, {"level": "critical"}, {"level": 3}, {"level": "high", "reason": 1},
                    {"level": "high", "reason": "x" * 501}, {"level": None, "reason": "why"},
                    {"level": "high", "tenant_id": other["tenant_id"]}):
        assert client.put(path, json=invalid, headers=HEADERS).status_code == 400
    assert client.put(REVIEW + "/invented/risk", json=body, headers=HEADERS).status_code == 404
    saved = client.put(path, json=body, headers=HEADERS)
    assert saved.status_code == 200, saved.text
    assert saved.json()["risk_override"] | {"updated_at": None} == {"level": "high", "reason": "Unvetted plugins", "updated_at": None}
    # The legacy alias resolves to the shared Codex product.
    assert client.put(REVIEW + "/codex-cli/risk", json={"level": "low"}, headers=HEADERS).json()["id"] == "codex-cli"
    item = client.get(REVIEW).json()["items"][0]
    assert item["risk_override"]["level"] == "low" and item["risk_override"]["reason"] == ""
    assert "assessment" in item  # The generated assessment is still returned unchanged.
    client.cookies.set(CONSOLE_COOKIE, other_session)
    assert client.get(REVIEW).json()["items"][0]["risk_override"] is None
    client.cookies.set(CONSOLE_COOKIE, session)
    cleared = client.put(path, json={"level": None}, headers=HEADERS)
    assert cleared.status_code == 200 and cleared.json()["risk_override"] is None
    assert client.get(REVIEW).json()["items"][0]["risk_override"] is None
    audits = st.many("SELECT details FROM audit_log WHERE tenant_id=$1 AND action='ai-application.risk-override' ORDER BY at",
                     sensor["tenant_id"])
    assert [(row["details"]["before"], row["details"]["after"]) for row in audits] == [
        (None, {"level": "high", "reason": "Unvetted plugins"}),
        ({"level": "high", "reason": "Unvetted plugins"}, {"level": "low", "reason": ""}),
        ({"level": "low", "reason": ""}, None),
    ]
