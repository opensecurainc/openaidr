from openaidr.server.auth import CONSOLE_COOKIE
from test_app_inventory_server import inventory, root, send_components

API = "/api/v1/inventory/supply-chain"


def test_decisions_persist_clear_audit_and_enforce_tenant_role_and_csrf(inventory):
    st, cfg, client, identities = inventory
    sensor, token, session = identities[0]
    assert send_components(client, token, [root()]).status_code == 200
    item = client.get(API, params={"type": "python"}).json()["items"][0]
    key = item["id"]
    path = f"{API}/{key}/approval"
    headers = {"X-OpenAIDR-CSRF": "1"}
    assert client.put(path, json={"approved": True}, headers=headers).status_code == 403
    st.execute("UPDATE tenant_users SET role='admin' WHERE tenant_id=$1", sensor["tenant_id"])
    assert client.put(path, json={"approved": True}).status_code == 403
    for value, status in ((True, "approved"), (False, "rejected"), (None, "pending")):
        reply = client.put(path, json={"approved": value}, headers=headers)
        assert reply.status_code == 200, reply.text
        data = client.get(API, params={"type": "python", "decision": status}).json()
        assert data["items"][0]["decision"] == status
        assert data["counts"]["python"][status] == 1
    assert st.scalar("SELECT count(*) FROM audit_log WHERE action='supply-chain.approval'") == 3
    for invalid in ({"approved": "true"}, {"approved": 1}, {"approved": True, "tenant": "other"}):
        assert client.put(path, json=invalid, headers=headers).status_code == 400
    st.execute("UPDATE tenant_users SET role='admin'")
    client.cookies.set(CONSOLE_COOKIE, identities[1][2])
    assert client.put(path, json={"approved": True}, headers=headers).status_code == 404
    assert st.scalar("SELECT count(*) FROM supply_chain_decisions") == 1
    client.cookies.set(CONSOLE_COOKIE, session)
    assert st.migrate() == []
