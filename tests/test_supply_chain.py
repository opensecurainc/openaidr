"""Full dataset HTTP projection against PostgreSQL and hardware identity cases."""
from psycopg.types.json import Jsonb

from openaidr.server.supply_chain import computer_ids, bundling_tool, catalog_listing
from openaidr.server.auth import CONSOLE_COOKIE
from test_app_inventory_server import inventory, root, component, send_components

API = "/api/v1/inventory/supply-chain"


def test_hardware_and_bundle_boundaries():
    sensors = [dict(id="a", serial_number="one"), dict(id="b", serial_number="one", hardware_uuid="two"),
               dict(id="c", hardware_uuid="two"), dict(id="d"), dict(id="e")]
    assert computer_ids(sensors) == dict(a="a", b="a", c="a", d="d", e="e")
    assert bundling_tool(dict(ecosystem="npm", path="/usr/lib/node_modules/npm/node_modules/tar")) == "npm CLI"
    assert bundling_tool(dict(ecosystem="npm", path="C:\\node_modules\\@org\\cli\\node_modules\\tar")) == "@org/cli"
    assert not bundling_tool(dict(ecosystem="npm", path="/project/node_modules/tar"))
    for path in ("/home/u/.workbuddy-ai/plugins/marketplaces/default/one", "C:\\custom\\plugins\\marketplaces\\one"):
        assert catalog_listing(dict(source="openaidr-plugins", path=path))
    assert not catalog_listing(dict(source="openaidr-plugins", path="/plugins/cache/marketplaces"))


def test_full_ranking_catalog_bundling_and_tenant_boundary(inventory):
    st, cfg, client, identities = inventory
    sensor, token, session = identities[0]
    tenant = sensor["tenant_id"]
    records = [component(f"package-{i:03}") for i in range(65)]
    records.append(component("zzz-critical"))
    assert send_components(client, token, [root(components=records)]).status_code == 200
    st.execute("""INSERT INTO inventory_osv_packages(tenant_id,ecosystem,identifier,version,checked_at,next_check_at,findings)
        VALUES($1,'pypi','zzz-critical','1.0',now(),now(),$2)""", tenant,
        Jsonb([dict(id="CVE-test", severity="critical", summary="Test advisory")]))
    second, second_token, _ = st.enroll_sensor(dict(
        enrollment_token=st.create_enrollment_token(tenant, "again", 3600, 1)["token"], hostname="same-computer", os="darwin"))
    st.execute("UPDATE sensors SET hardware_uuid='same' WHERE tenant_id=$1", tenant)
    assert send_components(client, second_token, [root(components=[component("zzz-critical")])]).status_code == 200
    plugin = component("catalog", kind="plugin", ecosystem="", path="/custom/plugins/marketplaces/vendor/item",
                       metadata={"description": "Can send emails"})
    assert send_components(client, token, [root("/custom/plugins/marketplaces", source="openaidr-plugins", components=[plugin])], 1).status_code == 200
    data = client.get(API, params={"type": "python"}).json()
    assert data["counts"]["python"]["all"] == 66 and len(data["items"]) == 50
    assert data["high_total"] == 1 and data["high_risk"][0]["name"] == "zzz-critical"
    assert data["high_risk"][0]["computer_count"] == 1
    assert data["counts"]["plugin"]["all"] == 0 and data["catalog_count"] == 1
    catalog = client.get(API, params={"type": "plugin", "catalog": "true"}).json()["items"][0]
    assert catalog["catalog_only"] and catalog["risk"]["level"] == "unknown" and catalog["computer_count"] == 0
    assert len(client.get(API, params={"type": "python", "offset": 50}).json()["items"]) == 16
    assert send_components(client, token, [root(status="error", components=[])], 2).status_code == 200
    data = client.get(API).json()
    assert len(data["scan_failures"]) == 1 and data["high_risk"][0]["retained"]
    key = data["high_risk"][0]["id"]
    assert len(client.get(f"{API}/{key}").json()["computers"]) == 1
    st.execute("UPDATE inventory_osv_packages SET error='retry pending'")
    assert client.get(API).json()["high_risk"][0]["risk"]["status"] == "incomplete"
    cfg.osv_assessment = False
    assert client.get(API).json()["high_total"] == 0
    client.cookies.set(CONSOLE_COOKIE, identities[1][2])
    assert client.get(API, params={"tenant_id": tenant}).json()["high_total"] == 0
    assert client.get(f"{API}/{key}").status_code == 404
    client.cookies.clear()
    assert client.get(API).status_code == 401
    client.cookies.set(CONSOLE_COOKIE, session)
    for query in ({"type": "invalid"}, {"decision": "invalid"}, {"offset": "-1"}):
        assert client.get(API, params=query).status_code == 400


def test_bundle_union_severity_and_unknown_computers(inventory):
    st, cfg, client, identities = inventory
    sensor, token, _ = identities[0]
    packages = [component(name, kind="package", ecosystem="npm", version="1.0.0",
                          path=f"/usr/lib/node_modules/npm/node_modules/{name}") for name in ("tar", "undici")]
    assert send_components(client, token, [root("/npm", source="osquery-npm-packages", components=packages)]).status_code == 200
    st.execute("""INSERT INTO inventory_osv_packages(tenant_id,ecosystem,identifier,version,checked_at,next_check_at,findings)
        VALUES($1,'npm','tar','1.0.0',now(),now(),$2)""", sensor["tenant_id"],
        Jsonb([dict(id="CVE-bundle", severity="high", summary="Bundled package advisory")]))
    st.execute("""INSERT INTO inventory_osv_packages(tenant_id,ecosystem,identifier,version,checked_at,next_check_at,findings)
        VALUES($1,'npm','undici','1.0.0',now(),now(),$2)""", sensor["tenant_id"],
        Jsonb([dict(id="CVE-undici", severity="critical", summary="Second bundled advisory")]))
    data = client.get(API, params={"type": "npm"}).json()
    # One bundle row with two high-risk packages counts once, matching the rows shown.
    assert data["counts"]["npm"]["all"] == 2 and data["high_total"] == 1 and data["high_counts"]["npm"] == 1
    bundle = data["high_risk"][0]
    assert bundle["name"] == bundle["bundled_by"] == "npm CLI" and bundle["packages"] == ["tar", "undici"]
    # Missing hardware evidence must never be displayed as a count of computers.
    assert bundle["computer_count"] is None
    assert bundle["risk"]["kind"] == "Vulnerability" and bundle["risk"]["level"] == "critical"
    st.execute("UPDATE sensors SET serial_number='computer' WHERE id=$1", sensor["id"])
    assert client.get(API).json()["high_risk"][0]["computer_count"] == 1
    st.execute("UPDATE sensors SET deleted_at=now() WHERE id=$1", sensor["id"])
    assert client.get(API).json()["high_total"] == 0
