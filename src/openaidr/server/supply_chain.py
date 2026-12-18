"""Full-tenant supply chain projection. Existing inventory APIs remain compatible."""

import hashlib
import json
import re

from .httpx import require
from .osv import enrich

TYPES = {"openaidr-mcp-servers": "mcp", "openaidr-plugins": "plugin",
         "osquery-npm-packages": "npm", "osquery-python-packages": "python"}
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4, "unknown": 5}


def computer_ids(sensors):
    """Connected hardware identities, never hostnames (which can collide)."""
    parents = {str(s["id"]): str(s["id"]) for s in sensors}

    def find(key):
        while parents[key] != key:
            parents[key] = parents[parents[key]]
            key = parents[key]
        return key

    seen = {}
    for sensor in sensors:
        sid = str(sensor["id"])
        for field in ("serial_number", "hardware_uuid"):
            value = sensor.get(field, "")
            if value:
                key = (field, value)
                if key in seen:
                    a, b = find(sid), find(seen[key])
                    parents[max(a, b)] = min(a, b)
                seen[key] = sid
    return {sid: find(sid) for sid in parents}


def catalog_listing(row):
    # These collector roots contain downloaded catalogs, not installed plugins.
    path = row.get("path", "").replace("\\", "/")
    root = row.get("root", "").replace("\\", "/")
    return row["source"] == "openaidr-plugins" and any(
        re.search(r"/plugins/marketplaces(?:/|$)", value)
        for value in (path, root))


def bundling_tool(row):
    """Nested node_modules establish a shipping package, not agent usage."""
    if row.get("ecosystem") != "npm":
        return ""
    match = re.search(r"/node_modules/((?:@[^/]+/)?[^/]+)/node_modules/", row.get("path", "").replace("\\", "/"))
    return ("npm CLI" if match[1] == "npm" else match[1]) if match else ""


def identity(row):
    catalog, bundle = catalog_listing(row), bundling_tool(row)
    key = [row["source"], "catalog" if catalog else "installed",
           "bundle" if bundle else "component", bundle or row["identifier"],
           [row.get("publisher", ""), row.get("metadata", {}).get("repository_url", "")]
           if row["kind"] == "plugin" else []]
    return hashlib.sha256(json.dumps(key, ensure_ascii=True).encode()).hexdigest()


def load(st, tenant, enabled):
    sensors = st.many("""SELECT id,hostname,serial_number,hardware_uuid FROM sensors
        WHERE tenant_id=$1 AND deleted_at IS NULL""", tenant)
    rows = st.many("""SELECT c.*,r.source,r.root,r.platform,r.status AS root_status,
        r.collected_at AS root_collected_at,s.hostname
        FROM inventory_components c
        JOIN inventory_roots r ON (r.id,r.tenant_id,r.sensor_id)=(c.root_id,c.tenant_id,c.sensor_id)
        JOIN sensors s ON (s.id,s.tenant_id)=(c.sensor_id,c.tenant_id)
        WHERE c.tenant_id=$1 AND s.deleted_at IS NULL
        AND r.source=ANY($2::text[]) ORDER BY c.name,c.id""", tenant, list(TYPES))
    roots = st.many("""SELECT r.id,r.root,r.status,r.message,r.collected_at,s.hostname
        FROM inventory_roots r JOIN sensors s ON (s.id,s.tenant_id)=(r.sensor_id,r.tenant_id)
        WHERE r.tenant_id=$1 AND s.deleted_at IS NULL AND r.source=ANY($2::text[])
        ORDER BY r.root,r.id""", tenant, list(TYPES))
    links = st.many("""SELECT e.from_component_id,e.to_component_id,c.name
        FROM inventory_relationships e
        JOIN inventory_components c ON (c.id,c.tenant_id,c.sensor_id)=(e.from_component_id,e.tenant_id,e.sensor_id)
        JOIN sensors s ON (s.id,s.tenant_id)=(e.sensor_id,e.tenant_id)
        WHERE e.tenant_id=$1 AND s.deleted_at IS NULL AND c.kind='application'""", tenant)
    parents = {}
    for link in links:
        parents.setdefault(str(link["to_component_id"]), set()).add(link["name"])
    enrich(st, tenant, rows, enabled)
    return project(rows, sensors, parents), roots


def risk(records, catalog):
    kind = "Vulnerability" if records[0]["kind"] == "package" else "Capability"
    result = {"kind": kind, "level": "unknown", "reason": "Not enough information to rate",
              "evidence": [], "findings": []}
    if catalog:
        return result | {"reason": "Not installed"}
    if kind == "Capability":
        from .supply_chain_capability import assess

        return assess(records)
    result["status"] = "complete" if all(r["vulnerability"]["status"] == "complete" for r in records) else "incomplete"
    result["checked_at"] = max((r["vulnerability"]["checked_at"] for r in records
                                if r["vulnerability"]["checked_at"]), default=None)
    findings = []
    for row in records:
        for finding in row["vulnerability"]["findings"]:
            findings.append({**finding, "package": row["name"], "version": row["version"]})
    findings.sort(key=lambda f: (RANK.get(f.get("severity"), 5), f["id"]))
    result["findings"] = list({json.dumps(f, sort_keys=True): f for f in findings}.values())
    if findings:
        result.update(level=findings[0].get("severity", "unknown"),
                      reason=findings[0].get("summary") or findings[0]["id"])
    elif all(r["vulnerability"]["status"] == "complete" for r in records):
        result.update(level="none", reason="No known vulnerabilities")
    else:
        result["reason"] = "Not enough information to rate; vulnerability check incomplete"
    return result


def project(rows, sensors, parents):
    computers = computer_ids(sensors)
    identified = {str(s["id"]) for s in sensors if s.get("serial_number") or s.get("hardware_uuid")}
    grouped = {}
    for row in rows:
        grouped.setdefault(identity(row), []).append(row)
    items = []
    for key, records in grouped.items():
        first = records[0]
        catalog, bundle = catalog_listing(first), bundling_tool(first)
        devices = {}
        for row in records:
            sid = str(row["sensor_id"])
            cid = computers.get(sid, sid)
            devices.setdefault(cid, {"id": cid, "hostname": row["hostname"]})
        assessment = risk(records, catalog)
        installed_with = sorted({name for row in records for name in parents.get(str(row["id"]), [])})
        items.append({
            "id": key, "type": TYPES[first["source"]], "name": bundle or first["name"],
            "component_count": len({r["identifier"] for r in records}) if bundle else 1,
            "bundled_by": bundle, "packages": sorted({r["name"] for r in records}) if bundle else [],
            "catalog_only": catalog, "computer_count": 0 if catalog else
                len(devices) if all(str(r["sensor_id"]) in identified for r in records) else None,
            "computers": [] if catalog else list(devices.values()), "installed_with": installed_with,
            "risk": assessment, "action": ("Update " + (bundle or first["name"])) if first["kind"] == "package"
                else "Review access", "last_seen_at": max(r["last_seen_at"] for r in records),
            "retained": any(r["root_status"] != "ok" and r["last_seen_at"] < r["root_collected_at"] for r in records),
            "instances": [{k: r[k] for k in ("name", "version", "path", "publisher", "metadata", "hostname",
                          "root_status", "last_seen_at")} for r in records],
        })
    return sorted(items, key=lambda i: (i["name"].casefold(), i["id"]))


def _number(q, key, default, maximum):
    value = str(q.get(key, default))
    require(value.isascii() and value.isdigit() and len(value) <= 8, f"invalid {key}")
    return min(int(value), maximum)


def overview(st, tenant, q, enabled):
    items, roots = load(st, tenant, enabled)
    from .supply_chain_decisions import attach

    attach(st, tenant, items)
    kind, decision, high_type = q.get("type", "mcp"), q.get("decision", "all"), q.get("high_type", "all")
    require(kind in TYPES.values() and high_type in ("all", *TYPES.values()), "invalid component type")
    require(decision in ("all", "pending", "approved", "rejected"), "invalid decision")
    search = q.get("q", "").strip().casefold()
    require(len(search) <= 1024, "search too long")
    installed = [i for i in items if not i["catalog_only"]]
    counts = {kind: {state: sum(i["component_count"] for i in installed
                              if i["type"] == kind and (state == "all" or i["decision"] == state)) for state in ("all", "pending", "approved", "rejected")}
              for kind in TYPES.values()}
    high = [i for i in installed if i["risk"]["level"] in ("critical", "high")]
    # Count rows, matching high_total, so a bundle with several advisories counts once.
    high_counts = {kind: sum(i["type"] == kind for i in high) for kind in TYPES.values()}
    high = [i for i in high if (high_type == "all" or i["type"] == high_type)
            and search in " ".join([i["name"], *i["packages"], i["risk"]["reason"]]).casefold()]
    high.sort(key=lambda i: (RANK[i["risk"]["level"]], -(i["computer_count"] or 0), i["name"].casefold(), i["id"]))
    selected = [i for i in items if i["type"] == kind
                and (not i["catalog_only"] or (q.get("catalog") == "true" and decision == "all"))
                and (decision == "all" or i["decision"] == decision)]
    offset = _number(q, "offset", 0, 10000000)
    high_limit = _number(q, "high_limit", 3, 10000000)

    def brief(item):
        return {k: v for k, v in item.items() if k not in ("instances", "computers")}

    return {"items": [brief(i) for i in selected[offset:offset + 50]], "total": len(selected),
            "offset": offset, "counts": counts, "catalog_count": sum(i["catalog_only"] for i in items),
            "high_risk": [brief(i) for i in high[:high_limit]], "high_total": len(high), "high_counts": high_counts,
            "scan_failures": [r for r in roots if r["status"] in ("partial", "error")],
            "updated_at": max((r["collected_at"] for r in roots), default=None)}


def details(st, tenant, key, enabled):
    items, _ = load(st, tenant, enabled)
    item = next((i for i in items if i["id"] == key), None)
    require(item is not None, "component not found", 404)
    return item
