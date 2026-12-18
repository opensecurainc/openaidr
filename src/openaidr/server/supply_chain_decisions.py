"""Tenant team decisions, independent of policy enforcement and risk ratings."""

from psycopg.types.json import Jsonb

from .httpx import require
from .store import new_id


def attach(st, tenant, items):
    saved = {r["component_key"]: r for r in st.many(
        "SELECT * FROM supply_chain_decisions WHERE tenant_id=$1", tenant)}
    for item in items:
        row = saved.get(item["id"], {})
        choice = row.get("approved")
        item.update(decision="pending" if choice is None else "approved" if choice else "rejected",
                    decision_updated_at=row.get("updated_at"))


def save(st, tenant, key, data, actor):
    from .supply_chain import details

    require(isinstance(data, dict) and set(data) == {"approved"}
            and (data["approved"] is None or type(data["approved"]) is bool),
            "approved must be a boolean or null and the only request field")
    item = details(st, tenant, key, False)
    require(not item["catalog_only"], "catalog listings are not installed components")
    with st.transaction() as conn:
        st.execute("SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
                   "supply-chain-decision:" + str(tenant) + ":" + key, conn=conn)
        previous = st.scalar("SELECT (SELECT approved FROM supply_chain_decisions WHERE tenant_id=$1 AND component_key=$2)",
                             tenant, key, conn=conn)
        row = st.one("""INSERT INTO supply_chain_decisions(tenant_id,component_key,approved)
            VALUES($1,$2,$3) ON CONFLICT(tenant_id,component_key) DO UPDATE SET
            approved=EXCLUDED.approved,updated_at=clock_timestamp() RETURNING approved,updated_at""",
            tenant, key, data["approved"], conn=conn)
        st.execute("""INSERT INTO audit_log
            (id,tenant_id,actor_type,actor_id,actor_name,action,target_type,target_id,details)
            VALUES($1,$2,$3,$4,$5,'supply-chain.approval','supply-chain',$6,$7)""",
            new_id(), tenant, actor["type"], actor["id"], actor["name"], key,
            Jsonb({"name": item["name"], "before": previous, "approved": data["approved"]}), conn=conn)
    return {"id": key, **row}
