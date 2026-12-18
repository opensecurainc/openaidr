"""The tenant's opt-in for Guardrail scoring of imported history.

Off by default. Enabling requires a positive weekly credit cap, with no
default, separate from the investigation budgets. The history scorer
(history_scorer.py) reads this setting and spends at most the cap in any
seven days.
"""

from openaidr_api_client.contracts.credits import amount, microcredits
from psycopg.types.json import Jsonb

from .httpx import APIError, require
from .store import new_id

FIELDS = ("enabled", "weekly_credits", "version")
_DEFAULT = {"enabled": False, "weekly_microcredits": 0, "version": 0, "updated_at": None}


def _view(row):
    return {"enabled": row["enabled"], "weekly_credits": amount(row["weekly_microcredits"]),
            "version": row["version"], "updated_at": row["updated_at"]}


# The tenant's receipt copy for each history scoring request. Receipts have no
# purpose field, so history_scoring_calls identifies the history requests.
_RECEIPTS = """FROM history_scoring_calls c LEFT JOIN service_credit_receipts r
    ON r.tenant_id=c.tenant_id AND r.request_id=c.request_id AND r.service='guardrail' AND r.origin=c.origin"""


def spend(st, tenant_id, conn=None, *, rate_version=None):
    """Microcredits history scoring spent or holds in the last seven days, and the latest price.

    A settled charge counts for seven days from settlement. A reservation still
    open counts until it settles or is released. A request without a receipt
    holds exactly its dispatch limit. No funds are held for a skipped action.
    """
    row = st.one(f"""SELECT COALESCE(sum(CASE
          WHEN r.state='settled' AND r.updated_at>clock_timestamp()-interval '7 days' THEN r.charged_microcredits
          WHEN r.state IN ('reserved','pending') THEN r.reserved_microcredits
          WHEN r.request_id IS NULL AND c.created_at>clock_timestamp()-interval '7 days' THEN c.admitted_microcredits
          ELSE 0 END),0) AS spent,
        count(*) FILTER (WHERE r.request_id IS NULL AND c.admitted_microcredits>0
                         AND c.created_at>clock_timestamp()-interval '7 days') AS unknown
        {_RECEIPTS} WHERE c.tenant_id=$1""", tenant_id, conn=conn)
    prices = st.many(f"""SELECT COALESCE(r.charged_microcredits,r.reserved_microcredits) AS price
        {_RECEIPTS} WHERE c.tenant_id=$1 AND COALESCE(r.charged_microcredits,r.reserved_microcredits)>0
            AND r.updated_at>clock_timestamp()-interval '7 days' AND ($2::text IS NULL OR r.rate_version=$2)
        ORDER BY r.updated_at DESC LIMIT 1""", tenant_id, rate_version, conn=conn)
    price = prices[0]["price"] if prices else 0
    return int(row["spent"]), price, bool(row["unknown"])


def stored(st, tenant_id, conn=None):
    rows = st.many(
        "SELECT enabled,weekly_microcredits,version,updated_at FROM tenant_history_scoring WHERE tenant_id=$1",
        tenant_id, conn=conn,
    )
    return rows[0] if rows else dict(_DEFAULT)


def _with_spend(st, tenant_id, setting, conn):
    spent, _, pending = spend(st, tenant_id, conn)
    result = {**setting, "spent_credits": amount(spent)}
    if pending:
        result["receipt_pending"] = True
    return result


def read(st, tenant_id, conn=None):
    return _with_spend(st, tenant_id, _view(stored(st, tenant_id, conn)), conn)


def save(st, tenant_id, payload, actor):
    require(isinstance(payload, dict) and set(payload) == set(FIELDS),
            "enabled, weekly_credits, and version are required")
    require(type(payload["enabled"]) is bool, "enabled must be a boolean")
    require(type(payload["version"]) is int and payload["version"] >= 0, "invalid version")
    try:
        weekly = microcredits(payload["weekly_credits"])
    except (ValueError, TypeError):
        raise APIError(400, "weekly_credits must be a credit amount as a decimal string") from None
    require(not payload["enabled"] or weekly > 0,
            "Set a weekly_credits cap above zero to turn on history scoring")
    with st.transaction() as conn:
        st.execute("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "history-scoring:" + tenant_id, conn=conn)
        current = stored(st, tenant_id, conn)
        require(current["version"] == payload["version"], "History scoring settings changed. Refresh and try again.", 409)
        updated = st.one(
            """INSERT INTO tenant_history_scoring(tenant_id,enabled,weekly_microcredits) VALUES($1,$2,$3)
               ON CONFLICT(tenant_id) DO UPDATE SET enabled=EXCLUDED.enabled,
                 weekly_microcredits=EXCLUDED.weekly_microcredits,
                 version=tenant_history_scoring.version+1,updated_at=clock_timestamp()
               RETURNING enabled,weekly_microcredits,version,updated_at""",
            tenant_id, payload["enabled"], weekly, conn=conn,
        )
        before, after = _view(current), _view(updated)
        st.execute(
            """INSERT INTO audit_log(id,tenant_id,actor_type,actor_id,actor_name,action,target_type,target_id,details)
               VALUES($1,$2,$3,$4,$5,'history_scoring.configure','history_scoring',$2,$6)""",
            new_id(), tenant_id, actor.get("type", "user"), actor.get("id", ""), actor.get("name", ""),
            Jsonb({"before": {name: before[name] for name in ("enabled", "weekly_credits")},
                   **{name: after[name] for name in FIELDS}}),
            conn=conn,
        )
        return _with_spend(st, tenant_id, after, conn)
