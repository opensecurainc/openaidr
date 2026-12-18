"""Evidence-bound analyst routing, independent of model verdicts and admission."""

from psycopg.types.json import Jsonb

from .httpx import require
from .risk_cases import CASE_ROWS, _read, _review_binding
from .session_operator import _json_safe, _uuid
from .store import new_id


def sources(st, tenant, ids, conn):
    return st.many("""SELECT id,encode(sha256(convert_to(to_jsonb(e)::text,'UTF8')),'hex') AS sha256
        FROM events e WHERE tenant_id=$1 AND id=ANY($2::uuid[]) ORDER BY id""", tenant, ids, conn=conn)


def decorate(st, tenant, rows, conn):
    ids = list({ref["id"] for row in rows for ref in (row.get("review_routing") or {}).get("sources", [])})
    current = {str(ref["id"]): ref["sha256"] for ref in sources(st, tenant, ids, conn)} if ids else {}
    for row in rows:
        routing = row.get("review_routing")
        row["routing_status"] = "unassigned" if not routing else "confirmed" if (
            routing["case_version"] == row["version"]
            and routing["inputs"] == _json_safe(row["routing_inputs"]) and not row["routing_conflict"]
            and all(current.get(ref["id"]) == ref["sha256"] for ref in routing["sources"])) else "changed"
        row.pop("routing_inputs", None)
        row.pop("routing_conflict", None)
        if routing:
            row["review_routing"] = {key: value for key, value in routing.items()
                                     if key not in ("inputs", "case_version")}


def route(st, tenant, case_id, data, actor):
    require(set(data) == {"review_routing", "version", "review_context"}, "provide routing, version and review context")
    require(type(data["version"]) is int and data["version"] > 0, "invalid case version")
    value = data["review_routing"]
    if value is not None:
        require(isinstance(value, dict) and set(value) == {"kind", "run", "scenario", "rationale", "source_event_ids"},
                "provide routing kind, run, scenario, rationale and source event IDs")
        require(value["kind"] in ("expected_test", "calibration", "false_alarm"), "invalid routing kind")
        for key, maximum in (("run", 120), ("scenario", 200), ("rationale", 2000)):
            require(isinstance(value[key], str) and len(value[key]) <= maximum
                    and (value[key].strip() or key == "run" and value["kind"] == "false_alarm"), "invalid " + key)
        ids = value["source_event_ids"]
        require(isinstance(ids, list) and 1 <= len(ids) <= 20, "cite 1 to 20 source events")
        ids = sorted({_uuid(ident) for ident in ids})
    with st.transaction() as conn:
        row = st.one("SELECT * FROM risk_cases WHERE tenant_id=$1 AND id=$2 FOR UPDATE", tenant, case_id, conn=conn)
        require(row["kind"] == "sessions" and row["outcome"] == "review" and row["archived_at"] is None,
                "Only open session cases can be routed.", 409)
        _, gaps = _review_binding(st, tenant, case_id, data["version"], data["review_context"], conn)
        require("partial_case" not in gaps, "Review every report on one page before routing this case.", 409)
        binding = st.one(CASE_ROWS + " AND c.id=$2", tenant, case_id, conn=conn)
        saved = None
        if value is not None:
            require(not binding["routing_conflict"], "Scope conflict or counter evidence requires individual review.", 409)
            refs = sources(st, tenant, ids, conn)
            require(len(refs) == len(ids), "Source evidence is unavailable.", 409)
            saved = {key: value[key].strip() for key in ("kind", "run", "scenario", "rationale")}
            saved.update(sources=_json_safe(refs), inputs=_json_safe(binding["routing_inputs"]),
                         case_version=row["version"] + 1,
                         reviewer=actor.get("name", ""), reviewer_id=actor["id"],
                         reviewed_at=_json_safe(st.scalar("SELECT clock_timestamp()", conn=conn)))
        st.execute("""UPDATE risk_cases SET review_routing=$3,version=version+1,updated_at=clock_timestamp()
            WHERE tenant_id=$1 AND id=$2""", tenant, case_id, Jsonb(saved) if saved else None, conn=conn)
        st.execute("""INSERT INTO audit_log(id,tenant_id,actor_type,actor_id,actor_name,action,target_type,target_id,details)
            VALUES($1,$2,'user',$3,$4,'risk-case.routing','risk_case',$5,$6)""",
            new_id(), tenant, actor["id"], actor.get("name", ""), case_id,
            Jsonb(dict(before=row["review_routing"], after=saved, version=row["version"] + 1)), conn=conn)


def overview(st, tenant, query):
    offset = query.get("offset", "0")
    require(isinstance(offset, str) and offset.isascii() and offset.isdigit() and int(offset) <= 1000000,
            "invalid offset")
    with _read(st) as conn:
        # Group the complete open population before pagination. Session cases
        # cover the same jobs as user cases without counting each job twice.
        rows = st.many(CASE_ROWS + " AND c.kind='sessions' AND c.outcome='review' AND c.archived_at IS NULL"
                       " ORDER BY totals.peak DESC NULLS LAST,c.opened_at,c.id", tenant, conn=conn)
        decorate(st, tenant, rows, conn)
        items, runs = {}, {}
        for row in rows:
            routing = row["review_routing"] if row["routing_status"] == "confirmed" else None
            if routing and routing["kind"] != "false_alarm":
                run = runs.setdefault(routing["run"], dict(name=routing["run"], scenarios=set(), cases=[]))
                run["scenarios"].add(routing["scenario"])
                run["cases"].append(row)
            if not routing:
                key, title, kind = ("case", row["id"]), row["title"], "case"
            elif routing["kind"] != "expected_test":
                kind = routing["kind"]
                key, title = (kind, routing["scenario"]), routing["scenario"]
            elif row["workflow_state"] == "investigating" or row["investigation_incomplete"]:
                key, title, kind = ("coverage",), "Incomplete exercise coverage", "coverage"
            else:
                continue
            item = items.setdefault(key, dict(kind=kind, title=title, cases=[]))
            item["cases"].append(row)
        result = sorted(items.values(), key=lambda item: item["kind"] != "case")
        start = int(offset)
        return _json_safe(dict(total=len(result), case_total=len(rows), offset=start, limit=20,
            items=result[start:start + 20], runs=[dict(name=r["name"], scenario_count=len(r["scenarios"]),
                case_count=len(r["cases"])) for r in runs.values()],
            pending=sum(r["workflow_state"] == "investigating" or r["investigation_incomplete"] for r in rows)))


def run_cases(st, tenant, query):
    # Reuse the overview's exact evidence validation for run drill-down. The
    # normal case detail and verdict routes remain the only decision boundary.
    name = query.get("run", "")
    require(isinstance(name, str) and 0 < len(name) <= 120, "invalid run")
    with _read(st) as conn:
        rows = st.many(CASE_ROWS + " AND c.kind='sessions' AND c.outcome='review' AND c.archived_at IS NULL"
            " AND c.review_routing->>'run'=$2 ORDER BY c.opened_at,c.id", tenant, name, conn=conn)
        decorate(st, tenant, rows, conn)
        return _json_safe(dict(items=[r for r in rows if r["routing_status"] == "confirmed"
            and r["review_routing"]["kind"] != "false_alarm"]))
