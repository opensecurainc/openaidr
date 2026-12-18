"""Recorded actions behind a case, projected for the case overview.

The case page draws these as a graph and a step list. Each action keeps one
allowlisted literal (prompt text, command text, file path, web host, or mail
recipients); message bodies, tool output, and other tool arguments stay in the
retained record. Reads use the pinned snapshot of the report shown in the
brief, or, before a report exists, the case's highest-risk snapshot.
"""

import re
from urllib.parse import urlsplit

from openaidr.core.redact import redact_value


ACTION_KINDS = ("prompt", "command", "file.read", "file.write", "tool.call", "network")
MAX_ACTIONS = 24
MAX_FLAGGED = 6
PREVIEW_CHARS = {"prompt": 240, "command": 120}
PATH_CHARS = 200
RECIPIENT_KEYS = ("to", "recipient", "recipients", "cc", "bcc")
EMAIL = re.compile(r"[^@\s,;<>]{1,64}@[^@\s,;<>]{1,253}")
# A result record can follow its call by many hook and assessment records.
RESULT_WINDOW = 400

_ITEMS = """SELECT i.ordinal,i.kind,i.source_id,i.body FROM session_snapshot_items i
    JOIN session_snapshots s ON s.id=i.snapshot_id
    WHERE s.tenant_id=$1 AND s.id=$2 AND s.sealed_at IS NOT NULL"""


def _object(value):
    return value if isinstance(value, dict) else {}


def _text(value):
    return value if isinstance(value, str) else None


def _event(row):
    """The captured agent event a snapshot record carries, if any."""
    body = _object(row["body"])
    if row["kind"] == "observation":
        return body
    if row["kind"] == "assessment":
        return _object(body.get("target_body"))
    return {}


def _clip(value, limit):
    value = redact_value(value).strip()
    return (value[:limit].rstrip() + "…", True) if len(value) > limit else (value, False)


def _host(value):
    try:
        return urlsplit(value if "//" in value else "//" + value).hostname
    except ValueError:
        return None


def _recipients(value):
    found = []
    for key in RECIPIENT_KEYS:
        item = value.get(key)
        for entry in item if isinstance(item, list) else [item]:
            if isinstance(entry, str):
                found += [match for match in EMAIL.findall(entry) if match not in found]
    return found[:5]


def _project(event):
    """Return the displayable fields of one action, or None for other records."""
    kind = _text(event.get("kind"))
    if kind not in ACTION_KINDS:
        return None
    tool = _object(event.get("tool"))
    tool_input = _object(tool.get("input"))
    action = {"kind": kind, "time": _text(event.get("time")), "tool": _text(tool.get("name")),
              "preview": None, "truncated": False, "recipients": []}
    if kind == "prompt":
        text = _text(event.get("text"))
        if text:
            action["preview"], action["truncated"] = _clip(text, PREVIEW_CHARS["prompt"])
    elif kind == "command":
        text = _text(_object(event.get("command")).get("text")) or _text(tool_input.get("command"))
        if text:
            action["preview"], action["truncated"] = _clip(text, PREVIEW_CHARS["command"])
    elif kind in ("file.read", "file.write"):
        path = _text(_object(event.get("file")).get("path")) or _text(tool_input.get("file_path"))
        if path:
            action["preview"], action["truncated"] = _clip(path, PATH_CHARS)
    elif kind == "network":
        network = _object(event.get("network"))
        host = _text(network.get("host")) or _host(_text(network.get("url")) or _text(tool_input.get("url")) or "")
        if host:
            action["preview"] = redact_value(host)
    else:
        action["recipients"] = [redact_value(item) for item in _recipients(tool_input)]
    return action


def _call_id(event):
    return _text(_object(event.get("tool")).get("call_id"))


def _rows(st, tenant_id, snapshot_id, conn, where, *args):
    return st.many(_ITEMS + " AND " + where + " ORDER BY i.ordinal", tenant_id, snapshot_id, *args, conn=conn)


def _resolve(st, tenant_id, snapshot_id, rows, conn):
    """Map cited or flagged records to the actions they describe.

    Returns {source record ordinal: (action ordinal, action event)}. Risk
    records point at their event; results and hook records point at the call
    that shares their tool call ID.
    """
    events = {row["ordinal"]: (row["ordinal"], _event(row)) for row in rows}
    pointers = {str(_object(row["body"]).get("event_id")): row["ordinal"]
                for row in rows if row["kind"] == "event_assessment"}
    if pointers:
        for row in _rows(st, tenant_id, snapshot_id, conn, "i.kind='observation' AND i.source_id::text=ANY($3)",
                         list(pointers)):
            events[pointers[str(row["source_id"])]] = (row["ordinal"], _event(row))
    calls = {}
    for ordinal, (_, event) in events.items():
        if event.get("kind") not in ACTION_KINDS and _call_id(event):
            calls.setdefault(_call_id(event), []).append(ordinal)
    if calls:
        low, high = min(min(items) for items in calls.values()), max(max(items) for items in calls.values())
        for row in _rows(st, tenant_id, snapshot_id, conn,
                         "i.ordinal BETWEEN $3 AND $4 AND i.kind='observation' AND i.body->'tool'->>'call_id'=ANY($5)",
                         max(0, low - RESULT_WINDOW), high, list(calls)):
            event = _event(row)
            if event.get("kind") in ACTION_KINDS:
                for ordinal in calls.get(_call_id(event), []):
                    events[ordinal] = (row["ordinal"], event)
    return {ordinal: value for ordinal, value in events.items() if value[1].get("kind") in ACTION_KINDS}


def _failed(body):
    tool, command = _object(body.get("tool")), _object(body.get("command"))
    exit_code = command.get("exit_code")
    return tool.get("is_error") is True or tool.get("success") is False \
        or (type(exit_code) is int and exit_code != 0)


# Some recorders leave the call ID empty. Then a result belongs to the call it directly follows:
# the next action or result record after the call, when it is a result without a call ID from the same tool.
_NEXT_RECORD = """SELECT a.ordinal AS action, n.body FROM unnest($3::bigint[]) a(ordinal)
    CROSS JOIN LATERAL (SELECT i.body FROM session_snapshot_items i
        JOIN session_snapshots s ON s.id=i.snapshot_id
        WHERE s.tenant_id=$1 AND s.id=$2 AND s.sealed_at IS NOT NULL
          AND i.ordinal>a.ordinal AND i.ordinal<=a.ordinal+$4 AND i.kind='observation'
          AND i.body->>'kind'=ANY($5)
        ORDER BY i.ordinal LIMIT 1) n"""


def _results(st, tenant_id, snapshot_id, actions, conn):
    """Outcome of each action from its retained result, by action ordinal: "failed" when it reports an error.

    Only a result shows that an action ran; actions without one are absent.
    """
    outcomes, ids = {}, {}
    for action in actions:
        if action["call_id"]:
            ids.setdefault(action["call_id"], []).append(action["ordinal"])
    if ids:
        ordinals = [ordinal for items in ids.values() for ordinal in items]
        rows = _rows(st, tenant_id, snapshot_id, conn,
                     """i.ordinal BETWEEN $3 AND $4 AND i.kind='observation'
                        AND i.body->>'kind'='tool.result' AND i.body->'tool'->>'call_id'=ANY($5)""",
                     min(ordinals), max(ordinals) + RESULT_WINDOW, list(ids))
        by_call = {}
        for row in rows:
            body, call = _object(row["body"]), _call_id(_object(row["body"]))
            by_call[call] = "failed" if _failed(body) or by_call.get(call) == "failed" else "succeeded"
        outcomes = {ordinal: by_call[call] for call, items in ids.items() if call in by_call for ordinal in items}
    loose = {action["ordinal"]: action["tool"] for action in actions
             if not action["call_id"] and action["tool"] and action["kind"] != "prompt"}
    if loose:
        for row in st.many(_NEXT_RECORD, tenant_id, snapshot_id, list(loose), RESULT_WINDOW,
                           [*ACTION_KINDS[1:], "tool.result"], conn=conn):
            body = _object(row["body"])
            tool = _object(body.get("tool"))
            if body.get("kind") == "tool.result" and not tool.get("call_id") and _text(tool.get("name")) == loose[row["action"]]:
                outcomes[row["action"]] = "failed" if _failed(body) else "succeeded"
    return outcomes


def _finish(st, tenant_id, snapshot_id, found, conn, source):
    actions = []
    for ordinal, (event, extra) in sorted(found.items(), key=lambda item: (item[1][0].get("time") or "", item[0])):
        action = _project(event)
        if action:
            actions.append({"ordinal": ordinal, "call_id": _call_id(event), **action, **extra})
    total = len(actions)
    actions = actions[:MAX_ACTIONS]
    outcomes = _results(st, tenant_id, snapshot_id, actions, conn)
    for action in actions:
        action.pop("call_id")
        action["result"] = outcomes.get(action["ordinal"])
    return {"source": source, "snapshot_id": str(snapshot_id), "actions": actions, "total": total}


def _from_report(st, tenant_id, brief, conn):
    pin = brief["report"]
    evidence = st.many("""SELECT report->'evidence' AS evidence FROM session_investigation_attempts
        WHERE tenant_id=$1 AND id=$2""", tenant_id, pin["attempt_id"], conn=conn)
    evidence = evidence[0]["evidence"] if evidence and isinstance(evidence[0]["evidence"], list) else []
    cited = {}
    for number, step in enumerate(brief.get("steps") or [], 1):
        for index in step["evidence_indices"]:
            ref = _object(evidence[index]) if index < len(evidence) else {}
            if ref.get("source") == "target" and type(ref.get("ordinal")) is int:
                cited.setdefault(ref["ordinal"], {"steps": [], "citation": None})
                if number not in cited[ref["ordinal"]]["steps"]:
                    cited[ref["ordinal"]]["steps"].append(number)
                if cited[ref["ordinal"]]["citation"] is None and type(ref.get("start")) is int and type(ref.get("end")) is int:
                    cited[ref["ordinal"]]["citation"] = {"ordinal": ref["ordinal"], "start": ref["start"], "end": ref["end"]}
    if not cited:
        return None
    rows = _rows(st, tenant_id, pin["snapshot_id"], conn, "i.ordinal=ANY($3::bigint[])", list(cited))
    found = {}
    for source, (ordinal, event) in _resolve(st, tenant_id, pin["snapshot_id"], rows, conn).items():
        entry = found.setdefault(ordinal, (event, {"steps": [], "citation": None, "risk": None}))[1]
        entry["steps"] = sorted(set(entry["steps"]) | set(cited[source]["steps"]))
        # Link to the record the investigation cited; the action record itself may not be cited.
        if entry["citation"] is None or source == ordinal:
            entry["citation"] = cited[source]["citation"]
    return _finish(st, tenant_id, pin["snapshot_id"], found, conn, "report") if found else None


def _from_risk(st, tenant_id, case_id, conn):
    snapshot = st.many("""SELECT j.snapshot_id FROM risk_case_jobs cj
        JOIN session_investigation_jobs j ON j.id=cj.job_id AND j.tenant_id=cj.tenant_id
        JOIN session_snapshots s ON s.id=j.snapshot_id AND s.tenant_id=j.tenant_id AND s.sealed_at IS NOT NULL
        WHERE cj.tenant_id=$1 AND cj.case_id=$2
        ORDER BY s.risk_max DESC NULLS LAST,j.created_at DESC,j.id DESC LIMIT 1""", tenant_id, case_id, conn=conn)
    if not snapshot:
        return None
    snapshot_id = snapshot[0]["snapshot_id"]
    rows = st.many(
        "SELECT * FROM (" + _ITEMS + """ AND i.kind='event_assessment'
            AND jsonb_typeof(i.body->'risk'->'score')='number' AND (i.body->'risk'->>'score')::numeric>0
            ORDER BY (i.body->'risk'->>'score')::numeric DESC,i.ordinal LIMIT $3) flagged ORDER BY ordinal""",
        tenant_id, snapshot_id, MAX_FLAGGED, conn=conn)
    if not rows:
        return None
    risks = {row["ordinal"]: _object(_object(row["body"]).get("risk")) for row in rows}
    found = {}
    for source, (ordinal, event) in _resolve(st, tenant_id, snapshot_id, rows, conn).items():
        risk = risks[source]
        current = found.get(ordinal)
        if current is None or risk.get("score", 0) > current[1]["risk"]["score"]:
            found[ordinal] = (event, {"steps": [], "citation": None, "risk": {
                "score": risk.get("score"), "category": _text(risk.get("category")), "level": _text(risk.get("level"))}})
    return _finish(st, tenant_id, snapshot_id, found, conn, "risk") if found else None


def build(st, tenant_id, case_id, brief, conn):
    """Actions for the case overview: cited by the shown report, else the highest-risk recorded actions."""
    return (_from_report(st, tenant_id, brief, conn) if brief and brief.get("report") else None) \
        or _from_risk(st, tenant_id, case_id, conn)
