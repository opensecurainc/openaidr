"""Store each imported history record once per device.

Sensors mark agent records read from files written before live capture
started with ``evidence.origin: "history"``. Several sensors on one device can
read the same home directory, and a reinstalled sensor has a new sensor ID, so
event UUIDs alone cannot prevent a record from being stored twice. The ledger
in ``history_import_streams`` records, per tenant, device, product, and
stream, the highest stored (sequence, part).

Records a stopped sensor recovers from transcripts carry
``evidence.origin: "recovered"`` and use ``downtime_recovery_streams`` the
same way, so imported and recovered positions of one stream are independent.
A recovered record is also a duplicate when a live event of the same device,
product, and session already holds it: the same ``tool.call_id`` on an action
(any action kind) or a result, or,
for prompts and responses, the same text within 30 seconds.
"""

from openaidr.core.event import HISTORY_PRODUCTS, EVIDENCE_ID

from .httpx import require

PLAN_LIMIT = 500
# The ledger of each origin that is stored once per device.
LEDGERS = {"history": "history_import_streams", "recovered": "downtime_recovery_streams"}
# Live and recovered prompts or responses at most this far apart are one.
EDGE_TEXT_SECONDS = 30
# A transcript and a hook can name one tool call with different action kinds:
# Codex hooks report a shell call as tool.call, its transcript as command.
ACTION_KINDS = ("tool.call", "command", "file.read", "file.write", "network")


def device_key_sql(alias=""):
    """The SQL function from migration 0174, so every query uses one definition."""
    prefix = alias + "." if alias else ""
    return f"history_device_key({prefix}machine_id,{prefix}hardware_uuid,{prefix}serial_number,{prefix}id)"


def origin(event):
    """``history``, ``recovered``, or None for live capture."""
    evidence = event.get("evidence")
    value = evidence.get("origin") if isinstance(evidence, dict) else None
    return value if isinstance(value, str) and value in LEDGERS else None


def is_history(event):
    return origin(event) == "history"


def is_recovered(event):
    return origin(event) == "recovered"


def _round_end(event):
    """A ``history_limit`` marker: a round stopped at this record, and a later
    round imports the record itself at the same position."""
    return event.get("kind") == "sensor" and "history_limit" in (event["evidence"].get("gaps") or [])


def device_key(st, sensor, conn):
    """The device a sensor runs on, the same for every sensor there.

    The OS installation ID comes first because a per-user Linux sensor cannot
    read the DMI serial or UUID. Without any identity, the sensor is its own
    device.
    """
    return st.scalar(f"SELECT {device_key_sql()} FROM sensors WHERE id=$1", sensor["id"], conn=conn)


class Guard:
    """Admits history and recovered events above each stream's stored position.

    Lock every ledger row of the batch first, in key order, so concurrent
    uploads of overlapping streams serialize instead of deadlocking. A sensor
    never splits one source record across batches, so a stored position always
    covers complete records.
    """

    def __init__(self, st, sensor, events, conn):
        self.st, self.sensor, self.conn = st, sensor, conn
        self.floors, self.stored, self.device = {}, {}, None
        keys = sorted({_key(event) for event in events if origin(event)})
        if not keys:
            return
        self.device = device_key(st, sensor, conn)
        for source, product, stream in keys:
            st.execute(
                f"""INSERT INTO {LEDGERS[source]}(tenant_id,device_key,product,stream_id)
                   VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING""",
                sensor["tenant_id"], self.device, product, stream, conn=conn,
            )
            row = st.one(
                f"""SELECT sequence,part FROM {LEDGERS[source]}
                   WHERE tenant_id=$1 AND device_key=$2 AND product=$3 AND stream_id=$4 FOR UPDATE""",
                sensor["tenant_id"], self.device, product, stream, conn=conn,
            )
            self.floors[(source, product, stream)] = (row["sequence"], row["part"])

    def admit(self, event):
        """False when the device already stored this observation.

        A round's ``history_limit`` marker is admitted at the stored position
        too: an earlier sensor's marker may hold it, and event IDs still
        deduplicate a retried marker."""
        if not origin(event):
            return True
        if is_history(event) and _round_end(event):
            return _position(event) >= self.floors[_key(event)]
        if _position(event) <= self.floors[_key(event)]:
            return False
        return not (is_recovered(event) and self._captured_live(event))

    def _captured_live(self, event):
        """Whether a live event on this device already holds a recovered one.

        Only the edges of a downtime window overlap live capture: hooks that
        reached the sensor after its last watermark, and transcript records
        written just before the new listener accepted their hook."""
        session = (event.get("session") or {}).get("id")
        kind = event.get("kind")
        if not session or kind == "sensor":
            return False
        call = (event.get("tool") or {}).get("call_id")
        text = event.get("text")
        kinds = list(ACTION_KINDS) if call and kind in ACTION_KINDS else [kind]
        args = [self.sensor["tenant_id"], event["agent"]["product"], session, self.device, kinds]
        if call:
            match = "e.body->'tool'->>'call_id'=$6"
            args.append(call)
        elif kind in ("prompt", "response") and isinstance(text, str) and text:
            match = ("e.body->>'text'=$6 AND e.time BETWEEN $7::timestamptz-make_interval(secs=>$8) "
                     "AND $7::timestamptz+make_interval(secs=>$8)")
            args += [text, event["time"], EDGE_TEXT_SECONDS]
        else:
            return False
        return self.st.scalar(
            f"""SELECT EXISTS(SELECT 1 FROM agent_sessions s JOIN sensors d ON d.id=s.sensor_id
                  JOIN events e ON e.session_id=s.id AND e.tenant_id=s.tenant_id
                WHERE s.tenant_id=$1 AND s.product=$2 AND s.external_id=$3
                  AND d.tenant_id=$1 AND {device_key_sql("d")}=$4
                  AND e.kind=ANY($5::text[]) AND COALESCE(e.body->'evidence'->>'origin','live')='live' AND {match})""",
            *args, conn=self.conn,
        )

    def inserted(self, event):
        """Advance only for stored events, so a rejected one can still arrive.

        A ``history_limit`` marker never advances the position, so the next
        round's first record, at the marker's position, is still stored."""
        if origin(event) and not (is_history(event) and _round_end(event)):
            key, position = _key(event), _position(event)
            self.stored[key] = max(self.stored.get(key, position), position)

    def record(self):
        for (source, product, stream), (sequence, part) in self.stored.items():
            self.st.execute(
                f"""UPDATE {LEDGERS[source]} SET sequence=$5,part=$6,updated_at=clock_timestamp()
                   WHERE tenant_id=$1 AND device_key=$2 AND product=$3 AND stream_id=$4""",
                self.sensor["tenant_id"], self.device, product, stream, sequence, part, conn=self.conn,
            )


def _position(event):
    return (event["evidence"]["sequence"], event["evidence"]["part"])


def _key(event):
    return (origin(event), event["agent"]["product"], event["evidence"]["stream_id"])


def plan(st, sensor, data):
    """Report and update stored positions for streams a sensor may import.

    ``streams`` lists up to 500 items of ``product`` and ``stream_id``. An item
    with ``complete: true`` marks a stream the sensor has read to its boundary
    with every batch acknowledged. The response gives each stream's stored
    position and completion, in request order.
    """
    require(isinstance(data, dict) and set(data) == {"streams"}, "streams is required")
    streams = data["streams"]
    require(isinstance(streams, list) and 1 <= len(streams) <= PLAN_LIMIT,
            f"streams must list 1 to {PLAN_LIMIT} streams")
    items = []
    for item in streams:
        require(isinstance(item, dict) and {"product", "stream_id"} <= set(item) <= {"product", "stream_id", "complete"},
                "each stream needs product and stream_id")
        require(item["product"] in HISTORY_PRODUCTS, "unknown product")
        require(isinstance(item["stream_id"], str) and EVIDENCE_ID.fullmatch(item["stream_id"]) is not None,
                "invalid stream_id")
        require(type(item.get("complete", False)) is bool, "complete must be a boolean")
        items.append(item)
    with st.transaction() as conn:
        require(st.scalar("SELECT EXISTS(SELECT 1 FROM tenant_history_import WHERE tenant_id=$1 AND enabled)",
                          sensor["tenant_id"], conn=conn), "history import is not enabled", 409)
        device = device_key(st, sensor, conn)
        completed = sorted({(item["product"], item["stream_id"]) for item in items if item.get("complete")})
        for product, stream in completed:
            st.execute(
                """INSERT INTO history_import_streams(tenant_id,device_key,product,stream_id,complete)
                   VALUES($1,$2,$3,$4,true) ON CONFLICT(tenant_id,device_key,product,stream_id)
                   DO UPDATE SET complete=true,updated_at=clock_timestamp()""",
                sensor["tenant_id"], device, product, stream, conn=conn,
            )
        rows = st.many(
            """SELECT product,stream_id,sequence,part,complete FROM history_import_streams
               WHERE tenant_id=$1 AND device_key=$2
                 AND (product,stream_id) IN (SELECT * FROM unnest($3::text[],$4::text[]))""",
            sensor["tenant_id"], device, [item["product"] for item in items],
            [item["stream_id"] for item in items], conn=conn,
        )
    found = {(row["product"], row["stream_id"]): row for row in rows}
    result = []
    for item in items:
        row = found.get((item["product"], item["stream_id"]))
        stored = row is not None and row["part"] >= 0
        result.append({
            "product": item["product"], "stream_id": item["stream_id"],
            "sequence": row["sequence"] if stored else None,
            "part": row["part"] if stored else None,
            "complete": bool(row and row["complete"]),
        })
    return {"streams": result}
