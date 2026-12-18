"""Mask credentials that this tenant's database already stores.

The backend masks sensor content when it arrives, but records stored earlier,
or stored before the current rules existed, can still hold credentials. Run:

    python -m openaidr.server.credential_cleanup preview
    python -m openaidr.server.credential_cleanup execute --sha256 <plan> --request-id <uuid>

``preview`` reads every covered table and prints how many rows the current
rules would change, with a plan digest that pins the tenant and rule version.
``execute`` applies the same masking in small committed batches, so it can be
stopped and rerun, and writes one audit entry with counts only. Neither prints
stored values. Back up the database first: the change cannot be undone, and
restoring an older backup brings the credentials back, so run ``execute`` again
after any restore.

Covered: events (body and search columns), telemetry exports, retained rejected
records, and rule finding titles and summaries. Records the database keeps
immutable, or that review hashes bind (snapshot items, investigation transport,
hook-check inputs and review evidence, investigation findings), are not
rewritten here.
"""

import argparse
import hashlib
from importlib.metadata import PackageNotFoundError, version as package_version
import json
import sys
import uuid

from psycopg.types.json import Jsonb

from openaidr.core.redact import redact_value, redact_string
from . import ingest_evidence
from .evidence_masking import mask_event, mask_export, mask_rejected_event
from .store import new_id

BATCH = 200


def _columns(body):
    # The same search columns ingest derives from an event body.
    return ((body.get("command") or {}).get("text") or None, (body.get("file") or {}).get("path") or None,
            (body.get("network") or {}).get("host") or None)


def _events_page(st, tenant, after, conn):
    return st.many("""SELECT id,storage_day,time,body FROM events
        WHERE tenant_id=$1 AND ($2::timestamptz IS NULL OR (time,id)<($2,$3::uuid))
        ORDER BY time DESC,id DESC LIMIT $4""", tenant, *(after or (None, None)), BATCH, conn=conn)


def _events_write(st, tenant, row, body, conn):
    st.execute("""UPDATE events SET body=$4,command_text=$5,file_path=$6,network_host=$7
        WHERE tenant_id=$1 AND storage_day=$2 AND id=$3""",
        tenant, row["storage_day"], row["id"], Jsonb(body), *_columns(body), conn=conn)


def _exports_page(st, tenant, after, conn):
    return st.many("""SELECT id,signal,payload FROM telemetry_exports
        WHERE tenant_id=$1 AND ($2::uuid IS NULL OR id>$2) ORDER BY id LIMIT $3""",
        tenant, after, BATCH // 4, conn=conn)


def _exports_write(st, tenant, row, payload, conn):
    st.execute("UPDATE telemetry_exports SET payload=$3 WHERE tenant_id=$1 AND id=$2",
               tenant, row["id"], Jsonb(payload), conn=conn)


def _retained_page(st, tenant, after, conn):
    return st.many("""SELECT id,source,payload FROM retained_ingest_evidence
        WHERE tenant_id=$1 AND source<>'hook-checks' AND reason<>'invalid_json'
          AND ($2::uuid IS NULL OR id>$2) ORDER BY id LIMIT $3""",
        tenant, after, BATCH // 4, conn=conn)


def _retained_mask(row):
    value = ingest_evidence.loads(bytes(row["payload"]).decode("ascii"))
    if row["source"] == "events":
        masked = mask_rejected_event(value)
    elif row["source"].startswith("otlp-") and isinstance(value, dict):
        masked = mask_export(row["source"].removeprefix("otlp-"), value)
    else:
        masked = redact_value(value)
    return ingest_evidence.encode(masked) if masked != value else None


def _retained_write(st, tenant, row, raw, conn):
    st.execute("UPDATE retained_ingest_evidence SET payload=$3,payload_sha256=$4 WHERE tenant_id=$1 AND id=$2",
               tenant, row["id"], raw, hashlib.sha256(raw).hexdigest(), conn=conn)


def _findings_page(st, tenant, after, conn):
    # Investigation findings are bound by case review hashes; rule findings are not.
    return st.many("""SELECT id,title,summary FROM findings
        WHERE tenant_id=$1 AND investigation_job_id IS NULL AND ($2::uuid IS NULL OR id>$2)
        ORDER BY id LIMIT $3""", tenant, after, BATCH, conn=conn)


def _findings_mask(row):
    masked = (redact_string(row["title"])[0], redact_string(row["summary"] or "")[0])
    return masked if masked != (row["title"], row["summary"] or "") else None


def _findings_write(st, tenant, row, masked, conn):
    st.execute("UPDATE findings SET title=$3,summary=$4 WHERE tenant_id=$1 AND id=$2",
               tenant, row["id"], *masked, conn=conn)


def _changed(before, after):
    return after if after != before else None


# name: (page, mask, write, next key)
TABLES = {
    "events": (_events_page, lambda row: _changed(row["body"], mask_event(row["body"])), _events_write,
               lambda row: (row["time"], row["id"])),
    "telemetry_exports": (_exports_page, lambda row: _changed(row["payload"], mask_export(row["signal"], row["payload"])),
                          _exports_write, lambda row: row["id"]),
    "retained_ingest_evidence": (_retained_page, _retained_mask, _retained_write, lambda row: row["id"]),
    "findings": (_findings_page, _findings_mask, _findings_write, lambda row: row["id"]),
}


def _rules():
    try:
        return package_version("openaidr-common")
    except PackageNotFoundError:
        return "source"


def _digest(tenant):
    plan = {"tenant_id": str(tenant), "rules": _rules(), "tables": sorted(TABLES)}
    return hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()


def run(st, tenant, *, execute=False):
    """Count, and when ``execute`` is set mask, the rows the current rules change."""
    counts = {}
    for name, (page, mask, write, key) in TABLES.items():
        after, rows, changed = None, 0, 0
        while True:
            with st.transaction() as conn:
                st.execute("SET LOCAL statement_timeout='60s'", conn=conn)
                st.execute("SET LOCAL lock_timeout='5s'", conn=conn)
                batch = page(st, tenant, after, conn)
                for row in batch:
                    masked = mask(row)
                    if masked is not None:
                        changed += 1
                        if execute:
                            write(st, tenant, row, masked, conn)
            if not batch:
                break
            rows += len(batch)
            after = key(batch[-1])
        counts[name] = {"rows": rows, "changed": changed}
    return counts


def preview(st, tenant):
    return {"operation": "preview", "tenant_id": str(tenant), "rules": _rules(),
            "sha256": _digest(tenant), "tables": run(st, tenant)}


def execute(st, tenant, sha256, request_id):
    if sha256 != _digest(tenant):
        raise ValueError("plan digest does not match this tenant and rule version; run preview again")
    request_id = str(uuid.UUID(request_id))
    counts = run(st, tenant, execute=True)
    with st.transaction() as conn:
        # Derived risk activity rows are rebuilt from the masked sources.
        st.execute("UPDATE risk_activity_snapshots SET refresh_after=clock_timestamp() WHERE tenant_id=$1",
                   tenant, conn=conn)
        st.execute("""INSERT INTO audit_log(id,tenant_id,actor_type,actor_id,actor_name,action,target_type,target_id,details)
            VALUES($1,$2,'system','','tenant CLI','credentials.mask','tenant',$2,$3)""",
            new_id(), tenant, Jsonb({"request_id": request_id, "rules": _rules(), "tables": counts}), conn=conn)
    return {"operation": "execute", "tenant_id": str(tenant), "request_id": request_id, "tables": counts}


def main(argv=None):
    from .config import from_env
    from .store import Store

    parser = argparse.ArgumentParser(description="Mask credentials already stored for this tenant.")
    parser.add_argument("operation", choices=("preview", "execute"))
    parser.add_argument("--sha256", help="plan digest printed by preview")
    parser.add_argument("--request-id", help="operator-generated UUID, reused for retries")
    args = parser.parse_args(argv)
    try:
        cfg = from_env()
        if not cfg.tenant_id:
            raise ValueError("OPENAIDR_TENANT_ID is required")
        st = Store(cfg.database_url, db_pool_size=1, auth_pool_size=1)
        try:
            if args.operation == "execute":
                if not args.sha256 or not args.request_id:
                    raise ValueError("--sha256 and --request-id are required")
                result = execute(st, cfg.tenant_id, args.sha256, args.request_id)
            else:
                result = preview(st, cfg.tenant_id)
        finally:
            st.close()
    except Exception as error:
        # Database errors can carry connection details or stored values.
        print("Credential cleanup failed (" + type(error).__name__ + "); nothing after the last committed batch changed.",
              file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
