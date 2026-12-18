"""Tenant-owned skill bundles, durable scan leases, and inventory summaries."""

from . import customer_views

import base64
import secrets
import re
import time
import uuid
from datetime import timedelta
from decimal import Decimal

from psycopg.types.json import Jsonb

from openaidr.core.skill_bundle import validate_manifest, validate_files
from .component_inventory import _object, _reference
from .httpx import require, parse_time
from .store import new_id, now
from . import skill_llm
from .skill_reports import validate_report as validate_report

MAX_TENANT_BUNDLES = 10000
LEASE_SECONDS = 660
# A published usable report permits a new scan. Until then, even settled
# accounting cannot make an earlier service task safe to dispatch again.
HELD_SCAN = """(b.worker_protocol='skills-service-v1'
    AND EXISTS(SELECT 1 FROM service_call_intents i WHERE i.tenant_id=b.tenant_id
        AND i.service='skill_assessment' AND i.scope_id=b.lease_id
        AND ((i.outcome IS DISTINCT FROM 'failed'
            AND (b.status<>'complete' OR NOT COALESCE((b.report->>'complete')::boolean,false)))
            OR i.outcome IS NULL OR NOT EXISTS(SELECT 1 FROM service_credit_receipts r
                WHERE r.tenant_id=i.tenant_id AND r.request_id=i.request_id AND r.origin=i.origin
                AND r.api_tenant_id=i.api_tenant_id AND r.service=i.service
                AND r.state IN ('settled','released','disabled')))))"""


def receive(st, sensor, data, buffer, *, content=False, customer=False):
    _object(
        data,
        ("reference", "collected_at", "manifest", "sha256", "files"),
        "skill upload",
    )
    ref = data.get("reference")
    cid = _reference(sensor["id"], ref)
    require(ref["source"] == "openaidr-skills", "not a skill installation")
    try:
        manifest = data.get("manifest")
        sha, size = validate_manifest(manifest)
        observed_at = parse_time(data.get("collected_at", ""))
        if content:
            validate_files(manifest, data.get("files"))
    except (ValueError, TypeError, AttributeError) as exc:
        require(
            False, str(exc) if isinstance(exc, ValueError) else "Invalid skill upload"
        )
    require(sha == data.get("sha256"), "skill bundle hash mismatch")
    require(observed_at.tzinfo is not None, "collected_at requires a timezone")
    # Serialize queue admission and claims in this tenant server process. The
    # database transaction never receives file contents, even temporarily.
    with buffer.lock:
        buffer.prune()
        return _receive(st, sensor, data, buffer, cid, sha, size, observed_at, content, customer=customer)


def _needs_content(row, buffer, key):
    if key in buffer.items:
        return False
    if not row:
        return True
    if row["status"] == "running" and row["lease_until"] and row["lease_until"] > now():
        return False
    same_profile = buffer.profile is None or row["scanner_profile"] == buffer.profile
    report = row.get("report") or {}
    expired_intel = (report.get("mode") == "static" and report.get("intel_expires_at")
                     and parse_time(report["intel_expires_at"]) <= now())
    if (same_profile and row["status"] == "complete" and not expired_intel
            and (row["completed_at"] > now() - timedelta(days=1) or report.get("llm_cache"))):
        return False
    if same_profile and row["status"] == "failed" and (row["attempts"] >= 3 or row["retry_after"] > now()):
        return False
    return True


def _receive(st, sensor, data, buffer, cid, sha, size, observed_at, content, *, customer=False):
    tenant, sid = sensor["tenant_id"], sensor["id"]
    manifest = data["manifest"]
    key = (tenant, sha)
    staged = None
    with st.transaction() as conn:
        # Same lock order as inventory ingestion. Recheck revocation inside the write.
        active = st.one(
            "SELECT disabled,deleted_at FROM sensors WHERE tenant_id=$1 AND id=$2 FOR UPDATE",
            tenant,
            sid,
            conn=conn,
        )
        require(
            not active["disabled"] and active["deleted_at"] is None,
            "sensor is unavailable",
            403,
        )
        rows = st.many(
            "SELECT * FROM inventory_components WHERE tenant_id=$1 AND sensor_id=$2 AND id=$3 AND kind='skill' FOR UPDATE",
            tenant,
            sid,
            cid,
            conn=conn,
        )
        require(bool(rows), "skill installation not found", 404)
        component = rows[0]
        require(
            component["last_seen_at"] == observed_at,
            "inventory changed; collect again",
            409,
        )
        instructions = next(
            (
                f
                for f in manifest["files"]
                if f["path"] in ("SKILL.md", "skill.md") and "skip" not in f
            ),
            None,
        )
        if instructions:
            require(
                instructions["sha256"] == component["metadata"].get("content_sha256"),
                "skill instructions changed; collect again",
                409,
            )
        else:
            require(not manifest["complete"], "skill instructions are missing")
        # Serialize quota admission across sensors, without granting worker DB access.
        st.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1,88))", tenant, conn=conn
        )
        retired = st.many(
            """SELECT b.sha256 FROM skill_bundles b WHERE b.tenant_id=$1 AND b.updated_at < now()-interval '7 days'
            AND NOT EXISTS(SELECT 1 FROM skill_installations i WHERE i.tenant_id=b.tenant_id AND i.sha256=b.sha256)
            AND (b.lease_until IS NULL OR b.lease_until < now()) FOR UPDATE OF b SKIP LOCKED""",
            tenant,
            conn=conn,
        )
        # Recheck intents in a fresh statement after acquiring the same bundle
        # locks used by service reservation. Do not race a just-admitted call.
        st.execute(f"DELETE FROM skill_bundles b WHERE b.tenant_id=$1 AND b.sha256=ANY($2::text[]) AND NOT {HELD_SCAN}",
                   tenant, [item["sha256"] for item in retired], conn=conn)
        existing = st.many(
            "SELECT * FROM skill_bundles WHERE tenant_id=$1 AND sha256=$2 FOR UPDATE",
            tenant,
            sha,
            conn=conn,
        )
        row = existing[0] if existing else None
        held = row and st.scalar(f"SELECT {HELD_SCAN} FROM skill_bundles b WHERE b.tenant_id=$1 AND b.sha256=$2",
                                 tenant, sha, conn=conn)
        needs_content = not held and _needs_content(row, buffer, key)
        llm_profile = (getattr(buffer, "llm_profile", None)
                       if customer and getattr(buffer, "llm_protocol", None) == "skills-service-v1" else None)
        if (not held and key not in buffer.items and skill_llm.pending(st, tenant, sha, conn=conn,
                customer=customer, profile=llm_profile)
                and not (row and row["status"] == "running" and row["lease_until"] and row["lease_until"] > now())):
            needs_content = True
        if content and needs_content:
            staged = (time.monotonic() + buffer.TTL, buffer.check_capacity(tenant, data["files"]), dict(data["files"]))
        if not existing:
            quota = st.one(
                "SELECT count(*) AS bundles FROM skill_bundles WHERE tenant_id=$1",
                tenant,
                conn=conn,
            )
            require(
                quota["bundles"] < MAX_TENANT_BUNDLES,
                "skill metadata quota reached",
                429,
            )
            st.execute(
                "INSERT INTO skill_bundles(tenant_id,sha256,manifest,content_bytes) VALUES($1,$2,$3,$4)",
                tenant,
                sha,
                Jsonb(manifest),
                size,
                conn=conn,
            )
        if staged is not None:
            st.execute(
                """UPDATE skill_bundles SET attempts=CASE WHEN status='complete' THEN 0 ELSE attempts END,
                lease_id=CASE WHEN worker_protocol='skills-service-v1' AND status='complete'
                    AND (report->>'complete')::boolean THEN NULL ELSE lease_id END,
                status='queued',updated_at=now()
                WHERE tenant_id=$1 AND sha256=$2""",
                tenant,
                sha,
                conn=conn,
            )
        st.execute(
            """INSERT INTO skill_installations(component_id,tenant_id,sensor_id,sha256,observed_at)
            VALUES($1,$2,$3,$4,$5) ON CONFLICT(component_id) DO UPDATE SET sha256=EXCLUDED.sha256,observed_at=EXCLUDED.observed_at""",
            cid,
            tenant,
            sid,
            sha,
            observed_at,
            conn=conn,
        )
    if not existing or staged is not None:
        buffer.idle_schedule = None
    if staged is not None:
        buffer.items[key] = staged
    return {
        "sha256": sha,
        "needs_content": not content and needs_content,
    }


def claim(st, tenant, profile, buffer, *, llm_profile=None, model_binding=None,
          worker_protocol=skill_llm.LEGACY_PROTOCOL, customer=False):
    require(
        isinstance(profile, str) and 0 < len(profile) <= 256, "invalid scanner profile"
    )
    with buffer.lock:
        buffer.prune()
        buffer.profile = profile
        buffer.profile_tenant = tenant
        if llm_profile is not None:
            require(isinstance(llm_profile, str) and 0 < len(llm_profile) <= 256, "invalid LLM profile")
            buffer.llm_profile, buffer.llm_seen, buffer.llm_protocol = llm_profile, time.monotonic(), worker_protocol
            skill_llm.prepare(st, tenant, llm_profile, profile, customer=customer, buffer=buffer)
        result = _claim(st, tenant, profile, buffer, model_binding=model_binding, worker_protocol=worker_protocol,
                        llm_profile=llm_profile, customer=customer)
        if result["job"] is not None:
            # Transfer the only queued copy to the worker. A lost response or
            # crashed scan needs another sensor upload after its lease expires.
            result["job"]["files"] = buffer.items.pop((tenant, result["job"]["sha256"]))[2]
        return result


def _claim(st, tenant, profile, buffer, *, model_binding=None, worker_protocol=skill_llm.LEGACY_PROTOCOL,
           llm_profile=None, customer=False):
    hashes = [sha for owner, sha in buffer.items if owner == tenant]
    safe_paid = skill_llm.safe_to_scan(customer=customer)
    with st.transaction() as conn:
        abandoned = st.many("""SELECT sha256 FROM skill_bundles
            WHERE tenant_id=$1 AND status='running' AND worker_protocol='skills-service-v1'
            AND lease_until<=clock_timestamp() ORDER BY sha256 FOR UPDATE SKIP LOCKED""", tenant, conn=conn)
        # Recheck service work after taking its bundle lock. The worker lease
        # ended, but its paid request identity must remain held for recovery.
        st.execute(f"""UPDATE skill_bundles b SET status='failed',
            error='Scan lease expired before a usable result was published.',updated_at=clock_timestamp()
            WHERE b.tenant_id=$1 AND b.sha256=ANY($2::text[]) AND {HELD_SCAN}""",
            tenant, [item["sha256"] for item in abandoned], conn=conn)
        expired = st.many(
            """SELECT sha256 FROM skill_bundles
            WHERE tenant_id=$1 AND NOT (sha256=ANY($3::text[]))
            AND (status='queued' OR status='running' AND lease_until<=now()
                 OR status='complete' AND (scanner_profile<>$2
                     OR completed_at<now()-interval '1 day' AND NOT COALESCE((report->>'llm_cache')::boolean,false)
                     OR report->>'mode'='static' AND (report->>'intel_expires_at')::timestamptz<=now())
                 OR status='failed' AND scanner_profile<>$2) FOR UPDATE SKIP LOCKED""",
            tenant, profile, hashes, conn=conn,
        )
        st.execute(f"""UPDATE skill_bundles b SET status='awaiting_upload',lease_id=NULL,lease_until=NULL,
            attempts=CASE WHEN status='complete' THEN 0 ELSE attempts END
            WHERE b.tenant_id=$1 AND b.sha256=ANY($2::text[]) AND NOT {HELD_SCAN}""",
            tenant, [item["sha256"] for item in expired], conn=conn)
        rows = st.many(
            f"""SELECT b.*,j.id AS rescan_id FROM skill_bundles b
            LEFT JOIN skill_llm_jobs j ON j.tenant_id=b.tenant_id AND j.sha256=b.sha256
                AND j.rescan AND j.status='pending'
            LEFT JOIN tenant_skill_llm_settings s ON s.tenant_id=b.tenant_id
            WHERE b.tenant_id=$1 AND b.sha256=ANY($3::text[])
            AND (j.id IS NULL OR j.profile=$4 AND s.mode<>'off' AND ($5 OR NOT s.budget_blocked))
            AND ({safe_paid} OR NOT EXISTS (SELECT FROM skill_llm_jobs p WHERE p.tenant_id=b.tenant_id
                AND p.sha256=b.sha256 AND p.status='pending' AND p.profile=$4))
            AND NOT {HELD_SCAN}
            AND (b.lease_until IS NULL OR b.lease_until < now())
            AND (j.id IS NOT NULL OR b.scanner_profile<>$2 OR b.status='queued' OR b.status='running'
                 OR b.status='failed' AND b.attempts<3 AND b.retry_after<=now()
                 OR b.status='complete' AND (
                     b.completed_at < now()-interval '1 day' AND NOT COALESCE((b.report->>'llm_cache')::boolean,false)
                     OR b.report->>'mode'='static' AND (b.report->>'intel_expires_at')::timestamptz<=now()))
            AND EXISTS(SELECT 1 FROM skill_installations i JOIN inventory_components c ON c.id=i.component_id
                JOIN sensors s ON s.id=i.sensor_id WHERE i.tenant_id=b.tenant_id AND i.sha256=b.sha256
                AND i.observed_at=c.last_seen_at AND NOT s.disabled AND s.deleted_at IS NULL)
            ORDER BY b.updated_at,b.sha256 LIMIT 1 FOR UPDATE OF b SKIP LOCKED""",
            tenant,
            profile,
            hashes, llm_profile, customer,
            conn=conn,
        )
        if not rows:
            return {"job": None}
        row = rows[0]
        if st.scalar(f"SELECT {HELD_SCAN} FROM skill_bundles b WHERE b.tenant_id=$1 AND b.sha256=$2",
                     tenant, row["sha256"], conn=conn):
            return {"job": None}
        if llm_profile and skill_llm.pending(st, tenant, row["sha256"], conn=conn, customer=customer, profile=llm_profile):
            if not st.scalar(f"SELECT {safe_paid} FROM skill_bundles b WHERE b.tenant_id=$1 AND b.sha256=$2",
                             tenant, row["sha256"], conn=conn):
                return {"job": None}
        lease = str(uuid.uuid4())
        attempts = (
            row["attempts"] + 1
            if row["scanner_profile"] == profile and row["status"] != "complete"
            else 1
        )
        # A repeatedly killed process must eventually stop consuming the queue.
        if attempts > 3:
            st.execute(
                "UPDATE skill_bundles SET status='failed',lease_until=NULL,error='Scanner repeatedly stopped before completion.',updated_at=now() WHERE tenant_id=$1 AND sha256=$2",
                tenant,
                row["sha256"],
                conn=conn,
            )
            buffer.items.pop((tenant, row["sha256"]), None)
            return {"job": None}
        job = {"sha256": row["sha256"], "lease_id": lease, "manifest": row["manifest"]}
        if llm_profile:
            skill_llm.attach(st, tenant, job, llm_profile, customer=customer, conn=conn)
        if row["rescan_id"] and not job.get("llm"):
            return {"job": None}
        st.execute(
            """UPDATE skill_bundles SET status='running',scanner_profile=$3,lease_id=$4,
            lease_until=$5,attempts=$6,model_connection_binding=$7,worker_protocol=$8,error='',updated_at=now() WHERE tenant_id=$1 AND sha256=$2""",
            tenant,
            row["sha256"],
            profile,
            lease,
            now() + timedelta(seconds=LEASE_SECONDS),
            attempts,
            model_binding,
            worker_protocol,
            conn=conn,
        )
        return {"job": job}


def complete(st, tenant, data, *, worker_protocol=skill_llm.LEGACY_PROTOCOL, model_binding=None):
    _object(data, ("sha256", "lease_id", "report", "error"), "scan result")
    sha, lease = data.get("sha256"), data.get("lease_id")
    require(isinstance(sha, str) and len(sha) == 64, "invalid bundle hash")
    try:
        uuid.UUID(lease)
    except (ValueError, TypeError, AttributeError):
        require(False, "invalid scan lease")
    error = data.get("error", "")
    require(
        error in ("", "timeout", "invalid_report", "scanner_failed"),
        "invalid scan failure",
    )
    report = None if error else validate_report(data.get("report"))
    messages = {
        "timeout": "Scan timed out.",
        "invalid_report": "Scanner returned an invalid report.",
        "scanner_failed": "Scanner did not finish successfully.",
    }
    with st.transaction() as conn:
        rows = st.many(
            "SELECT * FROM skill_bundles WHERE tenant_id=$1 AND sha256=$2 FOR UPDATE",
            tenant,
            sha,
            conn=conn,
        )
        require(bool(rows), "scan not found", 404)
        row = rows[0]
        require(row["worker_protocol"] == worker_protocol, "Scan worker protocol changed; finish the original lease.", 409)
        if worker_protocol != skill_llm.LEGACY_PROTOCOL:
            require(model_binding is not None and row["model_connection_binding"] == model_binding,
                    "Scan connection changed; finish the original lease.", 409)
            require(report is None or not {"model", "inference_usage", "usage_incomplete"}.intersection(report),
                    "Customer scan reports cannot contain private accounting.")
        require(
            str(row["lease_id"]) == lease
            and row["status"] == "running"
            and row["lease_until"] > now(),
            "scan lease expired",
            409,
        )
        if report:
            report["complete"] = report["complete"] and row["manifest"]["complete"]
        rescan_id = skill_llm.completed(st, tenant, sha, lease, report, conn=conn)
        st.execute(
            """UPDATE skill_bundles SET status=$3,report=COALESCE($4,report),error=$5,lease_until=NULL,
            rescan_report_status=CASE WHEN $4::jsonb IS NULL THEN rescan_report_status END,
            completed_at=CASE WHEN $3='complete' THEN now() ELSE completed_at END,updated_at=now(),
            retry_after=now()+interval '5 minutes' WHERE tenant_id=$1 AND sha256=$2""",
            tenant,
            sha,
            "failed" if error else "complete",
            Jsonb(report) if report else None,
            messages.get(error, ""),
            conn=conn,
        )
        if rescan_id and worker_protocol != skill_llm.LEGACY_PROTOCOL:
            st.execute("""UPDATE skill_labels SET refresh_id=$3,attempts=0,next_attempt_at=clock_timestamp()
                WHERE tenant_id=$1 AND sha256=$2""", tenant, sha, rescan_id, conn=conn)
    return {"accepted": True}


def require_worker(cfg, authorization):
    require(
        cfg.enabled("api") and cfg.tenant_id and cfg.skill_scanner_token,
        "scanner is disabled",
        404,
    )
    require(
        secrets.compare_digest(
            authorization.encode(), ("Bearer " + cfg.skill_scanner_token).encode()
        ),
        "invalid worker credential",
        401,
    )


def worker_request(st, cfg, authorization, operation, data, buffer, *, customer=False):
    require_worker(cfg, authorization)
    protocol = skill_llm.LEGACY_PROTOCOL
    if customer:
        from openaidr_api_client.client import Unavailable
        from . import service_skill_worker, service_skills

        try:
            service_skill_worker.contracts()
        except Unavailable:
            require(False, "Customer service SDK is unavailable", 503)
        protocol = service_skill_worker.PROTOCOL
    if operation == "model-key":
        require(False, "Provider credentials belong to the Intelligence service", 409)
    selected = skill_llm.model_connection(cfg, cfg.tenant_id, st) if operation in ("model-mode", "claim") else None
    if operation == "model-mode":
        require(data == {}, "model mode requests do not accept tenant selection")
        require(selected is not None, "Intelligence service is not configured", 503)
        return ({"service": "intelligence", "profile": service_skill_worker.PROFILE} if customer
                else {"service": "intelligence", "model": skill_llm.MODEL})
    if operation == "claim":
        if customer and data.get("llm_profile") is not None:
            require(data["llm_profile"] in {service_skill_worker.scanner_profile("llm", legacy=legacy) + ":metered-1"
                                            for legacy in (False, True)},
                    "Update the scanner for the customer analysis profile", 409)
        if selected or customer:
            require(data.get("model_protocol") == protocol, "Update the scanner for Intelligence model tasks", 409)
            require(selected is not None, "Intelligence service is not configured", 503)
            stored = st.scalar("SELECT EXISTS(SELECT 1 FROM tenant_intelligence_keys WHERE tenant_id=$1 AND origin=$2)",
                               cfg.tenant_id, selected.origin)
            require(not stored or data.get("intelligence_credentials") is True,
                    "Update the scanner before using saved Intelligence keys", 409)
        result = claim(st, cfg.tenant_id, data.get("profile"), buffer, llm_profile=data.get("llm_profile"),
                       model_binding=skill_llm.connection_binding(selected), worker_protocol=protocol, customer=customer)
        if selected and result.get("job"):
            result["job"]["model_service"] = True
            result["job"]["intelligence_origin"] = selected.origin
            from .intelligence import switchable

            if data.get("intelligence_credentials") is True and switchable(cfg, selected):
                result["job"]["intelligence_key"] = selected.api_key
        return result
    if operation in ("inference", "inference-bundle"):
        if customer:
            connection = skill_llm.lease_connection(st, cfg.tenant_id, cfg, data, protocol=protocol)
            try:
                return service_skills.assess(st, cfg.tenant_id, connection, data, bundle=operation == "inference-bundle")
            except Unavailable as error:
                require(False, "Skill Intelligence service unavailable.", error.status_code or 502)
        require(operation == "inference", "Use customer service tasks for this worker", 409)
        return skill_llm.inference(st, cfg.tenant_id, cfg, data)
    if operation == "model-call":
        require(not customer, "Use customer service tasks for this worker", 409)
        # Finish receipts for already admitted legacy requests after a mode
        # switch, but do not authorize a new direct-provider attempt.
        require("usage_id" in data, "Use pinned tasks through the Intelligence service", 409)
        return skill_llm.legacy_call(st, cfg.tenant_id, data)
    require(operation == "complete", "no such route", 404)
    if customer:
        connection = skill_llm.lease_connection(st, cfg.tenant_id, cfg, data, protocol=protocol)
        return complete(st, cfg.tenant_id, data, worker_protocol=protocol,
                        model_binding=skill_llm.connection_binding(connection))
    return complete(st, cfg.tenant_id, data)


# Only a bundle with complete collection can establish identity across devices.
FACTS = {
    "bundle_complete": "(b.manifest->>'complete')::boolean",
    "report_complete": "(b.report->>'complete')::boolean",
    "llm_cache": "(b.report->>'llm_cache')::boolean",
    "intel_expires_at": "(b.report->>'intel_expires_at')::timestamptz",
    "needs_attention": "(b.report->>'needs_attention')::boolean",
    "score": "(b.report->>'score')::int",
}


def _base(per_bundle=False, *, count_users=False):
    # The list reads every installation in the tenant. It extracts these values
    # once per bundle; narrower readers extract them only for the copies they keep.
    fact = (lambda name: "b." + name) if per_bundle else FACTS.__getitem__
    facts = """facts AS MATERIALIZED (
        SELECT b.tenant_id,b.sha256,b.content_bytes,b.completed_at,b.status,b.rescan_report_status,(b.manifest->>'complete')::boolean AS bundle_complete,
            r.complete AS report_complete,r.llm_cache,r.intel_expires_at,r.needs_attention,r.score,
            COALESCE(jsonb_array_length(r.issues),0) AS matches,
            CASE WHEN jsonb_typeof(r.coverage->'percent')='number'
                 THEN (r.coverage->>'percent')::numeric END AS coverage_percent,
            CASE WHEN $3<>'' THEN EXISTS (
                SELECT FROM jsonb_array_elements(r.issues) i
                WHERE position(lower($3) in lower(i->>'rule'))>0
                   OR position(lower($3) in lower(i->>'title'))>0
            ) ELSE false END AS finding_hit
        FROM skill_bundles b LEFT JOIN LATERAL jsonb_to_record(b.report)
            AS r(complete boolean,llm_cache boolean,intel_expires_at timestamptz,
                 needs_attention boolean,score int,issues jsonb,coverage jsonb) ON true
        WHERE b.tenant_id=$1
    ), """ if per_bundle else ""
    devices = "count(DISTINCT sensor_id)"
    table = "facts" if per_bundle else "skill_bundles"
    bundle_details = "b.completed_at" if per_bundle else "b.manifest,b.report,b.completed_at,b.error,b.scanner_profile"
    search_filter = " FILTER (WHERE $3<>'')" if per_bundle else ""
    list_counts = list_facts = ""
    if per_bundle:
        scope = " FILTER (WHERE $6='' OR agent=$6)"
        devices += scope
        list_facts = ",b.matches,b.finding_hit,b.coverage_percent"
        # The sensor stores a declared skill author in publisher. Search every copy.
        list_counts = f"""count(DISTINCT NULLIF(path,'')){scope}::int AS locations,
            max(coverage_percent) AS coverage_percent,COALESCE(max(matches),0) AS matches,
            bool_or(finding_hit OR position(lower($3) in lower(publisher))>0 OR
                position(lower($3) in lower(metadata->>'author'))>0) AS search_hit,"""
        if count_users:
            list_counts += f"NULLIF(count(DISTINCT reported_user){scope},0)::int AS users,"
    # Only a bundle with complete collection can establish identity across devices.
    return f"""WITH {facts}copies AS (
    SELECT c.id,c.name,c.path,c.version,c.publisher,c.metadata,c.sensor_id,c.last_seen_at,
        s.hostname,s.disabled,r.scope,r.status AS root_status,
        COALESCE(NULLIF(r.user_name,''),NULLIF(s.username,'')) AS reported_user,
        CASE
            WHEN replace(lower(c.path),chr(92),'/') ~ '/[.]workbuddy(-ai)?/' THEN 'WorkBuddy'
            WHEN replace(lower(c.path),chr(92),'/') ~ '/[.]claude/' THEN 'Claude Code'
            WHEN replace(lower(c.path),chr(92),'/') ~ '/([.]codex|etc/codex)/' THEN 'Codex'
            WHEN replace(lower(c.path),chr(92),'/') ~ '/[.]kiro/' THEN 'Kiro'
            ELSE 'Unknown agent' END AS agent,
        b.sha256,b.content_bytes AS size_bytes,{fact("bundle_complete")} AS bundle_complete,
        {bundle_details},
        CASE WHEN b.sha256 IS NOT NULL AND {fact("bundle_complete")} THEN b.sha256 ELSE c.id::text END AS skill_id,
        CASE WHEN b.sha256 IS NULL THEN 'pending'
             WHEN COALESCE(b.rescan_report_status,b.status) IN ('complete','stale') AND (NOT {fact("report_complete")} OR r.status<>'ok') THEN 'partial'
             WHEN b.rescan_report_status IS NULL AND b.status='complete' AND (
                 b.completed_at < now()-interval '1 day' AND NOT COALESCE({fact("llm_cache")},false)
                 OR {fact("intel_expires_at")}<=now()) THEN 'stale'
             ELSE COALESCE(b.rescan_report_status,b.status) END AS scan_status,
        COALESCE({fact("needs_attention")},false) AS needs_attention,{fact("score")} AS score{list_facts}
    FROM inventory_components c JOIN inventory_roots r ON r.id=c.root_id AND r.tenant_id=c.tenant_id
    JOIN sensors s ON s.id=c.sensor_id AND s.tenant_id=c.tenant_id
    LEFT JOIN skill_installations i ON i.component_id=c.id AND i.tenant_id=c.tenant_id AND i.observed_at=c.last_seen_at
    LEFT JOIN {table} b ON b.tenant_id=i.tenant_id AND b.sha256=i.sha256
    WHERE c.tenant_id=$1 AND c.kind='skill' AND s.deleted_at IS NULL
), aggregated AS (
    SELECT skill_id AS id,min(name) AS name,count(*)::int AS installations,{devices}::int AS devices,
        {list_counts}max(last_seen_at) AS last_seen_at,bool_or(needs_attention) AS needs_attention,
        CASE WHEN bool_or(scan_status='partial') THEN 'partial' ELSE min(scan_status) END AS scan_status,
        min(sha256) AS sha256,min(size_bytes) AS size_bytes,bool_and(bundle_complete) AS bundle_complete,
        array_agg(DISTINCT scope) AS scopes,array_agg(DISTINCT agent ORDER BY agent) AS agents,
        max(completed_at) AS checked_at,min(metadata->>'description') AS description,min(NULLIF(publisher,'')) AS publisher,
        bool_or(root_status<>'ok') AS collection_incomplete,
        CASE WHEN bool_and(scan_status='complete') THEN max(score) END AS risk_score,
        max(score) AS retained_score,
        string_agg(name||' '||path||' '||hostname,' '){search_filter} AS search
    FROM copies GROUP BY skill_id
), grouped AS (
    SELECT g.*,CASE WHEN a.skill_id IS NULL THEN
            CASE WHEN g.retained_score >= 51 THEN 'monitoring' ELSE 'none' END
        WHEN a.approved IS NULL THEN 'monitoring'
        WHEN a.approved THEN 'approved' ELSE 'unapproved' END AS approval_status,
        a.updated_at AS approval_updated_at,
        -- Customer risk level: always the band of the current scanner score, so
        -- the level and the score cannot disagree. The AI fact label never sets it.
        CASE WHEN g.risk_score IS NULL THEN NULL
            WHEN g.risk_score>80 THEN 'critical' WHEN g.risk_score>50 THEN 'high'
            WHEN g.risk_score>20 THEN 'medium' ELSE 'low' END AS risk_level
    FROM aggregated g LEFT JOIN skill_reviews a ON a.tenant_id=$1 AND a.skill_id=g.id
        AND a.sha256 IS NOT DISTINCT FROM g.sha256
) """


BASE, LIST_BASE = _base(), _base(per_bundle=True)
LIST_PAGE_BASE = _base(per_bundle=True, count_users=True)


RANK = "CASE risk_level WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END"

LIST_SORT_KEYS = {
    "id": "0",
    "risk_asc": f"COALESCE({RANK}*101+risk_score,1000)",
    "risk_desc": f"COALESCE(-({RANK}*101+risk_score),1)",
    "action": "-devices",
    "critical_first": "COALESCE(-(CASE WHEN risk_level='critical' THEN 101 ELSE 0 END+risk_score),1)",
    "name": "lower(name)",
    "findings": "-matches",
    # Disjoint ranges keep incomplete assessments first and unassessed copies last.
    "coverage": """CASE scan_status WHEN 'failed' THEN 0 WHEN 'partial' THEN COALESCE(coverage_percent,101)
        WHEN 'complete' THEN 102+COALESCE(coverage_percent,100) ELSE 203 END""",
}


def _list_cursor(order, cursor):
    key, ident = 0, cursor
    if order != "id":
        parts = cursor.split(":")
        require(len(parts) == 3 and parts[0] == order, "invalid skill cursor")
        raw, ident = parts[1:]
        try:
            if order == "name":
                key = base64.b64decode(raw, altchars=b"-_", validate=True).decode("utf-8")
                require(key and "\x00" not in key, "invalid skill cursor")
            elif order == "coverage":
                require(re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,324})?", raw), "invalid skill cursor")
                key = Decimal(raw)
                require(key <= 203, "invalid skill cursor")
            else:
                key = int(raw)
                bounds = (-2_147_483_647, 0) if order in ("action", "findings") else (-1000, 1000)
                require(bounds[0] <= key <= bounds[1], "invalid skill cursor")
        except ValueError:
            require(False, "invalid skill cursor")
    require(0 < len(ident) <= 64 and all(c in "0123456789abcdef-" for c in ident), "invalid skill cursor")
    return key, ident


def _list_findings(issues):
    severity = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    ordered = sorted(issues, key=lambda issue: severity.get(issue.get("severity"), 4))
    headline = next((issue for issue in ordered if issue.get("scored") is not False), None)
    pairs = dict.fromkeys((issue.get("rule", ""), issue.get("title", "")) for issue in ordered
                          if issue.get("rule") != "AE1")
    return {
        "finding": {key: headline.get(key, "") for key in ("title", "remediation")} if headline else None,
        "match_rules": [{"rule": rule, "title": title} for rule, title in list(pairs)[:12]],
        "match_rules_more": max(0, len(pairs) - 12),
    }


def overview(st, tenant, query, enabled, *, buffer=None):
    mode = query.get("status", "all")
    require(mode in ("all", "attention", "assessed", "pending", "fix_needed", "no_action_needed"), "invalid skill status")
    review = query.get("review", "all")
    require(review in ("all", "none", "approved", "unapproved", "monitoring"), "invalid skill review status")
    scope = query.get("scope", "all")
    require(scope in ("all", "user", "project", "system"), "invalid skill scope")
    order = query.get("sort", "id")
    require(order in LIST_SORT_KEYS, "invalid skill sort")
    raw_limit = query.get("limit", "50")
    require(re.fullmatch(r"[0-9]{2}", raw_limit) and 20 <= int(raw_limit) <= 50, "invalid skill limit")
    limit = int(raw_limit)
    coverage = query.get("coverage", "all")
    require(coverage in ("all", "incomplete"), "invalid skill coverage")
    search = query.get("q", "")
    require(len(search) <= 256, "search too long")
    require("\x00" not in search, "invalid skill search")
    cursor = query.get("cursor", "")
    require(len(cursor) <= {"name": 6000, "coverage": 420}.get(order, 100), "invalid skill cursor")
    agent = query.get("agent", "")
    require(len(agent) <= 100, "invalid skill agent")
    decision = query.get("decision", "all")
    require(decision in ("all", "approved", "none"), "invalid skill decision")
    risk = query.get("risk", "all")
    require(risk in ("all", "critical", "high", "medium", "low", "unknown", "action"), "invalid skill risk")
    matches = """($2='all' OR $2='attention' AND needs_attention
        OR $2='assessed' AND scan_status='complete' OR $2='pending' AND scan_status<>'complete'
        OR $2='fix_needed' AND risk_level='critical' OR $2='no_action_needed' AND risk_level<>'critical')
        AND ($3='' OR search_hit OR position(lower($3) in lower(search))>0) AND ($4='all' OR $4=ANY(scopes))
        AND ($5='all' OR approval_status=$5)
        AND ($6='' OR $6=ANY(agents))
        AND ($7='all' OR ($7='approved')=(approval_status='approved'))
        AND ($8='all' OR $8='high' AND risk_level IN ('critical','high')
            OR $8='critical' AND risk_level='critical'
            OR $8='medium' AND risk_level='medium'
            OR $8='low' AND risk_level='low' OR $8='unknown' AND risk_level IS NULL
            OR $8='action' AND approval_status<>'approved' AND (risk_level IN ('critical','high')
                OR needs_attention))
        AND ($9='all' OR scan_status IN ('partial','failed'))"""
    args = [tenant, mode, search, scope, review, agent, decision, risk, coverage]
    # One pass over the tenant's skills yields every count. Each count used to
    # rebuild the whole inventory in a statement of its own.
    counts = st.one(
        LIST_BASE
        + f"""SELECT count(*)::int AS installed,COALESCE(sum(installations),0)::int AS installations,
        count(*) FILTER(WHERE needs_attention)::int AS attention,
        count(*) FILTER(WHERE scan_status='complete')::int AS assessed,
        count(*) FILTER(WHERE scan_status<>'complete')::int AS pending,
        count(*) FILTER(WHERE scan_status IN ('partial','failed'))::int AS incomplete,
        count(*) FILTER(WHERE approval_status='approved')::int AS approved,
        count(*) FILTER(WHERE approval_status<>'approved')::int AS none,
        max(checked_at) AS checked_at,
        count(*) FILTER(WHERE {matches})::int AS matched,
        (SELECT COALESCE(jsonb_agg(facet ORDER BY facet.agent),'[]'::jsonb) FROM (
            SELECT agent,count(*)::int AS total,
                count(*) FILTER(WHERE approval_status='approved')::int AS approved,
                count(*) FILTER(WHERE approval_status<>'approved')::int AS none
            FROM grouped CROSS JOIN LATERAL unnest(agents) AS agent GROUP BY agent) facet) AS agents
        FROM grouped""",
        *args,
    )
    # Normalize every order to ascending keys with missing scores last.
    # Include the key in the cursor so deletion or rescanning of its row is safe.
    sort_key = LIST_SORT_KEYS[order]
    after = ""
    if cursor:
        args.extend(_list_cursor(order, cursor))
        key_type = {"name": "text", "coverage": "numeric"}.get(order, "int")
        after = f"AND ({sort_key},id)>($10::{key_type},$11)"
    # Fetch issue text once per visible hash, even when incomplete collection
    # gives several installation rows separate identities for that hash.
    items = st.many(
        LIST_PAGE_BASE
        + f""", page AS (
            SELECT id,name,installations,devices,locations,users,matches,
            last_seen_at,needs_attention,scan_status,sha256,size_bytes,bundle_complete,scopes,collection_incomplete,risk_score,retained_score,
            approval_status,approval_updated_at,agents,checked_at,description,publisher,{sort_key} AS sort_key
            FROM grouped WHERE {matches} {after} ORDER BY sort_key,id LIMIT {limit + 1}
        ), first_copy AS (
            SELECT DISTINCT ON (sha256) id,sha256 FROM page ORDER BY sha256,sort_key,id
        ) SELECT page.*,b.report FROM page LEFT JOIN first_copy f ON f.id=page.id
        LEFT JOIN skill_bundles b ON b.tenant_id=$1 AND b.sha256=f.sha256
        ORDER BY page.sort_key,page.id""",
        *args,
    )
    next_cursor = ""
    if len(items) > limit:
        items.pop()
        last = items[-1]
        key = last["sort_key"]
        if order == "name":
            key = base64.urlsafe_b64encode(key.encode("utf-8")).decode("ascii")
        elif order == "coverage":
            key = format(key, "f")
        next_cursor = last["id"] if order == "id" else f"{order}:{key}:{last['id']}"
    findings = {}
    from .skill_labels import published
    labels = published(st, tenant, [item["sha256"] for item in items if item["bundle_complete"]]) if enabled else {}
    for item in items:
        del item["sort_key"]
        saved = labels.get(item["id"], {})
        label = saved.get("label") or {}
        item["label_headline"], item["label_level"] = label.get("headline"), label.get("level")
        v2 = label if label.get("version") == "skill-label.2" else {}
        item["label_action"], item["label_notice"] = v2.get("action"), v2.get("notice")
        item["label_owner"] = saved.get("label_owner") if v2.get("notice") else None
        item["label_audience"] = saved.get("label_audience") if v2.get("notice") else None
        report = item.pop("report") or {}
        # A finding the AI review rejected is not the skill's headline risk.
        if item["sha256"] not in findings:
            findings[item["sha256"]] = _list_findings(report.get("issues", []))
        item.update(findings[item["sha256"]])
    from .skill_recovery import attach
    attach(st, tenant, items, enabled=enabled, buffer=buffer)
    summary = ("installed", "installations", "attention", "assessed", "pending", "incomplete")
    return {
        "agents": counts["agents"],
        "decisions": {"total": counts["installed"], **{key: counts[key] for key in ("approved", "none", "checked_at")}},
        "summary": {key: counts[key] for key in summary},
        "enabled": enabled,
        "items": items,
        "total": counts["matched"],
        "next_cursor": next_cursor,
    }


# Scope installations before counting, including those beyond the detail page.
# Notification recipients exclude disabled sensors. Inventory details include them.
AFFECTED = BASE + """, installed AS (SELECT * FROM copies WHERE skill_id=$2), affected AS (
    SELECT * FROM installed WHERE ($3='' OR agent=$3) AND ($4 OR NOT disabled)
), computers AS (
    SELECT sensor_id,min(hostname) AS name,count(DISTINCT NULLIF(path,''))::int AS locations,
        COALESCE((array_agg(DISTINCT reported_user ORDER BY reported_user)
            FILTER (WHERE reported_user IS NOT NULL))[1:50],ARRAY[]::text[]) AS users,
        COALESCE(array_agg(DISTINCT version ORDER BY version) FILTER (WHERE version<>''),ARRAY[]::text[]) AS versions
    FROM affected GROUP BY sensor_id
), user_total AS (
    SELECT count(DISTINCT reported_user)::int AS total FROM affected
) """


def details(st, tenant, ident, *, enabled=True, buffer=None, labels=False, agent=""):
    require(isinstance(ident, str) and len(ident) <= 64, "invalid skill id")
    require(len(agent) <= 100 and "\x00" not in agent, "invalid skill agent")
    rows = st.many(
        AFFECTED + """SELECT affected.*,computers.users,computers.locations,user_total.total AS user_count,
        grouped.scan_status AS group_scan_status,grouped.collection_incomplete,approval_status,approval_updated_at
        FROM affected JOIN computers USING(sensor_id) JOIN grouped ON grouped.id=affected.skill_id CROSS JOIN user_total
        ORDER BY hostname,affected.id LIMIT 201""", tenant, ident, agent, True,
    )
    require(bool(rows), "skill not found", 404)
    first = rows[0]
    result = {
        "id": ident,
        "approval_status": first["approval_status"],
        "approval_updated_at": first["approval_updated_at"],
        "name": first["name"],
        "sha256": first["sha256"],
        "size_bytes": first["size_bytes"],
        "bundle_complete": first["bundle_complete"],
        "collection_incomplete": first["collection_incomplete"],
        "manifest": first["manifest"],
        "metadata": first["metadata"],
        "report": customer_views.skill_report(first["report"]),
        "scan_status": first["group_scan_status"],
        "completed_at": first["completed_at"],
        "error": first["error"],
        "users": first["user_count"],
        "installations_truncated": len(rows) > 200,
        "installations": [
            {
                k: r[k]
                for k in (
                    "id",
                    "sensor_id",
                    "hostname",
                    "users",
                    "locations",
                    "agent",
                    "path",
                    "scope",
                    "version",
                    "root_status",
                    "last_seen_at",
                )
            }
            for r in rows[:200]
        ],
    }
    if labels and result["report"] is not None and first["bundle_complete"] and ident == first["sha256"]:
        from .skill_labels import published
        # Fact labels are display data generated from the stored report.
        result["report"].update(published(st, tenant, [ident]).get(ident, {}))
    from .skill_recovery import attach
    attach(st, tenant, [result], enabled=enabled, buffer=buffer)
    return result


def devices(st, tenant, ident, *, agent=""):
    require(isinstance(ident, str) and 0 < len(ident) <= 64, "invalid skill id")
    require(len(agent) <= 100 and "\x00" not in agent, "invalid skill agent")
    rows = st.many(
        AFFECTED + """SELECT computers.sensor_id AS id,computers.name,computers.versions,computers.locations,computers.users,
        user_total.total AS user_count FROM user_total LEFT JOIN computers ON true
        WHERE EXISTS(SELECT 1 FROM installed) ORDER BY computers.name,computers.sensor_id""",
        tenant, ident, agent, False,
    )
    require(bool(rows), "skill not found", 404)
    total = rows[0]["user_count"]
    for row in rows:
        del row["user_count"]
    return {"id": ident, "users": total, "items": [row for row in rows if row["id"] is not None]}


def save_approval(st, tenant, ident, data, actor):
    require(isinstance(ident, str) and 0 < len(ident) <= 64, "invalid skill id")
    require(set(data) == {"approved", "sha256"}
            and (data["approved"] is None or type(data["approved"]) is bool)
            and (data["sha256"] is None or isinstance(data["sha256"], str)
                 and re.fullmatch(r"[0-9a-f]{64}", data["sha256"])),
            "provide only approved (boolean or null) and the displayed bundle sha256 (string or null)")
    with st.transaction() as conn:
        st.execute("SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
                   "skill-approval:" + tenant + ":" + ident, conn=conn)
        rows = st.many(BASE + "SELECT * FROM grouped WHERE id=$2", tenant, ident, conn=conn)
        require(bool(rows), "skill not found", 404)
        item = rows[0]
        require(item["sha256"] == data["sha256"], "skill content changed; refresh before reviewing", 409)
        require(data["approved"] is not True or (item["bundle_complete"] and ident == item["sha256"]),
                "collect the complete skill bundle before approving", 409)
        row = st.one(
            """INSERT INTO skill_reviews(tenant_id,skill_id,sha256,approved) VALUES($1,$2,$3,$4)
            ON CONFLICT(tenant_id,skill_id) DO UPDATE SET sha256=EXCLUDED.sha256,
                approved=EXCLUDED.approved,updated_at=clock_timestamp()
            RETURNING skill_id AS id,approved,sha256,updated_at AS approval_updated_at""",
            tenant, ident, item["sha256"], data["approved"], conn=conn,
        )
        st.execute(
            """INSERT INTO audit_log(id,tenant_id,actor_type,actor_id,actor_name,action,target_type,target_id,details)
            VALUES($1,$2,$3,$4,$5,'skill.approval','skill',$6,$7)""",
            new_id(), tenant, actor["type"], actor["id"], actor["name"], ident,
            Jsonb({"name": item["name"], "sha256": item["sha256"],
                   "before_status": item["approval_status"], "approved": data["approved"]}), conn=conn,
        )
    return row
