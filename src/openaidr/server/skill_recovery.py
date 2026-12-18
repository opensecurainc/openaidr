"""Read-only recovery explanations from current skill jobs and transient contents."""

import time

from .store import now


def _status(code, message, owner="system"):
    return {"code": code, "message": message, "owner": owner}


def _explain(item, bundle, *, enabled, active, buffered, profile, instant):
    from .skill_scanning import LEASE_SECONDS

    if item["scan_status"] == "complete":
        return None
    if not enabled:
        return _status("scanning_disabled", "New assessments are disabled on this backend. OpenAIDR operations must restore scanning before assessment can resume.", "engineering")
    if bundle and bundle["status"] == "running" and bundle["lease_until"] and bundle["lease_until"] > instant:
        return _status("scanning", "A scanner has claimed this skill and its assessment is in progress.")
    if bundle and bundle["held"]:
        if bundle["unresolved_service"]:
            return _status("service_confirmation_needed", "An earlier assessment has an unconfirmed service outcome. OpenAIDR operations must reconcile it before another attempt can start.", "engineering")
        if item["scan_status"] != "partial":
            return _status("service_result_missing", "The assessment service finished, but a usable result was not published. OpenAIDR engineering must recover the result or enable a safe new attempt.", "engineering")
    if active is False:
        return _status("collection_disabled", "No enabled sensor currently reports this skill. A workspace administrator must restore collection before assessment can resume.", "administrator")
    if item.get("collection_incomplete") or item.get("bundle_complete") is False:
        return _status("collection_incomplete", "Collection did not include all required skill files. OpenAIDR operations must diagnose collection before assessment can finish.", "engineering")
    if item["scan_status"] == "partial":
        return _status("analysis_incomplete", "The scanner could not finish all required checks. OpenAIDR engineering must resolve the analysis gap. No automatic retry is scheduled.", "engineering")
    if bundle and bundle["status"] == "failed" and bundle["attempts"] >= 3:
        if profile is None:
            return _status("awaiting_scanner_profile", "OpenAIDR must confirm the scanner configuration for this workspace before it can determine whether another attempt is available. No retry is scheduled.")
        if bundle["scanner_profile"] == profile:
            return _status("attempt_limit", "The scanner exhausted its automatic attempts. OpenAIDR operations must resolve the repeated failure before assessment can resume.", "engineering")
    if bundle is None:
        return _status("awaiting_collection", "Assessment cannot start until a reporting sensor collects and uploads this skill.")
    if not buffered:
        return _status("awaiting_upload", "Fresh skill contents are required. Assessment can resume after the next sensor upload; no scan is currently in progress.")
    if bundle["status"] == "queued" and (instant - bundle["updated_at"]).total_seconds() > LEASE_SECONDS:
        return _status("queue_delayed", "Uploaded contents have not been claimed within the scan execution window. OpenAIDR operations must investigate the queue delay.", "engineering")
    return _status("awaiting_scanner", "Uploaded skill contents are waiting for a scanner to claim them. No active scan has been confirmed.")


def attach(st, tenant, items, *, enabled, buffer):
    from .skill_scanning import HELD_SCAN

    hashes = list({item["sha256"] for item in items if item.get("sha256") and item["scan_status"] != "complete"})
    bundles = st.many(f"""SELECT b.sha256,b.status,b.attempts,b.scanner_profile,b.lease_until,b.updated_at,
        {HELD_SCAN} AS held,
        EXISTS(SELECT 1 FROM service_call_intents i WHERE i.tenant_id=b.tenant_id
            AND i.service='skill_assessment' AND i.scope_id=b.lease_id
            AND (i.outcome IS NULL OR NOT EXISTS(SELECT 1 FROM service_credit_receipts r
                WHERE r.tenant_id=i.tenant_id AND r.request_id=i.request_id AND r.origin=i.origin
                AND r.api_tenant_id=i.api_tenant_id AND r.service=i.service
                AND r.state IN ('settled','released','disabled')))) AS unresolved_service,
        EXISTS(SELECT 1 FROM skill_installations i
            JOIN inventory_components c ON c.tenant_id=i.tenant_id AND c.id=i.component_id AND c.last_seen_at=i.observed_at
            JOIN sensors s ON s.tenant_id=c.tenant_id AND s.id=c.sensor_id
            WHERE i.tenant_id=b.tenant_id AND i.sha256=b.sha256 AND NOT s.disabled AND s.deleted_at IS NULL) AS active_installation
        FROM skill_bundles b WHERE b.tenant_id=$1 AND b.sha256=ANY($2::text[])""", tenant, hashes) if hashes else []
    by_hash = {row["sha256"]: row for row in bundles}
    installation_ids = [item["id"] for item in items if item["id"] != item.get("sha256")]
    sources = st.many("""SELECT c.id,NOT s.disabled AS active FROM inventory_components c
        JOIN sensors s ON s.tenant_id=c.tenant_id AND s.id=c.sensor_id
        WHERE c.tenant_id=$1 AND c.id=ANY($2::uuid[]) AND s.deleted_at IS NULL""",
        tenant, installation_ids) if installation_ids else []
    active_sources = {str(row["id"]): row["active"] for row in sources}
    buffered, profile = set(), None
    if buffer is not None:
        with buffer.lock:
            clock = time.monotonic()
            buffered = {sha for (owner, sha), value in buffer.items.items() if owner == tenant and value[0] > clock}
            profile = buffer.profile if getattr(buffer, "profile_tenant", None) == tenant else None
    instant = now()
    for item in items:
        bundle = by_hash.get(item.get("sha256"))
        active = (bundle["active_installation"] if bundle and item["id"] == item.get("sha256")
                  else active_sources.get(item["id"]))
        item["recovery"] = _explain(item, bundle, enabled=enabled, active=active,
                                    buffered=item.get("sha256") in buffered, profile=profile, instant=instant)
