"""Dormant complete-job persistence, separate from authority and transport."""

import base64
import gzip
import json
from contextlib import nullcontext
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
from typing import Any
from weakref import ref

from pydantic import Field
from psycopg.types.json import Jsonb
from openaidr_api_client.client import Connection

from . import service_billing
from .service_operations import contracts as customer_contracts


def _contracts():
    customer_contracts()
    from openaidr_api_client.contracts import investigations
    return investigations


def _connection(tenant, connection):
    if not isinstance(connection, Connection) or connection.tenant_id != tenant:
        raise ValueError("Investigation tenant mismatch")


def bound_request(row, connection):
    """Check the persisted binding after resolving its origin's current key."""
    wire = _contracts()
    _connection(row["tenant_id"], connection)
    return _decode(wire, row, connection.tenant_id, connection.origin, row["request"].encode())


def _decode(wire, row, tenant, origin, raw):
    request = json.loads(row["request"])
    if (row["api_tenant_id"] != tenant or row["origin"] != origin
            or request.get("request_id") != row["attempt_id"]
            or wire.canonical(request) != raw
            or sha256(raw).hexdigest() != row["request_sha256"]):
        raise ValueError("Investigation submission binding mismatch")
    wire.InvestigationCreate.model_validate(request, context={"batched_input": True})
    # Replays preserve omitted optional fields and the exact canonical input.
    return request


@dataclass(frozen=True)
class PollBinding:
    digest: str
    deadline_at: str
    rate: str | None
    maximum: str | None
    input_bytes: int
    sources: tuple[str, ...]
    batch_hashes: tuple[bytes, ...]


def _load(st, tenant, attempt_id, origin, digest, *, conn=None):
    row = st.one("""SELECT attempt_id,api_tenant_id,origin,request_sha256,request
        FROM session_investigation_submissions
        WHERE tenant_id=$1 AND attempt_id=$2 AND request_sha256=$3""", tenant, attempt_id, digest, conn=conn)
    raw = row["request"].encode()
    return _decode(_contracts(), row, tenant, origin, raw), raw


def _binding(request, raw, digest):
    wire = _contracts()
    batches = ()
    if len(raw) > wire.MAX_INPUT:
        view = memoryview(raw)
        batches = tuple(sha256(view[start:start + wire.BATCH_BYTES]).digest()
                        for start in range(0, len(raw), wire.BATCH_BYTES))
    return PollBinding(digest, request["deadline_at"], request.get("expected_rate_version"),
                       request.get("max_credits"), len(raw),
                       tuple(item["session_id"] for item in (request.get("history") or {}).get("sessions", [])), batches)


@lru_cache(maxsize=16)
def _cached_binding(store_ref, tenant, attempt_id, origin, digest):
    # Retain only validated metadata. The stored request and its hash are immutable.
    request, raw = _load(store_ref(), tenant, attempt_id, origin, digest)
    return _binding(request, raw, digest)


def poll_binding(st, row, connection):
    _connection(row["tenant_id"], connection)
    if row["api_tenant_id"] != connection.tenant_id or row["origin"] != connection.origin:
        raise ValueError("Investigation submission binding mismatch")
    return _cached_binding(ref(st), row["tenant_id"], row["attempt_id"], row["origin"], row["request_sha256"])


def load_request(st, row):
    return _load(st, row["tenant_id"], row["attempt_id"], row["origin"], row["request_sha256"])[0]


def input_batch(st, row, binding, index):
    """Read one UTF-8 byte slice and verify it against the original validated input."""
    wire = _contracts()
    if binding.digest != row["request_sha256"] or not 0 <= index < len(binding.batch_hashes):
        raise ValueError("Investigation batch binding mismatch")
    chunk = st.scalar("""SELECT substring(convert_to(request,'UTF8') FROM $5::int FOR $6::int)
        FROM session_investigation_submissions
        WHERE tenant_id=$1 AND api_tenant_id=$1 AND attempt_id=$2 AND origin=$3 AND request_sha256=$4""",
        row["tenant_id"], row["attempt_id"], row["origin"], binding.digest,
        1 + index * wire.BATCH_BYTES, wire.BATCH_BYTES)
    if sha256(chunk).digest() != binding.batch_hashes[index]:
        raise ValueError("Investigation batch binding mismatch")
    return dict(kind="input_batch", request_id=row["attempt_id"], input_sha256=binding.digest,
                input_bytes=binding.input_bytes, deadline_at=binding.deadline_at, max_credits=binding.maximum,
                expected_rate_version=binding.rate, index=index,
                data=base64.b64encode(gzip.compress(chunk, mtime=0)).decode("ascii"))


def save(st, tenant, attempt_id, connection, request, *, conn):
    """Persist within the caller's authorized evidence/admission transaction.

    This function grants no authority and dispatches nothing. The caller must
    acquire its normal authority fence and commit admission with this identity.
    """
    wire = _contracts()
    _connection(tenant, connection)
    if conn is None:
        raise ValueError("Investigation admission requires a caller transaction")
    raw = wire.canonical(request)
    request = json.loads(raw)
    validate_input(wire, attempt_id, request, raw)
    return _save_validated(st, tenant, attempt_id, connection, request, raw, conn=conn)


def validate_input(wire, attempt_id, request, raw):
    if len(raw) > wire.MAX_BATCHED_INPUT:
        raise ValueError("Investigation input exceeds the byte limit")
    wire.InvestigationCreate.model_validate(request, context={"batched_input": True})
    if request["request_id"] != attempt_id:
        raise ValueError("Investigation request identity mismatch")


def _save_validated(st, tenant, attempt_id, connection, request, raw, *, conn, dedup_sha256=None):
    wire = _contracts()
    attempt = st.one("""SELECT a.*,j.protocol_version FROM session_investigation_attempts a
        JOIN session_investigation_jobs j ON j.id=a.job_id AND j.tenant_id=a.tenant_id
        WHERE a.id=$1 AND a.tenant_id=$2""", attempt_id, tenant, conn=conn)
    if attempt["protocol_version"] != 4:
        raise ValueError("Complete submission requires a complete-job attempt")
    if attempt["admission_origin"] is not None:
        from openaidr_api_client.contracts.credits import microcredits

        if (attempt["admission_origin"] != connection.origin
                or wire.stamp(request["deadline_at"]) != attempt["deadline_at"].timestamp()
                or request.get("max_credits") is None
                or microcredits(request["max_credits"]) != attempt["reserved_credits_microcredits"]
                or request.get("expected_rate_version") != attempt["credit_rate_version"]):
            raise ValueError("Investigation request differs from captured admission")
    digest = sha256(raw).hexdigest()
    text = raw.decode()
    # No request has left yet. The column default marks writers that predate it as sent.
    st.execute("""INSERT INTO session_investigation_submissions
        (attempt_id,tenant_id,origin,api_tenant_id,request,request_sha256,dedup_sha256,create_started_at)
        VALUES($1,$2,$3,$2,$4,$5,$6,NULL) ON CONFLICT(attempt_id) DO NOTHING""",
        attempt_id, tenant, connection.origin, text, digest, dedup_sha256, conn=conn)
    row = st.one("""SELECT * FROM session_investigation_submissions
        WHERE attempt_id=$1 AND tenant_id=$2 FOR UPDATE""", attempt_id, tenant, conn=conn)
    if row["origin"] != connection.origin or row["api_tenant_id"] != connection.tenant_id:
        raise ValueError("Investigation submission binding mismatch")
    if row["request_sha256"] != digest or row["request"] != text:
        raise ValueError("Investigation request identity was reused with different content")
    if len(raw) > wire.MAX_INPUT:
        progress = dict(input_bytes=len(raw), batches=(len(raw) + wire.BATCH_BYTES - 1) // wire.BATCH_BYTES,
                        received=[], complete=False, request_bytes=wire.MAX_INPUT,
                        runtime_seconds=max(0, round((attempt["deadline_at"] - attempt["created_at"]).total_seconds())))
        st.execute("""UPDATE session_investigation_attempts SET result=COALESCE(result,'{}'::jsonb) || $2
            WHERE id=$1 AND NOT COALESCE(result,'{}'::jsonb) ? 'input_upload'""", attempt_id,
            Jsonb(dict(input_upload=progress)), conn=conn)
    return row


def record(st, tenant, attempt_id, connection, response, *, conn=None, binding=None):
    """Atomically mirror observed status and authoritative customer billing.

    Return a validated response for separate authority/publication checks, or
    None for a stale poll or invalid result. Invalid results set last_error and
    cannot raise an exception that rolls back independently confirmed accounting.
    No report or raw response is persisted here.
    """
    wire = _contracts()
    _connection(tenant, connection)
    class Observation(wire.Investigation):
        # Reuse every known envelope/billing validator. Result content is checked
        # separately and excluded from envelope serialization, including invalid
        # JSON values, so malformed reports cannot erase confirmed accounting.
        result: Any = Field(exclude=True)
        input_upload: Any = Field(default=None, exclude=True)

    remote = Observation.model_validate(response).model_dump()
    if remote["id"] != attempt_id:
        raise ValueError("Investigation response identity mismatch")
    try:
        parsed = wire.Investigation.model_validate(response).model_dump()
    except (ValueError, TypeError, RecursionError):
        parsed = None
    with nullcontext(conn) if conn is not None else st.transaction() as conn:
        row = st.one("""SELECT remote_id,remote_status,origin,api_tenant_id,request_sha256
            FROM session_investigation_submissions WHERE attempt_id=$1 AND tenant_id=$2 FOR UPDATE""",
            attempt_id, tenant, conn=conn)
        if row["origin"] != connection.origin or row["api_tenant_id"] != connection.tenant_id:
            raise ValueError("Investigation submission binding mismatch")
        if binding is None:
            request, raw = _load(st, tenant, attempt_id, connection.origin, row["request_sha256"], conn=conn)
            binding = _binding(request, raw, row["request_sha256"])
        if binding.digest != row["request_sha256"]:
            raise ValueError("Investigation submission binding mismatch")
        if (row["remote_id"] not in (None, attempt_id)
                or wire.stamp(remote["deadline_at"]) != wire.stamp(binding.deadline_at)):
            raise ValueError("Investigation response binding mismatch")
        upload = parsed.get("input_upload") if parsed is not None else None
        if upload is not None:
            size = binding.input_bytes
            if (upload["input_bytes"] != size
                    or upload["batches"] != (size + wire.BATCH_BYTES - 1) // wire.BATCH_BYTES):
                parsed, upload = None, None
        if row["remote_status"] in wire.TERMINAL:
            # Concurrent polls may arrive after a terminal observation. They
            # must not overwrite that status or regress its billing receipt.
            if remote["status"] not in wire.TERMINAL:
                return None
            if remote["status"] != row["remote_status"]:
                raise ValueError("Investigation terminal status changed")
        elif row["remote_status"] == "running" and remote["status"] == "queued":
            return None
        expected = binding.rate
        if (remote["billing"]["state"] != "disabled" and expected is not None
                and remote["billing"]["rate_version"] != expected):
            raise ValueError("Investigation receipt rate differs from captured admission")
        maximum = binding.maximum if remote["billing"]["state"] != "disabled" else None
        service_billing.record(st, tenant, connection, remote["billing"], request_id=attempt_id,
                               service="investigations", conn=conn, max_credits=maximum)
        st.execute("""UPDATE session_investigation_submissions SET remote_id=$2,remote_status=$3,
            checked_at=clock_timestamp(),last_error=CASE WHEN cancel_requested AND last_error='claim_expired'
                THEN last_error ELSE $4 END WHERE attempt_id=$1""", attempt_id, attempt_id,
            remote["status"], "invalid_result" if parsed is None else "", conn=conn)
        if upload is not None:
            st.execute("""UPDATE session_investigation_attempts SET result=jsonb_set(COALESCE(result,'{}'::jsonb),
                '{input_upload}',COALESCE(result->'input_upload','{}'::jsonb) || $2)
                WHERE id=$1 AND COALESCE(jsonb_array_length(result->'input_upload'->'received'),0)<=$3""",
                attempt_id, Jsonb({**upload, "request_bytes": wire.MAX_INPUT}),
                len(upload["received"]), conn=conn)
    return parsed
