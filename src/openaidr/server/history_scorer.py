"""Budgeted Guardrail scoring of imported agent history.

Live checks assess an action while the agent waits. Imported history arrives
later, so it is assessed only when an IT Admin turns on history scoring with a
weekly credit cap (history_scoring.py). The detect service then sends one
imported action at a time per tenant to Guardrail:

- Sessions with historical findings first, then sessions by most recent
  activity; within a session, actions in source order.
- The session's earlier events are the context, as for a live check, and the
  current company policy applies. A history assessment never returns a hook
  decision.
- The assessment is stored in ``events.risk`` with ``origin: "history"``, which
  marks the session for aggregation. Guardrail and link findings on it are
  historical, so they send no notifications.
- Spend comes from the tenant's receipt copies of these requests over seven
  days. Each request carries a limit within the remaining cap as ``max_credits``. Scoring
  stops at the cap, while the credit ledger refuses the tenant's key or reports
  its credits exhausted, and as soon as the setting is turned off. After a
  failed request the tenant waits. Stored assessments are kept.
- Each event is requested at most once with a given scope. A request whose
  outcome is unknown is never sent again, so no event is charged twice.
"""

import asyncio
from functools import partial
import logging
import time

import anyio
from uuid import UUID, uuid5

from openaidr_api_client.client import Unavailable
from openaidr_api_client.contracts.credits import amount
from psycopg.types.json import Jsonb

from . import _sql as sql, company_policy, history_scoring
from .guardrail import calls
from .guardrail.evidence import assessment_state
from .history_detection import ORIGIN
from .service_operations import ServiceOperation

log = logging.getLogger(__name__)

# The action kinds a live check assesses.
KINDS = ["prompt", "response", "tool.call", "tool.result", "command", "file.read", "file.write", "network"]
QUEUE_LIMIT = 500
SESSIONS_PER_CLAIM = 20
# A request still marked dispatched after this was interrupted; its outcome is unknown.
STALE_SECONDS = 600
REQUEST_TIMEOUT = 30
BACKOFF_SECONDS = (60, 3600)
CREDIT_CHECK_SECONDS = 300


def queue_sessions(st, tenant_id, limit=QUEUE_LIMIT):
    """Queue the sessions of up to ``limit`` newly arrived imported events."""
    with st.transaction() as conn:
        rows = st.many("SELECT last_received_at,last_event_id FROM history_scoring_cursors WHERE tenant_id=$1",
                       tenant_id, conn=conn)
        after = (rows[0]["last_received_at"], rows[0]["last_event_id"]) if rows else (None, None)
        events = st.many(
            f"""SELECT id,session_id,kind,time,received_at FROM events
                WHERE tenant_id=$1 AND {ORIGIN}
                  AND ($2::timestamptz IS NULL OR (received_at,id)>($2,$3::uuid))
                ORDER BY received_at,id LIMIT $4""",
            tenant_id, after[0], after[1], limit, conn=conn,
        )
        if not events:
            return 0
        latest = {}
        for event in events:
            if event["session_id"] and event["kind"] in KINDS:
                session = event["session_id"]
                latest[session] = max(latest.get(session, event["time"]), event["time"])
        for session_id, moment in latest.items():
            st.execute(
                """INSERT INTO history_scoring_sessions(tenant_id,session_id,last_time) VALUES($1,$2,$3)
                   ON CONFLICT(tenant_id,session_id) DO UPDATE SET
                     last_time=GREATEST(history_scoring_sessions.last_time,EXCLUDED.last_time)""",
                tenant_id, session_id, moment, conn=conn,
            )
        last = events[-1]
        st.execute(
            """INSERT INTO history_scoring_cursors(tenant_id,last_received_at,last_event_id) VALUES($1,$2,$3)
               ON CONFLICT(tenant_id) DO UPDATE SET last_received_at=EXCLUDED.last_received_at,
                 last_event_id=EXCLUDED.last_event_id,updated_at=clock_timestamp()""",
            tenant_id, last["received_at"], last["id"], conn=conn,
        )
        return len(events)


def next_event(st, tenant_id, conn):
    """The next unassessed imported action, or None when every queued session is done."""
    for _ in range(SESSIONS_PER_CLAIM):
        sessions = st.many(
            """SELECT q.session_id,q.last_time FROM history_scoring_sessions q WHERE q.tenant_id=$1
               ORDER BY EXISTS(SELECT 1 FROM findings f WHERE f.tenant_id=q.tenant_id
                                 AND f.session_id=q.session_id AND f.historical) DESC,
                        q.last_time DESC,q.session_id LIMIT 1""",
            tenant_id, conn=conn,
        )
        if not sessions:
            return None
        session = sessions[0]
        rows = st.many(
            f"""SELECT {sql.riskEventColumns} FROM events e
                WHERE e.tenant_id=$1 AND e.session_id=$2 AND {ORIGIN} AND e.kind=ANY($3)
                  AND e.risk IS NULL AND NOT e.risk_body_omitted
                  AND NOT EXISTS (SELECT 1 FROM history_scoring_calls c
                                  WHERE c.tenant_id=e.tenant_id AND c.event_id=e.id)
                ORDER BY e.evidence_stream COLLATE "C",e.evidence_sequence,e.evidence_part,e.time,e.id LIMIT 1""",
            tenant_id, session["session_id"], KINDS, conn=conn,
        )
        if rows:
            return rows[0]
        # Imported events arriving later queue the session again.
        st.execute("DELETE FROM history_scoring_sessions WHERE tenant_id=$1 AND session_id=$2 AND last_time=$3",
                   tenant_id, session["session_id"], session["last_time"], conn=conn)
    return None


def claim(st, tenant_id, select, rate_version=None):
    """Reserve the next event under the cap and record its request.

    Returns (event, operation, state, policy, request limit in microcredits), "skip"
    when an event was set aside, or None when nothing may be sent now.
    """
    with st.transaction() as conn:
        st.execute("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "history-scorer:" + tenant_id, conn=conn)
        setting = history_scoring.stored(st, tenant_id, conn)
        active = st.many("SELECT 1 FROM tenants WHERE id=$1 AND status='active'", tenant_id, conn=conn)
        if not setting["enabled"] or not active:
            return None
        st.execute(
            """UPDATE history_scoring_calls SET state='unresolved',completed_at=clock_timestamp()
               WHERE tenant_id=$1 AND state='dispatched' AND created_at<clock_timestamp()-$2*interval '1 second'""",
            tenant_id, STALE_SECONDS, conn=conn,
        )
        if st.many("SELECT 1 FROM history_scoring_calls WHERE tenant_id=$1 AND state='dispatched' LIMIT 1",
                   tenant_id, conn=conn):
            return None
        if not st.scalar("SELECT EXISTS(SELECT FROM history_scoring_sessions WHERE tenant_id=$1)",
                         tenant_id, conn=conn):
            return None
        spent, price, _ = history_scoring.spend(st, tenant_id, conn, rate_version=rate_version)
        remaining = setting["weekly_microcredits"] - spent
        if remaining <= 0 or remaining < price:
            return None
        event = next_event(st, tenant_id, conn)
        if event is None:
            return None
        connection = select(conn)
        if connection is None:
            return None
        operation = ServiceOperation(st, tenant_id, "guardrail", connection)
        # Read in this transaction: the detect service's scorer store has one connection.
        context, prompt = st.risk_context(event, conn=conn)
        state = assessment_state(event, context, prompt)
        policy = company_policy.read(st, tenant_id, conn=conn)
        scope = str(uuid5(UUID(event["id"]), "history-scoring.1"))
        try:
            calls.begin(operation, scope, state, policy.get("prompt", ""), conn=conn)
        except Unavailable:
            # An earlier request for this event has an unknown outcome.
            _record(st, tenant_id, event, operation, "unresolved", 0, conn)
            return "skip"
        # After the first receipt, a lost response can hold at most one known action price.
        limit = price or remaining
        _record(st, tenant_id, event, operation, "dispatched", limit, conn)
        return event, operation, state, policy, limit


def _record(st, tenant_id, event, operation, state, limit, conn):
    st.execute(
        """INSERT INTO history_scoring_calls(tenant_id,event_id,request_id,session_id,origin,state,admitted_microcredits,completed_at)
           VALUES($1,$2,$3,$4,$5,$6,$7,CASE WHEN $6='dispatched' THEN NULL ELSE clock_timestamp() END)""",
        tenant_id, event["id"], operation.id, event["session_id"], operation.connection.origin, state, limit, conn=conn,
    )


def finish(st, tenant_id, event, operation, policy, result, failed, retryable):
    """Store the assessment and its receipt together, or record why there is none."""
    with st.transaction() as conn:
        def publish(conn):
            risk = {**result, "company_policy": {"revision": policy.get("revision", 0)}, "origin": "history"}
            updated = st.many(
                """UPDATE events SET risk=$3 WHERE tenant_id=$1 AND id=$2 AND risk IS NULL
                   RETURNING id,tenant_id,sensor_id,agent_id,session_id,kind,product,time,body""",
                tenant_id, event["id"], Jsonb(risk), conn=conn,
            )
            for row in updated:
                st.record_risk_detection(row, result, conn)
            return True

        completed = calls.finish(operation, failed=failed, publish=publish if result is not None else None, conn=conn)
        released = (operation.receipt is not None and failed is True
                    and operation.receipt["state"] in ("disabled", "released"))
        if completed:
            state = "scored"
        elif released and retryable:
            # Nothing was charged and the cause was temporary: the event can be sent again.
            st.execute("DELETE FROM history_scoring_calls WHERE tenant_id=$1 AND request_id=$2",
                       tenant_id, operation.id, conn=conn)
            return
        else:
            state = "failed" if released else "unresolved"
        st.execute(
            """UPDATE history_scoring_calls SET state=$3,completed_at=clock_timestamp()
               WHERE tenant_id=$1 AND request_id=$2""",
            tenant_id, operation.id, state, conn=conn,
        )


def enabled_tenants(st, tenant_id=None):
    return [row["tenant_id"] for row in st.many(
        """SELECT h.tenant_id FROM tenant_history_scoring h JOIN tenants t ON t.id=h.tenant_id AND t.status='active'
           WHERE h.enabled AND ($1::uuid IS NULL OR h.tenant_id=$1) ORDER BY h.tenant_id""", tenant_id)]


async def settle(work):
    """Finish recording an outcome even when the caller is cancelled meanwhile.

    The write runs in its own task, so cancellation cannot interrupt it. On
    cancellation this still waits for it before stopping, because shutdown
    closes the store next.
    """
    finishing = asyncio.ensure_future(work)
    try:
        return await asyncio.shield(finishing)
    except asyncio.CancelledError:
        with anyio.CancelScope(shield=True):
            await asyncio.wait({finishing})
        if not finishing.cancelled() and finishing.exception() is not None:
            log.warning("History scoring could not record an outcome during shutdown")
        raise


class HistoryScorer:
    """One request at a time per tenant, with its own Guardrail client pool."""

    def __init__(self, st, cfg, clients, *, select, credits=None, run_sync=asyncio.to_thread):
        from .service_guardrail import contract

        self.st, self.cfg, self.clients, self.run_sync = st, cfg, clients, run_sync
        self.error = contract()
        # select(tenant, conn) -> Connection or None; credits(tenant) -> snapshot dict.
        self.select, self.credits = select, credits
        self.retry_at, self.backoff, self.credit_checked = {}, {}, {}

    def _wait(self, tenant, code):
        delay = self.backoff.get(tenant, BACKOFF_SECONDS[0])
        self.retry_at[tenant] = time.monotonic() + delay
        self.backoff[tenant] = min(BACKOFF_SECONDS[1], delay * 2)
        log.info("History scoring for a tenant waits %ds after %s", delay, code)

    def _ready(self, tenant):
        """Return credit availability and the current rate version from the tenant ledger.

        The Guardrail client reports an invalid key, exhausted credits, and an
        outage alike, without a receipt, so such a request has an unknown
        outcome and its event is set aside. Asking the ledger first keeps a
        revoked key or exhausted credits from setting aside one event per retry.
        """
        if self.credits is None:
            return True, None
        checked = self.credit_checked.get(tenant)
        if checked is not None and time.monotonic() - checked[0] < CREDIT_CHECK_SECONDS:
            return checked[1]
        try:
            snapshot = self.credits(tenant)
            ready = (snapshot.get("status") not in ("exhausted", "unavailable"), snapshot.get("rate_version"))
        except Exception:
            ready = (False, None)
        self.credit_checked[tenant] = (time.monotonic(), ready)
        return ready

    async def run_once(self, tenant_id=None):
        """Assess at most one event per enabled tenant; returns whether any work was done."""
        worked = False
        for tenant in await self.run_sync(enabled_tenants, self.st, tenant_id):
            if time.monotonic() < self.retry_at.get(tenant, 0):
                continue
            await self.run_sync(queue_sessions, self.st, tenant)
            ready, rate_version = await self.run_sync(self._ready, tenant)
            if not ready:
                continue
            claimed = await self.run_sync(claim, self.st, tenant, partial(self.select, tenant), rate_version)
            if claimed is None:
                continue
            worked = True
            if claimed == "skip":
                continue
            await self.assess(tenant, *claimed)
        return worked

    async def assess(self, tenant, event, operation, state, policy, remaining):
        result, failed, retryable, code = None, None, False, None
        try:
            result = await self.clients.assess(
                tenant, operation.connection, state, request_id=operation.id,
                company_policy=policy.get("prompt", ""), timeout=REQUEST_TIMEOUT, max_credits=amount(remaining))
            operation.capture(result.pop("billing"))
            failed = False
        except self.error as exc:
            code, retryable = exc.code, bool(exc.retryable)
            if exc.billing is not None:
                operation.capture(exc.billing)
                failed = None if exc.code == "invalid_response" else True
        except Exception:
            code, retryable = "provider_unavailable", True
        await settle(self.run_sync(finish, self.st, tenant, event, operation, policy, result, failed, retryable))
        if result is not None:
            self.backoff.pop(tenant, None)
        elif retryable or operation.receipt is None:
            # The cause may be the tenant's key, credits, or the service: wait, and
            # ask the credit ledger again before the next request.
            self._wait(tenant, code)
            self.credit_checked.pop(tenant, None)
