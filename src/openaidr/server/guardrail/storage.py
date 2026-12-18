"""Shared Guardrail settings reads and bounded database transactions."""

from contextlib import ExitStack, contextmanager
from threading import BoundedSemaphore
import time
import os

import psycopg
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg_pool import PoolTimeout

DB_STATEMENT_TIMEOUT_MS = 5_000
DB_LOCK_TIMEOUT_MS = 3_000


def get_settings(st, tenant_id, conn=None):
    rows = st.many(
        "SELECT version,enabled,ask_threshold,block_threshold,timeout_ms,updated_at,"
        "approvals_enabled,approval_wait_seconds,approval_use_seconds,"
        "context_enabled,context_required,context_failure_action "
        "FROM tenant_guardrail_settings WHERE tenant_id=$1",
        tenant_id,
        conn=conn,
    )
    return (
        rows[0]
        if rows
        else {
            "version": 0,
            "enabled": False,
            "ask_threshold": None,
            "block_threshold": None,
            "timeout_ms": None,
            "approvals_enabled": False,
            "approval_wait_seconds": None,
            "approval_use_seconds": None,
            "context_enabled": False,
            "context_required": False,
            "context_failure_action": "ask",
            "updated_at": None,
        }
    )


@contextmanager
def _bounded_transaction(st, deadline, *, wait_for_capacity=False):
    """Bound pool waits and each SQL statement without abandoning a thread."""
    def remaining_ms():
        remaining = int((deadline - time.monotonic()) * 1000)
        if remaining <= 0:
            raise TimeoutError("inline database deadline")
        return remaining

    with st.data_pool().connection(timeout=(remaining_ms() / 1000 if wait_for_capacity else min(0.005, remaining_ms() / 1000))) as connection:
        with connection.transaction():
            class DeadlineConnection:
                def transaction(self):
                    return connection.transaction()

                def execute(self, query, params=None):
                    remaining = remaining_ms()
                    lock_timeout = remaining if wait_for_capacity else min(25, remaining)
                    connection.execute(f"SET LOCAL statement_timeout={remaining}; SET LOCAL lock_timeout={lock_timeout}")
                    return connection.execute(query, params)

            yield DeadlineConnection()


class _MCPDataPool:
    """Borrow report connections, scoped to the endpoint's tighter SQL deadlines."""

    def __init__(self, pool):
        self.pool = pool
        self.slots = BoundedSemaphore(4) if pool.max_size > 4 else None

    def get_stats(self):
        return self.pool.get_stats()

    @contextmanager
    def connection(self, timeout=None):
        wait = min(5, self.pool.timeout)
        if timeout is not None:
            wait = min(wait, timeout)
        with ExitStack() as cleanup:
            if self.slots is not None:
                deadline = time.monotonic() + wait
                if not self.slots.acquire(timeout=wait):
                    raise PoolTimeout("dashboard MCP database capacity exhausted")
                cleanup.callback(self.slots.release)
                wait = max(0, deadline - time.monotonic())
            conn = cleanup.enter_context(self.pool.connection(timeout=wait))
            # Commit the session settings before handing over an idle connection.
            # Callers can then set their isolation level as the first transaction command.
            with conn.transaction():
                prior = conn.execute("""SELECT pg_catalog.current_setting('statement_timeout') AS statement_timeout,
                                               pg_catalog.current_setting('lock_timeout') AS lock_timeout""").fetchone()
                conn.execute("""SELECT pg_catalog.set_config(name, cap::text, false)
                    FROM (VALUES ('statement_timeout', %s::int), ('lock_timeout', %s::int)) AS caps(name, cap)
                    WHERE pg_catalog.current_setting(name)::interval
                        NOT BETWEEN interval '1 ms' AND cap * interval '1 ms'""",
                    (DB_STATEMENT_TIMEOUT_MS, DB_LOCK_TIMEOUT_MS))
            try:
                with conn:
                    yield conn
            finally:
                if not conn.closed:
                    try:
                        with conn.transaction():
                            conn.execute("""SELECT pg_catalog.set_config('statement_timeout', %s, false),
                                pg_catalog.set_config('lock_timeout', %s, false)""",
                                (prior["statement_timeout"], prior["lock_timeout"]))
                    except BaseException as exc:
                        # Discard a connection whose session settings could not be restored.
                        conn.close()
                        if not isinstance(exc, psycopg.Error):
                            raise


def risk_store(original, *, db_pool_size=1, share_restricted_data=False):
    from ..store import BOUNDED_NETWORK_OPTIONS, Store

    options = conninfo_to_dict(original.url).get("options", os.environ.get("PGOPTIONS", ""))
    return Store(make_conninfo(
        original.url,
        connect_timeout=5,
        **BOUNDED_NETWORK_OPTIONS,
        options=(options + f" -c statement_timeout={DB_STATEMENT_TIMEOUT_MS}"
                 + f" -c lock_timeout={DB_LOCK_TIMEOUT_MS}"),
    ), db_pool_size=db_pool_size, auth_pool_size=1, query_sources=original.query_sources,
        restricted_pool_size=None,
        borrowed_data_pool=_MCPDataPool(original.pools["restricted"]) if share_restricted_data else None)
