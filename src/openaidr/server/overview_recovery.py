"""Reconcile a held Overview identity at its original receiver before admission."""

from contextlib import closing
from uuid import uuid4

import httpx
from psycopg.types.json import Jsonb
from openaidr_api_client.client import SyncIntelligenceClient, Unavailable
from openaidr_api_client.contracts.credits import BillingReceipt

from . import service_billing
from .httpx import APIError


UNRESOLVED = 'The previous summary request is unresolved. Its original service must confirm the outcome before retrying.'
NOT_YET_RECORDED = ('The previous summary request has no recorded outcome yet. '
                    'Try again in a few minutes.')
# The receiver records the request identity before any provider work and never
# deletes it. The caller abandons a dispatch after 45 seconds and the receiver
# reads a body within 3 seconds, so an identity still absent this long after
# local admission was never received and can no longer start provider work.
NOT_RECEIVED_AFTER_SECONDS = 15 * 60
NOT_FOUND = {'error': 'summary_operation_not_found'}


def reconcile(operation, scope, *, regenerate, connection_for_origin=None, transport=None):
    st, tenant = operation.store, operation.tenant
    rows = st.many('''SELECT * FROM service_call_intents
        WHERE tenant_id=$1 AND service='overview_summaries' AND scope_id=$2 AND outcome IS NULL
        ORDER BY attempt LIMIT 1''', tenant, scope)
    if not rows:
        return
    intent = rows[0]
    connection = operation.connection
    if intent['origin'] != connection.origin:
        connection = connection_for_origin(intent['origin']) if connection_for_origin is not None else None
    if (connection is None or connection.origin != intent['origin']
            or connection.tenant_id != intent['api_tenant_id'] or connection.tenant_id != tenant):
        raise APIError(503, UNRESOLVED)
    try:
        with closing(SyncIntelligenceClient.from_connection(connection, transport=transport)) as client:
            # 404 is accepted only to read the receiver's machine code. Any other
            # 404 body, including an old receiver's unknown route, stays unresolved.
            value = client.request('/v1/services/summaries/generate', None, 4096, 5,
                                   method='GET', request_id=intent['request_id'], accepted_status=(200, 404))
        if value == NOT_FOUND:
            outcome, receipt = 'not_received', None
        else:
            if not isinstance(value, dict) or type(value.get('schema_version')) is not int or value['schema_version'] != 1:
                raise ValueError('Unknown recovery contract')
            outcome = value['outcome']
            receipt = BillingReceipt.model_validate(value['billing']).model_dump()
            states = {'pending': ('disabled', 'reserved', 'pending'),
                      'completed': ('disabled', 'settled'), 'failed': ('disabled', 'released')}
            if (outcome not in states or receipt['state'] not in states[outcome]
                    or receipt['request_id'] != intent['request_id'] or receipt['service'] != 'overview_summaries'):
                raise ValueError('Recovery identity or settlement mismatch')
    except (Unavailable, httpx.HTTPError, TimeoutError, ValueError, KeyError, TypeError):
        # A bare 404, an old receiver, or a lost read never means the original call was free.
        raise APIError(503, UNRESOLVED) from None
    release = outcome in ('failed', 'not_received') or outcome == 'completed' and regenerate
    with st.transaction() as conn:
        st.execute('SELECT pg_advisory_xact_lock(hashtextextended($1,0))',
                   f'overview_summaries:{tenant}:{scope}', conn=conn)
        current = st.one('''SELECT * FROM service_call_intents
            WHERE tenant_id=$1 AND request_id=$2 FOR UPDATE''', tenant, intent['request_id'], conn=conn)
        if current['outcome'] is not None:
            raise APIError(503, 'The summary request is no longer current. Reload its saved result.')
        if current != intent:
            raise APIError(503, UNRESOLVED)
        if outcome == 'not_received':
            # Use the database clock that recorded admission, not this process's clock.
            if not st.scalar("SELECT $1 < clock_timestamp() - $2 * interval '1 second'",
                             current['created_at'], NOT_RECEIVED_AFTER_SECONDS, conn=conn):
                raise APIError(503, NOT_YET_RECORDED)
            outcome = 'failed'
        else:
            service_billing.record(st, tenant, connection, receipt, request_id=intent['request_id'],
                                   service='overview_summaries', conn=conn)
        if release:
            st.execute('''UPDATE service_call_intents SET outcome=$3,completed_at=clock_timestamp()
                WHERE tenant_id=$1 AND request_id=$2''', tenant, intent['request_id'], outcome, conn=conn)
            st.execute('''INSERT INTO audit_log
                (id,tenant_id,actor_type,actor_id,actor_name,action,target_type,target_id,details)
                VALUES($1,$2,'system','','Overview summary recovery','overview.summary.reconcile',
                       'service_call_intent',$3,$4)''', str(uuid4()), tenant, intent['request_id'], Jsonb({
                    'origin': connection.origin, 'outcome': outcome, 'billing': receipt,
                    'service_record': 'found' if receipt is not None else 'not_found',
                    'result_recovered': False, 'explicit_regeneration': regenerate,
                }), conn=conn)
    if outcome == 'pending':
        raise APIError(503, 'The previous summary request is still pending. Try again after it finishes.')
    if not release:
        raise APIError(409, 'The previous summary completed, but its result was not saved. '
                       'Select Regenerate to request a new summary; its normal credit charge applies.')
    return intent['attempt']
