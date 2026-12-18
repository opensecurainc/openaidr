"""Daily observations of the tenant's installed skill groups."""

import logging

from .skill_scanning import BASE

log = logging.getLogger(__name__)


def tick(st, tenant=""):
    """Record today and remove observations more than 400 UTC days old."""
    tenants = st.many("SELECT id FROM tenants WHERE $1::uuid IS NULL OR id=$1::uuid", tenant or None)
    for row in tenants:
        try:
            with st.transaction() as conn:
                st.execute(BASE + """
                    INSERT INTO skill_daily_summary (tenant_id, day, scanned, need_action, recorded_at)
                    SELECT $1, (statement_timestamp() AT TIME ZONE 'UTC')::date,
                        count(*) FILTER (WHERE scan_status='complete'),
                        count(*) FILTER (WHERE risk_level='critical'), statement_timestamp()
                    FROM grouped
                    ON CONFLICT (tenant_id, day) DO UPDATE SET scanned=EXCLUDED.scanned,
                        need_action=EXCLUDED.need_action, recorded_at=EXCLUDED.recorded_at
                    WHERE skill_daily_summary.recorded_at < EXCLUDED.recorded_at""", row["id"], conn=conn)
                st.execute("""DELETE FROM skill_daily_summary
                    WHERE tenant_id=$1 AND day < (statement_timestamp() AT TIME ZONE 'UTC')::date - 400""",
                           row["id"], conn=conn)
        except Exception as exc:
            log.warning("Skill history snapshot unavailable for tenant %s (%s)", row["id"], type(exc).__name__)


def history(st, tenant):
    return {"days": st.many("""WITH days AS (
            SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date - age AS day
            FROM generate_series(0, 29) AS age
        )
        SELECT days.day, s.scanned, s.need_action FROM days
        LEFT JOIN skill_daily_summary s ON s.day=days.day AND s.tenant_id=$1
        ORDER BY days.day""", tenant)}
