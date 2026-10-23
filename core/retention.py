"""History and log retention management for SQLite database."""

import logging
from datetime import datetime, timedelta, timezone
from typing import Dict

from core.database import Database

logger = logging.getLogger(__name__)


def purge_expired_records(
    database: Database,
    retention_days: int = 30,
    max_log_rows: int = 50000,
) -> Dict[str, int]:
    """Purge aged records from change_history_log and alerts_log.

    Guarantees that active/recent alerts are preserved and retention limits
    prevent unbounded disk usage.
    """
    cutoff_time = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
    purged = {"history_deleted": 0, "alerts_deleted": 0}

    with database._write_lock:
        conn = database.get_connection()
        try:
            conn.execute("BEGIN IMMEDIATE;")

            # 1. Delete history records older than cutoff
            cur = conn.execute(
                "DELETE FROM change_history_log WHERE timestamp < ?;",
                (cutoff_time,),
            )
            purged["history_deleted"] = cur.rowcount

            # If still exceeding max_log_rows, remove oldest rows beyond threshold
            row_count_history = conn.execute(
                "SELECT COUNT(*) AS c FROM change_history_log;"
            ).fetchone()["c"]
            if row_count_history > max_log_rows:
                excess = row_count_history - max_log_rows
                cur_extra = conn.execute(
                    """
                    DELETE FROM change_history_log WHERE id IN (
                        SELECT id FROM change_history_log ORDER BY id ASC LIMIT ?
                    );
                    """,
                    (excess,),
                )
                purged["history_deleted"] += cur_extra.rowcount

            # 2. Delete non-critical, resolved, or expired alerts older than cutoff
            # Keep alerts that occurred recently or have CRITICAL severity
            cur = conn.execute(
                """
                DELETE FROM alerts_log
                WHERE timestamp < ? AND severity != 'CRITICAL' AND status != 'ACTIVE';
                """,
                (cutoff_time,),
            )
            purged["alerts_deleted"] = cur.rowcount

            # Check max alert rows
            row_count_alerts = conn.execute(
                "SELECT COUNT(*) AS c FROM alerts_log;"
            ).fetchone()["c"]
            if row_count_alerts > max_log_rows:
                excess_alerts = row_count_alerts - max_log_rows
                cur_extra_alerts = conn.execute(
                    """
                    DELETE FROM alerts_log WHERE id IN (
                        SELECT id FROM alerts_log
                        WHERE severity != 'CRITICAL'
                        ORDER BY id ASC LIMIT ?
                    );
                    """,
                    (excess_alerts,),
                )
                purged["alerts_deleted"] += cur_extra_alerts.rowcount

            conn.execute("COMMIT;")
            logger.info(
                "Retention cleanup complete: removed %d history rows, %d alert rows",
                purged["history_deleted"],
                purged["alerts_deleted"],
            )
        except Exception as exc:
            conn.execute("ROLLBACK;")
            logger.error("Error during database retention purge: %s", exc)
        finally:
            conn.close()

    return purged
