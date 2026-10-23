"""SQLite persistence layer for Argus.

Provides thread-safe parameterized operations, WAL mode, schema initialization,
and audit trails for bindings, change history, and security alerts.
"""

import json
import logging
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from core.models import Alert, Binding, ChangeRecord

logger = logging.getLogger(__name__)


def parse_iso_datetime(val: Any) -> datetime:
    """Parse timestamp into UTC datetime."""
    if isinstance(val, datetime):
        if val.tzinfo is None:
            return val.replace(tzinfo=timezone.utc)
        return val.astimezone(timezone.utc)
    if isinstance(val, str):
        try:
            dt = datetime.fromisoformat(val)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


class Database:
    """SQLite persistence manager."""

    def __init__(self, db_path: str = "arp_monitor.db"):
        self.db_path = db_path
        self._write_lock = threading.Lock()
        self.init_schema()

    def get_connection(self) -> sqlite3.Connection:
        """Create a new SQLite connection with WAL mode and busy timeout configured."""
        conn = sqlite3.connect(
            self.db_path,
            timeout=5.0,
            check_same_thread=False,
            isolation_level=None,  # autocommit mode / explicit transaction management
        )
        conn.row_factory = sqlite3.Row
        # Configure WAL mode and busy timeout
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA foreign_keys = ON;")
        except sqlite3.Error as e:
            logger.warning("Could not set PRAGMA settings on SQLite: %s", e)
        return conn

    def init_schema(self) -> None:
        """Initialize database tables and indexes."""
        with self._write_lock:
            conn = self.get_connection()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                # Schema version tracking
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_version (
                        version INTEGER PRIMARY KEY,
                        applied_at TIMESTAMP NOT NULL
                    );
                    """
                )

                # 1. Observed IP-MAC bindings
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS ip_mac_bindings (
                        ip_address TEXT PRIMARY KEY,
                        mac_address TEXT NOT NULL,
                        last_seen TIMESTAMP NOT NULL,
                        first_seen TIMESTAMP NOT NULL,
                        observation_count INTEGER NOT NULL DEFAULT 1,
                        is_trusted INTEGER NOT NULL DEFAULT 0,
                        updated_at TIMESTAMP NOT NULL
                    );
                    """
                )

                # 2. Change history audit log
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS change_history_log (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ip_address TEXT NOT NULL,
                        old_mac_address TEXT NULL,
                        new_mac_address TEXT NOT NULL,
                        timestamp TIMESTAMP NOT NULL,
                        change_type TEXT NOT NULL,
                        notes TEXT NULL
                    );
                    """
                )

                # 3. Security alerts log
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS alerts_log (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        alert_type TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        description TEXT NOT NULL,
                        ip_address TEXT NULL,
                        mac_address TEXT NULL,
                        evidence TEXT NULL,
                        first_seen TIMESTAMP NOT NULL,
                        last_seen TIMESTAMP NOT NULL,
                        occurrence_count INTEGER NOT NULL DEFAULT 1,
                        status TEXT NOT NULL DEFAULT 'ACTIVE',
                        timestamp TIMESTAMP NOT NULL
                    );
                    """
                )

                # Indexes
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_bindings_last_seen ON ip_mac_bindings(last_seen);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_history_ip_time ON change_history_log(ip_address, timestamp);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_alerts_type_sev ON alerts_log(alert_type, severity);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts_log(timestamp);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_alerts_ip_mac ON alerts_log(ip_address, mac_address);"
                )

                # Record version 1
                row = conn.execute(
                    "SELECT version FROM schema_version WHERE version = 1;"
                ).fetchone()
                if not row:
                    conn.execute(
                        "INSERT INTO schema_version (version, applied_at) VALUES (1, ?);",
                        (datetime.now(timezone.utc).isoformat(),),
                    )

                conn.execute("COMMIT;")
            except Exception as e:
                conn.execute("ROLLBACK;")
                logger.error("Failed to initialize database schema: %s", e)
                raise
            finally:
                conn.close()

    def get_binding(self, ip_address: str) -> Optional[Binding]:
        """Fetch binding for an IP address."""
        conn = self.get_connection()
        try:
            cursor = conn.execute(
                """
                SELECT ip_address, mac_address, last_seen, first_seen,
                       observation_count, is_trusted, updated_at
                FROM ip_mac_bindings WHERE ip_address = ?;
                """,
                (ip_address,),
            )
            row = cursor.fetchone()
            if not row:
                return None
            return Binding(
                ip_address=row["ip_address"],
                mac_address=row["mac_address"],
                last_seen=parse_iso_datetime(row["last_seen"]),
                first_seen=parse_iso_datetime(row["first_seen"]),
                observation_count=row["observation_count"],
                is_trusted=bool(row["is_trusted"]),
                updated_at=parse_iso_datetime(row["updated_at"]),
            )
        finally:
            conn.close()

    def upsert_binding(
        self,
        ip_address: str,
        mac_address: str,
        seen_at: datetime,
        is_trusted: bool = False,
    ) -> Tuple[Binding, bool, bool, Optional[str]]:
        """Insert or update observed binding.

        Returns:
            Tuple[Binding, is_new: bool, is_conflict: bool, old_mac: Optional[str]]
        """
        iso_now = seen_at.isoformat()
        with self._write_lock:
            conn = self.get_connection()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                cursor = conn.execute(
                    "SELECT mac_address, first_seen, observation_count, is_trusted FROM ip_mac_bindings WHERE ip_address = ?;",
                    (ip_address,),
                )
                existing = cursor.fetchone()

                if existing is None:
                    # Brand new binding
                    conn.execute(
                        """
                        INSERT INTO ip_mac_bindings
                        (ip_address, mac_address, last_seen, first_seen, observation_count, is_trusted, updated_at)
                        VALUES (?, ?, ?, ?, 1, ?, ?);
                        """,
                        (ip_address, mac_address, iso_now, iso_now, 1 if is_trusted else 0, iso_now),
                    )
                    conn.execute("COMMIT;")
                    binding = Binding(
                        ip_address=ip_address,
                        mac_address=mac_address,
                        last_seen=seen_at,
                        first_seen=seen_at,
                        observation_count=1,
                        is_trusted=is_trusted,
                        updated_at=seen_at,
                    )
                    return binding, True, False, None

                old_mac = existing["mac_address"]
                first_seen = parse_iso_datetime(existing["first_seen"])
                obs_count = existing["observation_count"] + 1
                trusted_flag = bool(existing["is_trusted"]) or is_trusted

                if old_mac.lower() != mac_address.lower():
                    # Binding Conflict observed!
                    conn.execute(
                        """
                        UPDATE ip_mac_bindings
                        SET mac_address = ?, last_seen = ?, observation_count = ?, updated_at = ?
                        WHERE ip_address = ?;
                        """,
                        (mac_address, iso_now, obs_count, iso_now, ip_address),
                    )
                    conn.execute("COMMIT;")
                    binding = Binding(
                        ip_address=ip_address,
                        mac_address=mac_address,
                        last_seen=seen_at,
                        first_seen=first_seen,
                        observation_count=obs_count,
                        is_trusted=trusted_flag,
                        updated_at=seen_at,
                    )
                    return binding, False, True, old_mac
                else:
                    # Same IP and same MAC: normal refresh
                    conn.execute(
                        """
                        UPDATE ip_mac_bindings
                        SET last_seen = ?, observation_count = ?
                        WHERE ip_address = ?;
                        """,
                        (iso_now, obs_count, ip_address),
                    )
                    conn.execute("COMMIT;")
                    binding = Binding(
                        ip_address=ip_address,
                        mac_address=mac_address,
                        last_seen=seen_at,
                        first_seen=first_seen,
                        observation_count=obs_count,
                        is_trusted=trusted_flag,
                        updated_at=seen_at,
                    )
                    return binding, False, False, None
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def insert_change_record(
        self,
        ip_address: str,
        old_mac: Optional[str],
        new_mac: str,
        timestamp: datetime,
        change_type: str,
        notes: Optional[str] = None,
    ) -> int:
        """Insert a transition entry in change_history_log."""
        with self._write_lock:
            conn = self.get_connection()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                cursor = conn.execute(
                    """
                    INSERT INTO change_history_log
                    (ip_address, old_mac_address, new_mac_address, timestamp, change_type, notes)
                    VALUES (?, ?, ?, ?, ?, ?);
                    """,
                    (ip_address, old_mac, new_mac, timestamp.isoformat(), change_type, notes),
                )
                record_id = cursor.lastrowid
                conn.execute("COMMIT;")
                return record_id
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def record_alert(
        self,
        alert: Alert,
        cooldown_seconds: float = 10.0,
    ) -> Tuple[Alert, bool]:
        """Record or deduplicate an alert in alerts_log.

        If a matching alert (same alert_type and IP/MAC) occurred within cooldown_seconds,
        updates the existing alert's last_seen and increments occurrence_count.
        Returns (Alert, is_new: bool).
        """
        with self._write_lock:
            conn = self.get_connection()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                # Look for an active matching alert within cooldown window
                cursor = conn.execute(
                    """
                    SELECT id, first_seen, last_seen, occurrence_count
                    FROM alerts_log
                    WHERE alert_type = ? AND ip_address IS ? AND mac_address IS ?
                    ORDER BY id DESC LIMIT 1;
                    """,
                    (alert.alert_type, alert.ip_address, alert.mac_address),
                )
                existing = cursor.fetchone()

                now_ts = alert.timestamp.timestamp()
                evidence_json = json.dumps(alert.evidence)

                if existing:
                    existing_id = existing["id"]
                    existing_last_seen = parse_iso_datetime(existing["last_seen"]).timestamp()
                    if (now_ts - existing_last_seen) <= cooldown_seconds:
                        # Deduplicate: update count and last_seen
                        new_count = existing["occurrence_count"] + 1
                        iso_last = alert.timestamp.isoformat()
                        conn.execute(
                            """
                            UPDATE alerts_log
                            SET last_seen = ?, occurrence_count = ?, evidence = ?
                            WHERE id = ?;
                            """,
                            (iso_last, new_count, evidence_json, existing_id),
                        )
                        conn.execute("COMMIT;")
                        alert.id = existing_id
                        alert.first_seen = parse_iso_datetime(existing["first_seen"])
                        alert.last_seen = alert.timestamp
                        alert.occurrence_count = new_count
                        return alert, False

                # Insert new alert row
                cursor = conn.execute(
                    """
                    INSERT INTO alerts_log
                    (alert_type, severity, description, ip_address, mac_address, evidence,
                     first_seen, last_seen, occurrence_count, status, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?);
                    """,
                    (
                        alert.alert_type,
                        alert.severity,
                        alert.description,
                        alert.ip_address,
                        alert.mac_address,
                        evidence_json,
                        alert.timestamp.isoformat(),
                        alert.timestamp.isoformat(),
                        alert.status,
                        alert.timestamp.isoformat(),
                    ),
                )
                alert_id = cursor.lastrowid
                conn.execute("COMMIT;")
                alert.id = alert_id
                alert.first_seen = alert.timestamp
                alert.last_seen = alert.timestamp
                alert.occurrence_count = 1
                return alert, True
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def get_bindings(
        self, limit: int = 100, offset: int = 0, search: Optional[str] = None
    ) -> List[Binding]:
        """Get paginated bindings."""
        conn = self.get_connection()
        try:
            if search:
                term = f"%{search.strip()}%"
                cursor = conn.execute(
                    """
                    SELECT ip_address, mac_address, last_seen, first_seen,
                           observation_count, is_trusted, updated_at
                    FROM ip_mac_bindings
                    WHERE ip_address LIKE ? OR mac_address LIKE ?
                    ORDER BY last_seen DESC LIMIT ? OFFSET ?;
                    """,
                    (term, term, limit, offset),
                )
            else:
                cursor = conn.execute(
                    """
                    SELECT ip_address, mac_address, last_seen, first_seen,
                           observation_count, is_trusted, updated_at
                    FROM ip_mac_bindings
                    ORDER BY last_seen DESC LIMIT ? OFFSET ?;
                    """,
                    (limit, offset),
                )

            bindings = []
            for row in cursor.fetchall():
                bindings.append(
                    Binding(
                        ip_address=row["ip_address"],
                        mac_address=row["mac_address"],
                        last_seen=parse_iso_datetime(row["last_seen"]),
                        first_seen=parse_iso_datetime(row["first_seen"]),
                        observation_count=row["observation_count"],
                        is_trusted=bool(row["is_trusted"]),
                        updated_at=parse_iso_datetime(row["updated_at"]),
                    )
                )
            return bindings
        finally:
            conn.close()

    def get_bindings_count(self) -> int:
        """Count total bindings."""
        conn = self.get_connection()
        try:
            row = conn.execute("SELECT COUNT(*) AS count FROM ip_mac_bindings;").fetchone()
            return row["count"] if row else 0
        finally:
            conn.close()

    def get_change_history(
        self,
        limit: int = 100,
        offset: int = 0,
        ip: Optional[str] = None,
        change_type: Optional[str] = None,
    ) -> List[ChangeRecord]:
        """Fetch audit history records."""
        conn = self.get_connection()
        try:
            query = "SELECT id, ip_address, old_mac_address, new_mac_address, timestamp, change_type, notes FROM change_history_log WHERE 1=1"
            params: List[Any] = []
            if ip:
                query += " AND ip_address = ?"
                params.append(ip)
            if change_type:
                query += " AND change_type = ?"
                params.append(change_type)
            query += " ORDER BY id DESC LIMIT ? OFFSET ?;"
            params.extend([limit, offset])

            cursor = conn.execute(query, tuple(params))
            records = []
            for row in cursor.fetchall():
                records.append(
                    ChangeRecord(
                        id=row["id"],
                        ip_address=row["ip_address"],
                        old_mac_address=row["old_mac_address"],
                        new_mac_address=row["new_mac_address"],
                        timestamp=parse_iso_datetime(row["timestamp"]),
                        change_type=row["change_type"],
                        notes=row["notes"],
                    )
                )
            return records
        finally:
            conn.close()

    def get_alerts(
        self,
        limit: int = 100,
        offset: int = 0,
        alert_type: Optional[str] = None,
        severity: Optional[str] = None,
    ) -> List[Alert]:
        """Fetch paginated security alerts."""
        conn = self.get_connection()
        try:
            query = (
                "SELECT id, alert_type, severity, description, ip_address, mac_address, "
                "evidence, first_seen, last_seen, occurrence_count, status, timestamp "
                "FROM alerts_log WHERE 1=1"
            )
            params: List[Any] = []
            if alert_type:
                query += " AND alert_type = ?"
                params.append(alert_type)
            if severity:
                query += " AND severity = ?"
                params.append(severity)
            query += " ORDER BY id DESC LIMIT ? OFFSET ?;"
            params.extend([limit, offset])

            cursor = conn.execute(query, tuple(params))
            alerts = []
            for row in cursor.fetchall():
                ev = {}
                if row["evidence"]:
                    try:
                        ev = json.loads(row["evidence"])
                    except json.JSONDecodeError:
                        ev = {"raw": row["evidence"]}

                alerts.append(
                    Alert(
                        id=row["id"],
                        alert_type=row["alert_type"],
                        severity=row["severity"],
                        description=row["description"],
                        timestamp=parse_iso_datetime(row["timestamp"]),
                        ip_address=row["ip_address"],
                        mac_address=row["mac_address"],
                        evidence=ev,
                        first_seen=parse_iso_datetime(row["first_seen"]),
                        last_seen=parse_iso_datetime(row["last_seen"]),
                        occurrence_count=row["occurrence_count"],
                        status=row["status"],
                    )
                )
            return alerts
        finally:
            conn.close()

    def get_stats(self) -> Dict[str, Any]:
        """Get aggregate database statistics."""
        conn = self.get_connection()
        try:
            bindings_cnt = conn.execute("SELECT COUNT(*) AS c FROM ip_mac_bindings;").fetchone()["c"]
            history_cnt = conn.execute("SELECT COUNT(*) AS c FROM change_history_log;").fetchone()["c"]
            alerts_cnt = conn.execute("SELECT COUNT(*) AS c FROM alerts_log;").fetchone()["c"]

            # Severity breakdown
            sev_cursor = conn.execute(
                "SELECT severity, COUNT(*) AS count FROM alerts_log GROUP BY severity;"
            )
            by_severity = {row["severity"]: row["count"] for row in sev_cursor.fetchall()}

            # Type breakdown
            type_cursor = conn.execute(
                "SELECT alert_type, COUNT(*) AS count FROM alerts_log GROUP BY alert_type;"
            )
            by_type = {row["alert_type"]: row["count"] for row in type_cursor.fetchall()}

            return {
                "total_bindings": bindings_cnt,
                "total_history_events": history_cnt,
                "total_alerts": alerts_cnt,
                "alerts_by_severity": by_severity,
                "alerts_by_type": by_type,
            }
        finally:
            conn.close()
