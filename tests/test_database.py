"""TEST-004: Unit tests for SQLite persistence layer."""

from datetime import datetime, timezone

from core.database import Database
from core.models import Alert


def test_schema_initialization(test_db):
    conn = test_db.get_connection()
    try:
        # Check tables
        tables = [
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table';"
            ).fetchall()
        ]
        assert "ip_mac_bindings" in tables
        assert "change_history_log" in tables
        assert "alerts_log" in tables
        assert "schema_version" in tables

        # Check indexes
        indexes = [
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index';"
            ).fetchall()
        ]
        assert "idx_bindings_last_seen" in indexes
        assert "idx_history_ip_time" in indexes
        assert "idx_alerts_type_sev" in indexes
    finally:
        conn.close()


def test_persistence_across_instances(temp_db_path):
    now = datetime.now(timezone.utc)
    # Instance 1: write data
    db1 = Database(temp_db_path)
    db1.upsert_binding("192.168.1.20", "00:11:22:33:44:55", now)
    db1.insert_change_record("192.168.1.20", None, "00:11:22:33:44:55", now, "NEW")

    # Instance 2: reopen same file
    db2 = Database(temp_db_path)
    binding = db2.get_binding("192.168.1.20")
    assert binding is not None
    assert binding.mac_address == "00:11:22:33:44:55"

    history = db2.get_change_history(ip="192.168.1.20")
    assert len(history) == 1
    assert history[0].change_type == "NEW"


def test_alert_deduplication(test_db):
    now = datetime.now(timezone.utc)
    alert1 = Alert(
        id=None,
        alert_type="CONFLICT",
        severity="HIGH",
        description="Duplicate claim",
        timestamp=now,
        ip_address="192.168.1.50",
        mac_address="aa:bb:cc:dd:ee:ff",
        evidence={"pkt": 1},
    )

    saved1, is_new1 = test_db.record_alert(alert1, cooldown_seconds=10.0)
    assert is_new1 is True
    assert saved1.occurrence_count == 1
    initial_id = saved1.id

    # Second alert arrives 2 seconds later (within cooldown)
    alert2 = Alert(
        id=None,
        alert_type="CONFLICT",
        severity="HIGH",
        description="Duplicate claim",
        timestamp=now,
        ip_address="192.168.1.50",
        mac_address="aa:bb:cc:dd:ee:ff",
        evidence={"pkt": 2},
    )

    saved2, is_new2 = test_db.record_alert(alert2, cooldown_seconds=10.0)
    assert is_new2 is False
    assert saved2.id == initial_id
    assert saved2.occurrence_count == 2

    # Verify total alert rows in database is still 1
    assert test_db.get_stats()["total_alerts"] == 1
