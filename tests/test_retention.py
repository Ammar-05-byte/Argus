"""Unit tests for database retention and log purging."""

from datetime import datetime, timedelta, timezone

from core.models import Alert
from core.retention import purge_expired_records


def test_retention_purges_aged_history(test_db):
    now = datetime.now(timezone.utc)
    old_time = now - timedelta(days=40)
    recent_time = now - timedelta(days=5)

    # Insert an old change history record (> 30 days old)
    test_db.insert_change_record("192.168.1.10", None, "00:00:00:00:00:01", old_time, "NEW")
    # Insert a recent change history record
    test_db.insert_change_record("192.168.1.20", None, "00:00:00:00:00:02", recent_time, "NEW")

    assert len(test_db.get_change_history()) == 2

    # Run purge with 30-day retention
    purged = purge_expired_records(test_db, retention_days=30, max_log_rows=1000)

    assert purged["history_deleted"] == 1
    remaining = test_db.get_change_history()
    assert len(remaining) == 1
    assert remaining[0].ip_address == "192.168.1.20"


def test_retention_preserves_critical_alerts(test_db):
    old_time = datetime.now(timezone.utc) - timedelta(days=40)

    # Old critical alert
    crit_alert = Alert(
        id=None,
        alert_type="DUPLICATE_GATEWAY",
        severity="CRITICAL",
        description="Old Gateway Hijack Attempt",
        timestamp=old_time,
        ip_address="192.168.1.1",
        mac_address="de:ad:be:ef:00:01",
    )
    test_db.record_alert(crit_alert)

    # Old low alert
    low_alert = Alert(
        id=None,
        alert_type="CONFLICT",
        severity="LOW",
        description="Old minor anomaly",
        timestamp=old_time,
        ip_address="192.168.1.50",
        mac_address="00:11:22:33:44:55",
        status="RESOLVED",
    )
    test_db.record_alert(low_alert)

    assert test_db.get_stats()["total_alerts"] == 2

    # Purge should clean resolved/non-critical old alerts, but preserve CRITICAL alert
    purged = purge_expired_records(test_db, retention_days=30, max_log_rows=1000)
    assert purged["alerts_deleted"] == 1

    remaining_alerts = test_db.get_alerts()
    assert len(remaining_alerts) == 1
    assert remaining_alerts[0].severity == "CRITICAL"
