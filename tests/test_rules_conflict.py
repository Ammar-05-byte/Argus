"""TEST-001: Unit tests for Rule A - Binding Conflict Detection."""

from core.models import AlertSeverity, AlertType, ChangeType
from core.rules import ConflictDetector


def test_first_observation_creates_new_binding(test_db, test_config, make_event):
    detector = ConflictDetector(test_db, test_config)
    event = make_event(src_ip="192.168.1.50", src_mac="aa:bb:cc:dd:ee:01")

    alert, change_type = detector.inspect(event)
    assert alert is None
    assert change_type == ChangeType.NEW.value

    # Verify state in SQLite
    binding = test_db.get_binding("192.168.1.50")
    assert binding is not None
    assert binding.mac_address == "aa:bb:cc:dd:ee:01"
    assert binding.observation_count == 1

    # Verify change history record
    history = test_db.get_change_history(ip="192.168.1.50")
    assert len(history) == 1
    assert history[0].change_type == "NEW"
    assert history[0].new_mac_address == "aa:bb:cc:dd:ee:01"


def test_repeated_same_binding_refreshes_without_alert(test_db, test_config, make_event):
    detector = ConflictDetector(test_db, test_config)
    event1 = make_event(src_ip="192.168.1.50", src_mac="aa:bb:cc:dd:ee:01", timestamp=100.0)
    event2 = make_event(src_ip="192.168.1.50", src_mac="aa:bb:cc:dd:ee:01", timestamp=110.0)

    detector.inspect(event1)
    alert, change_type = detector.inspect(event2)

    assert alert is None
    assert change_type is None  # no state transition

    binding = test_db.get_binding("192.168.1.50")
    assert binding.observation_count == 2

    # Still only 1 initial history record
    history = test_db.get_change_history(ip="192.168.1.50")
    assert len(history) == 1


def test_different_mac_triggers_conflict_alert(test_db, test_config, make_event):
    detector = ConflictDetector(test_db, test_config)
    event1 = make_event(src_ip="192.168.1.50", src_mac="aa:bb:cc:dd:ee:01", timestamp=100.0)
    event2 = make_event(src_ip="192.168.1.50", src_mac="bb:bb:cc:dd:ee:99", timestamp=110.0)

    detector.inspect(event1)
    alert, change_type = detector.inspect(event2)

    assert alert is not None
    assert alert.alert_type == AlertType.CONFLICT.value
    assert alert.severity == AlertSeverity.MEDIUM.value
    assert change_type == ChangeType.CONFLICT.value
    assert alert.evidence["previous_mac"] == "aa:bb:cc:dd:ee:01"
    assert alert.evidence["claimed_mac"] == "bb:bb:cc:dd:ee:99"

    # Verify history recorded CONFLICT
    history = test_db.get_change_history(ip="192.168.1.50")
    assert len(history) == 2
    assert history[0].change_type == "CONFLICT"


def test_gateway_conflict_elevated_severity(test_db, test_config, make_event):
    test_config.gateway_ip = "192.168.1.1"
    detector = ConflictDetector(test_db, test_config)

    event1 = make_event(src_ip="192.168.1.1", src_mac="00:11:22:33:44:55", timestamp=100.0)
    event2 = make_event(src_ip="192.168.1.1", src_mac="de:ad:be:ef:00:01", timestamp=105.0)

    detector.inspect(event1)
    alert, change_type = detector.inspect(event2)

    assert alert is not None
    assert alert.severity == AlertSeverity.CRITICAL.value
    assert alert.evidence["is_gateway"] is True


def test_stale_binding_treated_as_update(test_db, test_config, make_event):
    test_config.stale_binding_ttl_seconds = 3600.0  # 1 hour TTL
    detector = ConflictDetector(test_db, test_config)

    event1 = make_event(src_ip="192.168.1.80", src_mac="aa:00:00:00:00:01", timestamp=1000.0)
    # Event 2 occurs 2 hours later (> stale TTL)
    event2 = make_event(src_ip="192.168.1.80", src_mac="bb:00:00:00:00:02", timestamp=8200.0)

    detector.inspect(event1)
    alert, change_type = detector.inspect(event2)

    # Stale entry does not trigger attack alert, but logs UPDATE
    assert alert is None
    assert change_type == ChangeType.UPDATE.value

    history = test_db.get_change_history(ip="192.168.1.80")
    assert len(history) == 2
    assert history[0].change_type == "UPDATE"
