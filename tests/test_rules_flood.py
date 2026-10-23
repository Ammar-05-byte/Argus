"""TEST-002: Unit tests for Rule B - Gratuitous ARP Flood Detection."""

from core.models import AlertType
from core.rules import FloodDetector


def test_non_gratuitous_arp_ignored(test_db, test_config, make_event):
    test_config.flood_threshold = 3
    detector = FloodDetector(test_db, test_config)

    # Send 5 standard (non-gratuitous) ARP requests
    for i in range(5):
        event = make_event(
            src_ip="192.168.1.50",
            src_mac="aa:bb:cc:dd:ee:01",
            is_gratuitous=False,
            timestamp=100.0 + i,
        )
        alert = detector.inspect(event)
        assert alert is None


def test_gratuitous_flood_threshold_behavior(test_db, test_config, make_event):
    test_config.flood_threshold = 4
    test_config.flood_window_seconds = 10.0
    detector = FloodDetector(test_db, test_config)

    # First 3 packets: below threshold
    for i in range(3):
        event = make_event(
            src_ip="192.168.1.50",
            src_mac="aa:bb:cc:dd:ee:01",
            is_gratuitous=True,
            timestamp=100.0 + i,
        )
        alert = detector.inspect(event)
        assert alert is None

    # 4th packet: reaches threshold -> triggers alert
    event4 = make_event(
        src_ip="192.168.1.50",
        src_mac="aa:bb:cc:dd:ee:01",
        is_gratuitous=True,
        timestamp=103.5,
    )
    alert = detector.inspect(event4)
    assert alert is not None
    assert alert.alert_type == AlertType.FLOOD.value
    assert alert.evidence["packet_count"] == 4
    assert alert.evidence["source_mac"] == "aa:bb:cc:dd:ee:01"


def test_separate_source_macs_isolated(test_db, test_config, make_event):
    test_config.flood_threshold = 3
    test_config.flood_window_seconds = 10.0
    detector = FloodDetector(test_db, test_config)

    # 2 packets from MAC A
    for i in range(2):
        event = make_event(src_mac="aa:00:00:00:00:01", is_gratuitous=True, timestamp=100.0 + i)
        assert detector.inspect(event) is None

    # 2 packets from MAC B
    for i in range(2):
        event = make_event(src_mac="bb:00:00:00:00:02", is_gratuitous=True, timestamp=100.0 + i)
        assert detector.inspect(event) is None

    # Neither exceeded threshold 3


def test_expired_timestamps_fall_out_of_window(test_db, test_config, make_event):
    test_config.flood_threshold = 3
    test_config.flood_window_seconds = 5.0
    detector = FloodDetector(test_db, test_config)

    # Send 2 packets at t=10.0, 11.0
    detector.inspect(make_event(src_mac="aa:00:00:00:00:01", is_gratuitous=True, timestamp=10.0))
    detector.inspect(make_event(src_mac="aa:00:00:00:00:01", is_gratuitous=True, timestamp=11.0))

    # Next packet comes at t=20.0 (> 5s later) -> previous 2 packets expired
    alert = detector.inspect(
        make_event(src_mac="aa:00:00:00:00:01", is_gratuitous=True, timestamp=20.0)
    )
    assert alert is None  # count is now 1, not 3


def test_bounded_memory_lru_eviction(test_db, test_config, make_event):
    # Set max_tracked_macs = 2
    detector = FloodDetector(test_db, test_config, max_tracked_macs=2)

    detector.inspect(make_event(src_mac="00:00:00:00:00:01", is_gratuitous=True, timestamp=10.0))
    detector.inspect(make_event(src_mac="00:00:00:00:00:02", is_gratuitous=True, timestamp=11.0))
    assert len(detector._history) == 2

    # Add 3rd MAC -> oldest MAC (01) is evicted
    detector.inspect(make_event(src_mac="00:00:00:00:00:03", is_gratuitous=True, timestamp=12.0))
    assert len(detector._history) == 2
    assert "00:00:00:00:00:01" not in detector._history
    assert "00:00:00:00:00:03" in detector._history
