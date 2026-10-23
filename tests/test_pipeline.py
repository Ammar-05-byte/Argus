"""TEST-008: Integration tests for the complete Argus event pipeline."""

import time

from core.engine import ArgusEngine
from core.models import Alert, ARPEvent


def test_end_to_end_pipeline(test_config, test_db, make_event):
    engine = ArgusEngine(config=test_config, database=test_db)

    received_alerts = []
    received_events = []

    def on_alert(a: Alert):
        received_alerts.append(a)

    def on_event(e: ARPEvent):
        received_events.append(e)

    engine.register_alert_listener(on_alert)
    engine.register_event_listener(on_event)

    engine.start()
    assert engine.is_running is True

    try:
        # Event 1: Normal initial binding
        e1 = make_event(src_ip="192.168.1.15", src_mac="11:22:33:44:55:66", timestamp=time.time())
        engine.feed_event(e1)

        # Event 2: Conflicting claim from rogue MAC
        e2 = make_event(src_ip="192.168.1.15", src_mac="99:88:77:66:55:44", timestamp=time.time() + 1)
        engine.feed_event(e2)

        # Allow worker thread to drain queue
        time.sleep(0.5)

        # Verify listener received the alert
        assert len(received_alerts) >= 1
        assert received_alerts[0].alert_type == "CONFLICT"
        assert received_alerts[0].ip_address == "192.168.1.15"

        # Verify event listener received both events
        assert len(received_events) == 2

        # Verify database has binding and conflict history
        binding = test_db.get_binding("192.168.1.15")
        assert binding is not None
        assert binding.mac_address == "99:88:77:66:55:44"

        history = test_db.get_change_history(ip="192.168.1.15")
        assert len(history) == 2
        assert history[0].change_type == "CONFLICT"

    finally:
        engine.stop()
        assert engine.is_running is False
