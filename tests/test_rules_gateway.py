"""TEST-003: Unit tests for Rule C - Duplicate Gateway-IP Claims."""

from core.models import AlertSeverity, AlertType
from core.rules import GatewayDetector


def test_no_gateway_configured_disabled(test_db, test_config, make_event):
    test_config.gateway_ip = None
    detector = GatewayDetector(test_db, test_config)

    assert detector.is_configured is False
    event = make_event(src_ip="192.168.1.1", src_mac="aa:bb:cc:dd:ee:ff")
    assert detector.inspect(event) is None


def test_trusted_gateway_mac_accepted(test_db, test_config, make_event):
    test_config.gateway_ip = "192.168.1.1"
    test_config.gateway_macs = {"00:11:22:33:44:55"}
    detector = GatewayDetector(test_db, test_config)

    event = make_event(src_ip="192.168.1.1", src_mac="00:11:22:33:44:55")
    alert = detector.inspect(event)
    assert alert is None


def test_untrusted_mac_triggers_immediate_alert(test_db, test_config, make_event):
    test_config.gateway_ip = "192.168.1.1"
    test_config.gateway_macs = {"00:11:22:33:44:55"}
    detector = GatewayDetector(test_db, test_config)

    # Rogue device claims Gateway IP
    rogue_event = make_event(src_ip="192.168.1.1", src_mac="de:ad:be:ef:ca:fe")
    alert = detector.inspect(rogue_event)

    assert alert is not None
    assert alert.alert_type == AlertType.DUPLICATE_GATEWAY.value
    assert alert.severity == AlertSeverity.CRITICAL.value
    assert alert.ip_address == "192.168.1.1"
    assert alert.mac_address == "de:ad:be:ef:ca:fe"
    assert alert.evidence["rule_id"] == "RULE-C-GATEWAY-UNTRUSTED"


def test_multiple_trusted_gateway_macs_vrrp(test_db, test_config, make_event):
    test_config.gateway_ip = "10.0.0.1"
    # VRRP / redundant routers with 2 legitimate MACs
    test_config.gateway_macs = {"00:00:5e:00:01:01", "00:00:5e:00:01:02"}
    detector = GatewayDetector(test_db, test_config)

    event_master = make_event(src_ip="10.0.0.1", src_mac="00:00:5e:00:01:01")
    event_backup = make_event(src_ip="10.0.0.1", src_mac="00:00:5e:00:01:02")

    assert detector.inspect(event_master) is None
    assert detector.inspect(event_backup) is None

    # Rogue MAC still alerts
    rogue = make_event(src_ip="10.0.0.1", src_mac="99:99:99:99:99:99")
    alert = detector.inspect(rogue)
    assert alert is not None
    assert alert.severity == AlertSeverity.CRITICAL.value
