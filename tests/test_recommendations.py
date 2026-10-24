"""Unit tests for the context-aware alert recommendation engine."""

import pytest
from core.recommendations import get_alert_recommendation


def test_conflict_medium():
    """1. MEDIUM + CONFLICT returns binding verification, legitimate change context, non-disruptive steps."""
    alert = {
        "id": 1,
        "alert_type": "CONFLICT",
        "severity": "MEDIUM",
        "ip_address": "192.168.1.50",
        "mac_address": "aa:bb:cc:dd:ee:01",
        "timestamp": "2026-10-24T12:00:00+00:00",
        "evidence": {
            "previous_mac": "aa:bb:cc:dd:ee:00",
            "claimed_mac": "aa:bb:cc:dd:ee:01",
            "is_gateway": False,
        },
    }
    rec = get_alert_recommendation(alert)
    assert "Verify the binding" in rec["summary"]
    assert "192.168.1.50" in rec["meaning"]
    assert "DHCP" in rec["caveat"] or "legitimate" in rec["caveat"]
    assert len(rec["steps"]) >= 4
    assert any("Compare" in s for s in rec["steps"])
    assert any("Do NOT blindly block" in a for a in rec["avoid"])
    assert rec["comparison"]["has_comparison"] is True
    assert rec["comparison"]["previous_mac"] == "aa:bb:cc:dd:ee:00"


def test_conflict_high():
    """2. HIGH + CONFLICT returns prompt investigation and correlation guidance."""
    alert = {
        "id": 2,
        "alert_type": "CONFLICT",
        "severity": "HIGH",
        "ip_address": "192.168.1.100",
        "mac_address": "aa:bb:cc:dd:ee:02",
        "timestamp": "2026-10-24T12:05:00+00:00",
        "evidence": {
            "previous_mac": "aa:bb:cc:dd:ee:99",
            "claimed_mac": "aa:bb:cc:dd:ee:02",
        },
    }
    rec = get_alert_recommendation(alert)
    assert "Investigate promptly" in rec["summary"]
    assert any("switch" in s.lower() or "dhcp" in s.lower() for s in rec["steps"])
    assert "escalate" in rec["escalateWhen"].lower()


def test_conflict_critical():
    """3. CRITICAL + CONFLICT highlights urgent verification/escalation without confirming attack."""
    alert = {
        "id": 3,
        "alert_type": "CONFLICT",
        "severity": "CRITICAL",
        "ip_address": "192.168.1.1",
        "mac_address": "de:ad:be:ef:00:01",
        "timestamp": "2026-10-24T12:10:00+00:00",
        "evidence": {
            "previous_mac": "00:11:22:33:44:55",
            "is_gateway": True,
        },
    }
    rec = get_alert_recommendation(alert)
    assert "Urgent verification and escalation" in rec["summary"]
    assert "critical infrastructure" in rec["risk"].lower() or "gateway" in rec["risk"].lower()
    # Does not claim attack is confirmed
    assert "assum" in rec["caveat"].lower() or "benign" in rec["caveat"].lower()
    assert any("escalate" in s.lower() for s in rec["steps"])


def test_duplicate_gateway_medium():
    """4. MEDIUM + DUPLICATE_GATEWAY explicitly checks approved gateway failover and expected MAC."""
    alert = {
        "id": 4,
        "alert_type": "DUPLICATE_GATEWAY",
        "severity": "MEDIUM",
        "ip_address": "192.168.1.1",
        "mac_address": "00:50:56:c0:00:08",
        "evidence": {
            "trusted_macs": ["00:50:56:c0:00:01"],
            "claimed_mac": "00:50:56:c0:00:08",
        },
    }
    rec = get_alert_recommendation(alert)
    assert "failover" in rec["summary"].lower()
    assert "VRRP" in rec["caveat"] or "failover" in rec["caveat"]
    assert rec["comparison"]["previous_mac"] == "00:50:56:c0:00:01"


def test_duplicate_gateway_high():
    """5. HIGH + DUPLICATE_GATEWAY includes prompt validation and related-alert checks."""
    alert = {
        "id": 5,
        "alert_type": "DUPLICATE_GATEWAY",
        "severity": "HIGH",
        "ip_address": "192.168.1.1",
        "mac_address": "fa:16:3e:99:88:77",
        "evidence": {
            "previous_mac": "00:11:22:33:44:55",
        },
    }
    rec = get_alert_recommendation(alert)
    assert "Investigate" in rec["summary"]
    assert any("router" in s.lower() for s in rec["steps"])
    assert "Do NOT prematurely disconnect" in rec["avoid"][0]


def test_duplicate_gateway_critical():
    """6. CRITICAL + DUPLICATE_GATEWAY emphasizes urgent investigation, trusted gateway verification."""
    alert = {
        "id": 6,
        "alert_type": "DUPLICATE_GATEWAY",
        "severity": "CRITICAL",
        "ip_address": "192.168.1.1",
        "mac_address": "fa:16:3e:99:88:77",
        "evidence": {
            "gateway_ip": "192.168.1.1",
            "claimed_mac": "fa:16:3e:99:88:77",
            "trusted_macs": ["00:11:22:33:44:55"],
        },
    }
    rec = get_alert_recommendation(alert)
    assert "Urgently validate gateway" in rec["summary"]
    assert "Severe" in rec["risk"]
    assert any("escalate" in s.lower() or "notify" in s.lower() for s in rec["steps"])
    assert any("Do NOT" in a for a in rec["avoid"])


def test_flood_severities():
    """7. MEDIUM/HIGH/CRITICAL + FLOOD includes rate/window interpretation and legitimate burst causes."""
    base_flood = {
        "alert_type": "FLOOD",
        "ip_address": "192.168.1.55",
        "mac_address": "de:ad:be:ef:13:37",
        "evidence": {
            "packet_count": 25,
            "window_seconds": 2.0,
            "threshold": 10,
        },
    }

    # Medium
    m = get_alert_recommendation({**base_flood, "id": 7, "severity": "MEDIUM"})
    assert "legitimate burst" in m["summary"].lower()
    assert "25 packets" in m["meaning"]
    assert "2.0s" in m["meaning"]
    assert "NIC bonding" in m["caveat"] or "bootup" in m["caveat"]

    # High
    h = get_alert_recommendation({**base_flood, "id": 8, "severity": "HIGH"})
    assert "sustained" in h["summary"].lower()

    # Critical
    c = get_alert_recommendation({**base_flood, "id": 9, "severity": "CRITICAL"})
    assert "immediate investigation" in c["summary"].lower() or "escalate" in c["summary"].lower()


def test_missing_optional_fields():
    """8. Missing severity or missing optional fields do not crash the recommendation module."""
    alert_minimal = {
        "alert_type": "CONFLICT",
    }
    rec = get_alert_recommendation(alert_minimal)
    assert rec["severity"] == "UNCLASSIFIED"
    assert rec["alert_type"] == "CONFLICT"
    assert rec["comparison"]["target_ip"] == "Not available"
    assert rec["comparison"]["claimed_mac"] == "Not available"
    assert rec["comparison"]["has_comparison"] is False
    assert len(rec["steps"]) > 0


def test_unknown_severity_and_type():
    """9. Unknown severity/type yields safe fallback guidance."""
    alert_unknown = {
        "alert_type": "WEIRD_CUSTOM_RULE",
        "severity": "SUPER_EXTREME",
        "ip_address": "10.0.0.1",
        "mac_address": "00:00:00:00:00:00",
    }
    rec = get_alert_recommendation(alert_unknown)
    assert "Unclassified" in rec["risk"] or "review" in rec["summary"].lower()
    assert len(rec["steps"]) > 0
    assert len(rec["verification"]) > 0
    assert len(rec["avoid"]) > 0


def test_non_mutation():
    """10. Recommendation generation does not mutate the original alert data."""
    original = {
        "id": 10,
        "alert_type": "CONFLICT",
        "severity": "MEDIUM",
        "evidence": {"deep": {"value": 123}},
    }
    import copy
    snapshot = copy.deepcopy(original)
    _ = get_alert_recommendation(original)
    assert original == snapshot


def test_cross_alert_correlation():
    """11. Correlation correctly links alerts sharing IP, MAC, or time, and excludes self."""
    a1 = {
        "id": 101,
        "alert_type": "DUPLICATE_GATEWAY",
        "severity": "CRITICAL",
        "ip_address": "192.168.1.1",
        "mac_address": "aa:bb:cc:dd:ee:ff",
        "timestamp": "2026-10-24T12:00:00+00:00",
    }
    a2 = {
        "id": 102,
        "alert_type": "CONFLICT",
        "severity": "HIGH",
        "ip_address": "192.168.1.1",  # Same IP
        "mac_address": "11:22:33:44:55:66",
        "timestamp": "2026-10-24T12:00:15+00:00",  # Within 15s
    }
    a3 = {
        "id": 103,
        "alert_type": "FLOOD",
        "severity": "HIGH",
        "ip_address": "192.168.1.200",
        "mac_address": "aa:bb:cc:dd:ee:ff",  # Same MAC
        "timestamp": "2026-10-24T12:00:30+00:00",  # Within 30s
    }
    a4 = {
        "id": 104,
        "alert_type": "CONFLICT",
        "severity": "MEDIUM",
        "ip_address": "10.0.0.5",
        "mac_address": "00:00:00:11:11:11",
        "timestamp": "2026-10-24T14:00:00+00:00",  # Unrelated
    }

    all_alerts = [a1, a2, a3, a4]
    rec = get_alert_recommendation(a1, all_alerts=all_alerts)

    related = rec["related_alerts"]
    assert len(related) == 2  # a2 and a3
    # a1 should NOT correlate with itself
    assert not any(r["id"] == 101 for r in related)
    # a4 should not be in related
    assert not any(r["id"] == 104 for r in related)

    # Check reason strings
    r_ids = {r["id"]: r for r in related}
    assert any("Same Target IP" in reason for reason in r_ids[102]["reasons"])
    assert any("Same Claimed MAC" in reason for reason in r_ids[103]["reasons"])


def test_js_recommendations_node_parity():
    """12. Verify JavaScript recommendation engine mirrors Python implementation using Node.js."""
    import json
    import subprocess
    import shutil

    if not shutil.which("node"):
        pytest.skip("Node.js is not installed on this system.")

    test_cases = [
        {"id": 1, "alert_type": "CONFLICT", "severity": "MEDIUM", "ip_address": "192.168.1.50", "mac_address": "aa:bb:cc:dd:ee:01", "evidence": {"previous_mac": "aa:bb:cc:dd:ee:00"}},
        {"id": 2, "alert_type": "CONFLICT", "severity": "HIGH", "ip_address": "192.168.1.100", "mac_address": "aa:bb:cc:dd:ee:02", "evidence": {"previous_mac": "aa:bb:cc:dd:ee:99"}},
        {"id": 3, "alert_type": "CONFLICT", "severity": "CRITICAL", "ip_address": "192.168.1.1", "mac_address": "de:ad:be:ef:00:01", "evidence": {"is_gateway": True}},
        {"id": 4, "alert_type": "DUPLICATE_GATEWAY", "severity": "MEDIUM", "ip_address": "192.168.1.1", "mac_address": "00:50:56:c0:00:08", "evidence": {"trusted_macs": ["00:50:56:c0:00:01"]}},
        {"id": 5, "alert_type": "DUPLICATE_GATEWAY", "severity": "CRITICAL", "ip_address": "192.168.1.1", "mac_address": "fa:16:3e:99:88:77", "evidence": {"trusted_macs": ["00:11:22:33:44:55"]}},
        {"id": 6, "alert_type": "FLOOD", "severity": "HIGH", "ip_address": "192.168.1.55", "mac_address": "de:ad:be:ef:13:37", "evidence": {"packet_count": 25, "window_seconds": 2.0, "threshold": 10}},
        {"id": 7, "alert_type": "UNKNOWN_RULE", "severity": "LOW"},
    ]

    for tc in test_cases:
        py_rec = get_alert_recommendation(tc)

        # Run JS through node
        js_code = (
            f"const {{ getAlertRecommendation }} = require('./ui/static/js/recommendations.js');\n"
            f"const alert = {json.dumps(tc)};\n"
            f"console.log(JSON.stringify(getAlertRecommendation(alert)));"
        )
        res = subprocess.run(["node", "-e", js_code], capture_output=True, text=True, check=True)
        js_rec = json.loads(res.stdout)

        # Compare essential fields
        assert js_rec["summary"] == py_rec["summary"]
        assert js_rec["severity"] == py_rec["severity"]
        assert js_rec["alertType"] == py_rec["alert_type"]
        assert len(js_rec["steps"]) == len(py_rec["steps"])
        assert len(js_rec["verification"]) == len(py_rec["verification"])
        assert len(js_rec["avoid"]) == len(py_rec["avoid"])

