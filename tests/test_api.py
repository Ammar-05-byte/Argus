"""TEST-006: Unit tests for Flask REST API and dashboard endpoints."""

from datetime import datetime, timezone

import pytest

from core.engine import ArgusEngine
from core.models import Alert
from ui.web import create_app


@pytest.fixture
def app_client(test_config, test_db):
    engine = ArgusEngine(config=test_config, database=test_db)
    app = create_app(engine)
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client, engine


def test_api_health(app_client):
    client, _ = app_client
    res = client.get("/api/v1/health")
    assert res.status_code == 200
    data = res.get_json()
    assert data["passive_only"] is True
    assert "metrics" in data
    assert "status" in data


def test_dashboard_index(app_client):
    client, _ = app_client
    res = client.get("/")
    assert res.status_code == 200
    assert b"ARGUS" in res.data
    assert b"PASSIVE ONLY" in res.data
    assert b"light-theme" in res.data
    assert b"guidance-drawer" in res.data
    assert b"recommendations.js" in res.data
    assert b"Action" in res.data


def test_api_bindings_empty_and_populated(app_client):
    client, engine = app_client

    # Empty initially
    res = client.get("/api/v1/bindings")
    assert res.status_code == 200
    data = res.get_json()
    assert data["total"] == 0
    assert data["items"] == []

    # Insert a binding
    now = datetime.now(timezone.utc)
    engine.database.upsert_binding("192.168.1.100", "aa:bb:cc:dd:ee:ff", now)

    res = client.get("/api/v1/bindings")
    data = res.get_json()
    assert data["total"] == 1
    assert data["items"][0]["ip_address"] == "192.168.1.100"
    assert data["items"][0]["mac_address"] == "aa:bb:cc:dd:ee:ff"

    # Search filter
    res_search = client.get("/api/v1/bindings?search=192.168")
    assert len(res_search.get_json()["items"]) == 1

    res_no_match = client.get("/api/v1/bindings?search=10.0.0")
    assert len(res_no_match.get_json()["items"]) == 0


def test_api_alerts_and_filters(app_client):
    client, engine = app_client
    now = datetime.now(timezone.utc)

    alert = Alert(
        id=None,
        alert_type="CONFLICT",
        severity="HIGH",
        description="Test Conflict",
        timestamp=now,
        ip_address="192.168.1.50",
        mac_address="00:11:22:33:44:55",
        evidence={"reason": "test"},
    )
    engine.database.record_alert(alert)

    res = client.get("/api/v1/alerts")
    assert res.status_code == 200
    data = res.get_json()
    assert data["total"] == 1
    assert data["items"][0]["alert_type"] == "CONFLICT"

    # Filter by severity
    res_high = client.get("/api/v1/alerts?severity=HIGH")
    assert len(res_high.get_json()["items"]) == 1

    res_low = client.get("/api/v1/alerts?severity=LOW")
    assert len(res_low.get_json()["items"]) == 0


def test_api_invalid_query_params(app_client):
    client, _ = app_client
    res = client.get("/api/v1/bindings?limit=invalid")
    assert res.status_code == 400
    assert "error" in res.get_json()
