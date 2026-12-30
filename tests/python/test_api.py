from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from ai_engine.main import app


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_health_and_live_stats(client):
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "healthy"
    stats = client.get("/api/stats/live").json()
    assert stats["total_flows"] > 0
    assert len(stats["chart_data"]) == 60
    assert stats["capture_status"] in {"active", "stopped"}


def test_capture_controls(client):
    assert client.post("/api/stop").json()["capture_status"] == "stopped"
    assert client.get("/api/health").json()["capture_status"] == "stopped"
    assert client.post("/api/start").json()["capture_status"] == "active"


def test_single_prediction(client):
    response = client.post("/api/predict", json={"flow_id": "test-flow", "features": [0.0] * 54})
    assert response.status_code == 200
    body = response.json()
    assert body["flow_id"] == "test-flow"
    assert body["attack_type"] == "Benign"
    assert len(body["probabilities"]) == 8


def test_invalid_prediction_returns_400(client):
    response = client.post("/api/predict", json={"flow_id": "bad-flow", "features": [1.0, 2.0]})
    assert response.status_code == 400
    assert "54" in response.json()["detail"]


def test_batch_prediction(client):
    response = client.post("/api/predict/batch", json={"flows": [{"flow_id": "one", "features": [0.0] * 54}]})
    assert response.status_code == 200
    assert response.json()[0]["flow_id"] == "one"


def test_alert_acknowledgement_and_report(client):
    alerts = client.get("/api/alerts/recent?limit=5").json()
    assert alerts
    alert_id = next(alert["id"] for alert in alerts if not alert["acknowledged"])
    acknowledged = client.post(f"/api/alerts/{alert_id}/ack")
    assert acknowledged.status_code == 200
    assert acknowledged.json()["acknowledged"] is True
    report = client.get("/api/report?format=csv")
    assert report.status_code == 200
    assert report.headers["content-type"].startswith("text/csv")
    assert "severity,source,destination" in report.text


def test_report_date_range_and_validation(client):
    today = datetime.now(timezone.utc).date().isoformat()
    current = client.get(f"/api/report?format=csv&start={today}&end={today}")
    assert current.status_code == 200
    assert len(current.text.strip().splitlines()) > 1
    empty = client.get("/api/report?format=csv&start=2000-01-01&end=2000-01-02")
    assert empty.status_code == 200
    assert len(empty.text.strip().splitlines()) == 1
    invalid = client.get("/api/report?format=csv&start=not-a-date")
    assert invalid.status_code == 400
