import pytest
from fastapi.testclient import TestClient

from ai_engine.main import _RATE_BUCKETS, app


@pytest.fixture()
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_open_by_default(client, monkeypatch):
    monkeypatch.delenv("AI_NIDS_API_KEY", raising=False)
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/stats/live").status_code == 200


def test_api_key_enforced_when_configured(client, monkeypatch):
    monkeypatch.setenv("AI_NIDS_API_KEY", "secret-key")

    # Health stays open for orchestration probes.
    assert client.get("/api/health").status_code == 200

    # Everything else under /api requires the key.
    assert client.get("/api/stats/live").status_code == 401
    assert client.get("/api/stats/live", headers={"X-API-Key": "wrong"}).status_code == 401

    # Both supported header forms work.
    assert client.get("/api/stats/live", headers={"X-API-Key": "secret-key"}).status_code == 200
    assert client.get(
        "/api/stats/live", headers={"Authorization": "Bearer secret-key"}
    ).status_code == 200


def test_rate_limit_is_opt_in(client, monkeypatch):
    monkeypatch.delenv("AI_NIDS_API_KEY", raising=False)
    monkeypatch.setenv("AI_NIDS_RATE_LIMIT_PER_MIN", "2")
    _RATE_BUCKETS.clear()

    headers = {"X-API-Key": "rate-limit-test-identity"}
    assert client.get("/api/health", headers=headers).status_code == 200
    assert client.get("/api/health", headers=headers).status_code == 200
    third = client.get("/api/health", headers=headers)
    assert third.status_code == 429
    assert "Retry-After" in third.headers
