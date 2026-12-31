"""Tests for the Phase-1 IPS enforcement subsystem and /api/v1/ips API."""

import pytest
from fastapi.testclient import TestClient

from ai_engine.main import app
from ai_engine.ips.service import get_ips
from ai_engine.ips.core import cidr_contains, AuditLog


@pytest.fixture()
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def reset_ips_state():
    get_ips().reset()
    yield


def syn_payload(source_ip: str = "203.0.113.7") -> dict:
    features = [0.0] * 54
    features[1] = 200.0
    features[30] = 200.0
    features[33] = 1.0
    return {
        "flow_id": f"ips-{source_ip}",
        "features": features,
        "src_ip": source_ip,
        "dst_ip": "10.0.0.14",
        "src_port": 43000,
        "dst_port": 80,
        "protocol": "TCP",
    }


def test_status_defaults_to_ids_with_seed_policy(client):
    status = client.get("/api/v1/ips/status").json()
    assert status["mode"] == "ids"
    assert status["adapter"] == "dry-run"
    assert status["counts"]["policies"] >= 1
    assert "127.0.0.1" in status["protected"]


def test_mode_switch_is_persisted(client):
    assert client.post("/api/v1/ips/mode", json={"mode": "monitor"}).json()["mode"] == "monitor"
    assert client.get("/api/v1/ips/status").json()["mode"] == "monitor"
    bad = client.post("/api/v1/ips/mode", json={"mode": "nope"})
    assert bad.status_code == 400 and "error" in bad.json()
    gated = client.post("/api/v1/ips/mode", json={"mode": "ai"})
    assert gated.status_code == 400 and "shadow-validation" in gated.json()["error"]


def test_monitor_mode_simulates_without_blocking(client):
    client.post("/api/v1/ips/mode", json={"mode": "monitor"})
    response = client.post("/api/predict", json=syn_payload("203.0.113.11"))
    assert response.status_code == 200

    decisions = client.get("/api/v1/ips/decisions").json()
    assert decisions, "monitor mode should record a simulated decision"
    decision = decisions[0]
    assert decision["simulated"] is True
    assert decision["state"] == "simulated"
    assert decision["target"] == "203.0.113.11"

    assert client.get("/api/v1/ips/blocklist").json() == []
    audit = client.get("/api/v1/ips/audit").json()
    assert any(event["kind"] == "would_block" for event in audit)


def test_safe_mode_enforces_block_and_adapter_records(client):
    ips = get_ips()
    client.post("/api/v1/ips/mode", json={"mode": "safe"})
    client.post("/api/predict", json=syn_payload("203.0.113.22"))

    blocklist = client.get("/api/v1/ips/blocklist").json()
    assert any(entry["target"] == "203.0.113.22" for entry in blocklist)

    decisions = client.get("/api/v1/ips/decisions").json()
    enforced = [d for d in decisions if d["target"] == "203.0.113.22"]
    assert enforced and enforced[0]["state"] == "enforced"

    # The dry-run firewall adapter recorded the action.
    assert any(target == "203.0.113.22" for target, _ in ips.adapter.applied)

    # Revoke removes the logical block and calls unblock.
    revoked = client.post("/api/v1/ips/blocklist/revoke", json={"target": "203.0.113.22"}).json()
    assert revoked["revoked"] is True
    assert not any(e["target"] == "203.0.113.22" for e in client.get("/api/v1/ips/blocklist").json())
    assert "203.0.113.22" in ips.adapter.revoked


def test_allowlisted_cidr_is_never_blocked(client):
    client.post("/api/v1/ips/allowlist", json={"target": "203.0.113.0/24", "reason": "test range"})
    client.post("/api/v1/ips/mode", json={"mode": "safe"})
    client.post("/api/predict", json=syn_payload("203.0.113.33"))

    assert client.get("/api/v1/ips/blocklist").json() == []
    assert client.get("/api/v1/ips/decisions").json() == []


def test_kill_switch_clears_blocks_and_stops_enforcement(client):
    client.post("/api/v1/ips/mode", json={"mode": "safe"})
    client.post("/api/predict", json=syn_payload("203.0.113.44"))
    assert client.get("/api/v1/ips/blocklist").json()

    engaged = client.post("/api/v1/ips/kill-switch", json={"engaged": True, "reason": "test"}).json()
    assert engaged["kill_switch"]["engaged"] is True
    assert engaged["mode"] == "ids"
    assert client.get("/api/v1/ips/blocklist").json() == []

    # Even new attacks produce no NEW decisions while the switch is engaged
    # (prior decisions remain as append-only history).
    before = len(client.get("/api/v1/ips/decisions").json())
    client.post("/api/predict", json=syn_payload("203.0.113.55"))
    decisions = client.get("/api/v1/ips/decisions").json()
    assert len(decisions) == before
    assert all(d["target"] != "203.0.113.55" for d in decisions)

    released = client.post("/api/v1/ips/kill-switch", json={"engaged": False}).json()
    assert released["kill_switch"]["engaged"] is False
    assert released["mode"] == "ids"


def test_manual_block_and_audit_chain(client):
    result = client.post("/api/v1/ips/blocklist", json={
        "target": "198.51.100.60", "ttl_seconds": 120, "reason": "manual test",
    }).json()
    assert result["target"] == "198.51.100.60"
    assert any(e["target"] == "198.51.100.60" for e in client.get("/api/v1/ips/blocklist").json())

    audit = client.get("/api/v1/ips/audit").json()
    assert audit and audit[0]["hash"]
    status = client.get("/api/v1/ips/status").json()
    assert status["chain_valid"] is True


def test_policy_toggle_and_upsert(client):
    policies = client.get("/api/v1/ips/policies").json()
    policy_id = policies[0]["id"]
    toggled = client.post(f"/api/v1/ips/policies/{policy_id}/toggle", json={"enabled": False}).json()
    assert toggled["enabled"] is False

    new_policy = {
        "id": "pol-test", "name": "Test policy", "enabled": True,
        "rule_ids": ["PORT_SCAN"], "min_severity": "HIGH", "ttl_seconds": 60,
        "actions": [{"action": "block_src", "ttl_seconds": 60}],
    }
    saved = client.post("/api/v1/ips/policies", json=new_policy).json()
    assert saved["id"] == "pol-test"
    assert any(p["id"] == "pol-test" for p in client.get("/api/v1/ips/policies").json())


def test_manual_block_rolls_back_on_adapter_failure(client):
    ips = get_ips()
    original_adapter = ips.adapter

    class FailingAdapter:
        name = "failing"

        def block(self, target, ttl_seconds):
            raise RuntimeError("simulated firewall failure")

        def unblock(self, target):
            return None

    ips.adapter = FailingAdapter()
    try:
        decision = client.post("/api/v1/ips/blocklist", json={
            "target": "198.51.100.99", "ttl_seconds": 60,
        }).json()
        assert decision["state"] == "failed"
        assert client.get("/api/v1/ips/blocklist").json() == []
    finally:
        ips.adapter = original_adapter


def test_cidr_helper_and_audit_tamper_detection():
    assert cidr_contains("10.0.0.0/8", "10.20.30.40")
    assert not cidr_contains("10.0.0.0/8", "192.168.1.1")

    log = AuditLog()
    log.append(1, "system", "block", "ok", target="1.2.3.4")
    assert log.verify_chain()
    log.events[0]["result"] = "tampered"
    assert not log.verify_chain()
