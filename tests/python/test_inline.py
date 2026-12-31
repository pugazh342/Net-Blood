"""Tests for the Phase 2 Suricata inline connector and /api/v1/ips/inline API."""

import pytest
from fastapi.testclient import TestClient

from ai_engine.main import app
from ai_engine.ips.inline import (
    InlineManager, RuleLibrary, enforcement_signal, eve_pipeline_config,
    get_inline, netblood_rules, parse_eve_ndjson, parse_rule_line,
    render_nftables_inline_rules, render_rule, render_suricata_yaml,
    suricatasc_command,
)
from ai_engine.ips.service import get_ips

SEVERE_EVE = (
    '{"timestamp":"2026-12-31T10:11:12.123456+0000","event_type":"alert",'
    '"flow_id":4242,"src_ip":"203.0.113.7","dest_ip":"10.0.0.14",'
    '"src_port":43000,"dest_port":80,"proto":"TCP",'
    '"alert":{"signature":"ET DOS Possible SYN Flood","signature_id":2000001,'
    '"severity":1,"category":"Attempted Denial of Service","action":"allowed"}}'
)
LOW_EVE = (
    '{"timestamp":"2026-12-31T10:11:13Z","event_type":"alert",'
    '"src_ip":"203.0.113.8","alert":{"signature":"Low","signature_id":2000002,"severity":3}}'
)


@pytest.fixture()
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def reset_state():
    get_ips().reset()
    manager = get_inline()
    manager.enabled = False
    manager.dry_run = True
    manager.fail_policy = "open"
    manager.queue_number = 0
    manager.min_severity = 2
    manager.rules = RuleLibrary()
    manager._save_rules()
    manager.last_ingest = {"parsed": 0, "invalid": 0, "signals": 0, "decisions": 0}
    yield


def test_inline_status_defaults_are_safe(client):
    status = client.get("/api/v1/ips/inline/status").json()
    assert status["enabled"] is False
    assert status["dry_run"] is True
    assert status["fail_policy"] == "open"
    assert status["queue_number"] == 0
    assert status["rule_count"] == 7
    assert "queue num 0 bypass" in status["nftables_rules"]
    assert "suricata -q 0" in status["suricata_yaml"]
    assert status["suricatasc_reload"] == ["suricatasc", "-c", "reload-rules"]
    rules = client.get("/api/v1/ips/inline/rules").json()
    assert all(rule["action"] == "alert" for rule in rules)
    assert all(rule["source"] == "netblood" for rule in rules)


def test_inline_config_validation(client):
    updated = client.post("/api/v1/ips/inline/config", json={
        "enabled": True, "fail_policy": "closed", "queue_number": 4, "dry_run": False,
    }).json()
    assert updated["enabled"] is True
    assert updated["fail_policy"] == "closed"
    assert "queue num 4\n" in updated["nftables_rules"]
    assert "bypass" not in updated["nftables_rules"].split("chain nb_inline")[1]

    bad_policy = client.post("/api/v1/ips/inline/config", json={
        "enabled": True, "fail_policy": "bogus", "queue_number": 4,
    })
    assert bad_policy.status_code == 400
    bad_queue = client.post("/api/v1/ips/inline/config", json={
        "enabled": True, "fail_policy": "open", "queue_number": 99999,
    })
    assert bad_queue.status_code == 400


def test_eve_parsing_signals_and_allowlist():
    events, invalid = parse_eve_ndjson(f"{SEVERE_EVE}\nnot-json\n{LOW_EVE}")
    assert len(events) == 2 and invalid == 1
    signal = enforcement_signal(events[0], 2, [], 1_000)
    assert signal["src_ip"] == "203.0.113.7"
    assert signal["severity"] == "CRITICAL"
    assert signal["rule_id"] == "SURICATA:2000001"
    assert signal["event_id"] == "eve:4242:2000001"
    assert signal["ts_ms"] > 1_700_000_000_000
    assert enforcement_signal(events[0], 2, ["203.0.113.0/24"], 1_000) is None
    assert enforcement_signal(events[0], 2, ["127.0.0.1"], 1_000) is not None
    assert enforcement_signal(events[1], 2, [], 1_000) is None


def test_eve_ingest_respects_enabled_and_dry_run(client):
    payload = {"events": f"{SEVERE_EVE}\nnot-json\n{LOW_EVE}"}
    client.post("/api/v1/ips/mode", json={"mode": "safe"})

    # Inline disabled: never enforces, returns simulated preview.
    result = client.post("/api/v1/ips/inline/eve", json=payload).json()
    assert result["parsed"] == 2 and result["invalid"] == 1
    assert len(result["signals"]) == 1
    assert result["enforced"] is False
    assert result["decisions"][0]["simulated"] is True
    assert client.get("/api/v1/ips/blocklist").json() == []

    # Inline enabled but dry-run: still simulated only.
    client.post("/api/v1/ips/inline/config", json={"enabled": True, "dry_run": True})
    result = client.post("/api/v1/ips/inline/eve", json=payload).json()
    assert result["enforced"] is False
    assert client.get("/api/v1/ips/blocklist").json() == []

    # Explicit opt-in: EVE signal flows into the IPS plane and blocks.
    client.post("/api/v1/ips/inline/config", json={"enabled": True, "dry_run": False})
    result = client.post("/api/v1/ips/inline/eve", json=payload).json()
    assert result["enforced"] is True
    assert any(d["state"] == "enforced" and d["target"] == "203.0.113.7" for d in result["decisions"])
    assert any(e["target"] == "203.0.113.7" for e in client.get("/api/v1/ips/blocklist").json())
    assert client.get("/api/v1/ips/status").json()["chain_valid"] is True


def test_inline_kill_switch_revokes_and_stops_eve_enforcement(client):
    client.post("/api/v1/ips/mode", json={"mode": "safe"})
    client.post("/api/v1/ips/inline/config", json={"enabled": True, "dry_run": False})
    client.post("/api/v1/ips/inline/eve", json={"events": SEVERE_EVE})
    assert client.get("/api/v1/ips/blocklist").json()

    client.post("/api/v1/ips/kill-switch", json={"engaged": True, "reason": "inline emergency"})
    assert client.get("/api/v1/ips/blocklist").json() == []
    result = client.post("/api/v1/ips/inline/eve", json={"events": SEVERE_EVE}).json()
    assert result["decisions"] == []


def test_rule_library_staging_validation_and_promotion(client):
    line = render_rule(netblood_rules("drop")[0])
    parsed = parse_rule_line(line)
    assert parsed["sid"] == 9_001_001
    assert parsed["action"] == "drop"

    # Invalid staged set (duplicate SID) must be rejected without mutating state.
    bad_stage = client.post("/api/v1/ips/inline/rules/stage", json={
        "rules": netblood_rules("drop") + [netblood_rules("drop")[0]],
    }).json()
    assert bad_stage["valid"] is False
    assert bad_stage["errors"]
    rejected = client.post("/api/v1/ips/inline/rules/promote", json={"staged": bad_stage})
    assert rejected.status_code == 400
    assert all(r["action"] == "alert" for r in client.get("/api/v1/ips/inline/rules").json())

    # Inline injection is rejected.
    injected = dict(netblood_rules("alert")[0])
    injected["message"] = 'bad"; drop ip any any -> any any (sid:1;'
    bad_rule = client.post("/api/v1/ips/inline/rules", json=injected)
    assert bad_rule.status_code == 400

    # Valid staged update promotes all 7 rules to drop and survives reload.
    updated = [{**rule, "action": "drop"} for rule in netblood_rules("alert")]
    good = client.post("/api/v1/ips/inline/rules/stage", json={"rules": updated}).json()
    assert good["valid"] is True
    promoted = client.post("/api/v1/ips/inline/rules/promote", json={"staged": good}).json()
    assert promoted["promoted"] == 7
    assert all(r["action"] == "drop" for r in client.get("/api/v1/ips/inline/rules").json())
    reloaded = InlineManager(get_ips())
    assert all(r["action"] == "drop" for r in reloaded.rules.list())

    # Staging from raw Suricata rule lines also works for non-conflicting SIDs.
    custom_line = (
        "alert tcp $EXTERNAL_NET any -> $HOME_NET 22 "
        '(msg:"Net-Blood custom SSH probe"; flow:stateless; '
        "threshold:type threshold, track by_src, count 5, seconds 10; "
        "classtype:attempted-recon; sid:9100999; rev:1; priority:2;)"
    )
    lines_stage = client.post("/api/v1/ips/inline/rules/stage", json={
        "lines": custom_line, "source": "custom",
    }).json()
    assert lines_stage["valid"] is True
    assert lines_stage["staged"][0]["sid"] == 9100999

    # Toggle and action endpoints plus audit chain validity.
    toggled = client.post("/api/v1/ips/inline/rules/NB-1001/toggle", json={"enabled": False}).json()
    assert toggled["enabled"] is False
    switched = client.post("/api/v1/ips/inline/rules/NB-1001/action", json={"action": "alert"}).json()
    assert switched["action"] == "alert"
    assert client.get("/api/v1/ips/status").json()["chain_valid"] is True


def test_config_generators():
    open_rules = render_nftables_inline_rules(3, "open")
    closed_rules = render_nftables_inline_rules(3, "closed")
    assert "queue num 3 bypass" in open_rules
    assert "queue num 3\n" in closed_rules
    assert "queue num 3 bypass" not in closed_rules
    assert "eve-log" in render_suricata_yaml(3, "/var/log/suricata/eve.json")
    assert suricatasc_command("reload-rules") == ["suricatasc", "-c", "reload-rules"]
    assert "netblood.eve.alerts" in eve_pipeline_config("nats://127.0.0.1:4222", "netblood.eve.alerts")
