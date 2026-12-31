"""Phase 3 enterprise control-plane tests: auth, RBAC, tenants, fleet, bus, SIEM."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from typing import Any

import pytest
from fastapi.testclient import TestClient

from ai_engine.enterprise.auth import (
    AuthenticationError,
    OidcVerifier,
    b64url_decode,
    b64url_encode,
    generate_api_key,
    hash_api_key,
    hash_password,
    mint_jwt,
    rsa_pkcs1v15_sha256_verify,
    verify_jwt,
    verify_rs256_jws,
    verify_password,
)
from ai_engine.enterprise.bus import Event, EventBus, EventBusError, NatsCoreSink, WebhookSink
from ai_engine.enterprise.rbac import (
    AuthorizationError,
    PERMISSIONS,
    Principal,
    authorize,
    can,
    effective_permissions,
)
from ai_engine.enterprise.service import EnterpriseError, EnterpriseService
from ai_engine.enterprise.siem import SiemDispatcher, SiemError, format_cef, format_syslog, redact_config
from ai_engine.enterprise.store import EnterpriseStore


def fresh_store() -> EnterpriseStore:
    return EnterpriseStore()


def fresh_service() -> EnterpriseService:
    return EnterpriseService(store=fresh_store(), bus=EventBus())


def bootstrap_admin(service: EnterpriseService, monkeypatch: pytest.MonkeyPatch,
                    tenant_id: str = "default") -> tuple[Principal, str]:
    token = "bootstrap-test-token-0123456789"
    monkeypatch.setenv("AI_NIDS_BOOTSTRAP_TOKEN", token)
    monkeypatch.setenv("AI_NIDS_JWT_SECRET", "unit-test-jwt-secret-at-least-16-chars")
    service.bootstrap(token, "admin@example.test", "correct-horse-battery", tenant_id=tenant_id)
    user = service.store.get_user_by_email("admin@example.test")
    assert user is not None
    principal = Principal(user["id"], tenant_id, ("platform_admin",), is_platform=True)
    return principal, token


# ------------------------------------------------------------------ RBAC & auth
def test_rbac_permissions_and_tenant_boundaries():
    viewer = Principal("u1", "tenant-a", ("viewer",))
    analyst = Principal("u2", "tenant-a", ("analyst",))
    platform = Principal("u3", "default", ("platform_admin",), is_platform=True)

    assert "alert:read" in effective_permissions(["viewer"])
    assert "ips:block" not in effective_permissions(["viewer"])
    assert "ips:block" in effective_permissions(["analyst"])
    assert can(viewer, "alert:read")
    assert not can(viewer, "ips:block")
    assert not can(viewer, "sensor:admin", "tenant-b")
    assert not can(analyst, "user:admin", "tenant-a")
    with pytest.raises(AuthorizationError, match="missing required permission"):
        authorize(analyst, "user:admin")
    with pytest.raises(AuthorizationError, match="cross-tenant"):
        authorize(analyst, "alert:read", "tenant-b")
    with pytest.raises(AuthorizationError, match="unknown permission"):
        authorize(platform, "root:everything")
    assert can(platform, "tenant:admin", "tenant-b")
    assert len(PERMISSIONS) >= 20


def test_password_and_api_key_hashing():
    encoded = hash_password("correct-horse-battery")
    assert encoded.startswith("pbkdf2_sha256$")
    assert verify_password("correct-horse-battery", encoded)
    assert not verify_password("wrong-password", encoded)
    assert not verify_password("correct-horse-battery", "bogus")
    with pytest.raises(AuthenticationError):
        hash_password("short")
    plaintext, digest = generate_api_key()
    assert plaintext.startswith("nbk_")
    assert digest == hash_api_key(plaintext)
    assert digest != hash_api_key(plaintext + "x")


def test_jwt_mint_verify_and_forgery_rejection():
    secret = "long-enough-local-jwt-secret"
    token = mint_jwt("user-1", "tenant-a", ["analyst"], secret, scopes=["sensor:read"])
    claims = verify_jwt(token, secret)
    assert claims["sub"] == "user-1"
    assert claims["tid"] == "tenant-a"
    assert claims["roles"] == ["analyst"]
    assert claims["scopes"] == ["sensor:read"]
    assert verify_jwt(token, secret)["exp"] > time.time()

    with pytest.raises(AuthenticationError, match="signature"):
        verify_jwt(token[:-2] + "AA", secret)
    with pytest.raises(AuthenticationError):
        verify_jwt(token, "different-secret-at-least-16-chars")
    with pytest.raises(AuthenticationError, match="issuer"):
        verify_jwt(token, secret, issuer="other")
    with pytest.raises(AuthenticationError, match="audience"):
        verify_jwt(token, secret, audience="other")
    expired = mint_jwt("user-1", "tenant-a", [], secret, now=time.time() - 3600, ttl_seconds=10)
    with pytest.raises(AuthenticationError, match="expired"):
        verify_jwt(expired, secret)
    header, payload, sig = token.split(".")
    alg_none = f"{b64url_encode(json.dumps({'alg': 'none', 'typ': 'JWT'}).encode())}.{payload}.{sig}"
    with pytest.raises(AuthenticationError, match="algorithm"):
        verify_jwt(alg_none, secret)
    with pytest.raises(AuthenticationError, match="malformed"):
        verify_jwt("not-a-jwt", secret)


def _rsa_keypair(bits: int = 2048) -> tuple[int, int, int]:
    """Small stdlib RSA key generator for RS256 OIDC signature tests."""
    def is_prime(n: int) -> bool:
        if n < 2 or n % 2 == 0:
            return n == 2
        d, s = n - 1, 0
        while d % 2 == 0:
            d //= 2
            s += 1
        for base in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            x = pow(base, d, n)
            if x in (1, n - 1):
                continue
            for _ in range(s - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    def rand_odd(k: int) -> int:
        # Top two bits set guarantees n = p*q has exactly 2048 bits.
        return secrets.randbits(k) | (3 << (k - 2)) | 1

    e = 65537
    while True:
        p = rand_odd(bits // 2)
        if is_prime(p) and (p - 1) % e != 0:
            break
    while True:
        q = rand_odd(bits // 2)
        if q != p and is_prime(q) and (q - 1) % e != 0:
            break
    n = p * q
    d = pow(e, -1, (p - 1) * (q - 1))
    return n, e, d


def test_oidc_rs256_jwks_and_alg_confusion_rejection(monkeypatch: pytest.MonkeyPatch):
    n, e, d = _rsa_keypair()
    k = (n.bit_length() + 7) // 8
    jwks = {"keys": [{"kty": "RSA", "alg": "RS256", "kid": "kid-1",
                      "n": b64url_encode(n.to_bytes(k, "big")), "e": b64url_encode(e.to_bytes(3, "big"))}]}
    discovery = {
        "issuer": "https://idp.example.test",
        "jwks_uri": "https://idp.example.test/jwks",
    }
    header = b64url_encode(json.dumps({"alg": "RS256", "kid": "kid-1", "typ": "JWT"}).encode())
    payload = b64url_encode(json.dumps({
        "sub": "oidc-user", "iss": "https://idp.example.test", "aud": "netblood-api",
        "exp": int(time.time()) + 600, "tid": "tenant-x", "roles": ["analyst"],
    }).encode())
    signing_input = f"{header}.{payload}".encode()
    digest = hashlib.sha256(signing_input).digest()
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + digest
    ps_len = k - 3 - len(digest_info)
    em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info
    sig = pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")
    token = f"{header}.{payload}.{b64url_encode(sig)}"

    assert rsa_pkcs1v15_sha256_verify(sig, signing_input, n, e)
    claims = verify_rs256_jws(token, jwks, required_kid="kid-1")
    assert claims["sub"] == "oidc-user"

    verifier = OidcVerifier("https://idp.example.test", "netblood-api")
    monkeypatch.setattr(OidcVerifier, "_fetch_json", lambda _self, url: discovery if url.endswith("openid-configuration") else jwks)
    principal = verifier.verify(token)
    assert principal.auth_method == "oidc"
    assert principal.tenant_id == "tenant-x"
    assert "analyst" in principal.roles

    # HS256 confusion must fail against an RSA JWKS.
    import hmac
    forged_sig = hmac.new(b"attacker-secret", signing_input, hashlib.sha256).digest()
    hs_header = b64url_encode(json.dumps({"alg": "HS256", "kid": "kid-1"}).encode())
    forged = f"{hs_header}.{payload}.{b64url_encode(forged_sig)}"
    with pytest.raises(AuthenticationError, match="algorithm"):
        verify_rs256_jws(forged, jwks)


# ------------------------------------------------------------------ event bus
def test_event_bus_tenant_isolation_and_fail_open_sinks():
    bus = EventBus()
    received: list[Event] = []
    bus.subscribe(received.append, tenant_id="tenant-a")

    class BrokenSink:
        def __init__(self) -> None:
            self.calls = 0

        def publish(self, event: Event) -> None:
            self.calls += 1
            raise RuntimeError("broker offline")

    broken = BrokenSink()
    bus.add_sink(broken)
    bus.publish("detection.alert", "tenant-a", {"severity": "HIGH"})
    bus.publish("detection.alert", "tenant-b", {"severity": "HIGH"})
    assert len(received) == 1
    assert received[0].tenant_id == "tenant-a"
    assert broken.calls == 2
    assert bus.snapshot()["external_failed"] == 2
    assert bus.snapshot()["published"] == 2
    assert len(bus.history("tenant-a")) == 1
    assert len(bus.history("tenant-b")) == 1
    assert len(bus.history("tenant-a", event_type="ips.decision")) == 0
    with pytest.raises(EventBusError):
        bus.publish("not.a.valid.type", "tenant-a", {})
    with pytest.raises(EventBusError):
        bus.publish("detection.alert", "", {})


def test_nats_and_webhook_sink_formatting():
    sink = NatsCoreSink("nats://127.0.0.1:4222", "netblood")
    assert sink.subject(Event("e1", "detection.alert", "tenant-a", 1, "test", {})) == "netblood.tenant-a.detection_alert"
    assert sink.subject(Event("e2", "detection.alert", "bad tenant", 1, "test", {})) == "netblood.bad_tenant.detection_alert"
    assert sink._host_port() == ("127.0.0.1", 4222)
    webhook = WebhookSink("https://collector.example.test/events", token="tok")
    assert webhook.url.startswith("https://")
    assert webhook.token == "tok"


# ------------------------------------------------------------------ SIEM
def test_siem_formatters_and_redaction():
    event = Event(
        event_id="evt-1", event_type="detection.alert", tenant_id="tenant-a", ts=1_700_000_000_000,
        producer="detection-engine", data={"severity": "CRITICAL", "src_ip": "198.51.100.10",
                                           "dst_ip": "10.0.0.5", "attack_type": "DDoS | UDP=1"},
    )
    cef = format_cef(event)
    assert cef.startswith("CEF:0|Net-Blood|")
    assert "severity" not in cef.lower() or "9|" in cef
    assert "DDoS \\| UDP\\=1" in cef
    syslog = format_syslog(event, host="sensor-1")
    assert syslog.startswith("<131>1 ")
    assert "sensor-1 netblood-control-plane evt-1" in syslog
    assert "198.51.100.10" in syslog

    redacted = redact_config({"url": "https://splunk.example.test:8088/services/collector?token=abc",
                              "token": "SUPERSECRET", "index": "netblood"})
    assert redacted["token"] == "[redacted]"
    assert "token=abc" not in redacted["url"]
    assert redacted["index"] == "netblood"


def test_siem_dispatcher_json_file_and_path_traversal_guard(tmp_path, monkeypatch):
    store = fresh_store()
    monkeypatch.setenv("AI_NIDS_SIEM_EXPORT_DIR", str(tmp_path))
    store.upsert_integration("tenant-a", "int-file", "json_file", "local", {"path": "alerts.jsonl"}, "enabled")
    dispatcher = SiemDispatcher(store)
    event = Event("evt-2", "ips.decision", "tenant-a", 1_700_000_000_000, "ips", {"action": "block"})
    assert dispatcher.dispatch(event)["sent"] == 1
    lines = (tmp_path / "alerts.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert json.loads(lines[0])["event_id"] == "evt-2"

    store.upsert_integration("tenant-a", "int-bad", "json_file", "escape", {"path": "../../outside.jsonl"}, "enabled")
    stats = dispatcher.dispatch(event)
    assert stats["failed"] >= 1
    assert not (tmp_path.parent / "outside.jsonl").exists()

    from ai_engine.enterprise.siem import validate_destination

    with pytest.raises(SiemError, match="cleartext"):
        validate_destination("http://example.test/hook")
    with pytest.raises(SiemError, match="credentials"):
        validate_destination("https://user:pw@example.test/hook")
    monkeypatch.setenv("AI_NIDS_SIEM_ALLOW_HTTP", "1")
    validate_destination("http://127.0.0.1:9999/hook")


# ------------------------------------------------------------------ service & store
def test_bootstrap_login_tenants_users_and_api_keys(monkeypatch):
    service = fresh_service()
    assert service.bootstrap_status()["bootstrap_available"] is False
    admin, token = bootstrap_admin(service, monkeypatch)
    assert service.bootstrap_status()["platform_admin_exists"] is True
    with pytest.raises(EnterpriseError, match="single-use"):
        service.bootstrap(token, "other@example.test", "another-long-password")
    with pytest.raises(AuthenticationError, match="invalid credentials"):
        service.login("admin@example.test", "wrong-password")
    session = service.login("admin@example.test", "correct-horse-battery")
    assert service.authenticate(f"Bearer {session['access_token']}").tenant_id == "default"

    acme = service.create_tenant(admin, "acme", "Acme Corp")
    assert acme["id"] == "acme"
    analyst = service.create_user(admin, "acme", "analyst@acme.test", "acme-analyst-password", ["analyst"])
    analyst_token = service.auth.login("analyst@acme.test", "acme-analyst-password")
    analyst_principal = service.authenticate(f"Bearer {analyst_token}")
    assert analyst_principal.tenant_id == "acme"
    with pytest.raises(AuthorizationError, match="cross-tenant"):
        service.require(analyst_principal, "alert:read", "default")
    with pytest.raises(AuthorizationError, match="missing required permission"):
        service.require(analyst_principal, "user:admin")
    assert service.set_user_status(admin, "acme", analyst["id"], "disabled")["status"] == "disabled"
    with pytest.raises(AuthenticationError):
        service.auth.login("analyst@acme.test", "acme-analyst-password")

    # Admin creates API key for the analyst (analyst cannot create API keys)
    key = service.create_api_key(admin, "acme", "sensor-ingest", ["sensor:read"])
    assert key["api_key"].startswith("nbk_")
    stored = service.store.list_api_keys("acme")[0]
    assert "api_key" not in stored
    assert stored["key_hash"] == hash_api_key(key["api_key"])
    key_principal = service.authenticate("", key["api_key"])
    assert key_principal.tenant_id == "acme"
    assert "sensor:read" in key_principal.effective_permissions()
    # Admin revokes the key
    assert service.revoke_api_key(admin, "acme", key["id"])["status"] == "revoked"
    with pytest.raises(AuthenticationError):
        service.authenticate("", key["api_key"])

    # Test escalation prevention: soc_manager has user:admin but not platform:admin
    soc_manager = service.create_user(admin, "acme", "manager@acme.test", "manager-strong-password", ["soc_manager"])
    manager_token = service.auth.login("manager@acme.test", "manager-strong-password")
    manager_principal = service.authenticate(f"Bearer {manager_token}")
    with pytest.raises(EnterpriseError, match="escalation|not held"):
        service.create_api_key(manager_principal, "acme", "escalate", ["platform:admin"])


def test_fleet_enrollment_commands_config_release_and_audit_chain(monkeypatch):
    service = fresh_service()
    admin, _ = bootstrap_admin(service, monkeypatch)
    service.create_tenant(admin, "acme", "Acme")
    service.create_user(admin, "acme", "soc@acme.test", "soc-long-password", ["soc_manager"])
    soc = service.authenticate("Bearer " + service.auth.login("soc@acme.test", "soc-long-password"))

    group = service.create_group(soc, "acme", "grp-edge", "Edge sensors", topology="inline", inline=True, fail_policy="open")
    assert group["inline"] is True
    with pytest.raises(EnterpriseError, match="inline"):
        service.create_group(soc, "acme", "grp-bad", "Bad", topology="passive", inline=True)

    enrolled = service.preenroll_sensor(soc, "acme", "sensor-1", "Branch 1", group_id="grp-edge", os_name="linux")
    token = enrolled.pop("enrollment_token")
    assert token.startswith("nbt_")
    assert enrolled["enrollment_token_hash"] == hashlib.sha256(token.encode("utf-8")).hexdigest()
    assert enrolled["enrollment_token_hash"] != token
    with pytest.raises(AuthenticationError):
        service.sensor_heartbeat("acme", "sensor-1", "wrong-token")
    heartbeat = service.sensor_heartbeat("acme", "sensor-1", token, version="1.2.0")
    assert heartbeat["status"] == "online"

    service.store.mark_stale_sensors("acme", int(time.time() * 1000) + 200_000)
    assert service.list_sensors(soc, "acme")[0]["status"] == "stale"
    service.sensor_heartbeat("acme", "sensor-1", token)

    command = service.issue_command(soc, "acme", "sensor-1", "config_reload", {"reason": "test"})
    assert command["status"] == "pending"
    with pytest.raises(EnterpriseError, match="unsupported command"):
        service.issue_command(soc, "acme", "sensor-1", "rm_rf", {})
    acked = service.ack_command("acme", "sensor-1", token, command["id"], {"status": "applied"})
    assert acked["status"] == "applied"

    release = service.publish_config_release(soc, "acme", {"mode": "ids", "dry_run": True})
    assert release["config_hash"]
    assert len(release["commands"]) == 1
    assert release["commands"][0]["kind"] == "policy_sync"

    service.upsert_integration(soc, "acme", "int-1", "splunk_hec", "Splunk",
                               {"url": "https://splunk.example.test", "token": "SECRET-TOKEN"}, "disabled")
    integrations = service.list_integrations(soc, "acme")
    assert integrations[0]["config"]["token"] == "[redacted]"

    report = service.create_report(soc, "acme", "rpt-1", "Weekly", "weekly", "csv", ["soc@acme.test"], {})
    assert report["schedule"] == "weekly"
    media, body = service.render_report(soc, "acme", "csv")
    assert media == "text/csv"
    assert body.startswith("id,timestamp,severity")
    media_json, body_json = service.render_report(soc, "acme", "json")
    assert json.loads(body_json)["tenant_id"] == "acme"

    audit = service.list_audit(soc, "acme")
    assert audit["chain_valid"] is True
    assert len(audit["entries"]) >= 7
    actions = {entry["action"] for entry in audit["entries"]}
    assert {"sensor.enroll", "sensor.command", "config.release", "integration.upsert", "report.create", "report.render"}.issubset(actions)
    assert service.bus.history("acme")

    # Tampering with an audit row must break the hash chain.
    with service.store.lock:
        row = service.store.connection.execute(
            "SELECT seq FROM ent_audit WHERE tenant_id='acme' ORDER BY seq ASC LIMIT 1"
        ).fetchone()
        assert row is not None
        service.store.connection.execute("UPDATE ent_audit SET detail='tampered' WHERE seq=?", (row["seq"],))
        service.store.connection.commit()
    assert service.list_audit(soc, "acme")["chain_valid"] is False


def test_backup_export_import_and_rate_limit(monkeypatch):
    service = fresh_service()
    admin, _ = bootstrap_admin(service, monkeypatch)
    service.create_tenant(admin, "acme", "Acme")
    bundle = service.export_backup(admin, "acme")
    assert bundle["tenant"]["id"] == "acme"
    imported = service.import_backup(admin, bundle, "acme-copy")
    assert imported["tenant_id"] == "acme-copy"
    assert service.store.get_tenant("acme-copy") is not None

    monkeypatch.setenv("AI_NIDS_ENTERPRISE_RATE_LIMIT", "2")
    service.check_rate_limit(admin, "test-action")
    service.check_rate_limit(admin, "test-action")
    with pytest.raises(EnterpriseError, match="rate limit"):
        service.check_rate_limit(admin, "test-action")


# ------------------------------------------------------------------ FastAPI integration
def test_enterprise_api_http_lifecycle(tmp_path, monkeypatch):
    import ai_engine.enterprise.bus as bus_mod
    import ai_engine.enterprise.service as svc_mod
    import ai_engine.enterprise.store as store_mod
    import ai_engine.ips.inline as inline_mod
    import ai_engine.ips.service as ips_mod
    import ai_engine.main as main_mod

    saved = {
        "ips": ips_mod._SERVICE, "inline": inline_mod._INLINE_MANAGER,
        "service": svc_mod._SERVICE, "store": store_mod._ENTERPRISE_STORE, "bus": bus_mod._BUS,
    }
    db = str(tmp_path / "flow.db")
    ent_db = str(tmp_path / "enterprise.db")
    monkeypatch.setenv("AI_NIDS_DB_PATH", db)
    monkeypatch.setenv("AI_NIDS_ENTERPRISE_DB", ent_db)
    monkeypatch.setenv("AI_NIDS_API_KEY", "legacy-shared-key")
    monkeypatch.setenv("AI_NIDS_JWT_SECRET", "integration-secret-at-least-16")
    monkeypatch.setenv("AI_NIDS_BOOTSTRAP_TOKEN", "integration-bootstrap-token-1234")
    monkeypatch.setenv("AI_NIDS_ENTERPRISE", "0")
    try:
        importlib = __import__("importlib")
        monkeypatch.setenv("AI_NIDS_ENTERPRISE", "0")
        importlib.reload(main_mod)
        with TestClient(main_mod.app) as client:
            assert client.get("/api/v1/enterprise/bootstrap/status").status_code == 404
            assert client.get("/api/health").status_code == 200

        monkeypatch.setenv("AI_NIDS_ENTERPRISE", "1")
        importlib.reload(main_mod)
        with TestClient(main_mod.app) as client:
            # Enterprise routes use their own auth even when legacy shared key is set.
            assert client.get("/api/v1/enterprise/status").status_code == 401
            assert client.get("/api/v1/enterprise/bootstrap/status").json()["bootstrap_available"] is True
            boot = client.post("/api/v1/enterprise/bootstrap", json={
                "token": "integration-bootstrap-token-1234",
                "email": "root@example.test",
                "password": "root-strong-password-1",
            })
            assert boot.status_code == 200, boot.text
            assert client.post("/api/v1/enterprise/bootstrap", json={
                "token": "integration-bootstrap-token-1234",
                "email": "other@example.test",
                "password": "other-strong-password-1",
            }).status_code == 400

            login = client.post("/api/v1/enterprise/auth/login", json={
                "email": "root@example.test", "password": "root-strong-password-1",
            })
            assert login.status_code == 200
            jwt = login.json()["access_token"]
            headers = {"Authorization": f"Bearer {jwt}"}

            status = client.get("/api/v1/enterprise/status", headers=headers)
            assert status.status_code == 200, status.text
            assert status.json()["schema_version"] == 1
            assert "platform:admin" in status.json()["permissions"]
            assert client.get("/api/v1/enterprise/status", headers={"Authorization": "Bearer malformed"}).status_code == 401

            tenant = client.post("/api/v1/enterprise/tenants", headers=headers,
                                 json={"tenant_id": "acme", "name": "Acme"})
            assert tenant.status_code == 200, tenant.text
            user = client.post("/api/v1/enterprise/users", headers=headers,
                               json={"tenant_id": "acme", "email": "viewer@acme.test",
                                     "password": "viewer-strong-password", "roles": ["viewer"]})
            assert user.status_code == 200, user.text
            viewer_token = client.post("/api/v1/enterprise/auth/login", json={
                "email": "viewer@acme.test", "password": "viewer-strong-password"}).json()["access_token"]
            viewer_headers = {"Authorization": f"Bearer {viewer_token}"}
            assert client.get("/api/v1/enterprise/sensors", headers=viewer_headers, params={"tenant_id": "acme"}).status_code == 200
            assert client.post("/api/v1/enterprise/sensor-groups", headers=viewer_headers,
                               json={"tenant_id": "acme", "group_id": "g1", "name": "Edge"}).status_code == 403
            assert client.get("/api/v1/enterprise/sensors", headers=viewer_headers,
                              params={"tenant_id": "default"}).status_code == 403

            # Viewers cannot mint API keys (user:admin required)
            assert client.post("/api/v1/enterprise/api-keys", headers=viewer_headers,
                               json={"tenant_id": "acme", "name": "read-only", "scopes": ["alert:read"]}).status_code == 403
            key = client.post("/api/v1/enterprise/api-keys", headers=headers,
                              json={"tenant_id": "acme", "name": "read-only", "scopes": ["alert:read", "tenant:read"]})
            assert key.status_code == 200, key.text
            api_key = key.json()["api_key"]
            assert client.get("/api/v1/enterprise/status", headers={"X-API-Key": api_key}).status_code == 200
            assert client.post("/api/v1/enterprise/api-keys/revoke", headers=headers,
                               json={"tenant_id": "acme", "key_id": key.json()["id"]}).status_code == 200
            assert client.get("/api/v1/enterprise/status", headers={"X-API-Key": api_key}).status_code == 401

            enrolled = client.post("/api/v1/enterprise/sensors", headers=headers,
                                   json={"tenant_id": "acme", "sensor_id": "s1", "name": "Sensor 1"})
            assert enrolled.status_code == 200
            sensor_token = enrolled.json()["enrollment_token"]
            hb = client.post("/api/v1/enterprise/sensors/heartbeat", json={
                "tenant_id": "acme", "sensor_id": "s1", "enrollment_token": sensor_token})
            assert hb.status_code == 200 and hb.json()["status"] == "online"
            cmd = client.post("/api/v1/enterprise/commands", headers=headers, json={
                "tenant_id": "acme", "sensor_id": "s1", "kind": "status_probe", "payload": {}})
            assert cmd.status_code == 200
            ack = client.post("/api/v1/enterprise/commands/ack", json={
                "tenant_id": "acme", "sensor_id": "s1", "enrollment_token": sensor_token,
                "command_id": cmd.json()["id"], "ack": {"status": "ok"}})
            assert ack.status_code == 200 and ack.json()["status"] == "ok"

            integ = client.post("/api/v1/enterprise/integrations", headers=headers, json={
                "tenant_id": "acme", "integration_id": "splunk", "kind": "splunk_hec",
                "name": "Splunk", "config": {"url": "https://splunk.example.test", "token": "SUPERSECRET"},
                "status": "disabled"})
            assert integ.status_code == 200 and integ.json()["config"]["token"] == "[redacted]"
            report = client.get("/api/v1/enterprise/reports/export", headers=headers, params={"tenant_id": "acme"})
            assert report.status_code == 200 and "text/csv" in report.headers["content-type"]
            audit = client.get("/api/v1/enterprise/audit", headers=headers, params={"tenant_id": "acme"})
            assert audit.status_code == 200 and audit.json()["chain_valid"] is True
            assert len(audit.json()["entries"]) >= 1
            assert client.get("/api/v1/enterprise/backup", headers=headers, params={"tenant_id": "acme"}).status_code == 200
    finally:
        ips_mod._SERVICE = saved["ips"]
        inline_mod._INLINE_MANAGER = saved["inline"]
        svc_mod._SERVICE = saved["service"]
        store_mod._ENTERPRISE_STORE = saved["store"]
        bus_mod._BUS = saved["bus"]
        monkeypatch.setenv("AI_NIDS_ENTERPRISE", "0")
        importlib.reload(main_mod)
        # restore original singletons after reload recreated them
        ips_mod._SERVICE = saved["ips"]
        inline_mod._INLINE_MANAGER = saved["inline"]
        svc_mod._SERVICE = saved["service"]
        store_mod._ENTERPRISE_STORE = saved["store"]
        bus_mod._BUS = saved["bus"]
        main_mod.IPS = saved["ips"] if saved["ips"] is not None else main_mod.IPS
        main_mod.INLINE = saved["inline"] if saved["inline"] is not None else main_mod.INLINE


def test_oidc_jwks_http_integration_and_sensor_mtls_fingerprint(monkeypatch, tmp_path):
    import json as _json
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    n, e, d = _rsa_keypair()
    k = (n.bit_length() + 7) // 8
    jwks = {"keys": [{"kty": "RSA", "alg": "RS256", "kid": "kid-http",
                      "n": b64url_encode(n.to_bytes(k, "big")), "e": b64url_encode(e.to_bytes(3, "big"))}]}
    discovery = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/.well-known/openid-configuration":
                body = _json.dumps(discovery).encode()
            elif self.path == "/jwks":
                body = _json.dumps(jwks).encode()
            else:
                self.send_response(404); self.end_headers(); return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a): pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_port
    issuer = f"http://127.0.0.1:{port}"
    discovery.update({"issuer": issuer, "jwks_uri": f"{issuer}/jwks"})
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        header = b64url_encode(_json.dumps({"alg": "RS256", "kid": "kid-http", "typ": "JWT"}).encode())
        payload = b64url_encode(_json.dumps({
            "sub": "oidc-http-user", "iss": issuer, "aud": "netblood-api",
            "exp": int(time.time()) + 600, "tid": "acme", "roles": ["analyst"],
        }).encode())
        signing_input = f"{header}.{payload}".encode()
        digest = hashlib.sha256(signing_input).digest()
        digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + digest
        ps_len = k - 3 - len(digest_info)
        em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info
        sig = pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")
        token = f"{header}.{payload}.{b64url_encode(sig)}"

        verifier = OidcVerifier(issuer, "netblood-api")
        principal = verifier.verify(token)
        assert principal.subject == "oidc-http-user"
        assert principal.tenant_id == "acme"
        assert "analyst" in principal.roles

        # End-to-end through service
        monkeypatch.setenv("AI_NIDS_OIDC_ISSUER", issuer)
        monkeypatch.setenv("AI_NIDS_OIDC_AUDIENCE", "netblood-api")
        monkeypatch.delenv("AI_NIDS_JWT_SECRET", raising=False)
        service = fresh_service()
        service.store.create_tenant("acme", "Acme")
        p = service.authenticate(f"Bearer {token}")
        assert p.auth_method == "oidc" and p.tenant_id == "acme"
    finally:
        server.shutdown()

    # mTLS fingerprint binding for sensor heartbeat/ack
    monkeypatch.setenv("AI_NIDS_JWT_SECRET", "integration-secret-at-least-16")
    service2 = fresh_service()
    admin, _ = bootstrap_admin(service2, monkeypatch, tenant_id="default")
    service2.create_tenant(admin, "acme", "Acme")
    enrolled = service2.preenroll_sensor(admin, "acme", "s1", "Sensor 1", cert_fingerprint="abc123")
    token_plain = enrolled["enrollment_token"]
    with pytest.raises(AuthenticationError, match="fingerprint"):
        service2.sensor_heartbeat("acme", "s1", token_plain, cert_fingerprint="wrong")
    hb = service2.sensor_heartbeat("acme", "s1", token_plain, cert_fingerprint="abc123")
    assert hb["status"] == "online"
