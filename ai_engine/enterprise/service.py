"""Enterprise control-plane service: tenants, RBAC, fleet, bus, SIEM and audit."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import secrets
import time
from typing import Any, Callable

from .auth import AuthenticationError, Authenticator, generate_api_key, hash_password, mint_jwt
from .bus import Event, EventBus, get_event_bus
from .rbac import PERMISSIONS, VALID_ROLES, AuthorizationError, Principal, authorize
from .siem import SiemDispatcher, redact_config
from .store import EnterpriseStore, get_enterprise_store

COMMAND_KINDS = frozenset({"policy_sync", "rule_sync", "config_reload", "kill_switch", "status_probe"})


class EnterpriseError(Exception):
    """Control-plane validation or policy error."""


class EnterpriseService:
    def __init__(self, store: EnterpriseStore | None = None, bus: EventBus | None = None) -> None:
        self.store = store or get_enterprise_store()
        self.bus = bus or get_event_bus()
        self.auth = Authenticator(self.store)
        self.siem = SiemDispatcher(self.store)
        self._rate_buckets: dict[tuple[str, str], tuple[float, float]] = {}
        self._report_rows_provider: Callable[[str, int], list[dict[str, Any]]] | None = None
        self.bus.subscribe(self._on_event)

    def set_report_rows_provider(self, provider: Callable[[str, int], list[dict[str, Any]]]) -> None:
        """Link tenant-scoped alert/report rows from the detection store."""
        self._report_rows_provider = provider

    def _on_event(self, event: Event) -> None:
        try:
            self.siem.dispatch(event)
        except Exception:  # pragma: no cover - defensive isolation
            pass

    # ------------------------------------------------------------------ auth & bootstrap
    def bootstrap_status(self) -> dict[str, Any]:
        tenants = self.store.list_tenants()
        platform_exists = any(
            "platform_admin" in self.store.user_roles(user["id"])
            for tenant in tenants
            for user in self.store.list_users(tenant["id"])
        )
        return {
            "configured": self.auth.configured(),
            "oidc_enabled": self.auth.oidc is not None,
            "local_jwt_enabled": bool(self.auth.secret),
            "platform_admin_exists": platform_exists,
            "tenants": len(tenants),
            "bootstrap_available": bool(os.getenv("AI_NIDS_BOOTSTRAP_TOKEN", "")) and not platform_exists,
        }

    def bootstrap(self, token: str, email: str, password: str, *, tenant_id: str = "default") -> dict[str, Any]:
        expected = os.getenv("AI_NIDS_BOOTSTRAP_TOKEN", "").strip()
        if not expected or len(expected) < 16 or not secrets.compare_digest(token.strip(), expected):
            raise AuthenticationError("invalid bootstrap token")
        status = self.bootstrap_status()
        if status["platform_admin_exists"]:
            raise EnterpriseError("platform admin already exists; bootstrap is single-use")
        self.store.create_tenant(tenant_id, "Default Platform Tenant", "enterprise")
        user = self.store.create_user(tenant_id, f"user-{secrets.token_hex(6)}", email, hash_password(password), ["platform_admin"])
        self.audit(Principal(user["id"], tenant_id, ("platform_admin",), is_platform=True), "enterprise.bootstrap", resource=tenant_id)
        return {"user_id": user["id"], "tenant_id": tenant_id, "email": user["email"], "roles": user["roles"]}

    def login(self, email: str, password: str) -> dict[str, Any]:
        token = self.auth.login(email, password)
        user = self.store.get_user_by_email(email)
        assert user is not None
        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_in": 900,
            "tenant_id": user["tenant_id"],
            "roles": self.store.user_roles(user["id"]),
        }

    def authenticate(self, authorization: str, x_api_key: str = "") -> Principal:
        header = authorization.strip()
        if header.lower().startswith("bearer "):
            principal = self.auth.from_bearer(header[7:].strip())
        elif x_api_key.strip():
            principal = self.auth.from_api_key(x_api_key.strip())
        elif header.strip():
            principal = self.auth.from_api_key(header.strip())
        else:
            raise AuthenticationError("missing credentials")
        # Platform-scoped keys remain tenant-bound unless explicitly marked platform.
        if principal.is_platform and principal.tenant_id != "default":
            principal = Principal(
                principal.subject, "default", principal.roles, principal.scopes,
                principal.auth_method, True, principal.attributes,
            )
        self.store.inc_counter(principal.tenant_id, "authentications")
        return principal

    def check_rate_limit(self, principal: Principal, action: str) -> None:
        limit = int(os.getenv("AI_NIDS_ENTERPRISE_RATE_LIMIT", "0") or "0")
        if limit <= 0:
            return
        key = (principal.tenant_id, action)
        now = time.monotonic()
        window, count = self._rate_buckets.get(key, (now, 0.0))
        if now - window >= 60.0:
            window, count = now, 0.0
        count += 1
        self._rate_buckets[key] = (window, count)
        if count > limit:
            self.audit(principal, "enterprise.rate_limited", action, result="denied")
            raise EnterpriseError("enterprise rate limit exceeded")

    def require(self, principal: Principal, permission: str, tenant_id: str | None = None) -> None:
        authorize(principal, permission, tenant_id)
        if tenant_id and tenant_id != principal.tenant_id and "platform:admin" not in principal.effective_permissions():
            raise AuthorizationError("cross-tenant access denied")

    def audit(self, principal: Principal, action: str, resource: str = "", *,
              result: str = "ok", detail: str = "") -> dict[str, Any]:
        return self.store.append_audit(principal.tenant_id, principal.subject, action,
                                       resource=resource, result=result, detail=detail)

    def emit(self, principal: Principal, event_type: str, data: dict[str, Any], *,
             tenant_id: str | None = None) -> Event:
        return self.bus.publish(event_type, tenant_id or principal.tenant_id, data, producer=principal.subject)

    # ------------------------------------------------------------------ tenants & users
    def create_tenant(self, principal: Principal, tenant_id: str, name: str, plan: str = "enterprise") -> dict[str, Any]:
        self.require(principal, "tenant:admin", tenant_id)
        self.check_rate_limit(principal, "tenant.create")
        tenant = self.store.create_tenant(tenant_id, name, plan)
        self.audit(principal, "tenant.create", tenant_id)
        self.emit(principal, "enterprise.config", {"tenant_id": tenant_id, "plan": plan}, tenant_id=tenant_id)
        return tenant

    def list_tenants(self, principal: Principal) -> list[dict[str, Any]]:
        self.require(principal, "tenant:read")
        return self.store.list_tenants() if "platform:admin" in principal.effective_permissions() and principal.is_platform else [self.store.get_tenant(principal.tenant_id)]  # type: ignore[list-item]

    def create_user(self, principal: Principal, tenant_id: str, email: str, password: str, roles: list[str]) -> dict[str, Any]:
        self.require(principal, "user:admin", tenant_id)
        self.check_rate_limit(principal, "user.create")
        if not roles or any(role not in VALID_ROLES for role in roles):
            raise EnterpriseError("invalid role list")
        if "platform_admin" in roles and not (principal.is_platform and "platform:admin" in principal.effective_permissions()):
            raise EnterpriseError("only a platform admin can grant platform_admin")
        user = self.store.create_user(tenant_id, f"user-{secrets.token_hex(6)}", email, hash_password(password), roles)
        self.audit(principal, "user.create", user["id"], detail=email)
        return user

    def list_users(self, principal: Principal, tenant_id: str | None = None) -> list[dict[str, Any]]:
        target = tenant_id or principal.tenant_id
        self.require(principal, "user:admin", target)
        return self.store.list_users(target)

    def set_user_status(self, principal: Principal, tenant_id: str, user_id: str, status: str) -> dict[str, Any]:
        self.require(principal, "user:admin", tenant_id)
        changed = self.store.set_user_status(tenant_id, user_id, status)
        if not changed:
            raise EnterpriseError("unknown user in tenant")
        self.audit(principal, "user.status", user_id, detail=status)
        return {"id": user_id, "status": status}

    # ------------------------------------------------------------------ scoped API keys
    def create_api_key(self, principal: Principal, tenant_id: str, name: str,
                       scopes: list[str], *, platform: bool = False, expires_at: int | None = None) -> dict[str, Any]:
        self.require(principal, "user:admin", tenant_id)
        self.check_rate_limit(principal, "api_key.create")
        unknown = [s for s in scopes if s not in PERMISSIONS]
        if unknown:
            raise EnterpriseError(f"unknown scopes: {', '.join(unknown)}")
        granted = principal.effective_permissions()
        escalation = [s for s in scopes if s not in granted]
        if escalation:
            raise EnterpriseError(f"cannot grant scopes not held by principal: {', '.join(escalation)}")
        if "platform:admin" in scopes and not (platform and principal.is_platform):
            raise EnterpriseError("platform:admin scope requires platform issuance")
        plaintext, digest = generate_api_key()
        record = self.store.create_api_key(
            tenant_id, f"key-{secrets.token_hex(6)}", name, digest, scopes, platform=platform, expires_at=expires_at,
        )
        self.audit(principal, "api_key.create", record["id"], detail=",".join(scopes))
        # Secret returned exactly once, never stored or logged.
        return {**record, "api_key": plaintext}

    def list_api_keys(self, principal: Principal, tenant_id: str | None = None) -> list[dict[str, Any]]:
        target = tenant_id or principal.tenant_id
        self.require(principal, "user:admin", target)
        return self.store.list_api_keys(target)

    def revoke_api_key(self, principal: Principal, tenant_id: str, key_id: str) -> dict[str, Any]:
        self.require(principal, "user:admin", tenant_id)
        if not self.store.revoke_api_key(tenant_id, key_id):
            raise EnterpriseError("unknown API key in tenant")
        self.audit(principal, "api_key.revoke", key_id)
        return {"id": key_id, "status": "revoked"}

    # ------------------------------------------------------------------ sensor fleet
    def create_group(self, principal: Principal, tenant_id: str, group_id: str, name: str, *,
                     topology: str = "passive", inline: bool = False, fail_policy: str = "open") -> dict[str, Any]:
        self.require(principal, "sensor:admin", tenant_id)
        if inline and topology not in {"inline", "hybrid"}:
            raise EnterpriseError("inline groups must use inline or hybrid topology")
        if inline and fail_policy == "closed":
            self.audit(principal, "sensor.group.fail_closed", group_id, detail="operator opted into fail-closed inline")
        group = self.store.create_group(tenant_id, group_id, name, topology=topology, inline=inline, fail_policy=fail_policy)
        self.audit(principal, "sensor.group.create", group_id)
        self.emit(principal, "enterprise.config", {"group": group})
        return group

    def list_groups(self, principal: Principal, tenant_id: str | None = None) -> list[dict[str, Any]]:
        target = tenant_id or principal.tenant_id
        self.require(principal, "sensor:read", target)
        return self.store.list_groups(target)

    def preenroll_sensor(self, principal: Principal, tenant_id: str, sensor_id: str, name: str,
                         *, group_id: str | None = None, os_name: str = "unknown", version: str = "unknown",
                         cert_fingerprint: str | None = None) -> dict[str, Any]:
        self.require(principal, "sensor:admin", tenant_id)
        self.check_rate_limit(principal, "sensor.enroll")
        token = f"nbt_{secrets.token_urlsafe(24)}"
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        sensor = self.store.enroll_sensor(tenant_id, sensor_id, name, digest, group_id=group_id, os_name=os_name,
                                          version=version, cert_fingerprint=cert_fingerprint)
        self.audit(principal, "sensor.enroll", sensor_id)
        return {**sensor, "enrollment_token": token}

    def sensor_heartbeat(self, tenant_id: str, sensor_id: str, enrollment_token: str, *,
                         version: str | None = None, config_hash: str | None = None, now_ms: int | None = None,
                         cert_fingerprint: str | None = None) -> dict[str, Any]:
        sensor = self.store.get_sensor(tenant_id, sensor_id)
        if sensor is None:
            raise AuthenticationError("unknown sensor")
        expected = sensor.get("enrollment_token_hash")
        if not expected or not secrets.compare_digest(hashlib.sha256(enrollment_token.encode("utf-8")).hexdigest(), expected):
            raise AuthenticationError("invalid sensor enrollment token")
        bound = (sensor.get("mTLS_cert_serial") or "").strip()
        presented = (cert_fingerprint or "").strip().lower()
        if bound:
            if not presented or not secrets.compare_digest(bound.lower(), presented):
                raise AuthenticationError("sensor mTLS certificate fingerprint mismatch")
        updated = self.store.heartbeat(tenant_id, sensor_id, version=version, config_hash=config_hash, now_ms=now_ms)
        assert updated is not None
        self.bus.publish("sensor.heartbeat", tenant_id, {"sensor_id": sensor_id, "status": "online"}, producer=sensor_id)
        self.store.mark_stale_sensors(tenant_id, now_ms if now_ms is not None else int(time.time() * 1000))
        return updated

    def list_sensors(self, principal: Principal, tenant_id: str | None = None) -> list[dict[str, Any]]:
        target = tenant_id or principal.tenant_id
        self.require(principal, "sensor:read", target)
        self.store.mark_stale_sensors(target, int(time.time() * 1000))
        return self.store.list_sensors(target)

    def issue_command(self, principal: Principal, tenant_id: str, sensor_id: str, kind: str,
                      payload: dict[str, Any]) -> dict[str, Any]:
        self.require(principal, "sensor:admin", tenant_id)
        self.check_rate_limit(principal, "sensor.command")
        if kind not in COMMAND_KINDS:
            raise EnterpriseError(f"unsupported command kind '{kind}'")
        command_id = f"cmd-{secrets.token_hex(6)}"
        command = self.store.add_command(tenant_id, command_id, sensor_id, kind, payload)
        self.audit(principal, "sensor.command", command_id, detail=f"{sensor_id}:{kind}")
        self.emit(principal, "sensor.command", {"sensor_id": sensor_id, "kind": kind, "command_id": command_id})
        return command

    def publish_config_release(self, principal: Principal, tenant_id: str, config: dict[str, Any],
                               *, group_id: str | None = None) -> dict[str, Any]:
        self.require(principal, "policy:write", tenant_id)
        self.check_rate_limit(principal, "config.release")
        canonical = json.dumps(config, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
        sensors = [s for s in self.store.list_sensors(tenant_id)
                   if (not group_id or s.get("group_id") == group_id) and s.get("status") == "online"]
        commands = [self.store.add_command(tenant_id, f"cmd-{secrets.token_hex(6)}", s["id"], "policy_sync",
                                          {"config_hash": digest, "config": config}) for s in sensors]
        self.audit(principal, "config.release", digest, detail=f"{len(commands)} sensors")
        self.emit(principal, "enterprise.config", {"config_hash": digest, "sensors": len(commands), "group_id": group_id})
        return {"config_hash": digest, "targeted_sensors": len(commands), "commands": commands}

    def list_commands(self, principal: Principal, tenant_id: str | None = None, sensor_id: str | None = None) -> list[dict[str, Any]]:
        target = tenant_id or principal.tenant_id
        self.require(principal, "sensor:read", target)
        return self.store.list_commands(target, sensor_id)

    def ack_command(self, tenant_id: str, sensor_id: str, enrollment_token: str, command_id: str,
                    ack: dict[str, Any], *, cert_fingerprint: str | None = None) -> dict[str, Any]:
        self.sensor_heartbeat(tenant_id, sensor_id, enrollment_token, cert_fingerprint=cert_fingerprint)
        commands = self.store.list_commands(tenant_id, sensor_id)
        if not any(c["id"] == command_id for c in commands):
            raise EnterpriseError("unknown command for sensor")
        result = self.store.ack_command(tenant_id, command_id, ack)
        if result is None:
            raise EnterpriseError("command already completed")
        self.bus.publish("sensor.command", tenant_id, {"sensor_id": sensor_id, "command_id": command_id, "ack": ack}, producer=sensor_id)
        return result

    # ------------------------------------------------------------------ SIEM & reports
    def upsert_integration(self, principal: Principal, tenant_id: str, integration_id: str, kind: str,
                           name: str, config: dict[str, Any], status: str = "disabled") -> dict[str, Any]:
        self.require(principal, "integration:admin", tenant_id)
        if status not in {"enabled", "disabled"}:
            raise EnterpriseError("status must be enabled or disabled")
        record = self.store.upsert_integration(tenant_id, integration_id, kind, name, config, status)
        self.audit(principal, "integration.upsert", integration_id, detail=f"{kind}:{status}")
        return {**record, "config": redact_config(record["config"])}

    def list_integrations(self, principal: Principal, tenant_id: str | None = None) -> list[dict[str, Any]]:
        target = tenant_id or principal.tenant_id
        self.require(principal, "integration:read", target)
        return [{**item, "config": redact_config(item["config"])} for item in self.store.list_integrations(target)]

    def create_report(self, principal: Principal, tenant_id: str, report_id: str, name: str,
                      schedule: str, fmt: str, recipients: list[str], filters: dict[str, Any]) -> dict[str, Any]:
        self.require(principal, "report:export", tenant_id)
        record = self.store.create_report(tenant_id, report_id, name, schedule, fmt, recipients, filters)
        self.audit(principal, "report.create", report_id, detail=f"{schedule}:{fmt}")
        return record

    def list_reports(self, principal: Principal, tenant_id: str | None = None) -> list[dict[str, Any]]:
        target = tenant_id or principal.tenant_id
        self.require(principal, "report:export", target)
        return self.store.list_reports(target)

    def render_report(self, principal: Principal, tenant_id: str, fmt: str = "csv", limit: int = 10_000) -> tuple[str, str]:
        self.require(principal, "report:export", tenant_id)
        rows = self._report_rows_provider(tenant_id, limit) if self._report_rows_provider else []
        if fmt == "json":
            return "application/json", json.dumps({"tenant_id": tenant_id, "rows": rows}, default=str)
        output = io.StringIO()
        writer = csv.writer(output, lineterminator="\n")
        writer.writerow(["id", "timestamp", "severity", "source", "destination", "attack_type", "confidence", "tenant_id"])
        for row in rows:
            writer.writerow([
                row.get("id", ""), row.get("timestamp", ""), row.get("severity", ""),
                row.get("src_ip", ""), f'{row.get("dst_ip", "")}:{row.get("dst_port", "")}'.rstrip(":"),
                row.get("attack_type", ""), row.get("confidence", ""), tenant_id,
            ])
        self.audit(principal, "report.render", tenant_id, detail=f"{fmt}:{len(rows)}")
        return "text/csv", output.getvalue()

    # ------------------------------------------------------------------ audit, events, backup
    def list_audit(self, principal: Principal, tenant_id: str | None = None, limit: int = 100) -> dict[str, Any]:
        target = tenant_id or principal.tenant_id
        self.require(principal, "audit:read", target)
        return {"entries": self.store.list_audit(target, limit), "chain_valid": self.store.verify_audit_chain(target)}

    def list_events(self, principal: Principal, tenant_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        target = tenant_id or principal.tenant_id
        self.require(principal, "audit:read", target)
        return self.bus.history(target, limit)

    def export_backup(self, principal: Principal, tenant_id: str | None = None) -> dict[str, Any]:
        target = tenant_id or principal.tenant_id
        self.require(principal, "tenant:admin", target)
        bundle = self.store.export_tenant(target)
        self.audit(principal, "tenant.export", target)
        return bundle

    def import_backup(self, principal: Principal, bundle: dict[str, Any], tenant_id: str | None = None) -> dict[str, Any]:
        target = tenant_id or (bundle.get("tenant") or {}).get("id")
        if not target:
            raise EnterpriseError("backup has no tenant id")
        self.require(principal, "tenant:admin", target)
        result = self.store.import_tenant(bundle, target)
        self.audit(principal, "tenant.import", target)
        return result

    def status(self, principal: Principal) -> dict[str, Any]:
        target = principal.tenant_id
        self.require(principal, "tenant:read", target)
        return {
            "schema_version": self.store.schema_version(),
            "tenant_id": target,
            "permissions": sorted(principal.effective_permissions()),
            "auth_method": principal.auth_method,
            "bus": self.bus.snapshot(),
            "siem": dict(self.siem.stats),
            "counters": self.store.counters(target),
        }


_SERVICE: EnterpriseService | None = None


def init_enterprise_service(service: EnterpriseService | None = None) -> EnterpriseService:
    global _SERVICE
    _SERVICE = service or EnterpriseService()
    return _SERVICE


def get_enterprise_service() -> EnterpriseService:
    if _SERVICE is None:
        try:
            get_enterprise_store()
        except RuntimeError:
            from .store import init_enterprise_store
            init_enterprise_store()
        return init_enterprise_service()
    return _SERVICE
