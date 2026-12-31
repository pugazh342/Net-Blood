"""Versioned enterprise control-plane API under /api/v1/enterprise.

Mounted only when AI_NIDS_ENTERPRISE=1. All endpoints require local JWT, OIDC
bearer, or a hashed scoped API key; every authorized mutation is audited with a
hash chain and tenant isolation is enforced by `authorize`.
"""

from __future__ import annotations

import os
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from pydantic import BaseModel, Field

from .auth import AuthenticationError
from .rbac import AuthorizationError, Principal
from .service import EnterpriseError, EnterpriseService, get_enterprise_service

router = APIRouter(prefix="/api/v1/enterprise", tags=["enterprise"])


def _service() -> EnterpriseService:
    if os.getenv("AI_NIDS_ENTERPRISE", "0") != "1":
        raise HTTPException(status_code=404, detail="Enterprise control plane is disabled")
    return get_enterprise_service()


def principal_from_request(
    request: Request,
    authorization: str = Header(default=""),
    x_api_key: str = Header(default=""),
) -> Principal:
    try:
        return _service().authenticate(authorization, x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


def require_permission(service: EnterpriseService, principal: Principal, permission: str,
                       tenant_id: str | None = None) -> None:
    try:
        service.require(principal, permission, tenant_id)
    except AuthorizationError as exc:
        service.audit(principal, "enterprise.access_denied", permission, result="denied", detail=str(exc))
        raise HTTPException(status_code=403, detail=str(exc)) from exc


def handle_errors(fn):
    """Map domain errors to HTTP status without leaking internals."""
    from functools import wraps

    @wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except HTTPException:
            raise
        except EnterpriseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except AuthenticationError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    return wrapper


class BootstrapRequest(BaseModel):
    token: str
    email: str
    password: str
    tenant_id: str = "default"


class LoginRequest(BaseModel):
    email: str
    password: str


class TenantRequest(BaseModel):
    tenant_id: str
    name: str
    plan: str = "enterprise"


class UserRequest(BaseModel):
    tenant_id: str = "default"
    email: str
    password: str
    roles: list[str] = Field(default_factory=lambda: ["viewer"])


class UserStatusRequest(BaseModel):
    tenant_id: str = "default"
    user_id: str
    status: str = "active"


class RevokeKeyRequest(BaseModel):
    tenant_id: str = "default"
    key_id: str


class ApiKeyRequest(BaseModel):
    tenant_id: str = "default"
    name: str
    scopes: list[str] = Field(default_factory=lambda: ["alert:read"])
    platform: bool = False
    expires_at: int | None = None


class GroupRequest(BaseModel):
    tenant_id: str = "default"
    group_id: str
    name: str
    topology: str = "passive"
    inline: bool = False
    fail_policy: str = "open"


class SensorRequest(BaseModel):
    tenant_id: str = "default"
    sensor_id: str
    name: str
    group_id: str | None = None
    os_name: str = "unknown"
    version: str = "unknown"
    cert_fingerprint: str | None = None


class HeartbeatRequest(BaseModel):
    tenant_id: str = "default"
    sensor_id: str
    enrollment_token: str
    version: str | None = None
    config_hash: str | None = None
    cert_fingerprint: str | None = None


class CommandRequest(BaseModel):
    tenant_id: str = "default"
    sensor_id: str
    kind: str
    payload: dict[str, Any] = Field(default_factory=dict)


class AckRequest(BaseModel):
    tenant_id: str = "default"
    sensor_id: str
    enrollment_token: str
    command_id: str
    ack: dict[str, Any] = Field(default_factory=dict)
    cert_fingerprint: str | None = None


class ConfigReleaseRequest(BaseModel):
    tenant_id: str = "default"
    config: dict[str, Any]
    group_id: str | None = None


class IntegrationRequest(BaseModel):
    tenant_id: str = "default"
    integration_id: str
    kind: str
    name: str
    config: dict[str, Any] = Field(default_factory=dict)
    status: str = "disabled"


class ReportRequest(BaseModel):
    tenant_id: str = "default"
    report_id: str
    name: str
    schedule: str = "daily"
    format: str = "csv"
    recipients: list[str] = Field(default_factory=list)
    filters: dict[str, Any] = Field(default_factory=dict)


@router.get("/bootstrap/status")
@handle_errors
def bootstrap_status() -> dict[str, Any]:
    return _service().bootstrap_status()


@router.post("/bootstrap")
@handle_errors
def bootstrap(request: BootstrapRequest) -> dict[str, Any]:
    return _service().bootstrap(request.token, request.email, request.password, tenant_id=request.tenant_id)


@router.post("/auth/login")
@handle_errors
def login(request: LoginRequest) -> dict[str, Any]:
    return _service().login(request.email, request.password)


@router.get("/status")
@handle_errors
def status(principal: Principal = Depends(principal_from_request)) -> dict[str, Any]:
    service = _service()
    require_permission(service, principal, "tenant:read")
    return service.status(principal)


@router.post("/tenants")
@handle_errors
def create_tenant(request: TenantRequest, principal: Principal = Depends(principal_from_request)) -> dict[str, Any]:
    service = _service()
    require_permission(service, principal, "tenant:admin", request.tenant_id)
    return service.create_tenant(principal, request.tenant_id, request.name, request.plan)


@router.get("/tenants")
@handle_errors
def list_tenants(principal: Principal = Depends(principal_from_request)) -> list[dict[str, Any]]:
    service = _service()
    require_permission(service, principal, "tenant:read")
    return service.list_tenants(principal)


@router.post("/users")
@handle_errors
def create_user(request: UserRequest, principal: Principal = Depends(principal_from_request)) -> dict[str, Any]:
    service = _service()
    require_permission(service, principal, "user:admin", request.tenant_id)
    return service.create_user(principal, request.tenant_id, request.email, request.password, request.roles)


@router.get("/users")
@handle_errors
def list_users(tenant_id: str = "default", principal: Principal = Depends(principal_from_request)) -> list[dict[str, Any]]:
    service = _service()
    require_permission(service, principal, "user:admin", tenant_id)
    return service.list_users(principal, tenant_id)


@router.post("/users/status")
@handle_errors
def set_user_status(request: UserStatusRequest, principal: Principal = Depends(principal_from_request)) -> dict[str, Any]:
    service = _service()
    require_permission(service, principal, "user:admin", request.tenant_id)
    return service.set_user_status(principal, request.tenant_id, request.user_id, request.status)


@router.post("/api-keys")
@handle_errors
def create_api_key(request: ApiKeyRequest, principal: Principal = Depends(principal_from_request)) -> dict[str, Any]:
    service = _service()
    require_permission(service, principal, "user:admin", request.tenant_id)
    return service.create_api_key(principal, request.tenant_id, request.name, request.scopes,
                                  platform=request.platform, expires_at=request.expires_at)


@router.get("/api-keys")
@handle_errors
def list_api_keys(tenant_id: str = "default", principal: Principal = Depends(principal_from_request)) -> list[dict[str, Any]]:
    service = _service()
    require_permission(service, principal, "user:admin", tenant_id)
    return service.list_api_keys(principal, tenant_id)


@router.post("/api-keys/revoke")
@handle_errors
def revoke_api_key(request: RevokeKeyRequest, principal: Principal = Depends(principal_from_request)) -> dict[str, Any]:
    service = _service()
    require_permission(service, principal, "user:admin", request.tenant_id)
    return service.revoke_api_key(principal, request.tenant_id, request.key_id)


@router.post("/sensor-groups")
@handle_errors
def create_group(request: GroupRequest, principal: Principal = Depends(principal_from_request)) -> dict[str, Any]:
    service = _service()
    require_permission(service, principal, "sensor:admin", request.tenant_id)
    return service.create_group(principal, request.tenant_id, request.group_id, request.name,
                                topology=request.topology, inline=request.inline, fail_policy=request.fail_policy)


@router.get("/sensor-groups")
@handle_errors
def list_groups(tenant_id: str = "default", principal: Principal = Depends(principal_from_request)) -> list[dict[str, Any]]:
    service = _service()
    require_permission(service, principal, "sensor:read", tenant_id)
    return service.list_groups(principal, tenant_id)


@router.post("/sensors")
@handle_errors
def preenroll_sensor(request: SensorRequest, principal: Principal = Depends(principal_from_request)) -> dict[str, Any]:
    service = _service()
    require_permission(service, principal, "sensor:admin", request.tenant_id)
    return service.preenroll_sensor(principal, request.tenant_id, request.sensor_id, request.name,
                                    group_id=request.group_id, os_name=request.os_name, version=request.version,
                                    cert_fingerprint=request.cert_fingerprint)


@router.get("/sensors")
@handle_errors
def list_sensors(tenant_id: str = "default", principal: Principal = Depends(principal_from_request)) -> list[dict[str, Any]]:
    service = _service()
    require_permission(service, principal, "sensor:read", tenant_id)
    return service.list_sensors(principal, tenant_id)


@router.post("/sensors/heartbeat")
@handle_errors
def sensor_heartbeat(request: HeartbeatRequest, request_obj: Request) -> dict[str, Any]:
    cert = request.cert_fingerprint or request_obj.headers.get("x-sensor-cert-sha256", "")
    return _service().sensor_heartbeat(request.tenant_id, request.sensor_id, request.enrollment_token,
                                       version=request.version, config_hash=request.config_hash,
                                       cert_fingerprint=cert)


@router.post("/commands")
@handle_errors
def issue_command(request: CommandRequest, principal: Principal = Depends(principal_from_request)) -> dict[str, Any]:
    service = _service()
    require_permission(service, principal, "sensor:admin", request.tenant_id)
    return service.issue_command(principal, request.tenant_id, request.sensor_id, request.kind, request.payload)


@router.get("/commands")
@handle_errors
def list_commands(tenant_id: str = "default", sensor_id: str | None = None,
                  principal: Principal = Depends(principal_from_request)) -> list[dict[str, Any]]:
    service = _service()
    require_permission(service, principal, "sensor:read", tenant_id)
    return service.list_commands(principal, tenant_id, sensor_id)


@router.post("/commands/ack")
@handle_errors
def ack_command(request: AckRequest, request_obj: Request) -> dict[str, Any]:
    cert = request.cert_fingerprint or request_obj.headers.get("x-sensor-cert-sha256", "")
    return _service().ack_command(request.tenant_id, request.sensor_id, request.enrollment_token,
                                  request.command_id, request.ack, cert_fingerprint=cert)


@router.post("/config/releases")
@handle_errors
def publish_config_release(request: ConfigReleaseRequest, principal: Principal = Depends(principal_from_request)) -> dict[str, Any]:
    service = _service()
    require_permission(service, principal, "policy:write", request.tenant_id)
    return service.publish_config_release(principal, request.tenant_id, request.config, group_id=request.group_id)


@router.post("/integrations")
@handle_errors
def upsert_integration(request: IntegrationRequest, principal: Principal = Depends(principal_from_request)) -> dict[str, Any]:
    service = _service()
    require_permission(service, principal, "integration:admin", request.tenant_id)
    return service.upsert_integration(principal, request.tenant_id, request.integration_id, request.kind,
                                      request.name, request.config, request.status)


@router.get("/integrations")
@handle_errors
def list_integrations(tenant_id: str = "default", principal: Principal = Depends(principal_from_request)) -> list[dict[str, Any]]:
    service = _service()
    require_permission(service, principal, "integration:read", tenant_id)
    return service.list_integrations(principal, tenant_id)


@router.post("/reports")
@handle_errors
def create_report(request: ReportRequest, principal: Principal = Depends(principal_from_request)) -> dict[str, Any]:
    service = _service()
    require_permission(service, principal, "report:export", request.tenant_id)
    return service.create_report(principal, request.tenant_id, request.report_id, request.name,
                                 request.schedule, request.format, request.recipients, request.filters)


@router.get("/reports")
@handle_errors
def list_reports(tenant_id: str = "default", principal: Principal = Depends(principal_from_request)) -> list[dict[str, Any]]:
    service = _service()
    require_permission(service, principal, "report:export", tenant_id)
    return service.list_reports(principal, tenant_id)


@router.get("/reports/export")
@handle_errors
def export_report(tenant_id: str = "default", format: str = "csv",
                  principal: Principal = Depends(principal_from_request)) -> Response:
    service = _service()
    require_permission(service, principal, "report:export", tenant_id)
    media_type, content = service.render_report(principal, tenant_id, format)
    return Response(content=content, media_type=media_type,
                    headers={"Content-Disposition": f"attachment; filename=netblood-{tenant_id}-report.{'json' if format == 'json' else 'csv'}"})


@router.get("/audit")
@handle_errors
def list_audit(tenant_id: str = "default", limit: int = 100,
               principal: Principal = Depends(principal_from_request)) -> dict[str, Any]:
    service = _service()
    require_permission(service, principal, "audit:read", tenant_id)
    return service.list_audit(principal, tenant_id, limit)


@router.get("/events")
@handle_errors
def list_events(tenant_id: str = "default", limit: int = 100,
                principal: Principal = Depends(principal_from_request)) -> list[dict[str, Any]]:
    service = _service()
    require_permission(service, principal, "audit:read", tenant_id)
    return service.list_events(principal, tenant_id, limit)


@router.get("/backup")
@handle_errors
def export_backup(tenant_id: str = "default", principal: Principal = Depends(principal_from_request)) -> dict[str, Any]:
    service = _service()
    require_permission(service, principal, "tenant:admin", tenant_id)
    return service.export_backup(principal, tenant_id)


@router.post("/backup/import")
@handle_errors
def import_backup(bundle: dict[str, Any], tenant_id: str | None = None,
                  principal: Principal = Depends(principal_from_request)) -> dict[str, Any]:
    service = _service()
    target = tenant_id or (bundle.get("tenant") or {}).get("id") or principal.tenant_id
    if target != principal.tenant_id:
        require_permission(service, principal, "tenant:admin", target)
    else:
        require_permission(service, principal, "tenant:admin")
    return service.import_backup(principal, bundle, target)
