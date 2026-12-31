"""Enterprise RBAC: permission catalog, starter roles and tenant-scoped checks.

Permissions are explicit strings so API routes, sensor commands and audit
records share one authorization vocabulary. Tenant isolation is enforced in
`authorize`: a principal can never act on a different tenant unless it holds
the platform-scoped `platform:admin` permission.
"""

from __future__ import annotations

from dataclasses import dataclass, field

PERMISSIONS: frozenset[str] = frozenset({
    "alert:read",
    "alert:ack",
    "flow:read",
    "report:export",
    "ips:read",
    "ips:block",
    "ips:kill_switch",
    "policy:read",
    "policy:write",
    "rule:read",
    "rule:write",
    "sensor:read",
    "sensor:admin",
    "event:publish",
    "integration:read",
    "integration:admin",
    "audit:read",
    "tenant:read",
    "tenant:admin",
    "user:admin",
    "platform:admin",
})

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({
        "alert:read", "flow:read", "report:export", "ips:read",
        "policy:read", "rule:read", "sensor:read", "audit:read", "tenant:read",
    }),
    "analyst": frozenset({
        "alert:read", "alert:ack", "flow:read", "report:export",
        "ips:read", "ips:block", "policy:read", "rule:read",
        "sensor:read", "event:publish", "audit:read", "tenant:read",
    }),
    "soc_engineer": frozenset({
        "alert:read", "alert:ack", "flow:read", "report:export",
        "ips:read", "ips:block", "ips:kill_switch", "policy:read", "policy:write",
        "rule:read", "rule:write", "sensor:read", "sensor:admin",
        "event:publish", "integration:read", "audit:read", "tenant:read",
    }),
    "soc_manager": frozenset({
        "alert:read", "alert:ack", "flow:read", "report:export",
        "ips:read", "ips:block", "ips:kill_switch", "policy:read", "policy:write",
        "rule:read", "rule:write", "sensor:read", "sensor:admin",
        "event:publish", "integration:read", "integration:admin",
        "audit:read", "tenant:read", "tenant:admin", "user:admin",
    }),
    "tenant_admin": frozenset({
        "alert:read", "alert:ack", "flow:read", "report:export",
        "ips:read", "ips:block", "ips:kill_switch", "policy:read", "policy:write",
        "rule:read", "rule:write", "sensor:read", "sensor:admin",
        "event:publish", "integration:read", "integration:admin",
        "audit:read", "tenant:read", "tenant:admin", "user:admin",
    }),
    "platform_admin": PERMISSIONS,
}

VALID_ROLES = frozenset(ROLE_PERMISSIONS)


class AuthorizationError(Exception):
    """Raised when a principal lacks permission or crosses a tenant boundary."""


@dataclass(frozen=True)
class Principal:
    subject: str
    tenant_id: str
    roles: tuple[str, ...] = ()
    scopes: tuple[str, ...] = ()
    auth_method: str = "jwt"
    is_platform: bool = False
    attributes: dict[str, object] = field(default_factory=dict)

    def effective_permissions(self) -> frozenset[str]:
        perms: set[str] = set(self.scopes)
        for role in self.roles:
            perms.update(ROLE_PERMISSIONS.get(role, frozenset()))
        return frozenset(perms)


def effective_permissions(roles: list[str] | tuple[str, ...], scopes: list[str] | tuple[str, ...] = ()) -> frozenset[str]:
    perms: set[str] = set(scopes) & PERMISSIONS
    for role in roles:
        perms.update(ROLE_PERMISSIONS.get(role, frozenset()))
    return frozenset(perms)


def authorize(principal: Principal, permission: str, tenant_id: str | None = None) -> None:
    """Enforce permission and tenant boundary; raise AuthorizationError on failure."""
    if permission not in PERMISSIONS:
        raise AuthorizationError(f"unknown permission '{permission}'")
    granted = principal.effective_permissions()
    if permission not in granted:
        raise AuthorizationError(f"missing required permission '{permission}'")
    target_tenant = tenant_id or principal.tenant_id
    if target_tenant != principal.tenant_id:
        if "platform:admin" not in granted or not principal.is_platform:
            raise AuthorizationError("cross-tenant access denied")
    if target_tenant != "default" and "platform:admin" in granted and not principal.is_platform:
        raise AuthorizationError("platform scope required for cross-tenant operations")


def can(principal: Principal, permission: str, tenant_id: str | None = None) -> bool:
    try:
        authorize(principal, permission, tenant_id)
        return True
    except AuthorizationError:
        return False
