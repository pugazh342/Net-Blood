"""Versioned IPS management API under /api/v1/ips."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .core import VALID_MODES
from .inline import get_inline, netblood_rules, parse_rule_line
from .service import get_ips

router = APIRouter(prefix="/api/v1/ips", tags=["ips"])


class ModeRequest(BaseModel):
    mode: str = Field(..., description="ids | monitor | safe | ai")


class KillSwitchRequest(BaseModel):
    engaged: bool = True
    reason: str = "operator emergency stop"


class AllowlistRequest(BaseModel):
    target: str
    reason: str = "operator allowlist"


class TargetRequest(BaseModel):
    target: str


class BlockRequest(BaseModel):
    target: str
    ttl_seconds: int = 900
    reason: str = "manual operator block"


class PolicyRequest(BaseModel):
    id: str
    name: str
    enabled: bool = True
    rule_ids: list[str] = Field(default_factory=list)
    min_severity: str = "HIGH"
    min_confidence: float = 0.0
    ttl_seconds: int = 900
    priority: int = 0
    actions: list[dict[str, Any]] = Field(
        default_factory=lambda: [{"action": "block_src", "ttl_seconds": 900}]
    )


class TogglePolicyRequest(BaseModel):
    enabled: bool


@router.get("/status")
def status() -> dict[str, Any]:
    return get_ips().status()


@router.post("/mode")
def set_mode(request: ModeRequest) -> Any:
    if request.mode not in VALID_MODES:
        return JSONResponse(
            status_code=400,
            content={"error": f"invalid mode '{request.mode}'", "valid": sorted(VALID_MODES)},
        )
    try:
        return get_ips().set_mode(request.mode)
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)})


@router.post("/kill-switch")
def kill_switch(request: KillSwitchRequest) -> dict[str, Any]:
    return get_ips().set_kill_switch(request.engaged, request.reason)


@router.get("/policies")
def list_policies() -> list[dict[str, Any]]:
    return get_ips().list_policies()


@router.post("/policies")
def upsert_policy(policy: PolicyRequest) -> dict[str, Any]:
    return get_ips().upsert_policy(policy.model_dump())


@router.post("/policies/{policy_id}/toggle")
def toggle_policy(policy_id: str, request: TogglePolicyRequest) -> dict[str, Any] | None:
    return get_ips().toggle_policy(policy_id, request.enabled)


@router.get("/allowlist")
def list_allowlist() -> list[dict[str, Any]]:
    return get_ips().list_allowlist()


@router.post("/allowlist")
def add_allowlist(request: AllowlistRequest) -> dict[str, Any]:
    return get_ips().add_allowlist(request.target, request.reason)


@router.post("/allowlist/remove")
def remove_allowlist(request: TargetRequest) -> dict[str, bool]:
    return {"removed": get_ips().remove_allowlist(request.target)}


@router.get("/blocklist")
def list_blocklist() -> list[dict[str, Any]]:
    return get_ips().list_blocklist()


@router.post("/blocklist")
def manual_block(request: BlockRequest) -> dict[str, Any]:
    return get_ips().manual_block(request.target, request.ttl_seconds, request.reason)


@router.post("/blocklist/revoke")
def revoke_block(request: TargetRequest) -> dict[str, Any]:
    entry = get_ips().revoke_block(request.target)
    return {"revoked": entry is not None, "entry": entry}


@router.get("/decisions")
def list_decisions(limit: int = 100) -> list[dict[str, Any]]:
    return get_ips().list_decisions(limit)


@router.get("/audit")
def list_audit(limit: int = 100) -> list[dict[str, Any]]:
    return get_ips().list_audit(limit)


# ---------------------------------------------------------------------------
# Phase 2: Suricata inline integration (/api/v1/ips/inline/*)
# ---------------------------------------------------------------------------

class InlineConfigRequest(BaseModel):
    enabled: bool
    fail_policy: str = "open"
    queue_number: int = 0
    dry_run: bool | None = None


class EveIngestRequest(BaseModel):
    events: Any = Field(..., description="Suricata EVE NDJSON string or list of event objects")


class StageRulesRequest(BaseModel):
    rules: list[dict[str, Any]] | None = None
    lines: str | None = None
    source: str = "custom"


class PromoteRulesRequest(BaseModel):
    staged: dict[str, Any]


class RuleActionRequest(BaseModel):
    action: str


@router.get("/inline/status")
def inline_status() -> dict[str, Any]:
    return get_inline().status()


@router.post("/inline/config")
def inline_config(request: InlineConfigRequest) -> Any:
    try:
        return get_inline().configure(
            request.enabled, request.fail_policy, request.queue_number, request.dry_run
        )
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)})


@router.get("/inline/rules")
def list_inline_rules() -> list[dict[str, Any]]:
    return get_inline().rules.list()


@router.post("/inline/rules")
def upsert_inline_rule(rule: dict[str, Any]) -> Any:
    try:
        return get_inline().upsert_rule(rule)
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)})


@router.post("/inline/rules/stage")
def stage_inline_rules(request: StageRulesRequest) -> Any:
    try:
        candidates = request.rules
        if candidates is None:
            if not request.lines:
                return JSONResponse(status_code=400, content={"error": "rules or lines required"})
            candidates = [
                parse_rule_line(line, request.source)
                for line in str(request.lines).splitlines() if line.strip()
            ]
        return get_inline().stage_rules(candidates)
    except (ValueError, TypeError) as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)})


@router.post("/inline/rules/promote")
def promote_inline_rules(request: PromoteRulesRequest) -> Any:
    try:
        return get_inline().promote_rules(request.staged)
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)})


@router.post("/inline/rules/{rule_id}/toggle")
def toggle_inline_rule(rule_id: str, request: TogglePolicyRequest) -> Any:
    rule = get_inline().toggle_rule(rule_id, request.enabled)
    if rule is None:
        return JSONResponse(status_code=404, content={"error": f"unknown rule '{rule_id}'"})
    return rule


@router.post("/inline/rules/{rule_id}/action")
def set_inline_rule_action(rule_id: str, request: RuleActionRequest) -> Any:
    try:
        rule = get_inline().set_rule_action(rule_id, request.action)
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)})
    if rule is None:
        return JSONResponse(status_code=404, content={"error": f"unknown rule '{rule_id}'"})
    return rule


@router.post("/inline/eve")
def ingest_eve(request: EveIngestRequest) -> dict[str, Any]:
    return get_inline().ingest_eve(request.events)


@router.get("/inline/rules/netblood-template")
def netblood_template(action: str = "alert") -> Any:
    try:
        return netblood_rules(action)
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)})
