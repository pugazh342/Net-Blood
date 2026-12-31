"""Phase 5 ops endpoints: retention and evidence export."""

from __future__ import annotations

import os
from typing import Any

from fastapi import APIRouter, Query

from .forensics import build_evidence_bundle, prune_sqlite_tables, retention_report
from .ips.service import get_ips
from .mlops import get_mlops
from .store import FlowStore

router = APIRouter(prefix="/api/v1/ops", tags=["ops"])


def _store() -> FlowStore:
    # main owns the primary store; for ops route fallback use env path.
    from .main import STORE
    return STORE


@router.get("/retention")
def retention(alert_days: int = Query(default=30, ge=1, le=3650), audit_days: int = Query(default=90, ge=1, le=3650)) -> dict[str, Any]:
    return retention_report(os.getenv("AI_NIDS_DB_PATH"), alert_days=alert_days, audit_days=audit_days)


@router.post("/retention/prune")
def retention_prune(alert_days: int = Query(default=30, ge=1, le=3650), audit_days: int = Query(default=90, ge=1, le=3650)) -> dict[str, Any]:
    store = _store()
    with store.lock:
        deleted = prune_sqlite_tables(store.connection, alert_days=alert_days, audit_days=audit_days)
    return {"ok": True, "deleted": deleted, "policy": {"alerts_days": alert_days, "audit_days": audit_days}}


@router.get("/evidence")
def evidence(limit: int = Query(default=500, ge=1, le=5000)) -> dict[str, Any]:
    store = _store()
    alerts = store.recent_alerts(limit)
    audit = []
    try:
        from .enterprise.store import get_enterprise_store
        audit = get_enterprise_store().list_audit("default", limit=limit)
    except Exception:
        audit = []
    return build_evidence_bundle(alerts=alerts, audit=audit, ml_status=get_mlops().status(), ips_status=get_ips().status())
