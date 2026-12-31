"""Phase 5 ops: retention, evidence packaging, and compliance helpers."""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any


def _now_ms() -> int:
    return int(time.time() * 1000)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_evidence_bundle(*, alerts: list[dict[str, Any]], audit: list[dict[str, Any]], ml_status: dict[str, Any], ips_status: dict[str, Any]) -> dict[str, Any]:
    bundle = {
        "generated_at_ms": _now_ms(),
        "schema": "netblood-evidence-v1",
        "alerts": alerts,
        "audit": audit,
        "ml_status": ml_status,
        "ips_status": ips_status,
    }
    canonical = json.dumps(bundle, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    bundle["manifest"] = {"sha256": sha256_bytes(canonical), "bytes": len(canonical)}
    return bundle


def retention_report(db_path: str | None, *, alert_days: int = 30, audit_days: int = 90) -> dict[str, Any]:
    path = Path(db_path) if db_path else None
    size = path.stat().st_size if path and path.exists() else 0
    return {
        "db_path": str(path) if path else None,
        "db_bytes": size,
        "policy": {"alerts_days": max(1, alert_days), "audit_days": max(1, audit_days)},
        "generated_at_ms": _now_ms(),
    }


def prune_sqlite_tables(conn, *, alert_days: int = 30, audit_days: int = 90) -> dict[str, int]:
    now = _now_ms()
    alert_cutoff = now - max(1, alert_days) * 86400000
    audit_cutoff = now - max(1, audit_days) * 86400000
    out: dict[str, int] = {}
    cur = conn.execute("DELETE FROM alerts WHERE timestamp < ?", (alert_cutoff,))
    out["alerts_deleted"] = cur.rowcount if cur.rowcount is not None else 0
    # enterprise audit table name
    try:
        cur = conn.execute("DELETE FROM ent_audit WHERE ts < ?", (audit_cutoff,))
        out["ent_audit_deleted"] = cur.rowcount if cur.rowcount is not None else 0
    except Exception:
        out["ent_audit_deleted"] = 0
    conn.commit()
    return out
