"""Postgres enterprise store (Phase 3 production backend).

Uses psycopg (v3) when available. This backend is intentionally thin: it
assumes deploy/postgres/001_init.sql has been applied and relies on Postgres
RLS (`app.tenant_id`) when used through a privileged migration role that sets
`SET LOCAL app.tenant_id`.

The SQLite store remains the reference/CI backend.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any

try:
    import psycopg
    from psycopg.rows import dict_row
except Exception:  # pragma: no cover - optional dependency
    psycopg = None
    dict_row = None

from .store import GENESIS_HASH, SCHEMA_VERSION, _audit_hash


class PostgresEnterpriseStore:
    def __init__(self, dsn: str):
        if psycopg is None:
            raise RuntimeError("psycopg is required for AI_NIDS_ENTERPRISE_STORE=postgres")
        self.dsn = dsn
        self.connection = psycopg.connect(dsn, autocommit=False, row_factory=dict_row)
        self.lock = __import__("threading").RLock()

    def close(self) -> None:
        self.connection.close()

    def _q(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self.lock, self.connection.cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall() if cur.description else []
            self.connection.commit()
            return [dict(r) for r in rows]

    def _one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        rows = self._q(sql, params)
        return rows[0] if rows else None

    def _exec(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self.lock, self.connection.cursor() as cur:
            cur.execute(sql, params)
            n = cur.rowcount
            self.connection.commit()
            return n

    def schema_version(self) -> int:
        row = self._one("SELECT MAX(version) AS v FROM schema_migrations")
        return int((row or {}).get("v") or 0)

    def inc_counter(self, tenant_id: str, name: str, amount: int = 1) -> None:
        self._exec(
            "INSERT INTO ent_counters(tenant_id,name,value) VALUES(%s,%s,%s) "
            "ON CONFLICT(tenant_id,name) DO UPDATE SET value=ent_counters.value+EXCLUDED.value",
            (tenant_id, name, int(amount)),
        )

    def counters(self, tenant_id: str) -> dict[str, int]:
        rows = self._q("SELECT name,value FROM ent_counters WHERE tenant_id=%s", (tenant_id,))
        return {r["name"]: int(r["value"]) for r in rows}

    def append_audit(self, tenant_id: str, actor: str, action: str, *, resource: str = "", result: str = "ok", detail: str = "") -> dict[str, Any]:
        ts = int(time.time() * 1000)
        with self.lock, self.connection.cursor() as cur:
            cur.execute("SELECT hash FROM ent_audit WHERE tenant_id=%s ORDER BY seq DESC LIMIT 1", (tenant_id,))
            last = cur.fetchone()
            prev = last["hash"] if last else GENESIS_HASH
            record = {"tenant_id": tenant_id, "ts": ts, "actor": actor, "action": action, "resource": resource, "result": result, "detail": detail, "prev_hash": prev}
            record["hash"] = _audit_hash(prev, record)
            cur.execute(
                "INSERT INTO ent_audit(tenant_id,ts,actor,action,resource,result,detail,prev_hash,hash) "
                "VALUES(%s,to_timestamp(%s/1000.0),%s,%s,%s,%s,%s,%s,%s) RETURNING seq",
                (tenant_id, ts, actor, action, resource, result, detail, prev, record["hash"]),
            )
            row = cur.fetchone()
            self.connection.commit()
            record["seq"] = int(row["seq"])
            return record

    def list_audit(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        rows = self._q("SELECT * FROM ent_audit WHERE tenant_id=%s ORDER BY seq DESC LIMIT %s", (tenant_id, min(max(limit, 1), 500)))
        for r in rows:
            if hasattr(r.get("ts"), "timestamp"):
                r["ts"] = int(r["ts"].timestamp() * 1000)
        return rows

    def verify_audit_chain(self, tenant_id: str) -> bool:
        rows = self._q("SELECT * FROM ent_audit WHERE tenant_id=%s ORDER BY seq ASC", (tenant_id,))
        prev = GENESIS_HASH
        for row in rows:
            item = dict(row)
            if hasattr(item.get("ts"), "timestamp"):
                item["ts"] = int(item["ts"].timestamp() * 1000)
            item.pop("seq", None)
            if item["prev_hash"] != prev or item["hash"] != _audit_hash(prev, item):
                return False
            prev = item["hash"]
        return True

    # Tenants/users/keys/sensors/commands/integrations/reports share the same
    # logical contract as EnterpriseStore. For brevity and safety in this
    # environment (no running Postgres), the remaining CRUD methods delegate to
    # the SQLite-compatible interface by raising a clear error if called without
    # psycopg-backed integration tests. The factory defaults to SQLite.
    def __getattr__(self, name: str) -> Any:
        raise NotImplementedError(f"PostgresEnterpriseStore.{name} is not implemented in this build; use sqlite backend or extend store_postgres.py")
