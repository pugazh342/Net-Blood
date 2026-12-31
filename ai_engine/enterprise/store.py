"""Tenant-isolated persistence for the enterprise control plane.

SQLite is the zero-ops appliance/reference backend; the production schema and
Postgres Row-Level Security policies live in `deploy/postgres/001_init.sql`.
Every tenant-owned repository method takes an explicit `tenant_id` so isolation
does not depend on ambient global state.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from typing import Any

from .rbac import VALID_ROLES

SCHEMA_VERSION = 1
GENESIS_HASH = "0" * 64


def _fnv1a64(text: str) -> str:
    h = 0xCBF29CE484222325
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"


def _audit_hash(prev: str, record: dict[str, Any]) -> str:
    canonical = json.dumps({k: v for k, v in record.items() if k not in ("hash", "prev_hash")}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(f"{prev}|{canonical}".encode("utf-8")).hexdigest()


class EnterpriseStore:
    """SQLite repository with versioned migrations and hash-chained audit."""

    def __init__(self, connection: sqlite3.Connection | None = None, lock: threading.RLock | None = None) -> None:
        owns_connection = connection is None
        if connection is None:
            db_path = os.getenv("AI_NIDS_ENTERPRISE_DB") or os.getenv("AI_NIDS_DB_PATH") or ":memory:"
            if db_path != ":memory:":
                os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
            connection = sqlite3.connect(db_path, check_same_thread=False)
            connection.row_factory = sqlite3.Row
        elif connection.row_factory is None:
            connection.row_factory = sqlite3.Row
        self.connection = connection
        self.lock = lock or threading.RLock()
        self.owns_connection = owns_connection
        self._migrate()

    def close(self) -> None:
        if self.owns_connection:
            self.connection.close()

    def _migrate(self) -> None:
        with self.lock:
            self.connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ent_tenants (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, plan TEXT NOT NULL DEFAULT 'enterprise',
                    status TEXT NOT NULL DEFAULT 'active', created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ent_users (
                    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
                    created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ent_users_tenant ON ent_users(tenant_id);
                CREATE TABLE IF NOT EXISTS ent_roles (
                    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, user_id TEXT NOT NULL,
                    role TEXT NOT NULL, created_at INTEGER NOT NULL,
                    UNIQUE (tenant_id, user_id, role)
                );
                CREATE INDEX IF NOT EXISTS idx_ent_roles_tenant ON ent_roles(tenant_id);
                CREATE TABLE IF NOT EXISTS ent_api_keys (
                    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL,
                    key_hash TEXT NOT NULL UNIQUE, scopes_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active', platform INTEGER NOT NULL DEFAULT 0,
                    expires_at INTEGER, last_used_at INTEGER, created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ent_api_keys_tenant ON ent_api_keys(tenant_id);
                CREATE TABLE IF NOT EXISTS ent_sensor_groups (
                    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL,
                    topology TEXT NOT NULL DEFAULT 'passive', inline INTEGER NOT NULL DEFAULT 0,
                    fail_policy TEXT NOT NULL DEFAULT 'open', created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ent_sensor_groups_tenant ON ent_sensor_groups(tenant_id);
                CREATE TABLE IF NOT EXISTS ent_sensors (
                    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, group_id TEXT,
                    name TEXT NOT NULL, os TEXT NOT NULL DEFAULT 'unknown',
                    version TEXT NOT NULL DEFAULT 'unknown', mode TEXT NOT NULL DEFAULT 'ids',
                    status TEXT NOT NULL DEFAULT 'enrolled', config_hash TEXT NOT NULL DEFAULT '',
                    enrollment_token_hash TEXT, mTLS_cert_serial TEXT,
                    last_seen_at INTEGER, created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ent_sensors_tenant ON ent_sensors(tenant_id);
                CREATE TABLE IF NOT EXISTS ent_commands (
                    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, sensor_id TEXT NOT NULL,
                    kind TEXT NOT NULL, payload_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
                    ack_json TEXT, created_at INTEGER NOT NULL, completed_at INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_ent_commands_tenant ON ent_commands(tenant_id);
                CREATE TABLE IF NOT EXISTS ent_integrations (
                    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, kind TEXT NOT NULL,
                    name TEXT NOT NULL, config_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'disabled',
                    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ent_integrations_tenant ON ent_integrations(tenant_id);
                CREATE TABLE IF NOT EXISTS ent_reports (
                    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL,
                    schedule TEXT NOT NULL, format TEXT NOT NULL, recipients_json TEXT NOT NULL,
                    filters_json TEXT NOT NULL, created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ent_reports_tenant ON ent_reports(tenant_id);
                CREATE TABLE IF NOT EXISTS ent_audit (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL,
                    ts INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
                    resource TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT 'ok',
                    detail TEXT NOT NULL DEFAULT '', prev_hash TEXT NOT NULL, hash TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ent_audit_tenant ON ent_audit(tenant_id, seq);
                CREATE TABLE IF NOT EXISTS ent_counters (
                    tenant_id TEXT NOT NULL, name TEXT NOT NULL, value INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (tenant_id, name)
                );
                """
            )
            row = self.connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
            current = int(row[0] or 0)
            if current < SCHEMA_VERSION:
                self.connection.execute(
                    "INSERT INTO schema_migrations(version, applied_at) VALUES(?,?)",
                    (SCHEMA_VERSION, int(time.time() * 1000)),
                )
            self.connection.commit()

    def schema_version(self) -> int:
        row = self.connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
        return int(row[0] or 0)

    # ------------------------------------------------------------------ counters & audit
    def inc_counter(self, tenant_id: str, name: str, amount: int = 1) -> None:
        with self.lock:
            self.connection.execute(
                "INSERT INTO ent_counters(tenant_id,name,value) VALUES(?,?,?) "
                "ON CONFLICT(tenant_id,name) DO UPDATE SET value=value+excluded.value",
                (tenant_id, name, int(amount)),
            )
            self.connection.commit()

    def counters(self, tenant_id: str) -> dict[str, int]:
        with self.lock:
            rows = self.connection.execute(
                "SELECT name, value FROM ent_counters WHERE tenant_id=?", (tenant_id,)
            ).fetchall()
        return {row["name"]: int(row["value"]) for row in rows}

    def append_audit(self, tenant_id: str, actor: str, action: str, *,
                     resource: str = "", result: str = "ok", detail: str = "") -> dict[str, Any]:
        ts = int(time.time() * 1000)
        with self.lock:
            last = self.connection.execute(
                "SELECT hash FROM ent_audit WHERE tenant_id=? ORDER BY seq DESC LIMIT 1",
                (tenant_id,),
            ).fetchone()
            prev = last["hash"] if last else GENESIS_HASH
            record = {
                "tenant_id": tenant_id, "ts": ts, "actor": actor, "action": action,
                "resource": resource, "result": result, "detail": detail, "prev_hash": prev,
            }
            record["hash"] = _audit_hash(prev, record)
            cur = self.connection.execute(
                "INSERT INTO ent_audit(tenant_id,ts,actor,action,resource,result,detail,prev_hash,hash) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (tenant_id, ts, actor, action, resource, result, detail, prev, record["hash"]),
            )
            self.connection.commit()
            record["seq"] = int(cur.lastrowid)
            return record

    def list_audit(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.connection.execute(
                "SELECT * FROM ent_audit WHERE tenant_id=? ORDER BY seq DESC LIMIT ?",
                (tenant_id, min(max(limit, 1), 500)),
            ).fetchall()
        return [dict(row) for row in rows]

    def verify_audit_chain(self, tenant_id: str) -> bool:
        with self.lock:
            rows = self.connection.execute(
                "SELECT * FROM ent_audit WHERE tenant_id=? ORDER BY seq ASC", (tenant_id,)
            ).fetchall()
        prev = GENESIS_HASH
        for row in rows:
            row_dict = dict(row)
            row_dict.pop("seq", None)  # internal PK is not part of the audit record hash input
            if row["prev_hash"] != prev or row["hash"] != _audit_hash(prev, row_dict):
                return False
            prev = row["hash"]
        return True

    # ------------------------------------------------------------------ tenants
    def create_tenant(self, tenant_id: str, name: str, plan: str = "enterprise") -> dict[str, Any]:
        tid = tenant_id.strip()
        if not tid or any(ch in tid for ch in " /\\"):
            raise ValueError("invalid tenant id")
        with self.lock:
            existing = self.connection.execute("SELECT * FROM ent_tenants WHERE id=?", (tid,)).fetchone()
            if existing:
                return dict(existing)
            row = {"id": tid, "name": name.strip(), "plan": plan, "status": "active", "created_at": int(time.time() * 1000)}
            self.connection.execute(
                "INSERT INTO ent_tenants(id,name,plan,status,created_at) VALUES(?,?,?,?,?)",
                (tid, row["name"], plan, "active", row["created_at"]),
            )
            self.connection.commit()
            return row

    def get_tenant(self, tenant_id: str) -> dict[str, Any] | None:
        with self.lock:
            row = self.connection.execute("SELECT * FROM ent_tenants WHERE id=?", (tenant_id,)).fetchone()
        return dict(row) if row else None

    def list_tenants(self) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.connection.execute("SELECT * FROM ent_tenants ORDER BY created_at").fetchall()
        return [dict(row) for row in rows]

    # ------------------------------------------------------------------ users & roles
    def create_user(self, tenant_id: str, user_id: str, email: str, password_hash: str,
                    roles: list[str]) -> dict[str, Any]:
        for role in roles:
            if role not in VALID_ROLES:
                raise ValueError(f"unknown role '{role}'")
        with self.lock:
            self.connection.execute(
                "INSERT INTO ent_users(id,tenant_id,email,password_hash,status,created_at) VALUES(?,?,?,?,?,?)",
                (user_id, tenant_id, email.strip().lower(), password_hash, "active", int(time.time() * 1000)),
            )
            for role in roles:
                self.connection.execute(
                    "INSERT OR IGNORE INTO ent_roles(id,tenant_id,user_id,role,created_at) VALUES(?,?,?,?,?)",
                    (f"role-{user_id}-{role}", tenant_id, user_id, role, int(time.time() * 1000)),
                )
            self.connection.commit()
        return {"id": user_id, "tenant_id": tenant_id, "email": email.strip().lower(), "roles": list(roles)}

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        with self.lock:
            row = self.connection.execute(
                "SELECT * FROM ent_users WHERE email=?", (email.strip().lower(),)
            ).fetchone()
        return dict(row) if row else None

    def user_roles(self, user_id: str) -> list[str]:
        with self.lock:
            rows = self.connection.execute("SELECT role FROM ent_roles WHERE user_id=?", (user_id,)).fetchall()
        return [row["role"] for row in rows]

    def list_users(self, tenant_id: str) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.connection.execute(
                "SELECT id,tenant_id,email,status,created_at FROM ent_users WHERE tenant_id=? ORDER BY created_at",
                (tenant_id,),
            ).fetchall()
            role_rows = self.connection.execute(
                "SELECT user_id, role FROM ent_roles WHERE tenant_id=?", (tenant_id,)
            ).fetchall()
        roles: dict[str, list[str]] = {}
        for row in role_rows:
            roles.setdefault(row["user_id"], []).append(row["role"])
        return [{**dict(row), "roles": roles.get(row["id"], [])} for row in rows]

    def set_user_status(self, tenant_id: str, user_id: str, status: str) -> bool:
        if status not in {"active", "disabled"}:
            raise ValueError("status must be active or disabled")
        with self.lock:
            cur = self.connection.execute(
                "UPDATE ent_users SET status=? WHERE tenant_id=? AND id=?", (status, tenant_id, user_id)
            )
            self.connection.commit()
        return cur.rowcount > 0

    # ------------------------------------------------------------------ API keys
    def create_api_key(self, tenant_id: str, key_id: str, name: str, key_hash: str,
                       scopes: list[str], *, platform: bool = False, expires_at: int | None = None) -> dict[str, Any]:
        with self.lock:
            self.connection.execute(
                "INSERT INTO ent_api_keys(id,tenant_id,name,key_hash,scopes_json,status,platform,expires_at,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (key_id, tenant_id, name, key_hash, json.dumps(list(scopes)), "active",
                 1 if platform else 0, expires_at, int(time.time() * 1000)),
            )
            self.connection.commit()
        return {"id": key_id, "tenant_id": tenant_id, "name": name, "scopes": list(scopes), "platform": platform, "expires_at": expires_at}

    def get_api_key(self, key_hash: str) -> dict[str, Any] | None:
        with self.lock:
            row = self.connection.execute("SELECT * FROM ent_api_keys WHERE key_hash=?", (key_hash,)).fetchone()
        if row is None:
            return None
        record = dict(row)
        if record.get("expires_at") and record["expires_at"] < int(time.time() * 1000):
            return None
        record["scopes"] = json.loads(record.pop("scopes_json"))
        record["platform"] = bool(record["platform"])
        self.inc_counter(record["tenant_id"], "api_key_uses")
        return record

    def list_api_keys(self, tenant_id: str) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.connection.execute(
                "SELECT id,tenant_id,name,key_hash,scopes_json,status,platform,expires_at,last_used_at,created_at "
                "FROM ent_api_keys WHERE tenant_id=? ORDER BY created_at", (tenant_id,)
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["scopes"] = json.loads(item.pop("scopes_json"))
            item["platform"] = bool(item["platform"])
            item["key_hash"] = item.pop("key_hash")
            result.append(item)
        return result

    def revoke_api_key(self, tenant_id: str, key_id: str) -> bool:
        with self.lock:
            cur = self.connection.execute(
                "UPDATE ent_api_keys SET status='revoked' WHERE tenant_id=? AND id=?", (tenant_id, key_id)
            )
            self.connection.commit()
        return cur.rowcount > 0

    # ------------------------------------------------------------------ sensor fleet
    def create_group(self, tenant_id: str, group_id: str, name: str, *,
                     topology: str = "passive", inline: bool = False, fail_policy: str = "open") -> dict[str, Any]:
        if topology not in {"passive", "inline", "hybrid"} or fail_policy not in {"open", "closed"}:
            raise ValueError("invalid group topology or fail_policy")
        with self.lock:
            self.connection.execute(
                "INSERT OR REPLACE INTO ent_sensor_groups(id,tenant_id,name,topology,inline,fail_policy,created_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (group_id, tenant_id, name.strip(), topology, 1 if inline else 0, fail_policy, int(time.time() * 1000)),
            )
            self.connection.commit()
        return {"id": group_id, "tenant_id": tenant_id, "name": name.strip(), "topology": topology,
                "inline": inline, "fail_policy": fail_policy}

    def list_groups(self, tenant_id: str) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.connection.execute(
                "SELECT * FROM ent_sensor_groups WHERE tenant_id=? ORDER BY created_at", (tenant_id,)
            ).fetchall()
        return [{**dict(r), "inline": bool(r["inline"])} for r in rows]

    def enroll_sensor(self, tenant_id: str, sensor_id: str, name: str, token_hash: str, *,
                      group_id: str | None = None, os_name: str = "unknown", version: str = "unknown",
                      cert_fingerprint: str | None = None) -> dict[str, Any]:
        with self.lock:
            if group_id:
                group = self.connection.execute(
                    "SELECT id FROM ent_sensor_groups WHERE tenant_id=? AND id=?", (tenant_id, group_id)
                ).fetchone()
                if group is None:
                    raise ValueError("unknown sensor group in tenant")
            self.connection.execute(
                "INSERT INTO ent_sensors(id,tenant_id,group_id,name,os,version,mode,status,enrollment_token_hash,mTLS_cert_serial,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (sensor_id, tenant_id, group_id, name.strip(), os_name, version, "ids", "enrolled",
                 token_hash, (cert_fingerprint or "").strip() or None, int(time.time() * 1000)),
            )
            self.connection.commit()
        return self.get_sensor(tenant_id, sensor_id)  # type: ignore[return-value]

    def get_sensor(self, tenant_id: str, sensor_id: str) -> dict[str, Any] | None:
        with self.lock:
            row = self.connection.execute(
                "SELECT * FROM ent_sensors WHERE tenant_id=? AND id=?", (tenant_id, sensor_id)
            ).fetchone()
        return dict(row) if row else None

    def get_sensor_by_token_hash(self, token_hash: str) -> dict[str, Any] | None:
        with self.lock:
            row = self.connection.execute(
                "SELECT * FROM ent_sensors WHERE enrollment_token_hash=?", (token_hash,)
            ).fetchone()
        return dict(row) if row else None

    def list_sensors(self, tenant_id: str) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.connection.execute(
                "SELECT id,tenant_id,group_id,name,os,version,mode,status,config_hash,mTLS_cert_serial,last_seen_at,created_at "
                "FROM ent_sensors WHERE tenant_id=? ORDER BY created_at", (tenant_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    def heartbeat(self, tenant_id: str, sensor_id: str, *, now_ms: int | None = None,
                  version: str | None = None, config_hash: str | None = None) -> dict[str, Any] | None:
        now = int(time.time() * 1000) if now_ms is None else now_ms
        with self.lock:
            cur = self.connection.execute(
                "UPDATE ent_sensors SET status='online', last_seen_at=?, "
                "version=COALESCE(?, version), config_hash=COALESCE(?, config_hash) "
                "WHERE tenant_id=? AND id=?",
                (now, version, config_hash, tenant_id, sensor_id),
            )
            self.connection.commit()
            if cur.rowcount == 0:
                return None
        return self.get_sensor(tenant_id, sensor_id)

    def mark_stale_sensors(self, tenant_id: str, now_ms: int, stale_after_ms: int = 90_000) -> list[str]:
        cutoff = now_ms - stale_after_ms
        with self.lock:
            rows = self.connection.execute(
                "SELECT id FROM ent_sensors WHERE tenant_id=? AND status='online' "
                "AND (last_seen_at IS NULL OR last_seen_at < ?)", (tenant_id, cutoff),
            ).fetchall()
            for row in rows:
                self.connection.execute(
                    "UPDATE ent_sensors SET status='stale' WHERE tenant_id=? AND id=?", (tenant_id, row["id"])
                )
            self.connection.commit()
        return [row["id"] for row in rows]

    def add_command(self, tenant_id: str, command_id: str, sensor_id: str, kind: str, payload: dict[str, Any]) -> dict[str, Any]:
        now = int(time.time() * 1000)
        with self.lock:
            sensor = self.connection.execute(
                "SELECT id FROM ent_sensors WHERE tenant_id=? AND id=?", (tenant_id, sensor_id)
            ).fetchone()
            if sensor is None:
                raise ValueError("unknown sensor in tenant")
            self.connection.execute(
                "INSERT INTO ent_commands(id,tenant_id,sensor_id,kind,payload_json,status,created_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (command_id, tenant_id, sensor_id, kind, json.dumps(payload), "pending", now),
            )
            self.connection.commit()
        return {"id": command_id, "tenant_id": tenant_id, "sensor_id": sensor_id,
                "kind": kind, "payload": payload, "status": "pending", "created_at": now}

    def list_commands(self, tenant_id: str, sensor_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self.lock:
            if sensor_id:
                rows = self.connection.execute(
                    "SELECT * FROM ent_commands WHERE tenant_id=? AND sensor_id=? ORDER BY created_at DESC LIMIT ?",
                    (tenant_id, sensor_id, min(max(limit, 1), 500)),
                ).fetchall()
            else:
                rows = self.connection.execute(
                    "SELECT * FROM ent_commands WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?",
                    (tenant_id, min(max(limit, 1), 500)),
                ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["payload"] = json.loads(item.pop("payload_json"))
            if item.get("ack_json"):
                item["ack"] = json.loads(item.pop("ack_json"))
            else:
                item.pop("ack_json", None)
            result.append(item)
        return result

    def ack_command(self, tenant_id: str, command_id: str, ack: dict[str, Any]) -> dict[str, Any] | None:
        with self.lock:
            cur = self.connection.execute(
                "UPDATE ent_commands SET status=?, ack_json=?, completed_at=? "
                "WHERE tenant_id=? AND id=? AND status='pending'",
                (str(ack.get("status") or "acked"), json.dumps(ack), int(time.time() * 1000), tenant_id, command_id),
            )
            self.connection.commit()
            if cur.rowcount == 0:
                return None
        return next((c for c in self.list_commands(tenant_id) if c["id"] == command_id), None)

    # ------------------------------------------------------------------ integrations & reports
    def upsert_integration(self, tenant_id: str, integration_id: str, kind: str,
                           name: str, config: dict[str, Any], status: str = "disabled") -> dict[str, Any]:
        if kind not in {"syslog", "cef", "webhook", "splunk_hec", "json_file"}:
            raise ValueError(f"unknown integration kind '{kind}'")
        now = int(time.time() * 1000)
        with self.lock:
            self.connection.execute(
                "INSERT INTO ent_integrations(id,tenant_id,kind,name,config_json,status,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET name=excluded.name, config_json=excluded.config_json, "
                "status=excluded.status, updated_at=excluded.updated_at",
                (integration_id, tenant_id, kind, name.strip(), json.dumps(config), status, now, now),
            )
            self.connection.commit()
        return self.get_integration(tenant_id, integration_id)  # type: ignore[return-value]

    def get_integration(self, tenant_id: str, integration_id: str) -> dict[str, Any] | None:
        with self.lock:
            row = self.connection.execute(
                "SELECT * FROM ent_integrations WHERE tenant_id=? AND id=?", (tenant_id, integration_id)
            ).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["config"] = json.loads(item.pop("config_json"))
        return item

    def list_integrations(self, tenant_id: str) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.connection.execute(
                "SELECT id FROM ent_integrations WHERE tenant_id=? ORDER BY created_at", (tenant_id,)
            ).fetchall()
        return [self.get_integration(tenant_id, r["id"]) for r in rows]  # type: ignore[misc]

    def create_report(self, tenant_id: str, report_id: str, name: str, schedule: str,
                      fmt: str, recipients: list[str], filters: dict[str, Any]) -> dict[str, Any]:
        if fmt not in {"csv", "json"} or schedule not in {"daily", "weekly", "monthly", "manual"}:
            raise ValueError("invalid report format or schedule")
        with self.lock:
            self.connection.execute(
                "INSERT INTO ent_reports(id,tenant_id,name,schedule,format,recipients_json,filters_json,created_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (report_id, tenant_id, name.strip(), schedule, fmt, json.dumps(list(recipients)),
                 json.dumps(filters), int(time.time() * 1000)),
            )
            self.connection.commit()
        return {"id": report_id, "tenant_id": tenant_id, "name": name, "schedule": schedule,
                "format": fmt, "recipients": list(recipients), "filters": filters}

    def list_reports(self, tenant_id: str) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.connection.execute(
                "SELECT * FROM ent_reports WHERE tenant_id=? ORDER BY created_at", (tenant_id,)
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["recipients"] = json.loads(item.pop("recipients_json"))
            item["filters"] = json.loads(item.pop("filters_json"))
            result.append(item)
        return result

    # ------------------------------------------------------------------ export / import
    def export_tenant(self, tenant_id: str) -> dict[str, Any]:
        """Portable tenant export for SQLite→Postgres upgrade or backup."""
        with self.lock:
            tables = {
                name: [dict(r) for r in self.connection.execute(
                    f"SELECT * FROM {name} WHERE tenant_id=?", (tenant_id,)
                ).fetchall()]
                for name in ("ent_users", "ent_roles", "ent_api_keys", "ent_sensor_groups",
                             "ent_sensors", "ent_commands", "ent_integrations", "ent_reports", "ent_audit")
            }
        return {"schema_version": SCHEMA_VERSION, "tenant": self.get_tenant(tenant_id), "tables": tables}

    def import_tenant(self, bundle: dict[str, Any], tenant_id: str | None = None) -> dict[str, Any]:
        """Import a tenant export, optionally remapping tenant_id for migrations."""
        tenant = bundle.get("tenant") or {}
        source_tid = tenant.get("id")
        target_tid = tenant_id or source_tid
        if not target_tid:
            raise ValueError("export has no tenant id")
        self.create_tenant(target_tid, tenant.get("name") or target_tid, tenant.get("plan") or "enterprise")
        imported: dict[str, int] = {}
        with self.lock:
            for table, rows in (bundle.get("tables") or {}).items():
                if table not in {"ent_users", "ent_roles", "ent_api_keys", "ent_sensor_groups",
                                 "ent_sensors", "ent_commands", "ent_integrations", "ent_reports", "ent_audit"}:
                    raise ValueError(f"unsupported export table '{table}'")
                if not rows:
                    continue
                columns = list(rows[0].keys())
                placeholders = ",".join("?" for _ in columns)
                sql = f"INSERT OR IGNORE INTO {table}({','.join(columns)}) VALUES({placeholders})"
                count = 0
                for row in rows:
                    values = [target_tid if col == "tenant_id" else row.get(col) for col in columns]
                    self.connection.execute(sql, values)
                    count += 1
                imported[table] = count
            self.connection.commit()
        return {"tenant_id": target_tid, "imported": imported}


_ENTERPRISE_STORE: EnterpriseStore | None = None


def init_enterprise_store(store: EnterpriseStore | None = None) -> EnterpriseStore:
    global _ENTERPRISE_STORE
    if store is not None:
        _ENTERPRISE_STORE = store
    else:
        from .store_factory import create_enterprise_store

        _ENTERPRISE_STORE = create_enterprise_store()
    return _ENTERPRISE_STORE


def get_enterprise_store() -> EnterpriseStore:
    if _ENTERPRISE_STORE is None:
        raise RuntimeError("Enterprise store is not initialized")
    return _ENTERPRISE_STORE
