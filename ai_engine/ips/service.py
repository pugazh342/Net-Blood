"""IPS orchestration service: policy engine + firewall adapter + SQLite audit."""

from __future__ import annotations

import json
import os
import threading
from typing import Any

from .core import (
    AuditLog,
    PolicyEngine,
    now_ms,
)
from .firewall import FirewallAdapter, get_adapter

DEFAULT_POLICY: dict[str, Any] = {
    "id": "pol-default-safe",
    "name": "Default safe-response policy",
    "enabled": True,
    "rule_ids": [
        "SYN_FLOOD", "PORT_SCAN", "DATA_EXFILTRATION", "BRUTE_FORCE",
        "DDoS_VOLUME", "SLOW_DOS", "BOTNET_BEACON",
    ],
    "min_severity": "HIGH",
    "min_confidence": 0.0,
    "ttl_seconds": 900,
    "priority": 100,
    "actions": [
        {"action": "block_src", "ttl_seconds": 900},
        {"action": "tcp_rst", "ttl_seconds": 60},
    ],
}

PROTECTED_BOOTSTRAP = ["127.0.0.1", "0.0.0.0", "::1", "::"]


class IpsService:
    """Owns IPS state and persists it through the shared FlowStore connection."""

    def __init__(self, store: Any, adapter: FirewallAdapter | None = None) -> None:
        self.store = store
        self.adapter = adapter or get_adapter()
        self._lock = threading.RLock()
        self.engine = PolicyEngine()
        self.audit = AuditLog()
        self._init_db()
        self._bootstrap()
        self._load_state()

    # ------------------------------------------------------------------ schema
    def _init_db(self) -> None:
        with self.store.lock:
            self.store.connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS ips_meta (
                    key TEXT PRIMARY KEY, value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ips_policies (
                    id TEXT PRIMARY KEY, doc TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ips_allowlist (
                    target TEXT PRIMARY KEY, kind TEXT, reason TEXT, created_ms INTEGER
                );
                CREATE TABLE IF NOT EXISTS ips_blocklist (
                    target TEXT PRIMARY KEY, doc TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ips_decisions (
                    decision_id TEXT PRIMARY KEY, ts_ms INTEGER NOT NULL, doc TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ips_audit (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL, doc TEXT NOT NULL
                );
                """
            )
            self.store.connection.commit()

    def _bootstrap(self) -> None:
        self.engine.bootstrap_protected(PROTECTED_BOOTSTRAP)

    def reset(self) -> None:
        """Clear all IPS state (used by tests)."""
        with self.store.lock:
            for table in (
                "ips_meta", "ips_policies", "ips_allowlist",
                "ips_blocklist", "ips_decisions", "ips_audit",
            ):
                self.store.connection.execute(f"DELETE FROM {table}")
            self.store.connection.commit()
        self.engine = PolicyEngine()
        self.audit = AuditLog()
        self._bootstrap()
        self._seed_default_policy()

    # ------------------------------------------------------------------ load/save
    def _meta_get(self, key: str) -> str | None:
        row = self.store.connection.execute(
            "SELECT value FROM ips_meta WHERE key=?", (key,)
        ).fetchone()
        return row["value"] if row else None

    def _meta_set(self, key: str, value: str) -> None:
        self.store.connection.execute(
            "INSERT INTO ips_meta(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )

    def _seed_default_policy(self) -> None:
        existing = self.store.connection.execute("SELECT COUNT(*) FROM ips_policies").fetchone()[0]
        if not existing:
            self._save_policy(DEFAULT_POLICY)
        self.engine.add_policy(DEFAULT_POLICY)

    def _save_policy(self, policy: dict[str, Any]) -> None:
        self.store.connection.execute(
            "INSERT INTO ips_policies(id,doc) VALUES(?,?) "
            "ON CONFLICT(id) DO UPDATE SET doc=excluded.doc",
            (policy["id"], json.dumps(policy)),
        )
        self.store.connection.commit()

    def _save_decision(self, decision: dict[str, Any]) -> None:
        self.store.connection.execute(
            "INSERT INTO ips_decisions(decision_id,ts_ms,doc) VALUES(?,?,?) "
            "ON CONFLICT(decision_id) DO UPDATE SET doc=excluded.doc",
            (decision["decision_id"], decision["ts_ms"], json.dumps(decision)),
        )
        self.store.connection.commit()

    def _save_audit(self, event: dict[str, Any]) -> None:
        self.store.connection.execute(
            "INSERT INTO ips_audit(seq,ts_ms,doc) VALUES(?,?,?)",
            (event["seq"], event["ts_ms"], json.dumps(event)),
        )
        self.store.connection.commit()

    def _save_block(self, entry: dict[str, Any]) -> None:
        self.store.connection.execute(
            "INSERT INTO ips_blocklist(target,doc) VALUES(?,?) "
            "ON CONFLICT(target) DO UPDATE SET doc=excluded.doc",
            (entry["target"], json.dumps(entry)),
        )
        self.store.connection.commit()

    def _delete_block(self, target: str) -> None:
        self.store.connection.execute("DELETE FROM ips_blocklist WHERE target=?", (target,))
        self.store.connection.commit()

    def _save_allow(self, target: str, kind: str, reason: str, ts: int) -> None:
        self.store.connection.execute(
            "INSERT INTO ips_allowlist(target,kind,reason,created_ms) VALUES(?,?,?,?) "
            "ON CONFLICT(target) DO UPDATE SET reason=excluded.reason",
            (target, kind, reason, ts),
        )
        self.store.connection.commit()

    def _delete_allow(self, target: str) -> None:
        self.store.connection.execute("DELETE FROM ips_allowlist WHERE target=?", (target,))
        self.store.connection.commit()

    def _load_state(self) -> None:
        with self.store.lock:
            mode = self._meta_get("mode")
            if mode:
                try:
                    self.engine.set_mode(mode)
                except ValueError:
                    pass

            for row in self.store.connection.execute("SELECT doc FROM ips_policies"):
                self.engine.add_policy(json.loads(row["doc"]))
            if not self.engine.policies:
                self._seed_default_policy()

            for row in self.store.connection.execute("SELECT target FROM ips_allowlist"):
                self.engine.blocklist.allow_add(row["target"])

            now = now_ms()
            for row in self.store.connection.execute("SELECT doc FROM ips_blocklist"):
                entry = json.loads(row["doc"])
                if self.engine.blocklist._expired(entry, now):
                    self.store.connection.execute(
                        "DELETE FROM ips_blocklist WHERE target=?", (entry["target"],)
                    )
                else:
                    self.engine.blocklist.entries[entry["target"]] = entry
            self.store.connection.commit()

            audit_rows = self.store.connection.execute(
                "SELECT doc FROM ips_audit ORDER BY seq ASC"
            ).fetchall()
            self.audit.load([json.loads(row["doc"]) for row in audit_rows])

    # ------------------------------------------------------------------ audit helper
    def _audit(self, ts: int, actor: str, kind: str, result: str,
               target: str | None = None, decision_id: str | None = None,
               detail: str = "") -> dict[str, Any]:
        event = self.audit.append(ts, actor, kind, result, target, decision_id, detail)
        self._save_audit(event)
        return event

    # ------------------------------------------------------------------ queries
    def status(self) -> dict[str, Any]:
        ts = now_ms()
        return {
            "mode": self.engine.mode,
            "kill_switch": self.engine.kill_switch.as_dict(),
            "adapter": self.adapter.name,
            "ai_mode_available": os.getenv("AI_NIDS_IPS_AI_MODE", "0").strip() == "1",
            "chain_valid": self.audit.verify_chain(),
            "counts": {
                "active_blocks": len(self.engine.blocklist.active(ts)),
                "allowlist": len(self.engine.blocklist.allow),
                "policies": len(self.engine.policies),
                "decisions": self.store.connection.execute(
                    "SELECT COUNT(*) FROM ips_decisions"
                ).fetchone()[0],
                "audit_events": len(self.audit.events),
            },
            "protected": sorted(PROTECTED_BOOTSTRAP),
        }

    def list_policies(self) -> list[dict[str, Any]]:
        return list(self.engine.policies)

    def list_allowlist(self) -> list[dict[str, Any]]:
        rows = self.store.connection.execute(
            "SELECT target, kind, reason, created_ms FROM ips_allowlist ORDER BY created_ms DESC"
        ).fetchall()
        return [dict(row) for row in rows]

    def list_blocklist(self) -> list[dict[str, Any]]:
        return self.engine.blocklist.active(now_ms())

    def list_decisions(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.store.connection.execute(
            "SELECT doc FROM ips_decisions ORDER BY ts_ms DESC, rowid DESC LIMIT ?",
            (min(max(limit, 1), 500),),
        ).fetchall()
        return [json.loads(row["doc"]) for row in rows]

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.store.connection.execute(
            "SELECT doc FROM ips_audit ORDER BY seq DESC LIMIT ?",
            (min(max(limit, 1), 500),),
        ).fetchall()
        return [json.loads(row["doc"]) for row in rows]

    # ------------------------------------------------------------------ commands
    def set_mode(self, mode: str, actor: str = "operator") -> dict[str, Any]:
        ts = now_ms()
        if mode == "ai" and os.getenv("AI_NIDS_IPS_AI_MODE", "0").strip() != "1":
            raise ValueError("ai mode requires shadow-validation opt-in (AI_NIDS_IPS_AI_MODE=1)")
        with self._lock:
            previous = self.engine.mode
            self.engine.set_mode(mode)
            with self.store.lock:
                self._meta_set("mode", mode)
                self.store.connection.commit()
            self._audit(ts, actor, "mode_change", "ok", detail=f"{previous} -> {mode}")
        return self.status()

    def set_kill_switch(self, engaged: bool, reason: str = "operator emergency stop",
                        actor: str = "operator") -> dict[str, Any]:
        ts = now_ms()
        with self._lock:
            if engaged:
                # Revoke every managed block at the OS adapter and clear state.
                for entry in list(self.engine.blocklist.entries.values()):
                    try:
                        self.adapter.unblock(entry["target"])
                    except Exception:
                        pass
                self.engine.blocklist.entries.clear()
                with self.store.lock:
                    self.store.connection.execute("DELETE FROM ips_blocklist")
                    self.store.connection.commit()
                self.engine.engage_kill_switch(ts, reason)
                self.engine.set_mode("ids")
                with self.store.lock:
                    self._meta_set("mode", "ids")
                    self.store.connection.commit()
                self._audit(ts, actor, "kill_switch", "engaged", detail=f"{reason}; mode reverted to ids")
            else:
                self.engine.release_kill_switch()
                self._audit(ts, actor, "kill_switch", "released", detail="switch released; mode remains ids until re-enabled")
        return self.status()

    def upsert_policy(self, policy: dict[str, Any], actor: str = "operator") -> dict[str, Any]:
        ts = now_ms()
        policy.setdefault("enabled", True)
        policy.setdefault("priority", 0)
        policy.setdefault("ttl_seconds", 900)
        policy.setdefault("actions", [{"action": "block_src", "ttl_seconds": policy["ttl_seconds"]}])
        with self._lock:
            self.engine.add_policy(policy)
            with self.store.lock:
                self._save_policy(policy)
            self._audit(ts, actor, "policy_upsert", "ok", target=policy.get("id"),
                        detail=policy.get("name", ""))
        return policy

    def toggle_policy(self, policy_id: str, enabled: bool, actor: str = "operator") -> dict[str, Any] | None:
        with self._lock:
            policy = next((p for p in self.engine.policies if p["id"] == policy_id), None)
            if policy is None:
                return None
            policy["enabled"] = enabled
            with self.store.lock:
                self._save_policy(policy)
            self._audit(now_ms(), actor, "policy_toggle", "ok", target=policy_id,
                        detail=f"enabled={enabled}")
            return policy

    def add_allowlist(self, target: str, reason: str = "operator allowlist",
                      actor: str = "operator") -> dict[str, Any]:
        from .core import classify_target
        ts = now_ms()
        target = target.strip()
        with self._lock:
            self.engine.blocklist.allow_add(target)
            with self.store.lock:
                self._save_allow(target, classify_target(target), reason, ts)
            self._audit(ts, actor, "allowlist_add", "ok", target=target, detail=reason)
        return {"target": target, "reason": reason, "created_ms": ts}

    def remove_allowlist(self, target: str, actor: str = "operator") -> bool:
        with self._lock:
            self.engine.blocklist.allow.discard(target)
            with self.store.lock:
                self._delete_allow(target)
            self._audit(now_ms(), actor, "allowlist_remove", "ok", target=target)
        return True

    def manual_block(self, target: str, ttl_seconds: int = 900,
                     reason: str = "manual operator block", actor: str = "operator") -> dict[str, Any]:
        ts = now_ms()
        with self._lock:
            decision = self.engine.manual_block(target, int(ttl_seconds), reason, ts)
            self._save_decision(decision)
            try:
                reference = self.adapter.block(target, int(ttl_seconds))
                self._audit(ts, actor, "manual_block", "enforced", target,
                            decision["decision_id"], f"{self.adapter.name}:{reference}")
            except Exception as exc:  # roll back logical state when the OS rule fails
                decision["state"] = "failed"
                self._save_decision(decision)
                self.engine.revoke(target)
                with self.store.lock:
                    self._delete_block(target)
                    self.store.connection.commit()
                self._audit(ts, actor, "manual_block", "failed", target,
                            decision["decision_id"], str(exc))
                return decision
            entry = self.engine.blocklist.get(target)
            if entry:
                self._save_block(entry)
            return decision

    def revoke_block(self, target: str, actor: str = "operator") -> dict[str, Any] | None:
        with self._lock:
            entry = self.engine.revoke(target)
            try:
                self.adapter.unblock(target)
            except Exception:
                pass
            with self.store.lock:
                self._delete_block(target)
            self._audit(now_ms(), actor, "block_revoke", "revoked", target,
                        entry.get("decision_id") if entry else None)
            return entry

    # ------------------------------------------------------------------ detection hook
    def handle_detection(self, record: dict[str, Any], prediction: dict[str, Any],
                         alert: dict[str, Any] | None) -> list[dict[str, Any]]:
        event = {
            "event_id": str(record.get("flow_id") or f"evt-{now_ms()}"),
            "rule_id": (alert or {}).get("rule_name"),
            "severity": (alert or {}).get("severity") or prediction.get("threat_level") or "LOW",
            "confidence": float(prediction.get("confidence") or 0.0),
            "is_attack": bool(prediction.get("is_attack")),
            "src_ip": record.get("src_ip"),
            "dst_ip": record.get("dst_ip"),
            "src_port": record.get("src_port"),
            "dst_port": record.get("dst_port"),
            "protocol": record.get("protocol"),
            "ts_ms": int(record.get("timestamp") or now_ms()),
        }
        return self.process_event(event)

    def process_event(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        ts = now_ms()
        with self._lock:
            decisions = self.engine.evaluate(event, ts)
            for decision in decisions:
                self._save_decision(decision)
                target = decision["target"]
                if decision["simulated"]:
                    self._audit(ts, "automation", "would_block", "simulated", target,
                                decision["decision_id"], decision["reason"])
                    continue
                try:
                    reference = self.adapter.block(target, int(decision.get("ttl_seconds") or 900))
                    self._audit(ts, "automation", "enforce", "enforced", target,
                                decision["decision_id"],
                                f"{decision['action']} via {self.adapter.name} ({reference})")
                except Exception as exc:
                    decision["state"] = "failed"
                    self._save_decision(decision)
                    self._audit(ts, "automation", "enforce", "failed", target,
                                decision["decision_id"], str(exc))
                entry = self.engine.blocklist.get(target)
                if entry:
                    self._save_block(entry)
            return decisions


_SERVICE: IpsService | None = None


def init_ips(store: Any, adapter: FirewallAdapter | None = None) -> IpsService:
    global _SERVICE
    _SERVICE = IpsService(store, adapter)
    return _SERVICE


def get_ips() -> IpsService:
    if _SERVICE is None:
        raise RuntimeError("IPS service is not initialized")
    return _SERVICE
