"""Phase 4 ML hardening: model registry/provenance, shadow/canary/active gating,
feedback capture, and lightweight drift signals.

Defaults keep behavior unchanged: mode=active, no shadow model, no blocking.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from .runtime_paths import ensure_database_parent, mlops_database_path

VALID_GATING_MODES = {"active", "shadow", "canary"}


def _db_path() -> str:
    return mlops_database_path()


def _sha256_file(path: Path) -> str | None:
    if not path.exists() or not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class MlOpsStore:
    def __init__(self) -> None:
        db = _db_path()
        if db != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(db)), exist_ok=True)
        self.conn = sqlite3.connect(db, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self._init()

    def _init(self) -> None:
        with self.lock:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS ml_models (
                    model_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    version TEXT NOT NULL,
                    source TEXT NOT NULL,
                    artifact_hash TEXT,
                    status TEXT NOT NULL DEFAULT 'registered',
                    created_at INTEGER NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS ml_deployments (
                    slot TEXT PRIMARY KEY, -- active|shadow|canary
                    model_id TEXT,
                    mode TEXT NOT NULL DEFAULT 'active',
                    canary_percent INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ml_feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    flow_id TEXT NOT NULL,
                    predicted_label TEXT NOT NULL,
                    actual_label TEXT,
                    analyst TEXT,
                    notes TEXT,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ml_predictions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    flow_id TEXT NOT NULL,
                    model_id TEXT,
                    model_source TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    predicted_label TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    features_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ml_baselines (
                    name TEXT PRIMARY KEY,
                    baseline_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ml_decisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    flow_id TEXT NOT NULL,
                    chosen_slot TEXT NOT NULL,
                    active_model TEXT,
                    shadow_model TEXT,
                    canary_model TEXT,
                    predicted_label TEXT NOT NULL,
                    shadow_label TEXT,
                    confidence REAL NOT NULL,
                    shadow_confidence REAL,
                    match INTEGER,
                    created_at INTEGER NOT NULL
                );
                """
            )
            now = int(time.time() * 1000)
            self.conn.execute("INSERT OR IGNORE INTO ml_deployments(slot,model_id,mode,canary_percent,updated_at) VALUES('active',NULL,'active',0,?)", (now,))
            self.conn.execute("INSERT OR IGNORE INTO ml_deployments(slot,model_id,mode,canary_percent,updated_at) VALUES('shadow',NULL,'shadow',0,?)", (now,))
            self.conn.execute("INSERT OR IGNORE INTO ml_deployments(slot,model_id,mode,canary_percent,updated_at) VALUES('canary',NULL,'canary',0,?)", (now,))
            self.conn.commit()

    def register_model(self, model_id: str, name: str, version: str, source: str, artifact_hash: str | None, metadata: dict[str, Any]) -> dict[str, Any]:
        now = int(time.time() * 1000)
        with self.lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO ml_models(model_id,name,version,source,artifact_hash,status,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?)",
                (model_id, name, version, source, artifact_hash, "registered", now, json.dumps(metadata)),
            )
            self.conn.commit()
        return self.get_model(model_id)  # type: ignore[return-value]

    def get_model(self, model_id: str) -> dict[str, Any] | None:
        with self.lock:
            row = self.conn.execute("SELECT * FROM ml_models WHERE model_id=?", (model_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
        return d

    def list_models(self) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute("SELECT * FROM ml_models ORDER BY created_at DESC").fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
            out.append(d)
        return out

    def set_deployment(self, slot: str, model_id: str | None, mode: str, canary_percent: int = 0) -> dict[str, Any]:
        if slot not in VALID_GATING_MODES:
            raise ValueError("slot must be active|shadow|canary")
        if mode not in VALID_GATING_MODES:
            raise ValueError("invalid mode")
        canary_percent = max(0, min(100, int(canary_percent)))
        now = int(time.time() * 1000)
        with self.lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO ml_deployments(slot,model_id,mode,canary_percent,updated_at) VALUES(?,?,?,?,?)",
                (slot, model_id, mode, canary_percent, now),
            )
            self.conn.commit()
        return self.get_deployment(slot)

    def get_deployment(self, slot: str) -> dict[str, Any]:
        with self.lock:
            row = self.conn.execute("SELECT * FROM ml_deployments WHERE slot=?", (slot,)).fetchone()
        return dict(row) if row else {"slot": slot, "model_id": None, "mode": "active", "canary_percent": 0, "updated_at": 0}

    def status(self) -> dict[str, Any]:
        return {
            "active": self.get_deployment("active"),
            "shadow": self.get_deployment("shadow"),
            "canary": self.get_deployment("canary"),
            "model_count": len(self.list_models()),
            "baseline": self.get_baseline("default"),
        }

    def promote(self, model_id: str) -> dict[str, Any]:
        if not self.get_model(model_id):
            raise ValueError("unknown model_id")
        dep = self.set_deployment("active", model_id, "active", 0)
        self.set_deployment("shadow", None, "shadow", 0)
        return dep

    def rollback(self, previous_model_id: str) -> dict[str, Any]:
        if previous_model_id and not self.get_model(previous_model_id):
            raise ValueError("unknown previous_model_id")
        dep = self.set_deployment("active", previous_model_id or None, "active", 0)
        self.set_deployment("canary", None, "canary", 0)
        return dep

    def choose_slot(self, flow_id: str) -> str:
        canary = self.get_deployment("canary")
        pct = int(canary.get("canary_percent") or 0)
        model_id = canary.get("model_id")
        if model_id and pct > 0:
            bucket = int(hashlib.sha256(flow_id.encode("utf-8")).hexdigest()[:8], 16) % 100
            if bucket < pct:
                return "canary"
        return "active"

    def record_prediction(self, flow_id: str, model_id: str | None, model_source: str, mode: str, predicted_label: str, confidence: float, features: list[float]) -> None:
        # store compact feature summary, not raw full vector duplication bloat in hot path
        summary = {
            "n": len(features),
            "mean": sum(features) / len(features) if features else 0.0,
            "max": max(features) if features else 0.0,
            "nonzero": sum(1 for v in features if v),
        }
        with self.lock:
            self.conn.execute(
                "INSERT INTO ml_predictions(flow_id,model_id,model_source,mode,predicted_label,confidence,features_json,created_at) VALUES(?,?,?,?,?,?,?,?)",
                (flow_id, model_id, model_source, mode, predicted_label, float(confidence), json.dumps(summary), int(time.time() * 1000)),
            )
            self.conn.commit()

    def record_decision(self, flow_id: str, chosen_slot: str, active_model: str | None, shadow_model: str | None,
                        canary_model: str | None, predicted_label: str, shadow_label: str | None,
                        confidence: float, shadow_confidence: float | None) -> None:
        match = None if shadow_label is None else int(shadow_label == predicted_label)
        with self.lock:
            self.conn.execute(
                """INSERT INTO ml_decisions(flow_id,chosen_slot,active_model,shadow_model,canary_model,predicted_label,shadow_label,confidence,shadow_confidence,match,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (flow_id, chosen_slot, active_model, shadow_model, canary_model, predicted_label, shadow_label,
                 float(confidence), None if shadow_confidence is None else float(shadow_confidence), match, int(time.time() * 1000)),
            )
            self.conn.commit()

    def list_decisions(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute("SELECT * FROM ml_decisions ORDER BY id DESC LIMIT ?", (min(max(limit,1),500),)).fetchall()
        return [dict(r) for r in rows]

    def add_feedback(self, flow_id: str, predicted_label: str, actual_label: str | None, analyst: str = "", notes: str = "") -> dict[str, Any]:
        now = int(time.time() * 1000)
        with self.lock:
            cur = self.conn.execute(
                "INSERT INTO ml_feedback(flow_id,predicted_label,actual_label,analyst,notes,created_at) VALUES(?,?,?,?,?,?)",
                (flow_id, predicted_label, actual_label, analyst, notes, now),
            )
            self.conn.commit()
            row_id = int(cur.lastrowid)
        return {"id": row_id, "flow_id": flow_id, "predicted_label": predicted_label, "actual_label": actual_label, "analyst": analyst, "notes": notes, "created_at": now}

    def list_feedback(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute("SELECT * FROM ml_feedback ORDER BY id DESC LIMIT ?", (min(max(limit,1),500),)).fetchall()
        return [dict(r) for r in rows]

    def set_baseline(self, name: str = "default", window: int = 1000) -> dict[str, Any]:
        summary = self.drift_summary(window=window)
        summary["baseline_name"] = name
        summary["created_at"] = int(time.time() * 1000)
        with self.lock:
            self.conn.execute("INSERT OR REPLACE INTO ml_baselines(name,baseline_json,created_at) VALUES(?,?,?)",
                              (name, json.dumps(summary), summary["created_at"]))
            self.conn.commit()
        return summary

    def get_baseline(self, name: str = "default") -> dict[str, Any] | None:
        with self.lock:
            row = self.conn.execute("SELECT baseline_json FROM ml_baselines WHERE name=?", (name,)).fetchone()
        if not row:
            return None
        return json.loads(row["baseline_json"])

    def drift_summary(self, window: int = 500) -> dict[str, Any]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT predicted_label, confidence, features_json FROM ml_predictions ORDER BY id DESC LIMIT ?",
                (min(max(window, 10), 5000),),
            ).fetchall()
        if not rows:
            return {"window": 0, "labels": {}, "avg_confidence": 0.0, "feature_mean_avg": 0.0, "status": "insufficient_data"}
        labels: dict[str, int] = {}
        conf_sum = 0.0
        mean_sum = 0.0
        for r in rows:
            labels[r["predicted_label"]] = labels.get(r["predicted_label"], 0) + 1
            conf_sum += float(r["confidence"])
            try:
                mean_sum += float(json.loads(r["features_json"]).get("mean", 0.0))
            except Exception:
                pass
        n = len(rows)
        avg_conf = conf_sum / n
        feature_mean_avg = mean_sum / n
        non_benign = sum(v for k, v in labels.items() if k != "Benign")
        non_benign_ratio = non_benign / n
        status = "ok"
        if n >= 50 and (avg_conf < 0.55 or non_benign_ratio > 0.6):
            status = "drift_suspected"
        baseline = self.get_baseline("default")
        psi = None
        if baseline and baseline.get("window", 0) >= 20 and n >= 20:
            # simple PSI-like score over label distribution vs baseline
            base_labels = baseline.get("labels", {})
            keys = set(labels) | set(base_labels)
            psi = 0.0
            for k in keys:
                e = max((base_labels.get(k, 0) / max(baseline["window"], 1)), 1e-6)
                a = max((labels.get(k, 0) / n), 1e-6)
                psi += (a - e) * (math.log(a / e))
            psi = round(float(psi), 6)
            if psi > 0.2:
                status = "drift_suspected"
        return {
            "window": n,
            "labels": labels,
            "avg_confidence": round(avg_conf, 6),
            "feature_mean_avg": round(feature_mean_avg, 6),
            "non_benign_ratio": round(non_benign_ratio, 6),
            "psi_label": psi,
            "status": status,
        }


_MLOPS: MlOpsStore | None = None


def init_mlops(store: MlOpsStore | None = None) -> MlOpsStore:
    global _MLOPS
    _MLOPS = store or MlOpsStore()
    return _MLOPS


def get_mlops() -> MlOpsStore:
    global _MLOPS
    if _MLOPS is None:
        _MLOPS = MlOpsStore()
    return _MLOPS
