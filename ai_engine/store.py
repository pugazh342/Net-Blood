"""SQLite persistence for flows, predictions, alerts, and dashboard statistics."""

from __future__ import annotations

import json
import os
import random
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .runtime_paths import database_path, ensure_database_parent
from .schema import CLASS_NAMES


class FlowStore:
    """Thread-safe SQLite store shared by the FastAPI reference deployment."""

    def __init__(self, database: str | None = None) -> None:
        database = database or database_path()
        self.database = str(database)
        ensure_database_parent(self.database)
        self.connection = sqlite3.connect(self.database, check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=NORMAL")
        self.lock = threading.RLock()
        self.capturing = True
        self.started_at = time.time()
        self.data_source = "synthetic-demo"
        self.capture_mode = "demo"
        self._rng = random.Random(42)
        self._chart_data = [1200 + self._rng.random() * 900 for _ in range(60)]
        self._create_schema()
        self._migrate_schema()
        if os.getenv("AI_NIDS_SEED_DEMO", "1").lower() in {"1", "true", "yes"}:
            self._seed()

    def _create_schema(self) -> None:
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS flows (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                flow_id TEXT,
                timestamp INTEGER NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                src_port INTEGER NOT NULL,
                dst_port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                flow_duration INTEGER NOT NULL DEFAULT 0,
                bytes_total INTEGER NOT NULL DEFAULT 0,
                packets_total INTEGER NOT NULL DEFAULT 0,
                label TEXT,
                confidence REAL,
                threat_level TEXT,
                features TEXT NOT NULL DEFAULT '[]'
            );
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                flow_id TEXT,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                src_port INTEGER NOT NULL,
                dst_port INTEGER NOT NULL,
                attack_type TEXT NOT NULL,
                confidence REAL NOT NULL,
                description TEXT NOT NULL,
                acknowledged INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
            CREATE INDEX IF NOT EXISTS idx_flows_timestamp ON flows(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_flows_label ON flows(label);
            """
        )
        self.connection.commit()

    def _migrate_schema(self) -> None:
        """Add the optional external flow ID to older prototype databases."""

        columns = {row[1] for row in self.connection.execute("PRAGMA table_info(flows)")}
        if "flow_id" not in columns:
            self.connection.execute("ALTER TABLE flows ADD COLUMN flow_id TEXT")
            self.connection.commit()

    @staticmethod
    def _features_for(label: str) -> list[float]:
        features = [0.0] * 54
        features[0] = 1_000_000.0
        features[1], features[2] = 120.0, 80.0
        features[3], features[4] = 12_000.0, 8_000.0
        features[13], features[14] = 12_000.0, 120.0
        features[37], features[38] = 0.66, 100.0
        if label == "PortScan":
            features[1], features[2] = 180.0, 2.0
            features[13], features[14] = 10_800.0, 180.0
            features[31], features[38] = 12.0, 42.0
        elif label == "DoS":
            features[1], features[2] = 900.0, 10.0
            features[13], features[14] = 72_000.0, 900.0
            features[30], features[33] = 800.0, 1.0
        elif label == "DDoS":
            features[1], features[2] = 5_000.0, 4_000.0
            features[13], features[14] = 120_000_000.0, 5_000.0
        elif label == "BruteForce":
            features[1], features[2] = 300.0, 20.0
            features[14], features[31] = 300.0, 15.0
        elif label == "WebAttack":
            features[1], features[2], features[3], features[37] = 500.0, 5.0, 20_000_000.0, 0.01
        elif label == "Botnet":
            features[1], features[2], features[14] = 20.0, 200.0, 30.0
        elif label == "ZeroDay":
            features[1], features[2], features[14], features[38] = 80.0, 20.0, 35.0, 32.0
        return features

    def _seed(self) -> None:
        with self.lock:
            if self.connection.execute("SELECT COUNT(*) FROM flows").fetchone()[0]:
                return
            now = int(time.time() * 1000)
            sources = [
                "185.220.101.42", "45.148.10.87", "103.75.190.28", "91.240.118.172",
                "194.26.135.41", "203.0.113.77", "198.51.100.24", "192.168.1.24",
                "10.0.0.18", "172.16.4.8",
            ]
            labels = ["DDoS", "PortScan", "DoS", "WebAttack", "BruteForce", "Botnet", "ZeroDay", "Benign", "Benign", "Benign"]
            rules = {
                "DDoS": "DDoS_VOLUME", "PortScan": "PORT_SCAN", "DoS": "SYN_FLOOD",
                "WebAttack": "DATA_EXFILTRATION", "BruteForce": "BRUTE_FORCE",
                "Botnet": "BOTNET_BEACON", "ZeroDay": "AUTOENCODER_ANOMALY",
            }
            severities = {
                "DDoS": "CRITICAL", "PortScan": "HIGH", "DoS": "CRITICAL", "WebAttack": "HIGH",
                "BruteForce": "HIGH", "Botnet": "MEDIUM", "ZeroDay": "CRITICAL", "Benign": "LOW",
            }
            confidences = [0.984, 0.972, 0.991, 0.842, 0.913, 0.765, 0.941, 0.998, 0.997, 0.996]
            ports = [443, 22, 80, 443, 22, 53, 443, 443, 53, 80]
            for index, label in enumerate(labels):
                features = self._features_for(label)
                timestamp = now - index * 47_000
                source = sources[index]
                destination = "10.0.0.14" if index < 7 else "10.0.0.18"
                protocol = "UDP" if index == 5 else "TCP"
                source_port = 43000 + index
                destination_port = ports[index]
                flow_id = f"demo-flow-{index + 1}"
                cursor = self.connection.execute(
                    """INSERT INTO flows
                    (flow_id, timestamp, src_ip, dst_ip, src_port, dst_port, protocol, flow_duration,
                     bytes_total, packets_total, label, confidence, threat_level, features)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (flow_id, timestamp, source, destination, source_port, destination_port, protocol,
                     int(features[0]), int(features[3] + features[4]), int(features[1] + features[2]),
                     label, confidences[index], severities[label], json.dumps(features)),
                )
                if label != "Benign":
                    self.connection.execute(
                        """INSERT INTO alerts
                        (timestamp, flow_id, rule_name, severity, src_ip, dst_ip, src_port,
                         dst_port, attack_type, confidence, description, acknowledged)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (timestamp, flow_id, rules[label], severities[label], source, destination,
                         source_port, destination_port, label, confidences[index],
                         f"{rules[label].replace('_', ' ').title()} detected on {protocol}/{destination_port}.", 0),
                    )
            self.connection.commit()

    @staticmethod
    def row_to_flow(row: sqlite3.Row) -> dict[str, Any]:
        result = dict(row)
        result["features"] = json.loads(result.get("features") or "[]")
        result["flow_id"] = result.get("flow_id") or str(result["id"])
        result["attack_type"] = result.get("label")
        result["packets"] = result.get("packets_total", 0)
        result["bytes"] = result.get("bytes_total", 0)
        result["duration"] = result.get("flow_duration", 0)
        return result

    @staticmethod
    def row_to_alert(row: sqlite3.Row) -> dict[str, Any]:
        result = dict(row)
        result["acknowledged"] = bool(result["acknowledged"])
        if result.get("flow_id") is not None:
            result["flow_id"] = str(result["flow_id"])
        return result

    def set_capture(self, active: bool) -> None:
        with self.lock:
            self.capturing = active
            if active:
                self.started_at = time.time()

    def mark_data_source(self, source: str, mode: str | None = None) -> None:
        with self.lock:
            self.data_source = source
            if mode:
                self.capture_mode = mode

    def stats(self, model_source: str = "demo-synthetic") -> dict[str, Any]:
        with self.lock:
            counts = dict(self.connection.execute("SELECT label, COUNT(*) AS count FROM flows GROUP BY label").fetchall())
            total = sum(counts.values())
            attacks = sum(count for label, count in counts.items() if label is not None and label != "Benign")
            unacknowledged = self.connection.execute("SELECT COUNT(*) FROM alerts WHERE acknowledged = 0").fetchone()[0]
            critical = self.connection.execute(
                "SELECT COUNT(*) FROM alerts WHERE acknowledged = 0 AND severity = 'CRITICAL'"
            ).fetchone()[0]
            if self.data_source == "synthetic-demo":
                if self.capturing:
                    pps = 14_800 + self._rng.randint(-1800, 2200)
                    bytes_per_second = pps * self._rng.randint(780, 1100)
                    self._chart_data = self._chart_data[1:] + [float(pps)]
                else:
                    pps = bytes_per_second = 0
            else:
                since = int(time.time() * 1000) - 60_000
                row = self.connection.execute(
                    "SELECT COALESCE(SUM(packets_total), 0), COALESCE(SUM(bytes_total), 0) FROM flows WHERE timestamp >= ?",
                    (since,),
                ).fetchone()
                pps = float(row[0]) / 60.0
                bytes_per_second = float(row[1]) / 60.0
                self._chart_data = self._chart_data[1:] + [pps]
            return {
                "timestamp": int(time.time() * 1000),
                "uptime_seconds": int(time.time() - self.started_at),
                "total_flows": total,
                "benign_flows": total - attacks,
                "attack_flows": attacks,
                "threat_score": min(96, 18 + unacknowledged * 4 + critical * 3),
                "packets_per_second": pps,
                "bytes_per_second": bytes_per_second,
                "attack_breakdown": {name: counts.get(name, 0) for name in CLASS_NAMES},
                "active_alerts": unacknowledged,
                "capture_status": "active" if self.capturing else "stopped",
                "capture_mode": self.capture_mode,
                "data_source": self.data_source,
                "model_source": model_source,
                "chart_data": self._chart_data[-60:],
            }

    def recent_alerts(self, limit: int = 50, severity: str | None = None, offset: int = 0) -> list[dict[str, Any]]:
        with self.lock:
            if severity and severity != "ALL":
                rows = self.connection.execute(
                    "SELECT * FROM alerts WHERE severity = ? ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                    (severity, limit, offset),
                ).fetchall()
            else:
                rows = self.connection.execute(
                    "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ? OFFSET ?", (limit, offset)
                ).fetchall()
            return [self.row_to_alert(row) for row in rows]

    def recent_flows(self, limit: int = 100, label: str | None = None, offset: int = 0) -> list[dict[str, Any]]:
        with self.lock:
            if label and label != "All":
                rows = self.connection.execute(
                    "SELECT * FROM flows WHERE label = ? ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                    (label, limit, offset),
                ).fetchall()
            else:
                rows = self.connection.execute(
                    "SELECT * FROM flows ORDER BY timestamp DESC LIMIT ? OFFSET ?", (limit, offset)
                ).fetchall()
            return [self.row_to_flow(row) for row in rows]

    def get_flow(self, flow_id: str) -> dict[str, Any] | None:
        with self.lock:
            row = self.connection.execute("SELECT * FROM flows WHERE flow_id = ? ORDER BY id DESC LIMIT 1", (flow_id,)).fetchone()
            if row is None and flow_id.isdigit():
                row = self.connection.execute("SELECT * FROM flows WHERE id = ?", (int(flow_id),)).fetchone()
            return self.row_to_flow(row) if row is not None else None

    def get_alert(self, alert_id: int) -> dict[str, Any] | None:
        with self.lock:
            row = self.connection.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            return self.row_to_alert(row) if row is not None else None

    def acknowledge_alert(self, alert_id: int) -> dict[str, Any] | None:
        with self.lock:
            cursor = self.connection.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))
            self.connection.commit()
            if cursor.rowcount == 0:
                return None
            return self.get_alert(alert_id)

    def acknowledge_all(self) -> int:
        with self.lock:
            cursor = self.connection.execute("UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0")
            self.connection.commit()
            return cursor.rowcount

    def record_prediction(
        self,
        record: dict[str, Any],
        prediction: dict[str, Any],
        alert: dict[str, Any] | None,
        source: str = "api",
    ) -> None:
        """Persist one classified flow and its optional alert atomically."""

        flow_id = str(record.get("flow_id") or uuid.uuid4().hex)
        timestamp = int(record.get("timestamp") or time.time() * 1000)
        src_ip = str(record.get("src_ip") or "0.0.0.0")
        dst_ip = str(record.get("dst_ip") or "0.0.0.0")
        src_port = int(record.get("src_port") or 0)
        dst_port = int(record.get("dst_port") or 0)
        protocol = str(record.get("protocol") or "UNKNOWN")
        features = [float(value) for value in record["features"]]
        with self.lock:
            self.connection.execute(
                """INSERT INTO flows
                (flow_id, timestamp, src_ip, dst_ip, src_port, dst_port, protocol, flow_duration,
                 bytes_total, packets_total, label, confidence, threat_level, features)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (flow_id, timestamp, src_ip, dst_ip, src_port, dst_port, protocol,
                 int(record.get("duration") or features[0] if features else 0),
                 int(record.get("bytes") or (features[3] + features[4] if len(features) >= 5 else 0)),
                 int(record.get("packets") or (features[1] + features[2] if len(features) >= 3 else 0)),
                 prediction["attack_type"], prediction["confidence"], prediction["threat_level"], json.dumps(features)),
            )
            if alert is not None:
                self.connection.execute(
                    """INSERT INTO alerts
                    (timestamp, flow_id, rule_name, severity, src_ip, dst_ip, src_port,
                     dst_port, attack_type, confidence, description, acknowledged)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (timestamp, flow_id, alert["rule_name"], alert["severity"], src_ip, dst_ip,
                     src_port, dst_port, alert["attack_type"], alert["confidence"], alert["description"], 0),
                )
            self.data_source = source
            self.capture_mode = "pcap" if source == "pcap" else "api"
            self.connection.commit()
