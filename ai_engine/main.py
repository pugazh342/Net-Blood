"""AI-NIDS demonstration API and lightweight inference service.

Run with::

    uvicorn ai_engine.main:app --host 0.0.0.0 --port 8000

The Rust API bridge in ``crates/api_server`` is the production service layer. This
FastAPI application mirrors its contract so the dashboard can be developed and
tested without a packet-capture device or a trained CICIDS2018 model.
"""

from __future__ import annotations

import json
import os
import random
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

from .inference import CLASS_NAMES, FEATURE_COUNT, InferenceEngine


APP_VERSION = "1.0.0"
RNG = random.Random(42)


class PredictRequest(BaseModel):
    flow_id: str = "flow_demo"
    features: list[float]


class BatchPredictRequest(BaseModel):
    flows: list[PredictRequest]


class DemoStore:
    """Small SQLite-backed store used by the development API.

    The schema deliberately matches the Rust alert engine's schema. Replace this
    in-memory/demo state with the Rust capture and alert engines in production.
    """

    def __init__(self) -> None:
        database = os.getenv("AI_NIDS_DB", "data/ai_nids.db")
        if database != ":memory:":
            Path(database).parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(database, check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=NORMAL")
        self.lock = threading.RLock()
        self.capturing = True
        self.started_at = time.time()
        self.chart_data = [1200 + RNG.random() * 900 for _ in range(60)]
        self._create_schema()
        self._seed()

    def _create_schema(self) -> None:
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS flows (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                src_port INTEGER NOT NULL,
                dst_port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                flow_duration INTEGER NOT NULL DEFAULT 0,
                bytes_total INTEGER NOT NULL DEFAULT 0,
                packets_total INTEGER NOT NULL DEFAULT 0,
                label TEXT NOT NULL,
                confidence REAL NOT NULL DEFAULT 0,
                threat_level TEXT NOT NULL DEFAULT 'LOW',
                features TEXT NOT NULL DEFAULT '[]'
            );
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                flow_id INTEGER,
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

    @staticmethod
    def _features_for(label: str) -> list[float]:
        features = [0.0] * FEATURE_COUNT
        features[0] = 1_000_000.0
        features[1] = 120.0
        features[2] = 80.0
        features[3] = 12_000.0
        features[4] = 8_000.0
        features[13] = 12_000.0
        features[14] = 120.0
        features[37] = 0.66
        features[38] = 100.0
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
            features[14] = 300.0
            features[31] = 15.0
        elif label == "WebAttack":
            features[1], features[2] = 500.0, 5.0
            features[3] = 20_000_000.0
            features[37] = 0.01
        elif label == "Botnet":
            features[1], features[2] = 20.0, 200.0
            features[14] = 30.0
        elif label == "ZeroDay":
            features[1], features[2] = 80.0, 20.0
            features[14] = 35.0
            features[38] = 32.0
        return features

    def _seed(self) -> None:
        with self.lock:
            if self.connection.execute("SELECT COUNT(*) FROM flows").fetchone()[0]:
                return
            now = int(time.time() * 1000)
            sources = [
                "185.220.101.42", "45.148.10.87", "103.75.190.28",
                "91.240.118.172", "194.26.135.41", "203.0.113.77",
                "198.51.100.24", "192.168.1.24", "10.0.0.18", "172.16.4.8",
            ]
            labels = ["DDoS", "PortScan", "DoS", "WebAttack", "BruteForce", "Botnet", "ZeroDay", "Benign", "Benign", "Benign"]
            rules = {
                "DDoS": "DDoS_VOLUME", "PortScan": "PORT_SCAN", "DoS": "SYN_FLOOD",
                "WebAttack": "DATA_EXFILTRATION", "BruteForce": "BRUTE_FORCE",
                "Botnet": "BOTNET_BEACON", "ZeroDay": "AUTOENCODER_ANOMALY", "Benign": "BASELINE",
            }
            severities = {
                "DDoS": "CRITICAL", "PortScan": "HIGH", "DoS": "CRITICAL",
                "WebAttack": "HIGH", "BruteForce": "HIGH", "Botnet": "MEDIUM",
                "ZeroDay": "CRITICAL", "Benign": "LOW",
            }
            for index, label in enumerate(labels):
                features = self._features_for(label)
                # Seed alerts use their known scenario label; inference remains available
                # through the prediction endpoints for arbitrary flow vectors.
                attack = label
                confidence = [0.984, 0.972, 0.991, 0.842, 0.913, 0.765, 0.941, 0.998, 0.997, 0.996][index]
                timestamp = now - index * 47_000
                source = sources[index]
                destination = "10.0.0.14" if index < 7 else "10.0.0.18"
                protocol = "TCP" if index != 5 else "UDP"
                source_port = 43000 + index
                destination_port = [443, 22, 80, 443, 22, 53, 443, 443, 53, 80][index]
                packets = int(features[1] + features[2])
                bytes_total = int(features[3] + features[4])
                cursor = self.connection.execute(
                    """INSERT INTO flows
                    (timestamp, src_ip, dst_ip, src_port, dst_port, protocol, flow_duration,
                     bytes_total, packets_total, label, confidence, threat_level, features)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (timestamp, source, destination, source_port, destination_port, protocol,
                     int(features[0]), bytes_total, packets, attack, confidence,
                     severities[label], json.dumps(features)),
                )
                flow_id = cursor.lastrowid
                if label != "Benign":
                    self.connection.execute(
                        """INSERT INTO alerts
                        (timestamp, flow_id, rule_name, severity, src_ip, dst_ip, src_port,
                         dst_port, attack_type, confidence, description, acknowledged)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (timestamp, flow_id, rules[label], severities[label], source, destination,
                         source_port, destination_port, attack, confidence,
                         f"{rules[label].replace('_', ' ').title()} detected on {protocol}/{destination_port}.",
                         1 if index == 9 else 0),
                    )
            self.connection.commit()

    def row_to_flow(self, row: sqlite3.Row) -> dict[str, Any]:
        result = dict(row)
        result["features"] = json.loads(result.get("features") or "[]")
        result["label"] = result["label"]
        result["attack_type"] = result["label"]
        result["packets"] = result["packets_total"]
        result["bytes"] = result["bytes_total"]
        result["duration"] = result["flow_duration"]
        return result

    def row_to_alert(self, row: sqlite3.Row) -> dict[str, Any]:
        result = dict(row)
        result["acknowledged"] = bool(result["acknowledged"])
        return result

    def stats(self) -> dict[str, Any]:
        with self.lock:
            counts = dict(self.connection.execute(
                "SELECT label, COUNT(*) AS count FROM flows GROUP BY label"
            ).fetchall())
            total = sum(counts.values())
            attacks = sum(count for label, count in counts.items() if label != "Benign")
            unacknowledged = self.connection.execute(
                "SELECT COUNT(*) FROM alerts WHERE acknowledged = 0"
            ).fetchone()[0]
            critical = self.connection.execute(
                "SELECT COUNT(*) FROM alerts WHERE acknowledged = 0 AND severity = 'CRITICAL'"
            ).fetchone()[0]
            if self.capturing:
                pps = 14_800 + RNG.randint(-1800, 2200)
                bytes_per_second = pps * RNG.randint(780, 1100)
                self.chart_data = self.chart_data[1:] + [float(pps)]
            else:
                pps = 0
                bytes_per_second = 0
            threat_score = min(96, 18 + unacknowledged * 4 + critical * 3)
            return {
                "timestamp": int(time.time() * 1000),
                "uptime_seconds": int(time.time() - self.started_at),
                "total_flows": total,
                "benign_flows": total - attacks,
                "attack_flows": attacks,
                "threat_score": threat_score,
                "packets_per_second": pps,
                "bytes_per_second": bytes_per_second,
                "attack_breakdown": {name: counts.get(name, 0) for name in CLASS_NAMES},
                "active_alerts": unacknowledged,
                "capture_status": "active" if self.capturing else "stopped",
                "model_source": ENGINE.model_source,
                "chart_data": self.chart_data[-60:],
            }

    def recent_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.connection.execute(
                "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
            return [self.row_to_alert(row) for row in rows]

    def recent_flows(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.connection.execute(
                "SELECT * FROM flows ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
            return [self.row_to_flow(row) for row in rows]


ENGINE = InferenceEngine()
STORE = DemoStore()

app = FastAPI(title="AI-NIDS API", version=APP_VERSION, docs_url="/docs", redoc_url=None)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "healthy",
        "version": APP_VERSION,
        "engine": "ai-nids",
        "model_source": ENGINE.model_source,
        "capture_status": "active" if STORE.capturing else "stopped",
        "timestamp": int(time.time() * 1000),
    }


@app.get("/api/interfaces")
def interfaces() -> list[dict[str, str]]:
    return [
        {"name": "eth0", "status": "up", "type": "Ethernet", "speed": "1 Gbps"},
        {"name": "wlan0", "status": "up", "type": "Wireless", "speed": "802.11ac"},
    ]


@app.post("/api/start")
def start_capture() -> dict[str, Any]:
    STORE.capturing = True
    STORE.started_at = time.time()
    return {"status": "started", "capture_status": "active", "interface": "eth0"}


@app.post("/api/stop")
def stop_capture() -> dict[str, Any]:
    STORE.capturing = False
    return {"status": "stopped", "capture_status": "stopped", "interface": "eth0"}


@app.get("/api/stats")
def stats() -> dict[str, Any]:
    return STORE.stats()


@app.get("/api/stats/live")
def live_stats() -> dict[str, Any]:
    return STORE.stats()


@app.get("/api/flows")
def flows(
    label: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> list[dict[str, Any]]:
    with STORE.lock:
        if label and label != "All":
            rows = STORE.connection.execute(
                "SELECT * FROM flows WHERE label = ? ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                (label, limit, offset),
            ).fetchall()
        else:
            rows = STORE.connection.execute(
                "SELECT * FROM flows ORDER BY timestamp DESC LIMIT ? OFFSET ?", (limit, offset)
            ).fetchall()
        return [STORE.row_to_flow(row) for row in rows]


@app.get("/api/flows/recent")
def recent_flows(limit: int = Query(default=100, ge=1, le=1000)) -> list[dict[str, Any]]:
    return STORE.recent_flows(limit)


@app.get("/api/flows/{flow_id}")
def flow_by_id(flow_id: int) -> dict[str, Any]:
    with STORE.lock:
        row = STORE.connection.execute("SELECT * FROM flows WHERE id = ?", (flow_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Flow not found")
    return STORE.row_to_flow(row)


@app.get("/api/alerts")
def alerts(
    severity: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> list[dict[str, Any]]:
    with STORE.lock:
        if severity and severity != "ALL":
            rows = STORE.connection.execute(
                "SELECT * FROM alerts WHERE severity = ? ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                (severity, limit, offset),
            ).fetchall()
        else:
            rows = STORE.connection.execute(
                "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ? OFFSET ?", (limit, offset)
            ).fetchall()
        return [STORE.row_to_alert(row) for row in rows]


@app.get("/api/alerts/recent")
def recent_alerts(limit: int = Query(default=50, ge=1, le=1000)) -> list[dict[str, Any]]:
    return STORE.recent_alerts(limit)


@app.get("/api/alerts/{alert_id}")
def alert_by_id(alert_id: int) -> dict[str, Any]:
    with STORE.lock:
        row = STORE.connection.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return STORE.row_to_alert(row)


@app.post("/api/alerts/{alert_id}/ack")
def acknowledge_alert(alert_id: int) -> dict[str, Any]:
    with STORE.lock:
        STORE.connection.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))
        STORE.connection.commit()
        row = STORE.connection.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return STORE.row_to_alert(row)


@app.post("/api/predict")
def predict_single(request: PredictRequest) -> dict[str, Any]:
    try:
        result = ENGINE.predict(request.features)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"flow_id": request.flow_id, **result}


@app.post("/api/predict/batch")
def predict_batch(request: BatchPredictRequest) -> list[dict[str, Any]]:
    if not request.flows:
        raise HTTPException(status_code=400, detail="At least one flow is required")
    results = []
    for flow in request.flows:
        try:
            results.append({"flow_id": flow.flow_id, **ENGINE.predict(flow.features)})
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    return results


def _report_date_bound(value: str | None, end: bool = False) -> int | None:
    if not value:
        return None
    try:
        date = datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        if end:
            date = date.replace(hour=23, minute=59, second=59, microsecond=999000)
        return int(date.timestamp() * 1000)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Report dates must use YYYY-MM-DD") from exc


@app.get("/api/report")
def report(
    format: str = Query(default="csv", pattern="^(csv)$"),
    start: str | None = Query(default=None),
    end: str | None = Query(default=None),
) -> Response:
    start_bound = _report_date_bound(start)
    end_bound = _report_date_bound(end, end=True)
    if start_bound is not None and end_bound is not None and start_bound > end_bound:
        raise HTTPException(status_code=400, detail="Report start date must not be after end date")
    rows = [
        row for row in STORE.recent_alerts(1000)
        if (start_bound is None or row["timestamp"] >= start_bound)
        and (end_bound is None or row["timestamp"] <= end_bound)
    ]
    lines = ["id,timestamp,severity,source,destination,attack_type,confidence,acknowledged"]
    for row in rows:
        lines.append(",".join(str(value) for value in [
            row["id"], row["timestamp"], row["severity"], row["src_ip"],
            f'{row["dst_ip"]}:{row["dst_port"]}', row["attack_type"],
            row["confidence"], row["acknowledged"],
        ]))
    return Response(
        content="\n".join(lines) + "\n",
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=ai-nids-report.csv"},
    )


@app.exception_handler(ValueError)
def value_error_handler(_request, exc: ValueError) -> JSONResponse:
    return JSONResponse(status_code=400, content={"detail": str(exc)})


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("ai_engine.main:app", host="0.0.0.0", port=int(os.getenv("PORT", "8000")), reload=False)
