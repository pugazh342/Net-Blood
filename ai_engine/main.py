"""FastAPI reference deployment for the AI-NIDS pipeline.

The default deployment is explicitly labelled as a synthetic demo. It can replay
PCAP files and persist real flow predictions through the same SQLite/rule path;
live packet capture remains the Rust/libpcap or Windows/Npcap component.
"""

from __future__ import annotations

import csv
import io
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

from .capture import flows_from_pcap
from .inference import InferenceEngine
from .rules import alert_for_prediction
from .store import FlowStore


APP_VERSION = "1.1.0"
MAX_PCAP_BYTES = 64 * 1024 * 1024


class PredictRequest(BaseModel):
    flow_id: str = "flow_demo"
    features: list[float]
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    timestamp: int | None = None
    duration: float | None = None
    packets: int | None = None
    bytes: int | None = None


class BatchPredictRequest(BaseModel):
    flows: list[PredictRequest]


ENGINE = InferenceEngine()
STORE = FlowStore()

app = FastAPI(title="AI-NIDS API", version=APP_VERSION, docs_url="/docs", redoc_url=None)
origins = [origin.strip() for origin in os.getenv("AI_NIDS_CORS_ORIGINS", "*").split(",") if origin.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _record_from_request(request: PredictRequest) -> dict[str, Any]:
    return {
        "flow_id": request.flow_id,
        "features": request.features,
        "src_ip": request.src_ip,
        "dst_ip": request.dst_ip,
        "src_port": request.src_port,
        "dst_port": request.dst_port,
        "protocol": request.protocol,
        "timestamp": request.timestamp,
        "duration": request.duration,
        "packets": request.packets,
        "bytes": request.bytes,
    }


def _classify(record: dict[str, Any], source: str = "api") -> dict[str, Any]:
    prediction = ENGINE.predict(record["features"])
    alert = alert_for_prediction(record["features"], prediction)
    STORE.record_prediction(record, prediction, alert, source=source)
    return {"flow_id": str(record.get("flow_id") or "flow_demo"), **prediction}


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


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "healthy",
        "version": APP_VERSION,
        "engine": "ai-nids-python-reference",
        "model_source": ENGINE.model_source,
        "capture_status": "active" if STORE.capturing else "stopped",
        "capture_mode": STORE.capture_mode,
        "data_source": STORE.data_source,
        "components": {
            "python_inference": "online",
            "sqlite": "online",
            "pcap_replay": "online",
            "live_capture": "rust-required",
            "blood_wasm": "not-built",
        },
        "timestamp": int(time.time() * 1000),
    }


@app.get("/api/interfaces")
def interfaces() -> list[dict[str, str]]:
    if STORE.data_source == "synthetic-demo":
        return [{"name": "demo0", "status": "demo", "type": "Synthetic demo", "speed": "N/A"}]
    return []


@app.post("/api/start")
def start_capture() -> dict[str, Any]:
    STORE.set_capture(True)
    return {
        "status": "started",
        "capture_status": "active",
        "capture_mode": STORE.capture_mode,
        "interface": "demo0" if STORE.capture_mode == "demo" else "pcap-replay",
    }


@app.post("/api/stop")
def stop_capture() -> dict[str, Any]:
    STORE.set_capture(False)
    return {"status": "stopped", "capture_status": "stopped", "capture_mode": STORE.capture_mode}


@app.get("/api/stats")
@app.get("/api/stats/live")
def stats() -> dict[str, Any]:
    return STORE.stats(ENGINE.model_source)


@app.get("/api/flows")
def flows(
    label: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> list[dict[str, Any]]:
    return STORE.recent_flows(limit, label=label, offset=offset)


@app.get("/api/flows/recent")
def recent_flows(limit: int = Query(default=100, ge=1, le=1000)) -> list[dict[str, Any]]:
    return STORE.recent_flows(limit)


@app.get("/api/flows/{flow_id}")
def flow_by_id(flow_id: str) -> dict[str, Any]:
    flow = STORE.get_flow(flow_id)
    if flow is None:
        raise HTTPException(status_code=404, detail="Flow not found")
    return flow


@app.get("/api/alerts")
def alerts(
    severity: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> list[dict[str, Any]]:
    return STORE.recent_alerts(limit, severity=severity, offset=offset)


@app.get("/api/alerts/recent")
def recent_alerts(limit: int = Query(default=50, ge=1, le=1000)) -> list[dict[str, Any]]:
    return STORE.recent_alerts(limit)


@app.post("/api/alerts/ack-all")
def acknowledge_all() -> dict[str, Any]:
    return {"acknowledged": STORE.acknowledge_all()}


@app.get("/api/alerts/{alert_id}")
def alert_by_id(alert_id: int) -> dict[str, Any]:
    alert = STORE.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@app.post("/api/alerts/{alert_id}/ack")
def acknowledge_alert(alert_id: int) -> dict[str, Any]:
    alert = STORE.acknowledge_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@app.post("/api/predict")
def predict_single(request: PredictRequest) -> dict[str, Any]:
    try:
        return _classify(_record_from_request(request))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/predict/batch")
def predict_batch(request: BatchPredictRequest) -> list[dict[str, Any]]:
    if not request.flows:
        raise HTTPException(status_code=400, detail="At least one flow is required")
    results = []
    try:
        for flow in request.flows:
            results.append(_classify(_record_from_request(flow)))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return results


@app.post("/api/capture/pcap")
async def capture_pcap(request: Request) -> dict[str, Any]:
    body = await request.body()
    if not body:
        raise HTTPException(status_code=400, detail="PCAP body is empty")
    if len(body) > MAX_PCAP_BYTES:
        raise HTTPException(status_code=413, detail="PCAP exceeds the 64 MiB request limit")
    try:
        records = flows_from_pcap(body)
        flow_ids = []
        for record in records:
            flow_ids.append(_classify(record, source="pcap")["flow_id"])
        if not records:
            STORE.mark_data_source("pcap", "pcap")
        return {"flows_processed": len(records), "flow_ids": flow_ids, "data_source": "pcap"}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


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
        row for row in STORE.recent_alerts(100_000)
        if (start_bound is None or row["timestamp"] >= start_bound)
        and (end_bound is None or row["timestamp"] <= end_bound)
    ]
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(["id", "timestamp", "severity", "source", "destination", "attack_type", "confidence", "acknowledged"])
    for row in rows:
        writer.writerow([
            row["id"], row["timestamp"], row["severity"], row["src_ip"],
            f'{row["dst_ip"]}:{row["dst_port"]}', row["attack_type"], row["confidence"], row["acknowledged"],
        ])
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=ai-nids-security-report.csv"},
    )


@app.get("/api/model")
def model_info() -> dict[str, Any]:
    model_dir = Path(ENGINE.model_dir)
    return {
        "model_source": ENGINE.model_source,
        "model_directory": str(model_dir),
        "xgboost_available": (model_dir / "xgb_model.pkl").exists() and (model_dir / "scaler.pkl").exists(),
        "dnn_available": (model_dir / "dnn_model.h5").exists(),
        "autoencoder_available": (model_dir / "autoencoder.h5").exists(),
        "demo": ENGINE.model_source == "demo-synthetic",
    }


@app.exception_handler(ValueError)
def value_error_handler(_request: Request, exc: ValueError) -> JSONResponse:
    return JSONResponse(status_code=400, content={"detail": str(exc)})


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("ai_engine.main:app", host="0.0.0.0", port=int(os.getenv("PORT", "8000")), reload=False)
