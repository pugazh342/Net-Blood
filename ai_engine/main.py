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
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .capture import flows_from_pcap
from .inference import InferenceEngine
from .ips.inline import init_inline
from .ips.routes import router as ips_router
from .ips.service import init_ips
from .mlops import init_mlops
from .mlops_routes import router as mlops_router
from .ops_routes import router as ops_router
from .rules import alert_for_prediction
from .store import FlowStore


APP_VERSION = "1.2.0"
MAX_PCAP_BYTES = 64 * 1024 * 1024
ENTERPRISE_ENABLED = os.getenv("AI_NIDS_ENTERPRISE", "0") == "1"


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
# IPS enforcement service (safe dry-run firewall by default; mode defaults to ids).
IPS = init_ips(STORE)
INLINE = init_inline(IPS)
MLOPS = init_mlops()
# Register current runtime model in the registry (idempotent metadata for provenance).
try:
    _model_id = f"runtime-{ENGINE.model_source}"
    _artifact_hash = None
    try:
        from .mlops import _sha256_file
        for name in ["xgb_model.pkl", "dnn_model.h5", "autoencoder.h5", "scaler.pkl"]:
            p = Path(ENGINE.model_dir) / name
            if p.exists():
                _artifact_hash = _sha256_file(p)
                break
    except Exception:
        _artifact_hash = None
    MLOPS.register_model(
        model_id=_model_id,
        name=ENGINE.model_type,
        version=APP_VERSION,
        source=ENGINE.model_source,
        artifact_hash=_artifact_hash,
        metadata={"model_type": ENGINE.model_type, "model_dir": str(ENGINE.model_dir)},
    )
    MLOPS.set_deployment("active", _model_id, "active", 0)
except Exception:
    pass

app = FastAPI(title="AI-NIDS API", version=APP_VERSION, docs_url="/docs", redoc_url=None)
origins = [origin.strip() for origin in os.getenv("AI_NIDS_CORS_ORIGINS", "*").split(",") if origin.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Versioned IPS management API (/api/v1/ips/...).
app.include_router(ips_router)
# Phase 4 ML governance API.
app.include_router(mlops_router)
# Phase 5 ops/forensics API.
app.include_router(ops_router)

# Phase 3 enterprise control plane is opt-in; zero-config local demo is unchanged.
if ENTERPRISE_ENABLED:
    from .enterprise.routes import router as enterprise_router
    from .enterprise.service import init_enterprise_service
    from .enterprise.store import init_enterprise_store

    init_enterprise_store()
    ENTERPRISE = init_enterprise_service()
    ENTERPRISE.set_report_rows_provider(
        lambda tenant_id, limit: [
            {**row, "tenant_id": tenant_id} for row in STORE.recent_alerts(limit)
            if row.get("tenant_id", "default") == tenant_id
        ]
    )
    app.include_router(enterprise_router)

# Fixed-window rate-limit buckets, keyed by presented API key or client host.
_RATE_BUCKETS: dict[str, tuple[float, int]] = {}


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    """Opt-in shared-secret auth and opt-in rate limiting.

    Auth is disabled unless AI_NIDS_API_KEY is set, preserving the zero-config
    local demo. When set, every /api route except /api/health requires the same
    secret via X-API-Key or Authorization: Bearer. Rate limiting is disabled
    unless AI_NIDS_RATE_LIMIT_PER_MIN is a positive integer so high-volume flow
    ingestion and the test suite are never throttled by default.
    """

    if request.method == "OPTIONS":
        return await call_next(request)

    expected_key = os.getenv("AI_NIDS_API_KEY", "").strip()
    provided_key = request.headers.get("x-api-key", "").strip()
    authorization = request.headers.get("authorization", "")
    if not provided_key and authorization.lower().startswith("bearer "):
        provided_key = authorization[7:].strip()

    enterprise_auth_path = request.url.path.startswith("/api/v1/enterprise/")
    if expected_key and not enterprise_auth_path and request.url.path.startswith("/api") and request.url.path != "/api/health":
        if provided_key != expected_key:
            return JSONResponse(
                status_code=401,
                content={"detail": "Invalid or missing API key"},
                headers={"Access-Control-Allow-Origin": "*"},
            )

    limit_per_minute = int(os.getenv("AI_NIDS_RATE_LIMIT_PER_MIN", "0") or "0")
    if limit_per_minute > 0 and request.url.path.startswith("/api"):
        identity = provided_key or (request.client.host if request.client else "anonymous")
        now = time.time()
        window_start, count = _RATE_BUCKETS.get(identity, (now, 0))
        if now - window_start >= 60.0:
            window_start, count = now, 0
        count += 1
        _RATE_BUCKETS[identity] = (window_start, count)
        if len(_RATE_BUCKETS) > 10_000:
            for stale_key in [key for key, (start, _) in _RATE_BUCKETS.items() if now - start >= 60.0]:
                _RATE_BUCKETS.pop(stale_key, None)
        if count > limit_per_minute:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded; retry after the current window"},
                headers={"Retry-After": "60", "Access-Control-Allow-Origin": "*"},
            )

    return await call_next(request)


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
    flow_id = str(record.get("flow_id") or "flow_demo")
    # Phase 4 gating: canary by flow-hash percentage, shadow comparison record.
    chosen_slot = "active"
    try:
        chosen_slot = MLOPS.choose_slot(flow_id)
    except Exception:
        chosen_slot = "active"
    mode = chosen_slot
    alert = alert_for_prediction(record["features"], prediction)
    STORE.record_prediction(record, prediction, alert, source=source)
    try:
        active_dep = MLOPS.get_deployment("active")
        shadow_dep = MLOPS.get_deployment("shadow")
        canary_dep = MLOPS.get_deployment("canary")
        model_id = canary_dep.get("model_id") if chosen_slot == "canary" and canary_dep.get("model_id") else active_dep.get("model_id") or f"runtime-{prediction.get('model_source', ENGINE.model_source)}"
        MLOPS.record_prediction(
            flow_id=flow_id,
            model_id=model_id,
            model_source=str(prediction.get("model_source", ENGINE.model_source)),
            mode=mode,
            predicted_label=str(prediction.get("attack_type") or "Benign"),
            confidence=float(prediction.get("confidence") or 0.0),
            features=list(record.get("features") or []),
        )
        shadow_label = None
        shadow_conf = None
        if shadow_dep.get("model_id"):
            # Shadow uses same runtime engine in this reference build; record comparison surface.
            shadow_pred = ENGINE.predict(record["features"])
            shadow_label = str(shadow_pred.get("attack_type") or "Benign")
            shadow_conf = float(shadow_pred.get("confidence") or 0.0)
            MLOPS.record_prediction(flow_id, shadow_dep.get("model_id"), str(shadow_pred.get("model_source")), "shadow", shadow_label, shadow_conf, list(record.get("features") or []))
        MLOPS.record_decision(flow_id, chosen_slot, active_dep.get("model_id"), shadow_dep.get("model_id"), canary_dep.get("model_id"),
                              str(prediction.get("attack_type") or "Benign"), shadow_label,
                              float(prediction.get("confidence") or 0.0), shadow_conf)
    except Exception:
        pass
    # Feed the IPS policy/enforcement plane. Isolated so an IPS error can never
    # break detection or PCAP/API ingestion.
    try:
        IPS.handle_detection(record, prediction, alert)
    except Exception as exc:  # pragma: no cover - defensive boundary
        print(f"[ips] enforcement hook error: {exc}")
    if os.getenv("AI_NIDS_ENTERPRISE", "0") == "1":
        try:
            from .enterprise.service import get_enterprise_service

            get_enterprise_service().bus.publish(
                "detection.alert",
                str(record.get("tenant_id") or "default"),
                {
                    "flow_id": str(record.get("flow_id") or "flow_demo"),
                    "src_ip": record.get("src_ip"),
                    "dst_ip": record.get("dst_ip"),
                    "src_port": record.get("src_port"),
                    "dst_port": record.get("dst_port"),
                    "protocol": record.get("protocol"),
                    "severity": alert.get("severity") if isinstance(alert, dict) else None,
                    "attack_type": alert.get("attack_type") if isinstance(alert, dict) else None,
                    "confidence": prediction.get("confidence"),
                },
                producer="detection-engine",
            )
        except Exception:  # pragma: no cover - defensive boundary
            pass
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


# Optional single-port app mode: serve built React dashboard from dist/.
DIST_DIR = Path(__file__).resolve().parents[1] / "dist"
if DIST_DIR.exists():
    assets = DIST_DIR / "assets"
    if assets.exists():
        app.mount("/assets", StaticFiles(directory=str(assets)), name="assets")

    @app.get("/", include_in_schema=False)
    def dashboard_root() -> FileResponse:
        return FileResponse(str(DIST_DIR / "index.html"))

    @app.get("/{full_path:path}", include_in_schema=False)
    def dashboard_spa(full_path: str):
        if full_path.startswith("api/") or full_path in {"docs", "openapi.json", "redoc"}:
            raise HTTPException(status_code=404, detail="Not found")
        target = DIST_DIR / full_path
        if target.is_file():
            return FileResponse(str(target))
        index = DIST_DIR / "index.html"
        if index.exists():
            return FileResponse(str(index))
        raise HTTPException(status_code=404, detail="Not found")


_shutdown_event = False


def _handle_shutdown(signum, frame):
    """Handle termination signals for graceful shutdown (service + CLI)."""
    global _shutdown_event
    _shutdown_event = True
    print(f"[main] shutdown signal received (signal={signum}), shutting down gracefully...")


if __name__ == "__main__":
    import signal
    import uvicorn

    signal.signal(signal.SIGTERM, _handle_shutdown)
    signal.signal(signal.SIGINT, _handle_shutdown)

    uvicorn.run("ai_engine.main:app", host="0.0.0.0", port=int(os.getenv("PORT", "8000")), reload=False)
