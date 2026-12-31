"""Phase 4 MLOps/model governance API (registry, gating, feedback, drift)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .mlops import VALID_GATING_MODES, get_mlops

router = APIRouter(prefix="/api/v1/ml", tags=["mlops"])


class RegisterModelRequest(BaseModel):
    model_config = {"protected_namespaces": ()}
    model_id: str
    name: str
    version: str
    source: str = "manual"
    artifact_hash: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class DeploymentRequest(BaseModel):
    model_config = {"protected_namespaces": ()}
    slot: str = "active"
    model_id: str | None = None
    mode: str = "active"
    canary_percent: int = 0


class FeedbackRequest(BaseModel):
    flow_id: str
    predicted_label: str
    actual_label: str | None = None
    analyst: str = ""
    notes: str = ""


@router.get("/status")
def status() -> dict[str, Any]:
    return get_mlops().status()


@router.get("/models")
def list_models() -> list[dict[str, Any]]:
    return get_mlops().list_models()


@router.post("/models")
def register_model(req: RegisterModelRequest) -> dict[str, Any]:
    return get_mlops().register_model(req.model_id, req.name, req.version, req.source, req.artifact_hash, req.metadata)


@router.post("/deployments")
def set_deployment(req: DeploymentRequest) -> dict[str, Any]:
    if req.slot not in VALID_GATING_MODES or req.mode not in VALID_GATING_MODES:
        raise HTTPException(status_code=400, detail="slot/mode must be active|shadow|canary")
    if req.model_id and not get_mlops().get_model(req.model_id):
        raise HTTPException(status_code=404, detail="unknown model_id")
    return get_mlops().set_deployment(req.slot, req.model_id, req.mode, req.canary_percent)


@router.get("/drift")
def drift(window: int = 500) -> dict[str, Any]:
    return get_mlops().drift_summary(window=window)


@router.post("/baseline")
def set_baseline(window: int = 1000) -> dict[str, Any]:
    return get_mlops().set_baseline("default", window=window)


@router.post("/promote/{model_id}")
def promote(model_id: str) -> dict[str, Any]:
    try:
        return get_mlops().promote(model_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/rollback")
def rollback(model_id: str | None = None) -> dict[str, Any]:
    try:
        return get_mlops().rollback(model_id or "")
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/decisions")
def decisions(limit: int = 100) -> list[dict[str, Any]]:
    return get_mlops().list_decisions(limit=limit)


@router.post("/feedback")
def add_feedback(req: FeedbackRequest) -> dict[str, Any]:
    return get_mlops().add_feedback(req.flow_id, req.predicted_label, req.actual_label, req.analyst, req.notes)


@router.get("/feedback")
def list_feedback(limit: int = 100) -> list[dict[str, Any]]:
    return get_mlops().list_feedback(limit=limit)
