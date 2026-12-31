from __future__ import annotations

import os
import importlib

from fastapi.testclient import TestClient


def test_mlops_registry_feedback_and_drift(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_NIDS_DB_PATH", str(tmp_path / "flow.db"))
    monkeypatch.setenv("AI_NIDS_MLOPS_DB", str(tmp_path / "mlops.db"))
    monkeypatch.delenv("AI_NIDS_ENTERPRISE", raising=False)

    import ai_engine.mlops as mlops
    import ai_engine.main as main
    mlops._MLOPS = None
    importlib.reload(main)

    with TestClient(main.app) as client:
        st = client.get("/api/v1/ml/status")
        assert st.status_code == 200
        assert st.json()["active"]["mode"] == "active"

        reg = client.post("/api/v1/ml/models", json={
            "model_id": "xgb-v1", "name": "xgboost", "version": "1.0.0", "source": "test",
            "artifact_hash": "abc123", "metadata": {"dataset": "cicids2017"}
        })
        assert reg.status_code == 200
        assert reg.json()["model_id"] == "xgb-v1"

        dep = client.post("/api/v1/ml/deployments", json={"slot": "shadow", "model_id": "xgb-v1", "mode": "shadow", "canary_percent": 0})
        assert dep.status_code == 200
        assert dep.json()["slot"] == "shadow"

        # generate some predictions so drift has data
        payload = {"flow_id": "f1", "features": [0.0]*54}
        r = client.post("/api/predict", json=payload)
        assert r.status_code == 200

        drift = client.get("/api/v1/ml/drift?window=100")
        assert drift.status_code == 200
        body = drift.json()
        assert body["window"] >= 1
        assert "status" in body

        fb = client.post("/api/v1/ml/feedback", json={"flow_id": "f1", "predicted_label": "Benign", "actual_label": "Benign", "analyst": "soc", "notes": "ok"})
        assert fb.status_code == 200
        listed = client.get("/api/v1/ml/feedback")
        assert listed.status_code == 200
        assert len(listed.json()) >= 1
