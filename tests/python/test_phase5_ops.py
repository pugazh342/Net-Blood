from __future__ import annotations

import os
import importlib
from fastapi.testclient import TestClient


def test_phase5_ops_endpoints(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_NIDS_DB_PATH", str(tmp_path / "flow.db"))
    monkeypatch.setenv("AI_NIDS_MLOPS_DB", str(tmp_path / "mlops.db"))
    monkeypatch.delenv("AI_NIDS_ENTERPRISE", raising=False)

    import ai_engine.mlops as mlops
    import ai_engine.main as main
    mlops._MLOPS = None
    importlib.reload(main)

    with TestClient(main.app) as client:
        r = client.get('/api/v1/ops/retention')
        assert r.status_code == 200
        assert r.json()['policy']['alerts_days'] == 30

        # create data
        p = client.post('/api/predict', json={"flow_id":"f","features":[0.0]*54})
        assert p.status_code == 200

        e = client.get('/api/v1/ops/evidence?limit=10')
        assert e.status_code == 200
        body = e.json()
        assert body['schema'] == 'netblood-evidence-v1'
        assert 'manifest' in body and body['manifest']['sha256']

        pr = client.post('/api/v1/ops/retention/prune?alert_days=3650&audit_days=3650')
        assert pr.status_code == 200
        assert pr.json()['ok'] is True
