from fastapi.testclient import TestClient

from ai_engine.main import app
from test_capture import pcap, tcp_frame


def test_pcap_upload_persists_extracted_flow():
    frame = tcp_frame("10.0.0.1", "10.0.0.2", 1234, 80, 0x02)
    with TestClient(app) as client:
        response = client.post(
            "/api/capture/pcap",
            content=pcap([frame]),
            headers={"Content-Type": "application/octet-stream"},
        )
        assert response.status_code == 200
        assert response.json()["flows_processed"] == 1
        flow_id = response.json()["flow_ids"][0]
        flow = client.get(f"/api/flows/{flow_id}")
        assert flow.status_code == 200
        assert len(flow.json()["features"]) == 54
        assert flow.json()["src_ip"] == "10.0.0.1"


def test_malicious_prediction_persists_flow_and_rule_alert():
    features = [0.0] * 54
    features[1] = 200.0
    features[30] = 200.0
    features[33] = 1.0
    with TestClient(app) as client:
        response = client.post(
            "/api/predict",
            json={
                "flow_id": "syn-test",
                "features": features,
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "src_port": 1234,
                "dst_port": 80,
                "protocol": "TCP",
            },
        )
        assert response.status_code == 200
        assert response.json()["attack_type"] == "DoS"
        flow = client.get("/api/flows/syn-test")
        assert flow.status_code == 200
        assert flow.json()["label"] == "DoS"
        alerts = client.get("/api/alerts/recent?limit=100").json()
        alert = next(item for item in alerts if item["flow_id"] == "syn-test")
        assert alert["rule_name"] == "SYN_FLOOD"
        assert alert["severity"] == "CRITICAL"
