"""Cross-service route contract.

The Rust api_server ML client posts to the Python engine. These tests pin the
exact Python paths that client must use so a prefix drift cannot ship green
again (the /predict vs /api/predict regression).
"""

from ai_engine.main import app


def _paths():
    return {getattr(route, "path", "") for route in app.routes}


def test_python_engine_exposes_api_prefixed_prediction_routes():
    paths = _paths()
    assert "/api/predict" in paths
    assert "/api/predict/batch" in paths


def test_bare_predict_is_not_a_python_route():
    # The Rust client used to call {AI_ENGINE_URL}/predict, which 404s.
    assert "/predict" not in _paths()
    assert "/predict/batch" not in _paths()


def test_full_documented_surface_is_present():
    paths = _paths()
    for expected in [
        "/api/health",
        "/api/stats/live",
        "/api/flows",
        "/api/flows/recent",
        "/api/alerts",
        "/api/alerts/recent",
        "/api/alerts/ack-all",
        "/api/capture/pcap",
        "/api/model",
        "/api/report",
    ]:
        assert expected in paths, f"missing {expected}"
