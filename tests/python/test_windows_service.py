from __future__ import annotations

import os
import sys

import pytest

from ai_engine import windows_service

pytestmark = pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows Service Control Manager integration is Windows-only",
)

SERVICE_ENV_KEYS = (
    "NETBLOOD_DATA_DIR",
    "NETBLOOD_LOG_DIR",
    "NETBLOOD_HOME",
    "AI_NIDS_DB_PATH",
    "AI_NIDS_DB",
    "NETBLOOD_OPEN_BROWSER",
    "NETBLOOD_RUN_MODE",
    "NETBLOOD_SERVICE",
    "NETBLOOD_HOST",
    "NETBLOOD_PORT",
    "NETBLOOD_SERVICE_HOST",
    "NETBLOOD_SERVICE_PORT",
    "PORT",
)


@pytest.fixture(autouse=True)
def _clean_service_environment(monkeypatch):
    for key in SERVICE_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    yield
    # The service helper writes through os.environ.setdefault for variables
    # that may not have existed before the test; remove those direct writes too.
    for key in SERVICE_ENV_KEYS:
        os.environ.pop(key, None)


def test_service_environment_uses_program_data_layout(monkeypatch, tmp_path):
    home = tmp_path / "NetBlood"
    monkeypatch.setenv("NETBLOOD_HOME", str(home))

    for key in (
        "NETBLOOD_DATA_DIR",
        "NETBLOOD_LOG_DIR",
        "AI_NIDS_DB_PATH",
        "AI_NIDS_DB",
        "NETBLOOD_OPEN_BROWSER",
        "NETBLOOD_RUN_MODE",
        "NETBLOOD_SERVICE",
        "NETBLOOD_HOST",
        "NETBLOOD_PORT",
        "NETBLOOD_SERVICE_HOST",
        "NETBLOOD_SERVICE_PORT",
        "PORT",
    ):
        monkeypatch.delenv(key, raising=False)

    result = windows_service.configure_service_environment()

    assert result == home
    assert (home / "data").is_dir()
    assert (home / "logs").is_dir()
    assert (home / "evidence").is_dir()
    assert (home / "siem-export").is_dir()
    assert os.environ["NETBLOOD_OPEN_BROWSER"] == "0"
    assert os.environ["NETBLOOD_RUN_MODE"] == "service"
    assert os.environ["NETBLOOD_HOST"] == "127.0.0.1"
    assert os.environ["NETBLOOD_PORT"] == "8000"
    assert os.environ["AI_NIDS_DB_PATH"].endswith(r"data\ai_nids.db")


def test_create_server_exposes_real_exit_flag(monkeypatch):
    monkeypatch.setenv("NETBLOOD_HOST", "127.0.0.1")
    monkeypatch.setenv("NETBLOOD_PORT", "8123")

    server = windows_service.create_server(app=object())

    assert server.should_exit is False
    server.should_exit = True
    assert server.should_exit is True


def test_service_class_uses_expected_scm_identity():
    assert windows_service.NetBloodWindowsService is not None
    assert windows_service.NetBloodWindowsService._svc_name_ == "NetBloodService"
    assert "NetBlood" in windows_service.NetBloodWindowsService._svc_display_name_
