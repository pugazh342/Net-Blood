from __future__ import annotations

import os
from pathlib import Path

from ai_engine import runtime_paths


def test_data_dir_and_database_follow_data_dir(monkeypatch, tmp_path):
    monkeypatch.delenv("AI_NIDS_DB_PATH", raising=False)
    monkeypatch.delenv("AI_NIDS_DB", raising=False)
    monkeypatch.setenv("NETBLOOD_DATA_DIR", str(tmp_path / "state"))

    assert runtime_paths.data_dir() == tmp_path / "state"
    assert runtime_paths.database_path() == str(tmp_path / "state" / "ai_nids.db")


def test_canonical_db_path_beats_legacy_and_data_dir(monkeypatch, tmp_path):
    canonical = tmp_path / "canonical" / "netblood.db"
    legacy = tmp_path / "legacy.db"

    monkeypatch.setenv("NETBLOOD_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AI_NIDS_DB_PATH", str(canonical))
    monkeypatch.setenv("AI_NIDS_DB", str(legacy))

    assert runtime_paths.database_path() == str(canonical)
    # An explicit data directory controls sibling state even when the database
    # file itself is redirected to a separate path.
    assert runtime_paths.data_dir() == tmp_path / "data"


def test_legacy_db_path_remains_supported(monkeypatch, tmp_path):
    legacy = tmp_path / "legacy" / "old.db"
    monkeypatch.delenv("AI_NIDS_DB_PATH", raising=False)
    monkeypatch.delenv("NETBLOOD_DATA_DIR", raising=False)
    monkeypatch.delenv("NETBLOOD_HOME", raising=False)
    monkeypatch.setenv("AI_NIDS_DB", str(legacy))

    assert runtime_paths.database_path() == str(legacy)
    assert runtime_paths.data_dir() == legacy.parent


def test_memory_database_is_passed_through(monkeypatch):
    monkeypatch.setenv("AI_NIDS_DB_PATH", ":memory:")
    monkeypatch.setenv("AI_NIDS_DB", "should-not-use.db")

    assert runtime_paths.database_path() == ":memory:"


def test_service_mode_uses_program_data_default(monkeypatch, tmp_path):
    monkeypatch.setenv("NETBLOOD_RUN_MODE", "service")
    monkeypatch.delenv("NETBLOOD_SERVICE", raising=False)
    monkeypatch.delenv("NETBLOOD_HOME", raising=False)
    monkeypatch.delenv("NETBLOOD_DATA_DIR", raising=False)
    monkeypatch.delenv("AI_NIDS_DB_PATH", raising=False)
    monkeypatch.delenv("AI_NIDS_DB", raising=False)

    if runtime_paths.is_windows():
        monkeypatch.setenv("PROGRAMDATA", str(tmp_path))
        assert runtime_paths.home_dir() == tmp_path / "NetBlood"
    else:
        monkeypatch.delenv("XDG_STATE_HOME", raising=False)
        assert runtime_paths.home_dir() == Path("/var/lib/netblood")


def test_frontend_dist_dir_points_to_resource_root(monkeypatch, tmp_path):
    monkeypatch.setattr(runtime_paths, "resource_root", lambda: tmp_path / "bundle")
    assert runtime_paths.frontend_dist_dir() == tmp_path / "bundle" / "dist"
    assert runtime_paths.frontend_dist_dir().name == "dist"
