"""Runtime filesystem paths for development, portable EXE, and Windows service.

The application keeps read-only packaged resources next to the PyInstaller
bundle, while writable state (SQLite databases, logs, evidence, exports) lives
under a writable data directory.  Environment variables always take precedence
so tests and operators can redirect state without code changes.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_DIR_NAME = "NetBlood"
DB_FILENAME = "ai_nids.db"


def is_windows() -> bool:
    return sys.platform.startswith("win")


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def project_root() -> Path:
    """Repository root in source runs."""

    return Path(__file__).resolve().parents[1]


def resource_root() -> Path:
    """Root containing bundled read-only resources such as ``dist/``."""

    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass)
    return project_root()


def app_executable_dir() -> Path:
    """Directory containing the running EXE, or the repository root in source."""

    if is_frozen():
        return Path(sys.executable).resolve().parent
    return project_root()


def is_service_mode() -> bool:
    return (
        os.getenv("NETBLOOD_RUN_MODE", "").strip().lower() == "service"
        or os.getenv("NETBLOOD_SERVICE", "").strip() == "1"
    )


def _program_data_root() -> Path:
    if is_windows():
        base = os.getenv("PROGRAMDATA", "").strip() or r"C:\ProgramData"
        return Path(base) / APP_DIR_NAME
    base = os.getenv("XDG_STATE_HOME", "").strip() or "/var/lib"
    return Path(base) / "netblood"


def _user_data_root() -> Path:
    if is_windows():
        base = os.getenv("LOCALAPPDATA", "").strip()
        if not base:
            base = str(Path.home() / "AppData" / "Local")
        return Path(base) / APP_DIR_NAME

    base = os.getenv("XDG_DATA_HOME", "").strip()
    if not base:
        base = str(Path.home() / ".local" / "share")
    return Path(base) / "netblood"


def home_dir() -> Path:
    """Writable NetBlood home (contains ``data/`` and ``logs/`` by default)."""

    env_home = os.getenv("NETBLOOD_HOME", "").strip()
    if env_home:
        return Path(env_home).expanduser()

    if is_service_mode():
        return _program_data_root()

    if is_frozen():
        exe_dir = app_executable_dir()
        # A portable deployment can place an empty ``portable.txt`` beside the EXE.
        if (exe_dir / "portable.txt").exists():
            return exe_dir
        # A portable EXE in a writable directory keeps state beside itself.
        if os.access(exe_dir, os.W_OK):
            return exe_dir
        # Installed interactive launches (for example a dashboard shortcut) use
        # the per-user location when Program Files is not writable.
        return _user_data_root()

    return project_root()


def data_dir() -> Path:
    env_data = os.getenv("NETBLOOD_DATA_DIR", "").strip()
    if env_data:
        return Path(env_data).expanduser()

    for env_name in ("AI_NIDS_DB_PATH", "AI_NIDS_DB"):
        configured = os.getenv(env_name, "").strip()
        if configured and configured != ":memory:":
            return Path(configured).expanduser().parent

    return home_dir() / "data"


def log_dir() -> Path:
    env_logs = os.getenv("NETBLOOD_LOG_DIR", "").strip()
    if env_logs:
        return Path(env_logs).expanduser()
    return data_dir().parent / "logs"


def database_path() -> str:
    """Canonical primary SQLite database path.

    ``AI_NIDS_DB_PATH`` is the documented cross-component setting.  The older
    ``AI_NIDS_DB`` variable remains supported for backwards compatibility.
    ``:memory:`` is passed through unchanged for tests.
    """

    canonical = os.getenv("AI_NIDS_DB_PATH", "").strip()
    if canonical:
        return canonical

    legacy = os.getenv("AI_NIDS_DB", "").strip()
    if legacy:
        return legacy

    return str(data_dir() / DB_FILENAME)


def mlops_database_path() -> str:
    return os.getenv("AI_NIDS_MLOPS_DB", "").strip() or database_path()


def enterprise_database_path() -> str:
    return os.getenv("AI_NIDS_ENTERPRISE_DB", "").strip() or database_path()


def ensure_database_parent(database: str | Path) -> None:
    value = str(database)
    if value and value != ":memory:":
        Path(value).expanduser().parent.mkdir(parents=True, exist_ok=True)


def frontend_dist_dir() -> Path:
    return resource_root() / "dist"
