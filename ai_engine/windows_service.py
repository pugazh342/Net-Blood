"""Native Windows Service host for the NetBlood FastAPI application.

The service runs Uvicorn in a worker thread and keeps a direct reference to the
active :class:`uvicorn.Server`.  SCM stop requests therefore set the real
server's ``should_exit`` flag and wait for the thread to finish instead of
mutating a class attribute that running instances shadow.

The module imports cleanly on non-Windows so cross-platform unit tests can
exercise path/configuration helpers; the service class and dispatcher are only
available on Windows with pywin32.
"""

from __future__ import annotations

import logging
import os
import sys
import threading
import traceback
from pathlib import Path
from typing import Any

from .runtime_paths import APP_DIR_NAME, log_dir

if sys.platform == "win32":
    import servicemanager  # type: ignore[import-not-found]
    import win32event  # type: ignore[import-not-found]
    import win32service  # type: ignore[import-not-found]
    import win32serviceutil  # type: ignore[import-not-found]
else:  # pragma: no cover - imported by Linux CI/test collection
    servicemanager = None  # type: ignore[assignment]
    win32event = None  # type: ignore[assignment]
    win32service = None  # type: ignore[assignment]
    win32serviceutil = None  # type: ignore[assignment]


SERVICE_NAME = "NetBloodService"
SERVICE_DISPLAY_NAME = "NetBlood AI-NIDS Service"
SERVICE_DESCRIPTION = "NetBlood Enterprise Network Intrusion Detection & Prevention System"


def configure_service_environment() -> Path:
    """Set safe service defaults before :mod:`ai_engine.main` is imported."""

    program_data = os.getenv("PROGRAMDATA", "").strip() or r"C:\ProgramData"
    home = Path(os.getenv("NETBLOOD_HOME", "").strip() or (Path(program_data) / APP_DIR_NAME))
    data_path = home / "data"
    logs_path = home / "logs"
    evidence_path = home / "evidence"
    siem_path = home / "siem-export"

    for directory in (data_path, logs_path, evidence_path, siem_path):
        directory.mkdir(parents=True, exist_ok=True)

    os.environ.setdefault("NETBLOOD_HOME", str(home))
    os.environ.setdefault("NETBLOOD_DATA_DIR", str(data_path))
    os.environ.setdefault("NETBLOOD_LOG_DIR", str(logs_path))

    database = data_path / "ai_nids.db"
    os.environ.setdefault("AI_NIDS_DB_PATH", str(database))
    os.environ.setdefault("AI_NIDS_DB", str(database))

    os.environ.setdefault("NETBLOOD_OPEN_BROWSER", "0")
    os.environ.setdefault("NETBLOOD_RUN_MODE", "service")
    os.environ.setdefault("NETBLOOD_SERVICE", "1")
    os.environ.setdefault("NETBLOOD_HOST", os.getenv("NETBLOOD_SERVICE_HOST", "").strip() or "127.0.0.1")

    port = (
        os.getenv("NETBLOOD_SERVICE_PORT", "").strip()
        or os.getenv("NETBLOOD_PORT", "").strip()
        or os.getenv("PORT", "").strip()
        or "8000"
    )
    os.environ.setdefault("NETBLOOD_PORT", port)
    return home


def configure_file_logging() -> Path:
    """Attach a rotating file handler to root, Uvicorn, and access loggers."""

    from logging.handlers import RotatingFileHandler

    configured = os.getenv("NETBLOOD_LOG_DIR", "").strip()
    directory = Path(configured) if configured else log_dir()
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "service.log"

    root = logging.getLogger()
    absolute_path = str(path.resolve())
    existing_handler = next(
        (
            handler
            for handler in root.handlers
            if isinstance(handler, RotatingFileHandler)
            and getattr(handler, "baseFilename", "") == absolute_path
        ),
        None,
    )
    if existing_handler is not None:
        # run_service() and SvcDoRun() can both call this function; logging
        # must remain idempotent or every record is written multiple times.
        return path

    handler = RotatingFileHandler(
        path,
        maxBytes=2_000_000,
        backupCount=5,
        encoding="utf-8",
    )
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    root.addHandler(handler)

    level_name = os.getenv("NETBLOOD_LOG_LEVEL", "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)
    root.setLevel(level)

    # Let Uvicorn loggers propagate to the single root file handler. Do not
    # attach the same handler to both ancestors and descendants.
    for logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access", "ai_engine"):
        logger = logging.getLogger(logger_name)
        logger.setLevel(level)
        logger.propagate = True

    return path


def service_host_port() -> tuple[str, int]:
    host = os.getenv("NETBLOOD_HOST", "127.0.0.1").strip() or "127.0.0.1"
    port_text = os.getenv("NETBLOOD_PORT", "8000").strip() or "8000"
    return host, int(port_text)


def create_server(app: Any | None = None) -> Any:
    """Create the Uvicorn server without installing signal handlers."""

    import uvicorn

    if app is None:
        from ai_engine.main import app as asgi_app

        app = asgi_app

    host, port = service_host_port()
    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        log_level=os.getenv("NETBLOOD_LOG_LEVEL", "info").lower(),
        access_log=True,
        # The service configures file logging itself; Uvicorn must not replace
        # it with console handlers that point at an unavailable service console.
        log_config=None,
    )
    return uvicorn.Server(config)


if sys.platform == "win32" and win32serviceutil is not None:

    class NetBloodWindowsService(win32serviceutil.ServiceFramework):
        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = SERVICE_DISPLAY_NAME
        _svc_description_ = SERVICE_DESCRIPTION

        def __init__(self, args: Any) -> None:
            super().__init__(args)
            self.stop_event = win32event.CreateEvent(None, 0, 0, None)
            self.server: Any | None = None
            self.server_thread: threading.Thread | None = None
            self.server_error: str | None = None

        def SvcStop(self) -> None:  # noqa: N802 - pywin32 API name
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=30_000)
            logging.info("Windows service stop requested")
            if self.server is not None:
                self.server.should_exit = True
            win32event.SetEvent(self.stop_event)

        def SvcDoRun(self) -> None:  # noqa: N802 - pywin32 API name
            assert servicemanager is not None
            servicemanager.LogInfoMsg(f"{SERVICE_DISPLAY_NAME} starting")
            try:
                home = configure_service_environment()
                log_path = configure_file_logging()
                logging.info(
                    "Starting %s from home=%s; logs=%s",
                    SERVICE_NAME,
                    home,
                    log_path,
                )

                self.server_thread = threading.Thread(
                    target=self._run_server,
                    name="NetBlood-Uvicorn",
                    daemon=True,
                )
                self.server_thread.start()

                while True:
                    wait_result = win32event.WaitForSingleObject(self.stop_event, 1000)
                    if wait_result == win32event.WAIT_OBJECT_0:
                        break
                    if self.server_error:
                        break
                    if self.server is not None and not self.server_thread.is_alive():
                        break

                if self.server is not None:
                    self.server.should_exit = True
                win32event.SetEvent(self.stop_event)

                if self.server_thread is not None:
                    self.server_thread.join(timeout=30)
                    if self.server_thread.is_alive():
                        logging.warning("Uvicorn worker did not exit within 30 seconds")

                logging.info("%s stopped", SERVICE_NAME)
                servicemanager.LogInfoMsg(f"{SERVICE_DISPLAY_NAME} stopped")
            except Exception as exc:  # pragma: no cover - service failure path
                logging.exception("NetBlood Windows service failed")
                servicemanager.LogErrorMsg(
                    f"{SERVICE_DISPLAY_NAME} failed: {exc}\n{traceback.format_exc()}"
                )
                raise

        def _run_server(self) -> None:
            try:
                assert win32event is not None
                if win32event.WaitForSingleObject(self.stop_event, 0) == win32event.WAIT_OBJECT_0:
                    return
                self.server = create_server()
                self.server.run()
            except Exception as exc:
                self.server_error = f"{exc}\n{traceback.format_exc()}"
                logging.exception("Uvicorn worker failed")
                try:
                    win32event.SetEvent(self.stop_event)
                except Exception:
                    pass

else:  # pragma: no cover - non-Windows/test collection

    NetBloodWindowsService = None  # type: ignore[assignment]


def run_service() -> None:
    """Entry point used by the Windows SCM via ``NetBlood.exe --service``."""

    if sys.platform != "win32" or servicemanager is None or NetBloodWindowsService is None:
        raise RuntimeError("The Windows service host requires Windows and pywin32")

    configure_service_environment()
    configure_file_logging()
    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(NetBloodWindowsService)
    servicemanager.StartServiceCtrlDispatcher()


def run_service_debug() -> None:
    """Run the service configuration and Uvicorn server in the foreground."""

    configure_service_environment()
    configure_file_logging()

    from ai_engine.main import app

    # Use the same logging-safe Server construction as the SCM service.
    create_server(app).run()


def main() -> None:
    """Manual source entry point: supports pywin32 install/start/stop commands."""

    if sys.platform != "win32" or win32serviceutil is None or NetBloodWindowsService is None:
        raise RuntimeError("Windows service management requires Windows and pywin32")

    if len(sys.argv) > 1 and sys.argv[1].lower() in {
        "install",
        "update",
        "remove",
        "start",
        "stop",
        "restart",
    }:
        win32serviceutil.HandleCommandLine(NetBloodWindowsService)
    else:
        run_service()


if __name__ == "__main__":  # pragma: no cover
    main()
