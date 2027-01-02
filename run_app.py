"""Net-Blood packaged application entry point.

Modes:

* default: single-port FastAPI app + built React dashboard, with a browser tab
* ``--service``: Windows Service Control Manager entry point
* ``--service-debug``: service environment/logging in the foreground
* ``--dashboard``: open the dashboard URL without starting another server
"""

from __future__ import annotations

import argparse
import os
import threading
import webbrowser


def _browser_host(host: str) -> str:
    return "127.0.0.1" if host in {"0.0.0.0", "::", ""} else host


def _open_browser_later(url: str, delay_seconds: float = 1.2) -> None:
    timer = threading.Timer(delay_seconds, lambda: webbrowser.open(url))
    timer.daemon = True
    timer.start()


def main() -> None:
    parser = argparse.ArgumentParser(description="Net-Blood AI-NIDS/NIPS application")
    parser.add_argument("--host", default=None, help="Bind host (default: NETBLOOD_HOST or 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default: NETBLOOD_PORT/PORT or 8000)")
    parser.add_argument("--service", action="store_true", help="Run as the Windows service entry point")
    parser.add_argument("--service-debug", action="store_true", help="Run service configuration in the console")
    parser.add_argument("--dashboard", action="store_true", help="Open the dashboard in a browser and exit")
    parser.add_argument("--no-browser", action="store_true", help="Do not open a browser in normal mode")
    args = parser.parse_args()

    if args.host:
        os.environ["NETBLOOD_HOST"] = args.host
    if args.port:
        os.environ["NETBLOOD_PORT"] = str(args.port)

    host = os.getenv("NETBLOOD_HOST", "127.0.0.1")
    port = int(os.getenv("NETBLOOD_PORT", os.getenv("PORT", "8000")))
    url = f"http://{_browser_host(host)}:{port}"

    if args.dashboard:
        webbrowser.open(url)
        return

    if args.service:
        from ai_engine.windows_service import run_service

        run_service()
        return

    if args.service_debug:
        from ai_engine.windows_service import run_service_debug

        run_service_debug()
        return

    import uvicorn

    from ai_engine.main import app

    if not args.no_browser and os.getenv("NETBLOOD_OPEN_BROWSER", "1") == "1":
        _open_browser_later(url)

    uvicorn.run(
        app,
        host=host,
        port=port,
        log_level=os.getenv("NETBLOOD_LOG_LEVEL", "info"),
    )


if __name__ == "__main__":
    main()
