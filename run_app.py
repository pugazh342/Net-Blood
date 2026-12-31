"""Net-Blood desktop/server app entrypoint.

Build frontend first (`npm run build`) for single-port dashboard serving.
"""
from __future__ import annotations

import os
import webbrowser

import uvicorn

from ai_engine.main import app


def main() -> None:
    host = os.getenv("NETBLOOD_HOST", "127.0.0.1")
    port = int(os.getenv("NETBLOOD_PORT", os.getenv("PORT", "8000")))
    url = f"http://{host}:{port}"
    if os.getenv("NETBLOOD_OPEN_BROWSER", "1") == "1":
        try:
            webbrowser.open(url)
        except Exception:
            pass
    uvicorn.run(app, host=host, port=port, log_level=os.getenv("NETBLOOD_LOG_LEVEL", "info"))


if __name__ == "__main__":
    main()
