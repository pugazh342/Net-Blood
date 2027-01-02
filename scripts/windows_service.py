"""Source-tree shim for the NetBlood Windows service.

The implementation lives in :mod:`ai_engine.windows_service` so the same code is
used by source deployments and the PyInstaller-frozen service EXE.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ai_engine.windows_service import main  # noqa: E402

if __name__ == "__main__":
    main()
