#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if command -v npm >/dev/null 2>&1; then npm install && npm run build; fi
if [ ! -x ".venv/bin/python" ]; then python3 -m venv .venv; fi
.venv/bin/python -m pip install -r requirements.txt pyinstaller
.venv/bin/python -m PyInstaller packaging/netblood.spec --noconfirm
echo "Built: dist/NetBlood"
