#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if [ ! -x ".venv/bin/python" ]; then
  python3 -m venv .venv
  .venv/bin/python -m pip install -r requirements.txt
fi
if [ ! -f "dist/index.html" ] && command -v npm >/dev/null 2>&1; then
  npm install
  npm run build
fi
export NETBLOOD_HOST="${NETBLOOD_HOST:-127.0.0.1}"
export NETBLOOD_PORT="${NETBLOOD_PORT:-8000}"
exec .venv/bin/python run_app.py
