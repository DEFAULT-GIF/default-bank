#!/usr/bin/env bash
# Start the backend API on 127.0.0.1:8000 using the project virtual environment.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PYTHON="${PYTHON:-$ROOT/.venv/Scripts/python.exe}"
if [ ! -x "$PYTHON" ]; then
  PYTHON="${PYTHON:-$ROOT/.venv/bin/python}"
fi
cd "$ROOT/backend"
exec "$PYTHON" -m uvicorn app.main:app --host 127.0.0.1 --port 8000
