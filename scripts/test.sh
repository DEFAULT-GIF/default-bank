#!/usr/bin/env bash
# Run the backend test suite from the repository root.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PYTHON="${PYTHON:-$ROOT/.venv/Scripts/python.exe}"
if [ ! -x "$PYTHON" ]; then
  PYTHON="${PYTHON:-$ROOT/.venv/bin/python}"
fi
cd "$ROOT/backend"
"$PYTHON" -m pytest "$@"
