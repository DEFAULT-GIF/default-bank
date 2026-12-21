#!/usr/bin/env bash
# Optional dependency audit. Requires: pip install pip-audit
# Writes backend/reports/dependency-audit.json, which the INTEGRITY module reads.
# The script never invents results: if pip-audit is missing, it exits with a message.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PYTHON="${PYTHON:-$ROOT/.venv/Scripts/python.exe}"
if [ ! -x "$PYTHON" ]; then
  PYTHON="${PYTHON:-$ROOT/.venv/bin/python}"
fi
mkdir -p "$ROOT/backend/reports"
if ! "$PYTHON" -m pip_audit --version >/dev/null 2>&1; then
  echo "pip-audit is not installed. Run: $PYTHON -m pip install pip-audit"
  exit 1
fi
cd "$ROOT/backend"
"$PYTHON" -m pip_audit -r requirements.txt --format json > reports/dependency-audit.json || true
echo "Dependency report written to backend/reports/dependency-audit.json"
