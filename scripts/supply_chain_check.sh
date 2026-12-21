#!/usr/bin/env bash
# Supply-chain dependency audit for backend (pip-audit) and frontend (npm audit).
# Writes reports to backend/reports/ (git-ignored). Never invents results:
# missing tools or real findings give a clear message and a non-zero exit code.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PYTHON="${PYTHON:-$ROOT/.venv/Scripts/python.exe}"
if [ ! -x "$PYTHON" ]; then
  PYTHON="${PYTHON:-$ROOT/.venv/bin/python}"
fi
if [ ! -x "$PYTHON" ]; then
  PYTHON="$(command -v python3 || command -v python || true)"
fi
REPORTS="$ROOT/backend/reports"
mkdir -p "$REPORTS"
STATUS=0

if [ -z "$PYTHON" ] || [ ! -x "$PYTHON" ]; then
  echo "Python interpreter not found. Set PYTHON=/path/to/python and retry." >&2
  exit 1
fi

if "$PYTHON" -m pip_audit --version >/dev/null 2>&1; then
  echo "Running pip-audit on backend/requirements.txt ..."
  if (cd "$ROOT/backend" && "$PYTHON" -m pip_audit -r requirements.txt --format json > "$REPORTS/dependency-audit.json"); then
    echo "Python dependencies: no known advisories reported."
  else
    echo "Python dependencies: pip-audit reported findings or failed. See backend/reports/dependency-audit.json"
    STATUS=1
  fi
else
  echo "pip-audit is not installed. Run: $PYTHON -m pip install pip-audit" >&2
  STATUS=1
fi

if command -v npm >/dev/null 2>&1 && [ -f "$ROOT/frontend/package-lock.json" ]; then
  echo "Running npm audit --omit=dev in frontend/ ..."
  if (cd "$ROOT/frontend" && npm audit --omit=dev --json > "$REPORTS/npm-audit.json"); then
    echo "Frontend dependencies: no known advisories reported."
  else
    echo "Frontend dependencies: npm audit reported findings or failed. See backend/reports/npm-audit.json"
    STATUS=1
  fi
else
  echo "npm audit is not available (npm missing or frontend/package-lock.json missing)." >&2
  STATUS=1
fi

if [ "$STATUS" -eq 0 ]; then
  echo "Supply-chain check finished with no reported findings. Reports: backend/reports/"
else
  echo "Supply-chain check finished with action needed or a missing tool. Reports: backend/reports/"
fi
exit "$STATUS"
