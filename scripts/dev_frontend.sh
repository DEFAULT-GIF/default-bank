#!/usr/bin/env bash
# Start the React console on 127.0.0.1:5173.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/frontend"
exec npm run dev
