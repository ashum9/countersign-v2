#!/usr/bin/env bash
# attacks/run.sh — Judge-facing runnable attack harness (Blueprint B8 / R14)
# Usage:
#   ./attacks/run.sh all                  # Runs all 17 variants against real server (exits 0)
#   ./attacks/run.sh all --target weak    # Runs attacks against weak reference server (exits 2)
#   ./attacks/run.sh impersonation|fake-reviews|bad-work|extras [--fuzz] [--offline]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
PYTHON="${PYTHON:-$ROOT_DIR/.venv/bin/python}"

if [ ! -x "$PYTHON" ]; then
  PYTHON="$(command -v python3)"
fi

exec "$PYTHON" "$SCRIPT_DIR/harness.py" "$@"
