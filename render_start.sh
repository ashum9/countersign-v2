#!/usr/bin/env bash
set -euo pipefail

RUNTIME_DIR="${COUNTERSIGN_RUNTIME_DIR:-.runtime}"
DB_PATH="${COUNTERSIGN_DB_PATH:-${RUNTIME_DIR}/countersign.db}"
PORT_NUM="${PORT:-8080}"

mkdir -p "${RUNTIME_DIR}"

if [ ! -f "${DB_PATH}" ]; then
  echo "[render_start] Seeding offline 3-owner Countersign v2 demo (T1-T4) into ${DB_PATH}..."
  python -m countersign.cli demo
fi

exec python -m countersign.cli serve --host 0.0.0.0 --port "${PORT_NUM}"
