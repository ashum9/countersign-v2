#!/usr/bin/env bash
# demo/tamper.sh — Proves SQLite history tamper detection pinpoints exact edited seq (Blueprint B7)
set -euo pipefail

PYTHON="${PYTHON:-.venv/bin/python}"
"$PYTHON" - <<'PY'
import json, sqlite3
from pathlib import Path
from countersign.agents.runner import run_full_offline_demo
from countersign.config import DEFAULT_DB_PATH
from countersign.log import LogService
from countersign.db import connect

summary = run_full_offline_demo()
conn = connect(DEFAULT_DB_PATH)
log = LogService(conn)

ok_before, bad_before = log.verify_chain()
assert ok_before and bad_before is None, "Fresh chain must verify"

# Pick a deterministic seeded sequence to tamper directly in SQLite
target_seq = summary["tasks"][0]["log_seq"]
print(f"[1/3] Fresh log verified cleanly (tree_size={summary['chain_verify']['tree_size']}).")
print(f"[2/3] Tampering directly with SQLite events table at seq={target_seq}...")
conn.execute(
    "UPDATE events SET payload = json_set(payload, '$.value_credits', 999999) WHERE seq = ?",
    (target_seq,),
)
conn.commit()

ok_after, first_bad = log.verify_chain()
print(f"[3/3] verify_chain() returned: ok={ok_after}, first_bad_seq={first_bad}")
assert ok_after is False and first_bad == target_seq, f"Expected bad seq {target_seq}, got {first_bad}"
print(f"PASS: Tamper detected at exact edited sequence seq={first_bad}.")
conn.close()
PY
