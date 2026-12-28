"""Vercel FastAPI entrypoint for Countersign v2.

Uses ephemeral `/tmp/countersign_runtime` on Vercel Functions and automatically
seeds the offline 3-owner demo (T1-T4) once per cold start so visitors land on
a populated, cryptographically valid network immediately.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

if os.environ.get("VERCEL") or not os.access(str(ROOT), os.W_OK):
    os.environ.setdefault("COUNTERSIGN_RUNTIME_DIR", "/tmp/countersign_runtime")

from countersign.agents.runner import run_full_offline_demo  # noqa: E402
from countersign.config import DEFAULT_DB_PATH  # noqa: E402
from countersign.server import create_app  # noqa: E402

if not DEFAULT_DB_PATH.exists():
    run_full_offline_demo()

app = create_app()
