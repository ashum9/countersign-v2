"""SQLite WAL connection, schema initialization, and fast reset utilities."""

from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path

from countersign.config import DEFAULT_ARTIFACTS_DIR, DEFAULT_DB_PATH, DEFAULT_KEYS_DIR, RUNTIME_DIR

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def connect(db_path: Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """Open a SQLite connection configured for WAL mode and foreign keys."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


def init_db(db_path: Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """Apply schema.sql idempotently and return an open WAL connection."""
    conn = connect(db_path)
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    conn.executescript(schema_sql)
    conn.commit()
    return conn


def reset_runtime(
    db_path: Path = DEFAULT_DB_PATH,
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
    keys_dir: Path = DEFAULT_KEYS_DIR,
    clean_keys: bool = False,
) -> Path:
    """Rebuild a clean SQLite WAL database and runtime artifact directory (< 2s)."""
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        if p.exists():
            p.unlink()

    if artifacts_dir.exists():
        shutil.rmtree(artifacts_dir)
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    if clean_keys and keys_dir.exists():
        shutil.rmtree(keys_dir)
    keys_dir.mkdir(parents=True, exist_ok=True)
    try:
        keys_dir.chmod(0o700)
    except OSError:
        pass

    conn = init_db(db_path)
    conn.close()
    return db_path


def list_tables(conn: sqlite3.Connection) -> set[str]:
    """Return all non-internal SQLite table names."""
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
    ).fetchall()
    return {row["name"] for row in rows}
