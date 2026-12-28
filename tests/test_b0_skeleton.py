"""Block B0 verification gate: skeleton, 9 constants, reason codes, SQLite WAL invariants."""

from __future__ import annotations

import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

from countersign import config
from countersign.db import connect, list_tables, reset_runtime
from countersign.reason_codes import ALL_REASON_CODES, REASON_CODE_GROUPS, ReasonCode


def test_nine_live_round_constants_defaults() -> None:
    assert config.TRUST_FLOOR_BASE == 0.15
    assert config.FAILURE_WEIGHT == 3.0
    assert config.HALF_LIFE_DAYS == 90.0
    assert config.OWNER_SHARE_GATE == 0.80
    assert config.AUDIT_RATE == 0.25
    assert config.BOND_FRAC == 0.80
    assert config.NEWCOMER_MAX_VALUE == 5
    assert config.APPROVAL_THRESHOLD_CREDITS == 50
    assert config.NONCE_WINDOW_S == 120

    # Derived check: p* = 0.95 / 1.75 = 0.542857...
    assert round(config.break_even_catch_rate(), 3) == 0.543
    assert round(config.break_even_catch_rate(0.25), 3) == 0.792
    assert round(config.trust_floor(1), 2) == 0.17
    assert round(config.trust_floor(20), 2) == 0.50
    assert round(config.trust_floor(40), 2) == 0.85


def test_reason_codes_complete_and_unique() -> None:
    grouped = [code for group in REASON_CODE_GROUPS.values() for code in group]
    assert len(grouped) == len(set(grouped)), "Duplicate reason code in REASON_CODE_GROUPS"
    assert len(ALL_REASON_CODES) == len(ReasonCode)
    # All 59 Section-14.7 codes + 6 Section-14.6 API codes = 65 total
    assert len(ReasonCode) == 65
    for must_have in (
        "handle_taken",
        "card_key_mismatch",
        "rotation_not_countersigned",
        "content_digest_mismatch",
        "tag_mismatch",
        "replay_detected",
        "stale_epoch",
        "uncovered_header_ignored",
        "approval_payload_mismatch",
        "no_verified_receipt",
        "sum_mismatch",
        "citation_mismatch",
        "output_hash_mismatch",
    ):
        assert must_have in ALL_REASON_CODES


def test_reset_runtime_fast_and_wal_enabled(tmp_path: Path) -> None:
    db_path = tmp_path / "countersign.db"
    t0 = time.perf_counter()
    reset_runtime(
        db_path=db_path,
        artifacts_dir=tmp_path / "artifacts",
        keys_dir=tmp_path / "keys",
        clean_keys=True,
    )
    elapsed = time.perf_counter() - t0
    assert elapsed < 2.0, f"DB reset exceeded 2s budget: {elapsed:.3f}s"

    conn = connect(db_path)
    try:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(mode).lower() == "wal"

        tables = list_tables(conn)
        expected = {
            "agents",
            "key_history",
            "credentials",
            "tasks",
            "leases",
            "bonds",
            "ledger",
            "deliveries",
            "verdicts",
            "receipts",
            "reviews",
            "events",
            "merkle_leaves",
            "tree_heads",
            "head_cosigns",
            "nonces",
            "idempotency",
            "escalations",
            "audit_bounties",
            "probes",
            "foreign_cards",
        }
        assert expected.issubset(tables)
    finally:
        conn.close()


def test_ledger_slash_destination_schema_invariant(tmp_path: Path) -> None:
    db_path = tmp_path / "countersign.db"
    reset_runtime(db_path=db_path, artifacts_dir=tmp_path / "a", keys_dir=tmp_path / "k")
    conn = connect(db_path)
    try:
        # Allowed: debit bond and credit pool:insurance
        conn.execute(
            "INSERT INTO ledger(ts, task_id, account, delta, memo) VALUES (?, ?, ?, ?, ?)",
            ("2026-12-28T05:00:00Z", "t_1", "bond:t_1", -11, "slash_bond"),
        )
        conn.execute(
            "INSERT INTO ledger(ts, task_id, account, delta, memo) VALUES (?, ?, ?, ?, ?)",
            ("2026-12-28T05:00:00Z", "t_1", "pool:insurance", 11, "slash_bond"),
        )
        conn.commit()

        # Forbidden: explicit slash_to_requester memo
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO ledger(ts, task_id, account, delta, memo) VALUES (?, ?, ?, ?, ?)",
                ("2026-12-28T05:00:00Z", "t_1", "owner:req", 11, "slash_to_requester"),
            )

        # Forbidden: ANY slash* credit to a non-pool account (ADR-002 strengthened CHECK)
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO ledger(ts, task_id, account, delta, memo) VALUES (?, ?, ?, ?, ?)",
                ("2026-12-28T05:00:00Z", "t_1", "owner:req", 11, "slash_bond"),
            )
    finally:
        conn.close()


def test_attempt_column_allows_alternate_retry_while_blocking_double_settle(tmp_path: Path) -> None:
    db_path = tmp_path / "countersign.db"
    reset_runtime(db_path=db_path, artifacts_dir=tmp_path / "a", keys_dir=tmp_path / "k")
    conn = connect(db_path)
    try:
        # Attempt 1 fails and is slashed
        conn.execute(
            "INSERT INTO bonds(id, task_id, attempt, worker, amount, state) VALUES (?, ?, ?, ?, ?, ?)",
            ("b1", "t_1", 1, "z6MkBad", 11, "slashed"),
        )
        # Attempt 2 (alternate) allowed on the same task_id
        conn.execute(
            "INSERT INTO bonds(id, task_id, attempt, worker, amount, state) VALUES (?, ?, ?, ?, ?, ?)",
            ("b2", "t_1", 2, "z6MkAlt", 11, "held"),
        )
        conn.commit()

        # Duplicate bond on the same (task_id, attempt) is structurally rejected
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO bonds(id, task_id, attempt, worker, amount, state) VALUES (?, ?, ?, ?, ?, ?)",
                ("b3", "t_1", 2, "z6MkAlt", 11, "held"),
            )
    finally:
        conn.close()


def test_cli_b0_demo_exits_zero() -> None:
    res = subprocess.run(
        [sys.executable, "-m", "countersign.cli", "demo"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0
    assert "Countersign v2" in res.stdout
