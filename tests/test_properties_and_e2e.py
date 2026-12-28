"""Property invariants (~8) and End-to-End tests across all 3 task classes (Blueprint Section 21.1)."""

from __future__ import annotations

from pathlib import Path

from countersign import config as cfg
from countersign.agents.runner import run_full_offline_demo
from countersign.cli import verify_receipt_offline
from countersign.crypto import KeyPair
from countersign.db import connect, reset_runtime
from countersign.ledger import POOL_INSURANCE, LedgerService
from countersign.log import (
    LogService,
    merkle_inclusion_proof,
    merkle_leaf_hash,
    merkle_root_from_leaf_hashes,
    verify_merkle_inclusion,
)
from countersign.reputation import wilson_lower_bound


def test_prop_wilson_monotonic_in_successes_and_antimonotonic_in_failures() -> None:
    prev = -1.0
    for s in range(0, 101):
        val = wilson_lower_bound(s, 0)
        assert val >= prev
        prev = val
    prev_f = 1.0
    for f in range(0, 50):
        val = wilson_lower_bound(20, f)
        assert val <= prev_f
        prev_f = val


def test_prop_trust_floor_monotonic_and_clamped() -> None:
    prev = 0.0
    for v in range(0, 121):
        fl = cfg.trust_floor(v)
        assert cfg.TRUST_FLOOR_BASE <= fl <= 0.85
        assert fl >= prev
        prev = fl


def test_prop_break_even_decreases_as_bond_increases() -> None:
    rates = [cfg.break_even_catch_rate(b) for b in (0.1, 0.25, 0.5, 0.8, 1.0, 1.5)]
    assert rates == sorted(rates, reverse=True)


def test_prop_ledger_conservation_and_bond_conservation(tmp_path: Path) -> None:
    db_path = tmp_path / "prop.db"
    reset_runtime(db_path=db_path, artifacts_dir=tmp_path / "a", keys_dir=tmp_path / "k")
    conn = connect(db_path)
    try:
        ledger = LedgerService(conn)
        ledger.fund_account("owner:A", 500)
        ledger.fund_account("agent:W", 200)
        assert ledger.total_delta_sum() == 0
        for i in range(1, 10):
            tid = f"tp_{i}"
            ledger.hold_escrow("owner:A", tid, 20)
            ledger.post_bond(f"b_{i}", tid, 1, "W", "agent:W", 11, 11)
            if i % 2 == 0:
                ledger.settle_pass(tid, 1, f"r_{i}", "agent:W", "agent:V", "owner:A", 14, 5)
            else:
                ledger.slash_bond(tid, 1, f"r_{i}")
                ledger.refund_escrow("owner:A", tid)
            assert ledger.total_delta_sum() == 0
        assert ledger.balance(POOL_INSURANCE) == 5 * 11
    finally:
        conn.close()


def test_prop_merkle_proof_roundtrip_random_sizes() -> None:
    for size in (1, 2, 3, 5, 13, 32, 33, 64, 100):
        raw = [f"item-{i}".encode() for i in range(size)]
        leaves = [merkle_leaf_hash(r) for r in raw]
        root = merkle_root_from_leaf_hashes(leaves).hex()
        for idx in (0, size // 2, size - 1):
            proof = merkle_inclusion_proof(leaves, idx)
            assert verify_merkle_inclusion(raw[idx], idx, size, proof, root)


def test_e2e_all_three_task_classes_and_offline_receipt_verification(tmp_path: Path) -> None:
    summary = run_full_offline_demo(
        db_path=tmp_path / "e2e.db",
        artifacts_dir=tmp_path / "artifacts",
        keys_dir=tmp_path / "keys",
    )
    assert summary["ok"] is True
    assert [t["class"] for t in summary["tasks"]] == ["T1", "T2", "T3", "T4"]
    assert all(t["verdict"] == "pass" for t in summary["tasks"])
    assert all(t["producer_alt"] == "producer-2" for t in summary["tasks"])
    assert summary["ledger_sum"] == 0
    ok, detail = verify_receipt_offline(
        Path(summary["portable_receipt_path"]),
        Path(summary["tree_head_path"]),
    )
    assert ok is True and detail == "ok"
