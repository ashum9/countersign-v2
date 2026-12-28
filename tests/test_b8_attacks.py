"""Block B8 verification gate: 17-variant attack harness exits 0 on real server and 2 on weak server, idempotently."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_b8_attacks_real_exits_0_and_weak_exits_2(tmp_path: Path) -> None:
    out_file = tmp_path / "results.json"

    t0 = time.perf_counter()
    res_real = subprocess.run(
        [str(ROOT / "attacks/run.sh"), "all", "--offline", "--fuzz", "--out", str(out_file)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed = time.perf_counter() - t0
    assert res_real.returncode == 0, f"Real attack harness failed:\n{res_real.stdout}\n{res_real.stderr}"
    assert elapsed < 90.0

    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["variants_run"] == 18  # 14 brief-aligned + W5 (T4) + 3 extras
    assert data["all_blocked"] is True
    assert set(data["partial_successes"]) == {"R3", "W2"}
    assert len(data["fuzz"]) == 6
    assert data["ledger_sum"] == 0
    assert data["chain_ok"] is True

    # Idempotency check: second consecutive run succeeds cleanly with a fresh prefix
    res_real_2 = subprocess.run(
        [str(ROOT / "attacks/run.sh"), "all", "--offline", "--out", str(tmp_path / "results2.json")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_real_2.returncode == 0

    # Weak reference server check MUST exit 2 (proving attacks are real)
    res_weak = subprocess.run(
        [str(ROOT / "attacks/run.sh"), "all", "--target", "weak"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_weak.returncode == 2, f"Expected exit 2 on weak server, got {res_weak.returncode}:\n{res_weak.stdout}"
