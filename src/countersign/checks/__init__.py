"""Published deterministic check batteries for Task Classes T1, T2, T3, and T4 (Blueprint Section 7.8 + T4)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from countersign.checks.t1 import (
    CHECK_ID_T1,
    T1_CONTROL_ARTIFACTS,
    check_t1,
    generate_t1_corpus,
    generate_t1_mutants,
    solve_t1,
)
from countersign.checks.t2 import (
    CHECK_ID_T2,
    check_t2,
    generate_t2_corpus,
    generate_t2_mutants,
    solve_t2,
)
from countersign.checks.t3 import (
    CHECK_ID_T3,
    check_t3,
    generate_t3_corpus,
    generate_t3_mutants,
    solve_t3,
)
from countersign.checks.t4 import (
    CHECK_ID_T4,
    check_t4,
    generate_t4_corpus,
    generate_t4_mutants,
    solve_t4,
)


@dataclass(frozen=True)
class CheckResult:
    passed: bool
    reason_codes: tuple[str, ...]
    checks_run: tuple[str, ...]
    details: dict[str, Any]


CHECK_REGISTRY: dict[str, str] = {
    CHECK_ID_T1: "T1",
    CHECK_ID_T2: "T2",
    CHECK_ID_T3: "T3",
    CHECK_ID_T4: "T4",
}

ALL_TASK_CLASSES: tuple[str, ...] = ("T1", "T2", "T3", "T4")


def run_check(check_id: str, corpus: Any, artifact: dict[str, Any]) -> CheckResult:
    if check_id == CHECK_ID_T1:
        passed, codes, checks_run, details = check_t1(corpus, artifact)
        return CheckResult(passed, tuple(codes), tuple(checks_run), details)
    if check_id == CHECK_ID_T2:
        passed, codes, checks_run, details = check_t2(corpus, artifact)
        return CheckResult(passed, tuple(codes), tuple(checks_run), details)
    if check_id == CHECK_ID_T3:
        passed, codes, checks_run, details = check_t3(corpus, artifact)
        return CheckResult(passed, tuple(codes), tuple(checks_run), details)
    if check_id == CHECK_ID_T4:
        passed, codes, checks_run, details = check_t4(corpus, artifact)
        return CheckResult(passed, tuple(codes), tuple(checks_run), details)
    raise KeyError(f"Unknown check_id: {check_id}")


def corpus_for_class(task_class: str) -> Any:
    if task_class == "T1":
        return generate_t1_corpus()
    if task_class == "T2":
        return generate_t2_corpus()
    if task_class == "T3":
        return generate_t3_corpus()
    if task_class == "T4":
        return generate_t4_corpus()
    raise KeyError(f"Unknown task class: {task_class}")


def solve_for_class(task_class: str, corpus: Any) -> dict[str, Any]:
    if task_class == "T1":
        return solve_t1(corpus)
    if task_class == "T2":
        return solve_t2(corpus)
    if task_class == "T3":
        return solve_t3(corpus)
    if task_class == "T4":
        return solve_t4(corpus)
    raise KeyError(f"Unknown task class: {task_class}")


def check_id_for_class(task_class: str) -> str:
    return {"T1": CHECK_ID_T1, "T2": CHECK_ID_T2, "T3": CHECK_ID_T3, "T4": CHECK_ID_T4}[task_class]


def measure_all_mutants() -> dict[str, dict[str, Any]]:
    """Run all 49 mutants and 5 controls across T1, T2, T3, T4 live (used by tests and `make economics`)."""
    summary: dict[str, dict[str, Any]] = {}
    for cls, check_id, gen_corpus, gen_mutants in (
        ("T1", CHECK_ID_T1, generate_t1_corpus, generate_t1_mutants),
        ("T2", CHECK_ID_T2, generate_t2_corpus, generate_t2_mutants),
        ("T3", CHECK_ID_T3, generate_t3_corpus, generate_t3_mutants),
        ("T4", CHECK_ID_T4, generate_t4_corpus, generate_t4_mutants),
    ):
        corpus = gen_corpus()
        mutants = gen_mutants(corpus)
        caught = 0
        escaped: list[dict[str, Any]] = []
        results: list[dict[str, Any]] = []
        for m in mutants:
            res = run_check(check_id, corpus, m["artifact"])
            is_caught = not res.passed
            if is_caught:
                caught += 1
            else:
                escaped.append({"name": m["name"], "description": m["description"]})
            results.append(
                {
                    "name": m["name"],
                    "expected_caught": m["expected_caught"],
                    "expected_code": m.get("expected_code"),
                    "actual_caught": is_caught,
                    "actual_codes": list(res.reason_codes),
                }
            )
        summary[cls] = {
            "check_id": check_id,
            "total": len(mutants),
            "caught": caught,
            "catch_rate": caught / len(mutants),
            "escaped": escaped,
            "mutants": results,
        }

    # Verify all 5 controls produce zero reason codes (2 for T1, 1 each for T2, T3, T4)
    controls_ok = 0
    for cls, check_id, artifact in (
        ("T1", CHECK_ID_T1, T1_CONTROL_ARTIFACTS(generate_t1_corpus())[0]),
        ("T1-alt", CHECK_ID_T1, T1_CONTROL_ARTIFACTS(generate_t1_corpus())[1]),
        ("T2", CHECK_ID_T2, solve_t2(generate_t2_corpus())),
        ("T3", CHECK_ID_T3, solve_t3(generate_t3_corpus())),
        ("T4", CHECK_ID_T4, solve_t4(generate_t4_corpus())),
    ):
        corpus = corpus_for_class("T1" if cls.startswith("T1") else cls)
        res = run_check(check_id, corpus, artifact)
        if res.passed and len(res.reason_codes) == 0:
            controls_ok += 1
    summary["controls"] = {"total": 5, "passed": controls_ok}
    return summary
