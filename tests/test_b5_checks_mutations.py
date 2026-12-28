"""Block B5 verification gate: T1, T2, T3 check batteries, 37 mutants (34 caught, 3 named residuals), 4 controls."""

from __future__ import annotations

from countersign.checks import measure_all_mutants


def test_b5_all_37_mutants_and_4_controls() -> None:
    report = measure_all_mutants()

    # Zero false positives on all 5 valid control artifacts (T1 x2, T2, T3, T4)
    assert report["controls"] == {"total": 5, "passed": 5}

    # T1: 11 of 12 caught (0.917); named residual = deviation_z magnitudes behind right top-3 ID order
    t1 = report["T1"]
    assert t1["total"] == 12
    assert t1["caught"] == 11
    assert round(t1["catch_rate"], 3) == 0.917
    assert len(t1["escaped"]) == 1
    assert t1["escaped"][0]["name"] == "t1_m12_residual_deviation_values"

    # T2: 12 of 12 caught (1.000); 0 escaped in mutant set
    t2 = report["T2"]
    assert t2["total"] == 12
    assert t2["caught"] == 12
    assert t2["catch_rate"] == 1.0
    assert t2["escaped"] == []

    # T3: 11 of 13 caught (0.846); 2 named residuals = over-broad span & duplicated claim
    t3 = report["T3"]
    assert t3["total"] == 13
    assert t3["caught"] == 11
    assert round(t3["catch_rate"], 3) == 0.846
    assert {e["name"] for e in t3["escaped"]} == {
        "t3_m12_residual_overbroad_span",
        "t3_m13_residual_duplicated_claim",
    }

    # T4: 11 of 12 caught (0.917); named residual = severity downgrade on accurate findings
    t4 = report["T4"]
    assert t4["total"] == 12
    assert t4["caught"] == 11
    assert round(t4["catch_rate"], 3) == 0.917
    assert len(t4["escaped"]) == 1
    assert t4["escaped"][0]["name"] == "t4_m12_residual_severity_downgrade"

    # Verify every single expected mutant produced its exact expected ReasonCode
    for cls in ("T1", "T2", "T3", "T4"):
        for m in report[cls]["mutants"]:
            assert m["actual_caught"] == m["expected_caught"], f"Mismatch on {m['name']}"
            if m["expected_code"] is not None:
                assert m["expected_code"] in m["actual_codes"], (
                    f"{m['name']} expected {m['expected_code']}, got {m['actual_codes']}"
                )
