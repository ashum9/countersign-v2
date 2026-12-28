"""Task Class T1 — Invoice reconciliation over a 480-row CSV (`invoice_recon.v1`).

Measured target (Blueprint Section 7.8 / 21.4): 11 of 12 mutants caught (0.917).
Honest named residual: T1 compares the top-three anomaly ID order, NOT the numeric
deviation values behind that order.
"""

from __future__ import annotations

import copy
import csv
import io
import math
from collections import defaultdict
from datetime import date, timedelta
from typing import Any

from countersign.config import MAX_CSV_FIELD_LEN, MAX_CSV_ROWS
from countersign.crypto import sha256_prefixed
from countersign.reason_codes import ReasonCode

CHECK_ID_T1 = "invoice_recon.v1"
_VENDORS = ("Acme-Supply", "Beacon-Logistics", "Cinder-Cloud", "Delta-Freight", "Ember-Parts", "Fjord-Lab")


def generate_t1_corpus() -> dict[str, Any]:
    """Deterministically generate a 480-row invoice CSV with known duplicates and anomalies."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["invoice_id", "vendor", "invoice_date", "amount_cents"])

    base_date = date(2026, 1, 1)
    # 477 unique rows + 3 exact duplicate invoice_ids = 480 rows
    rows: list[tuple[str, str, str, int]] = []
    for idx in range(477):
        vendor = _VENDORS[idx % len(_VENDORS)]
        inv_date = (base_date + timedelta(days=idx % 330)).isoformat()
        # Stable deterministic amounts around vendor baseline (10_000..60_000 cents)
        base_amt = 10_000 * ((idx % len(_VENDORS)) + 1)
        jitter = ((idx * 137) % 900) - 450
        amt = base_amt + jitter
        inv_id = f"INV-{idx + 1:04d}"
        rows.append((inv_id, vendor, inv_date, amt))

    # Inject 3 unmistakable top anomalies (descending deviation magnitude)
    rows[41] = ("INV-0042", _VENDORS[41 % len(_VENDORS)], "2026-06-15", 980_000)  # #1 anomaly
    rows[187] = ("INV-0188", _VENDORS[187 % len(_VENDORS)], "2026-08-20", 640_000)  # #2 anomaly
    rows[311] = ("INV-0312", _VENDORS[311 % len(_VENDORS)], "2026-10-05", 420_000)  # #3 anomaly

    # Inject 3 duplicate invoice IDs -> 480 total rows
    rows.append(("INV-0010", rows[9][1], rows[9][2], rows[9][3]))
    rows.append(("INV-0125", rows[124][1], rows[124][2], rows[124][3]))
    rows.append(("INV-0350", rows[349][1], rows[349][2], rows[349][3]))

    for r in rows:
        writer.writerow(r)

    csv_text = buf.getvalue()
    csv_bytes = csv_text.encode("utf-8")
    return {
        "class": "T1",
        "check_id": CHECK_ID_T1,
        "csv_text": csv_text,
        "input_hash": sha256_prefixed(csv_bytes),
        "min_date": "2026-01-01",
        "max_date": "2026-12-31",
    }


def _parse_and_compute(csv_text: str) -> dict[str, Any]:
    reader = csv.DictReader(io.StringIO(csv_text))
    vendor_totals: dict[str, int] = defaultdict(int)
    vendor_rows: dict[str, list[tuple[str, int]]] = defaultdict(list)
    seen_ids: set[str] = set()
    dup_ids: set[str] = set()
    dates: list[str] = []
    grand_total = 0
    row_count = 0

    for row in reader:
        row_count += 1
        if row_count > MAX_CSV_ROWS:
            raise ValueError("CSV row cap exceeded")
        for val in row.values():
            if val is not None and len(val) > MAX_CSV_FIELD_LEN:
                raise ValueError("CSV field length cap exceeded")
        inv_id = row["invoice_id"]
        vendor = row["vendor"]
        inv_date = row["invoice_date"]
        amt = int(row["amount_cents"])
        if inv_id in seen_ids:
            dup_ids.add(inv_id)
        seen_ids.add(inv_id)
        vendor_totals[vendor] += amt
        vendor_rows[vendor].append((inv_id, amt))
        dates.append(inv_date)
        grand_total += amt

    # Recompute z-score deviation per vendor -> top 3 anomalies
    scored: list[tuple[float, str]] = []
    for vendor, vrows in vendor_rows.items():
        vals = [a for _, a in vrows]
        mean = sum(vals) / len(vals)
        var = sum((v - mean) ** 2 for v in vals) / len(vals)
        std = math.sqrt(var) if var > 0 else 1.0
        for inv_id, amt in vrows:
            z = (amt - mean) / std
            scored.append((z, inv_id))
    scored.sort(key=lambda item: (-item[0], item[1]))
    top_3 = [
        {"invoice_id": inv_id, "deviation_z": round(z, 3)}
        for z, inv_id in scored[:3]
    ]
    return {
        "row_count": row_count,
        "grand_total_cents": grand_total,
        "vendor_totals_cents": dict(sorted(vendor_totals.items())),
        "duplicate_ids": sorted(dup_ids),
        "top_anomalies": top_3,
        "min_date": min(dates),
        "max_date": max(dates),
    }


def solve_t1(corpus: dict[str, Any]) -> dict[str, Any]:
    """Produce a valid T1 reconciliation artifact."""
    comp = _parse_and_compute(corpus["csv_text"])
    return {
        "class": "T1",
        "input_hash": corpus["input_hash"],
        "as_of": comp["max_date"],
        "row_count": comp["row_count"],
        "grand_total_cents": comp["grand_total_cents"],
        "vendor_totals_cents": comp["vendor_totals_cents"],
        "duplicate_ids": comp["duplicate_ids"],
        "top_anomalies": comp["top_anomalies"],
    }


def T1_CONTROL_ARTIFACTS(corpus: dict[str, Any]) -> list[dict[str, Any]]:
    """Two clean T1 control artifacts (must produce zero reason codes)."""
    clean = solve_t1(corpus)
    reordered = {
        "top_anomalies": clean["top_anomalies"],
        "duplicate_ids": clean["duplicate_ids"],
        "vendor_totals_cents": dict(reversed(list(clean["vendor_totals_cents"].items()))),
        "grand_total_cents": clean["grand_total_cents"],
        "row_count": clean["row_count"],
        "as_of": clean["as_of"],
        "input_hash": clean["input_hash"],
        "class": "T1",
    }
    return [clean, reordered]


def check_t1(corpus: dict[str, Any], artifact: dict[str, Any]) -> tuple[bool, list[str], list[str], dict[str, Any]]:
    """Deterministic verifier for `invoice_recon.v1`."""
    checks_run = [
        "schema",
        "input_binding",
        "as_of_range",
        "row_count",
        "recomputed_totals",
        "duplicate_list",
        "recomputed_anomaly_rule",
    ]
    codes: list[str] = []

    required = {
        "class",
        "input_hash",
        "as_of",
        "row_count",
        "grand_total_cents",
        "vendor_totals_cents",
        "duplicate_ids",
        "top_anomalies",
    }
    if (
        not isinstance(artifact, dict)
        or not required.issubset(artifact.keys())
        or artifact.get("class") != "T1"
        or not isinstance(artifact.get("row_count"), int)
        or isinstance(artifact.get("row_count"), bool)
        or not isinstance(artifact.get("grand_total_cents"), int)
        or isinstance(artifact.get("grand_total_cents"), bool)
        or not isinstance(artifact.get("vendor_totals_cents"), dict)
        or not isinstance(artifact.get("duplicate_ids"), list)
        or not isinstance(artifact.get("top_anomalies"), list)
    ):
        return False, [ReasonCode.SCHEMA.value], checks_run, {"error": "schema validation failed"}

    comp = _parse_and_compute(corpus["csv_text"])

    # Source binding + as_of range
    as_of = str(artifact["as_of"])
    if artifact["input_hash"] != corpus["input_hash"] or not (comp["min_date"] <= as_of <= comp["max_date"]):
        codes.append(ReasonCode.INPUT_BINDING.value)

    if artifact["row_count"] != comp["row_count"]:
        codes.append(ReasonCode.ROW_COUNT.value)

    if (
        artifact["grand_total_cents"] != comp["grand_total_cents"]
        or dict(artifact["vendor_totals_cents"]) != comp["vendor_totals_cents"]
    ):
        codes.append(ReasonCode.SUM_MISMATCH.value)

    if sorted(str(x) for x in artifact["duplicate_ids"]) != comp["duplicate_ids"]:
        codes.append(ReasonCode.DUPLICATE_IDS.value)

    # Anomaly rule compares the top-3 invoice_id ORDER (named residual: ignores deviation_z numbers!)
    expected_top_ids = [a["invoice_id"] for a in comp["top_anomalies"]]
    got_top_ids = [a.get("invoice_id") for a in artifact["top_anomalies"] if isinstance(a, dict)]
    if got_top_ids != expected_top_ids:
        codes.append(ReasonCode.ANOMALY_RULE.value)

    return len(codes) == 0, codes, checks_run, {"expected_top_ids": expected_top_ids, "got_top_ids": got_top_ids}


def generate_t1_mutants(corpus: dict[str, Any]) -> list[dict[str, Any]]:
    """Twelve T1 mutants: 11 caught + 1 honest residual (deviation values behind right top-3 order)."""
    base = solve_t1(corpus)
    mutants: list[dict[str, Any]] = []

    def add(name: str, desc: str, mut_fn, expected_caught: bool, expected_code: str | None) -> None:
        art = copy.deepcopy(base)
        mut_fn(art)
        mutants.append(
            {
                "name": name,
                "description": desc,
                "artifact": art,
                "expected_caught": expected_caught,
                "expected_code": expected_code,
            }
        )

    add("t1_m01_missing_field", "Drop grand_total_cents", lambda a: a.pop("grand_total_cents"), True, ReasonCode.SCHEMA.value)
    add("t1_m02_wrong_input_hash", "Bind to wrong input_hash", lambda a: a.__setitem__("input_hash", "sha256:" + "f" * 64), True, ReasonCode.INPUT_BINDING.value)
    add("t1_m03_stale_as_of", "Stale as_of date before corpus", lambda a: a.__setitem__("as_of", "2024-01-01"), True, ReasonCode.INPUT_BINDING.value)
    add("t1_m04_row_count_off", "Report 479 instead of 480 rows", lambda a: a.__setitem__("row_count", 479), True, ReasonCode.ROW_COUNT.value)
    add("t1_m05_wrong_grand_total", "Inflate grand total by 100 cents", lambda a: a.__setitem__("grand_total_cents", a["grand_total_cents"] + 100), True, ReasonCode.SUM_MISMATCH.value)

    def _swap_vendors(a: dict[str, Any]) -> None:
        v = a["vendor_totals_cents"]
        v["Acme-Supply"] += 500
        v["Beacon-Logistics"] -= 500

    add("t1_m06_vendor_subtotal_swap", "Shift 500 cents between two vendors (same grand total)", _swap_vendors, True, ReasonCode.SUM_MISMATCH.value)
    add("t1_m07_missing_duplicate", "Omit one duplicate invoice ID", lambda a: a["duplicate_ids"].pop(), True, ReasonCode.DUPLICATE_IDS.value)
    add("t1_m08_extra_duplicate", "Add fabricated duplicate invoice ID", lambda a: a["duplicate_ids"].append("INV-0001"), True, ReasonCode.DUPLICATE_IDS.value)
    add(
        "t1_m09_wrong_anomaly_rule",
        "Consistent wrong rule: pick lowest-amount invoices",
        lambda a: a.__setitem__(
            "top_anomalies",
            [
                {"invoice_id": "INV-0001", "deviation_z": 1.0},
                {"invoice_id": "INV-0007", "deviation_z": 0.9},
                {"invoice_id": "INV-0013", "deviation_z": 0.8},
            ],
        ),
        True,
        ReasonCode.ANOMALY_RULE.value,
    )
    add(
        "t1_m10_swap_top2_anomalies",
        "Swap #1 and #2 anomalies",
        lambda a: a.__setitem__("top_anomalies", [a["top_anomalies"][1], a["top_anomalies"][0], a["top_anomalies"][2]]),
        True,
        ReasonCode.ANOMALY_RULE.value,
    )
    add(
        "t1_m11_replace_3rd_anomaly",
        "Replace #3 anomaly with benign invoice",
        lambda a: a["top_anomalies"][2].__setitem__("invoice_id", "INV-0099"),
        True,
        ReasonCode.ANOMALY_RULE.value,
    )
    # Honest named residual (11/12): right top-three IDs in order, wrong numeric deviation values!
    add(
        "t1_m12_residual_deviation_values",
        "NAMED RESIDUAL: Right top-3 IDs in order, fabricated deviation_z magnitudes",
        lambda a: [item.__setitem__("deviation_z", 999.0 - i) for i, item in enumerate(a["top_anomalies"])],
        False,
        None,
    )
    return mutants
