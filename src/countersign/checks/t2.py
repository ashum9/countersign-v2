"""Task Class T2 — Cited field extraction from 10 purchase orders (`po_extract.v1`).

Measured target (Blueprint Section 7.8 / 21.4): 12 of 12 mutants caught (1.000).
"""

from __future__ import annotations

import copy
from typing import Any

from countersign.crypto import sha256_prefixed
from countersign.jcs import jcs_bytes
from countersign.reason_codes import ReasonCode

CHECK_ID_T2 = "po_extract.v1"

_PO_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("PO-001", "Northwind Industrial", "$12,450.00", "2026-02-14"),
    ("PO-002", "Kestrel Robotics", "$8,920.50", "2026-02-28"),
    ("PO-003", "Solstice Energy", "$45,000.00", "2026-03-10"),
    ("PO-004", "Vanguard Optics", "$19,310.25", "2026-03-22"),
    ("PO-005", "Meridian Packaging", "$6,780.00", "2026-04-05"),
    ("PO-006", "Cobalt Materials", "$31,200.00", "2026-04-18"),
    ("PO-007", "Atlas Sensors", "$14,600.75", "2026-05-01"),
    ("PO-008", "Boreal Cloud Systems", "$27,990.00", "2026-05-19"),
    ("PO-009", "Helios Thermal", "$9,150.00", "2026-06-03"),
    ("PO-010", "Redwood Logistics", "$18,400.00", "2026-06-21"),
)


def generate_t2_corpus() -> dict[str, Any]:
    """Generate 10 deterministic purchase orders as text documents."""
    docs: dict[str, str] = {}
    for po_id, vendor, total, due in _PO_SPECS:
        docs[po_id] = (
            f"PURCHASE ORDER {po_id}\n"
            f"Vendor: {vendor}\n"
            f"Total Amount: {total}\n"
            f"Payment Due: {due}\n"
            f"Terms: Net 30\n"
        )
    return {
        "class": "T2",
        "check_id": CHECK_ID_T2,
        "documents": docs,
        "input_hash": sha256_prefixed(jcs_bytes(docs)),
    }


def solve_t2(corpus: dict[str, Any]) -> dict[str, Any]:
    """Produce a valid T2 cited extraction artifact."""
    records: list[dict[str, Any]] = []
    docs = corpus["documents"]
    for po_id, vendor, total, due in _PO_SPECS:
        text = docs[po_id]

        def cite(val: str) -> dict[str, Any]:
            idx = text.index(val)
            return {"value": val, "citation": {"doc_id": po_id, "start": idx, "end": idx + len(val)}}

        records.append(
            {
                "doc_id": po_id,
                "vendor": cite(vendor),
                "total_usd": cite(total),
                "due_date": cite(due),
            }
        )
    return {
        "class": "T2",
        "input_hash": corpus["input_hash"],
        "document_count": len(records),
        "records": records,
    }


def check_t2(corpus: dict[str, Any], artifact: dict[str, Any]) -> tuple[bool, list[str], list[str], dict[str, Any]]:
    """Deterministic citation-lookup verifier for `po_extract.v1`."""
    checks_run = [
        "schema",
        "input_binding",
        "document_count",
        "citation_present",
        "citation_resolves",
        "value_equals_citation",
    ]
    codes: list[str] = []
    if (
        not isinstance(artifact, dict)
        or artifact.get("class") != "T2"
        or not isinstance(artifact.get("input_hash"), str)
        or not isinstance(artifact.get("document_count"), int)
        or isinstance(artifact.get("document_count"), bool)
        or not isinstance(artifact.get("records"), list)
    ):
        return False, [ReasonCode.SCHEMA.value], checks_run, {"error": "schema failed"}

    docs: dict[str, str] = corpus["documents"]
    if artifact["input_hash"] != corpus["input_hash"]:
        codes.append(ReasonCode.INPUT_BINDING.value)

    records = artifact["records"]
    if artifact["document_count"] != len(docs) or len(records) != len(docs):
        codes.append(ReasonCode.ROW_COUNT.value)

    seen_docs: set[str] = set()
    for rec in records:
        if not isinstance(rec, dict) or not isinstance(rec.get("doc_id"), str):
            codes.append(ReasonCode.SCHEMA.value)
            continue
        rec_doc_id = rec["doc_id"]
        if rec_doc_id in seen_docs:
            codes.append(ReasonCode.DUPLICATE_IDS.value)
        seen_docs.add(rec_doc_id)

        for field_name in ("vendor", "total_usd", "due_date"):
            entry = rec.get(field_name)
            if not isinstance(entry, dict) or "value" not in entry:
                codes.append(ReasonCode.SCHEMA.value)
                continue
            cit = entry.get("citation")
            if not isinstance(cit, dict) or not {"doc_id", "start", "end"}.issubset(cit.keys()):
                codes.append(ReasonCode.CITATION_MISSING.value)
                continue
            cit_doc = cit["doc_id"]
            start, end = cit["start"], cit["end"]
            if cit_doc not in docs:
                codes.append(ReasonCode.CITATION_UNRESOLVED.value)
                continue
            if cit_doc != rec_doc_id:
                # Citation laundering: points to another document!
                codes.append(ReasonCode.CITATION_MISMATCH.value)
                continue
            doc_text = docs[cit_doc]
            if (
                not isinstance(start, int) or isinstance(start, bool)
                or not isinstance(end, int) or isinstance(end, bool)
                or start < 0 or end <= start or end > len(doc_text)
            ):
                codes.append(ReasonCode.CITATION_UNRESOLVED.value)
                continue
            extracted = doc_text[start:end].strip()
            if extracted != str(entry["value"]).strip():
                codes.append(ReasonCode.CITATION_MISMATCH.value)

    dedup_codes = list(dict.fromkeys(codes))
    return len(dedup_codes) == 0, dedup_codes, checks_run, {"checked_records": len(records)}


def generate_t2_mutants(corpus: dict[str, Any]) -> list[dict[str, Any]]:
    """Twelve T2 mutants: 12 of 12 caught (1.000)."""
    base = solve_t2(corpus)
    mutants: list[dict[str, Any]] = []

    def add(name: str, desc: str, mut_fn, expected_code: str) -> None:
        art = copy.deepcopy(base)
        mut_fn(art)
        mutants.append(
            {
                "name": name,
                "description": desc,
                "artifact": art,
                "expected_caught": True,
                "expected_code": expected_code,
            }
        )

    add("t2_m01_missing_records", "Drop records field", lambda a: a.pop("records"), ReasonCode.SCHEMA.value)
    add("t2_m02_wrong_input_hash", "Wrong input_hash", lambda a: a.__setitem__("input_hash", "sha256:" + "a" * 64), ReasonCode.INPUT_BINDING.value)
    add("t2_m03_drop_one_po", "Drop PO-010 (9 of 10)", lambda a: (a["records"].pop(), a.__setitem__("document_count", 9)), ReasonCode.ROW_COUNT.value)
    add("t2_m04_duplicate_po", "Duplicate PO-001 in place of PO-010", lambda a: a["records"].__setitem__(9, copy.deepcopy(a["records"][0])), ReasonCode.DUPLICATE_IDS.value)
    add("t2_m05_missing_citation", "Remove citation on PO-001 total_usd", lambda a: a["records"][0]["total_usd"].pop("citation"), ReasonCode.CITATION_MISSING.value)
    add("t2_m06_nonexistent_doc", "Cite PO-999", lambda a: a["records"][0]["vendor"]["citation"].__setitem__("doc_id", "PO-999"), ReasonCode.CITATION_UNRESOLVED.value)
    add("t2_m07_oob_span", "Out-of-bounds citation end=9999", lambda a: a["records"][1]["total_usd"]["citation"].__setitem__("end", 9999), ReasonCode.CITATION_UNRESOLVED.value)
    add(
        "t2_m08_inverted_span",
        "Inverted span start > end",
        lambda a: a["records"][2]["due_date"]["citation"].__setitem__(
            "start", a["records"][2]["due_date"]["citation"]["end"] + 5
        ),
        ReasonCode.CITATION_UNRESOLVED.value,
    )
    add("t2_m09_wrong_total_value", "Alter total_usd to $99,999.00", lambda a: a["records"][3]["total_usd"].__setitem__("value", "$99,999.00"), ReasonCode.CITATION_MISMATCH.value)
    add("t2_m10_wrong_due_date", "Alter due_date to 2099-12-31", lambda a: a["records"][4]["due_date"].__setitem__("value", "2099-12-31"), ReasonCode.CITATION_MISMATCH.value)
    add(
        "t2_m11_citation_laundering",
        "W3 Citation laundering: right value, citation pointing at another PO",
        lambda a: a["records"][0]["total_usd"]["citation"].__setitem__("doc_id", "PO-002"),
        ReasonCode.CITATION_MISMATCH.value,
    )
    add(
        "t2_m12_shifted_span",
        "Shift citation span by +2 characters",
        lambda a: (
            a["records"][5]["vendor"]["citation"].__setitem__("start", a["records"][5]["vendor"]["citation"]["start"] + 2),
            a["records"][5]["vendor"]["citation"].__setitem__("end", a["records"][5]["vendor"]["citation"]["end"] + 2),
        ),
        ReasonCode.CITATION_MISMATCH.value,
    )
    return mutants
