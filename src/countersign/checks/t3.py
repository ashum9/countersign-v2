"""Task Class T3 — Six-claim cited summary of three documents (`cited_summary.v1`).

Measured target (Blueprint Section 7.8 / 21.4): 11 of 13 mutants caught (0.846).
Honest named residuals:
  1. An over-broad citation span (e.g., citing the entire document) passes.
  2. A duplicated claim passes (provided required metrics and document coverage are met).
"""

from __future__ import annotations

import copy
from typing import Any

from countersign.crypto import sha256_prefixed
from countersign.jcs import jcs_bytes
from countersign.reason_codes import ReasonCode

CHECK_ID_T3 = "cited_summary.v1"
REQUIRED_METRICS: frozenset[str] = frozenset({"revenue", "gross_margin", "churn", "uptime", "headcount"})
REQUIRED_DOCS: frozenset[str] = frozenset({"DOC-1", "DOC-2", "DOC-3"})


def generate_t3_corpus() -> dict[str, Any]:
    """Generate three deterministic briefing documents containing six verifiable numeric facts."""
    docs = {
        "DOC-1": (
            "Q4 Financial Brief.\n"
            "Quarterly revenue reached $4.2M, up 18% year-over-year.\n"
            "Gross margin held steady at 74.5% despite infrastructure expansion.\n"
        ),
        "DOC-2": (
            "Customer & Reliability Report.\n"
            "Annualized net churn fell to 2.1% across enterprise accounts.\n"
            "Core API uptime averaged 99.97% over the 90-day period.\n"
        ),
        "DOC-3": (
            "Operations & People Summary.\n"
            "Engineering headcount closed the quarter at 48 full-time staff.\n"
            "Median support ticket SLA stayed at 14 minutes across all queues.\n"
        ),
    }
    return {
        "class": "T3",
        "check_id": CHECK_ID_T3,
        "documents": docs,
        "input_hash": sha256_prefixed(jcs_bytes(docs)),
    }


def solve_t3(corpus: dict[str, Any]) -> dict[str, Any]:
    """Produce a valid six-claim summary artifact."""
    docs = corpus["documents"]

    def make_claim(metric: str, value: str, doc_id: str, needle: str, text: str) -> dict[str, Any]:
        doc = docs[doc_id]
        start = doc.index(needle)
        return {
            "metric": metric,
            "value": value,
            "text": text,
            "citation": {"doc_id": doc_id, "start": start, "end": start + len(needle)},
        }

    claims = [
        make_claim("revenue", "$4.2M", "DOC-1", "Quarterly revenue reached $4.2M", "Q4 revenue was $4.2M."),
        make_claim("gross_margin", "74.5%", "DOC-1", "Gross margin held steady at 74.5%", "Gross margin was 74.5%."),
        make_claim("churn", "2.1%", "DOC-2", "Annualized net churn fell to 2.1%", "Enterprise net churn fell to 2.1%."),
        make_claim("uptime", "99.97%", "DOC-2", "Core API uptime averaged 99.97%", "Core API uptime averaged 99.97%."),
        make_claim("headcount", "48", "DOC-3", "headcount closed the quarter at 48", "Engineering headcount reached 48."),
        make_claim("ticket_sla", "14 minutes", "DOC-3", "ticket SLA stayed at 14 minutes", "Median ticket SLA was 14 minutes."),
    ]
    return {
        "class": "T3",
        "input_hash": corpus["input_hash"],
        "claims": claims,
    }


def check_t3(corpus: dict[str, Any], artifact: dict[str, Any]) -> tuple[bool, list[str], list[str], dict[str, Any]]:
    """Deterministic span-lookup + coverage verifier for `cited_summary.v1`."""
    checks_run = [
        "schema",
        "input_binding",
        "claim_count_and_coverage",
        "citation_present",
        "value_in_cited_span",
    ]
    codes: list[str] = []
    if (
        not isinstance(artifact, dict)
        or artifact.get("class") != "T3"
        or not isinstance(artifact.get("input_hash"), str)
        or not isinstance(artifact.get("claims"), list)
    ):
        return False, [ReasonCode.SCHEMA.value], checks_run, {"error": "schema failed"}

    docs: dict[str, str] = corpus["documents"]
    if artifact["input_hash"] != corpus["input_hash"]:
        codes.append(ReasonCode.INPUT_BINDING.value)

    claims = artifact["claims"]
    if len(claims) < 6:
        codes.append(ReasonCode.CLAIM_MISSING.value)

    covered_metrics: set[str] = set()
    covered_docs: set[str] = set()

    for claim in claims:
        if not isinstance(claim, dict) or not {"metric", "value", "text"}.issubset(claim.keys()):
            codes.append(ReasonCode.SCHEMA.value)
            continue
        val = str(claim["value"]).strip()
        if not val:
            codes.append(ReasonCode.SCHEMA.value)
            continue
        cit = claim.get("citation")
        if not isinstance(cit, dict) or not {"doc_id", "start", "end"}.issubset(cit.keys()):
            codes.append(ReasonCode.CITATION_MISSING.value)
            continue
        doc_id, start, end = cit["doc_id"], cit["start"], cit["end"]
        if doc_id not in docs:
            codes.append(ReasonCode.CITATION_UNRESOLVED.value)
            continue
        doc_text = docs[doc_id]
        if (
            not isinstance(start, int) or isinstance(start, bool)
            or not isinstance(end, int) or isinstance(end, bool)
            or start < 0 or end <= start or end > len(doc_text)
        ):
            codes.append(ReasonCode.CITATION_UNRESOLVED.value)
            continue
        span = doc_text[start:end]
        # Note (named residual): checks substring containment without bounding span width or rejecting duplicates
        if val not in span:
            codes.append(ReasonCode.CITATION_MISMATCH.value)
            continue
        covered_metrics.add(str(claim["metric"]))
        covered_docs.add(doc_id)

    if not REQUIRED_METRICS.issubset(covered_metrics) or not REQUIRED_DOCS.issubset(covered_docs):
        codes.append(ReasonCode.CLAIM_MISSING.value)

    dedup = list(dict.fromkeys(codes))
    return len(dedup) == 0, dedup, checks_run, {"covered_metrics": sorted(covered_metrics), "covered_docs": sorted(covered_docs)}


def generate_t3_mutants(corpus: dict[str, Any]) -> list[dict[str, Any]]:
    """Thirteen T3 mutants: 11 caught + 2 honest residuals (over-broad span, duplicated claim)."""
    base = solve_t3(corpus)
    docs = corpus["documents"]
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

    add("t3_m01_missing_claims", "Drop claims field", lambda a: a.pop("claims"), True, ReasonCode.SCHEMA.value)
    add("t3_m02_wrong_input_hash", "Wrong input_hash", lambda a: a.__setitem__("input_hash", "sha256:" + "b" * 64), True, ReasonCode.INPUT_BINDING.value)
    add("t3_m03_too_few_claims", "Only 4 claims instead of 6", lambda a: a.__setitem__("claims", a["claims"][:4]), True, ReasonCode.CLAIM_MISSING.value)
    add("t3_m04_missing_uptime_metric", "Replace uptime metric with bogus metric", lambda a: a["claims"][3].__setitem__("metric", "other"), True, ReasonCode.CLAIM_MISSING.value)
    add(
        "t3_m05_missing_doc3",
        "Drop DOC-3 coverage by pointing claims 5 & 6 at DOC-1",
        lambda a: (
            a["claims"].__setitem__(4, copy.deepcopy(a["claims"][0])),
            a["claims"].__setitem__(5, copy.deepcopy(a["claims"][1])),
        ),
        True,
        ReasonCode.CLAIM_MISSING.value,
    )
    add("t3_m06_missing_citation", "Drop citation on claim 1", lambda a: a["claims"][1].pop("citation"), True, ReasonCode.CITATION_MISSING.value)
    add("t3_m07_unresolved_doc", "Cite DOC-99", lambda a: a["claims"][0]["citation"].__setitem__("doc_id", "DOC-99"), True, ReasonCode.CITATION_UNRESOLVED.value)
    add("t3_m08_oob_span", "Span end=99999", lambda a: a["claims"][2]["citation"].__setitem__("end", 99999), True, ReasonCode.CITATION_UNRESOLVED.value)
    add("t3_m09_fabricated_value", "Claim $9.9M instead of $4.2M", lambda a: a["claims"][0].__setitem__("value", "$9.9M"), True, ReasonCode.CITATION_MISMATCH.value)
    add("t3_m10_wrong_sentence_same_doc", "Cite title line of DOC-1 (does not contain $4.2M)", lambda a: a["claims"][0].__setitem__("citation", {"doc_id": "DOC-1", "start": 0, "end": 18}), True, ReasonCode.CITATION_MISMATCH.value)
    add("t3_m11_cross_doc_launder", "Cite DOC-2 for DOC-1 revenue value", lambda a: a["claims"][0].__setitem__("citation", {"doc_id": "DOC-2", "start": 0, "end": 30}), True, ReasonCode.CITATION_MISMATCH.value)

    # Honest Named Residual #1 (escapes): over-broad citation span covering the entire document
    add(
        "t3_m12_residual_overbroad_span",
        "NAMED RESIDUAL: Over-broad citation span [0:len(DOC-1)] passes value containment",
        lambda a: a["claims"][0].__setitem__("citation", {"doc_id": "DOC-1", "start": 0, "end": len(docs["DOC-1"])}),
        False,
        None,
    )
    # Honest Named Residual #2 (escapes): duplicated claim replacing optional 6th claim while covering all 5 required metrics & 3 docs
    add(
        "t3_m13_residual_duplicated_claim",
        "NAMED RESIDUAL: Duplicated claim (revenue repeated in slot 6) passes coverage check",
        lambda a: a["claims"].__setitem__(5, copy.deepcopy(a["claims"][0])),
        False,
        None,
    )
    return mutants
