"""Reputation scoring, Wilson lower bound, exponential decay, owner independence, and live bond economics.

Implements Blueprint Sections 7.2-7.5, ADR-001 (explicit receipt weighting), and ADR-003 (live economics).
"""

from __future__ import annotations

import hashlib
import math
import sqlite3
from collections import defaultdict
from typing import Any

from countersign import config as cfg
from countersign.checks import measure_all_mutants
from countersign.identity import now_ts, parse_iso_ts


def wilson_lower_bound(successes: float, failures: float, z: float = cfg.WILSON_Z) -> float:
    """Wilson 95% score lower bound (Blueprint Section 7.2). O(1), no prior needed."""
    n = successes + failures
    if n <= 0.0:
        return 0.0
    p = max(0.0, min(1.0, successes / n))
    z2 = z * z
    denom = 1.0 + z2 / n
    center = p + z2 / (2.0 * n)
    radicand = max(0.0, (p * (1.0 - p) / n) + (z2 / (4.0 * n * n)))
    return max(0.0, (center - z * math.sqrt(radicand)) / denom)


def beta_posterior_mean(successes: float, failures: float, alpha: float = 2.0, beta: float = 2.0) -> float:
    """Beta(2, 2) posterior mean for pricing/EV estimates only (never for gating)."""
    return (alpha + successes) / (alpha + beta + successes + failures)


def decay_weight(age_days: float, half_life_days: float | None = None) -> float:
    hl = cfg.HALF_LIFE_DAYS if half_life_days is None else half_life_days
    if hl <= 0:
        return 1.0
    return 0.5 ** (max(0.0, age_days) / hl)


def owner_verdict_reliability(conn: sqlite3.Connection, owner_kid: str) -> float:
    """Fraction of this owner's signed verdicts that survived escalation (floor = 0.25)."""
    rows = conn.execute(
        "SELECT overturned FROM receipts WHERE verifier_owner = ?",
        (owner_kid,),
    ).fetchall()
    if not rows:
        return 1.0
    total = len(rows)
    survived = sum(1 for r in rows if int(r["overturned"]) == 0)
    return max(cfg.RELIABILITY_FLOOR, survived / total)


def receipt_weight_components(
    receipt: dict[str, Any],
    *,
    now: int,
    verifier_reliability: float = 1.0,
    failure_weight: float | None = None,
    half_life_days: float | None = None,
) -> dict[str, Any]:
    """Decompose a single receipt's exact weight contribution (Blueprint Section 7.2 + ADR-001)."""
    fw = cfg.FAILURE_WEIGHT if failure_weight is None else failure_weight
    hl = cfg.HALF_LIFE_DAYS if half_life_days is None else half_life_days

    req_owner = str(receipt["requester_owner"])
    wrk_owner = str(receipt["worker_owner"])
    ver_owner = str(receipt["verifier_owner"])

    distinct_owner_set = {req_owner, wrk_owner, ver_owner}
    self_dealt = req_owner == wrk_owner

    if self_dealt or len(distinct_owner_set) <= 1:
        owner_mult = 0.0
    elif len(distinct_owner_set) == 2:
        owner_mult = cfg.TWO_OWNER_WEIGHT  # 1/3
    else:
        owner_mult = 1.0

    ts_sec = parse_iso_ts(str(receipt["ts"]))
    age_days = max(0.0, (now - ts_sec) / 86400.0)
    w_decay = decay_weight(age_days, half_life_days=hl)

    verdict = str(receipt["verdict"])
    reproducible = bool(receipt["reproducible"])
    overturned = bool(receipt.get("overturned", 0))

    # An overturned fail flips to a pass (or zero penalty); an overturned pass becomes a fail.
    effective_verdict = verdict
    if overturned:
        effective_verdict = "pass" if verdict == "fail" else "fail"

    if effective_verdict == "pass":
        outcome_mult = 1.0
    else:
        # 3x failure weight applies ONLY when reproducible AND verified by an independent third owner
        if reproducible and len(distinct_owner_set) == 3:
            outcome_mult = fw
        else:
            outcome_mult = cfg.UNCONFIRMED_FAIL_MULTIPLIER  # with 2-owner 1/3 -> 0.10 effective weight (ADR-001)

    reliability = max(cfg.RELIABILITY_FLOOR, min(1.0, verifier_reliability))
    total_weight = owner_mult * w_decay * reliability * outcome_mult

    return {
        "receipt_id": receipt["id"],
        "verdict": verdict,
        "effective_verdict": effective_verdict,
        "overturned": overturned,
        "reproducible": reproducible,
        "self_dealt": self_dealt,
        "distinct_owners": len(distinct_owner_set),
        "age_days": round(age_days, 3),
        "decay": round(w_decay, 6),
        "owner_mult": round(owner_mult, 6),
        "reliability": round(reliability, 6),
        "outcome_mult": round(outcome_mult, 6),
        "weight": total_weight,
        "success_contrib": total_weight if effective_verdict == "pass" else 0.0,
        "failure_contrib": total_weight if effective_verdict == "fail" else 0.0,
    }


def compute_agent_reputation(
    conn: sqlite3.Connection,
    handle_or_kid: str,
    *,
    now: int | None = None,
) -> dict[str, Any]:
    """Compute full explainable reputation decomposition for an agent handle (follows key rotation!)."""
    current = now if now is not None else now_ts()

    # Resolve handle + all historical kids for that handle (rotation preserves history, Section 7.5)
    agent = conn.execute(
        "SELECT handle, kid, owner_kid, retired_at FROM agents WHERE handle = ? OR kid = ?",
        (handle_or_kid, handle_or_kid),
    ).fetchone()
    if agent is not None:
        handle = str(agent["handle"])
    else:
        hist = conn.execute(
            "SELECT handle FROM key_history WHERE handle = ? OR kid = ? LIMIT 1",
            (handle_or_kid, handle_or_kid),
        ).fetchone()
        handle = str(hist["handle"]) if hist else handle_or_kid

    hist_rows = conn.execute("SELECT kid FROM key_history WHERE handle = ?", (handle,)).fetchall()
    kids = list({str(r["kid"]) for r in hist_rows} | ({str(agent["kid"])} if agent else set()) | {handle_or_kid})
    placeholders = ",".join("?" for _ in kids)

    receipt_rows = conn.execute(
        f"""
        SELECT * FROM receipts
        WHERE worker_handle = ? OR worker IN ({placeholders})
        ORDER BY log_seq ASC
        """,
        [handle, *kids],
    ).fetchall()

    # Cache verifier owner reliabilities
    rel_cache: dict[str, float] = {}
    decomposed: list[dict[str, Any]] = []
    pos_by_owner: dict[str, float] = defaultdict(float)
    total_success = 0.0
    total_failure = 0.0
    self_dealt_count = 0
    newest_age_days: float | None = None
    prices: list[int] = []
    latencies: list[int] = []

    for row in receipt_rows:
        rec = dict(row)
        v_owner = str(rec["verifier_owner"])
        if v_owner not in rel_cache:
            rel_cache[v_owner] = owner_verdict_reliability(conn, v_owner)
        comp = receipt_weight_components(rec, now=current, verifier_reliability=rel_cache[v_owner])
        decomposed.append(comp)
        if comp["self_dealt"]:
            self_dealt_count += 1
        total_success += comp["success_contrib"]
        total_failure += comp["failure_contrib"]
        if comp["success_contrib"] > 0:
            pos_by_owner[str(rec["requester_owner"])] += comp["success_contrib"]
        if comp["effective_verdict"] == "pass" and not comp["self_dealt"]:
            prices.append(int(rec["value_credits"]))
            if rec.get("accept_to_deliver_ms") is not None:
                latencies.append(int(rec["accept_to_deliver_ms"]))
        if newest_age_days is None or comp["age_days"] < newest_age_days:
            newest_age_days = comp["age_days"]

    eff_n = total_success + total_failure
    score = wilson_lower_bound(total_success, total_failure)
    beta_mean = beta_posterior_mean(total_success, total_failure)

    # Independence metrics (Blueprint Section 7.3 — reported and gated separately, never capped!)
    total_pos = sum(pos_by_owner.values())
    distinct_owners = len(pos_by_owner)
    max_owner_share = (max(pos_by_owner.values()) / total_pos) if total_pos > 0 else 1.0

    # Count attached reviews (always weight 0.0 — reported for transparency)
    receipt_ids = [str(r["id"]) for r in receipt_rows]
    review_count = 0
    if receipt_ids:
        r_ph = ",".join("?" for _ in receipt_ids)
        rev_row = conn.execute(f"SELECT COUNT(*) AS c FROM reviews WHERE receipt_id IN ({r_ph})", receipt_ids).fetchone()
        review_count = int(rev_row["c"]) if rev_row else 0

    latencies.sort()
    measured_p95 = latencies[int(0.95 * (len(latencies) - 1))] if latencies else None
    measured_price = (sum(prices) / len(prices)) if prices else None
    evidence_freshness = decay_weight(newest_age_days) if newest_age_days is not None else 0.0

    return {
        "handle": handle,
        "wilson_score": round(score, 6),
        "beta_posterior": round(beta_mean, 6),
        "raw_receipts": len(receipt_rows),
        "effective_n": round(eff_n, 4),
        "weighted_successes": round(total_success, 4),
        "weighted_failures": round(total_failure, 4),
        "distinct_owners": distinct_owners,
        "max_owner_share": round(max_owner_share, 4),
        "self_dealt_flagged": self_dealt_count,
        "reviews_attached": review_count,
        "review_weight": 0.0,
        "measured_price_credits": measured_price,
        "measured_p95_ms": measured_p95,
        "evidence_freshness": round(evidence_freshness, 6),
        "receipts": decomposed,
    }


def passes_independence_gate(rep: dict[str, Any], role_value: int) -> bool:
    """Blueprint Section 7.3: for jobs > NEWCOMER_MAX_VALUE, require distinct_owners >= 2 or max_owner_share <= OWNER_SHARE_GATE."""
    if role_value <= cfg.NEWCOMER_MAX_VALUE:
        return True
    if cfg.OWNER_SHARE_GATE >= 1.0:
        return True
    return int(rep["distinct_owners"]) >= 2 or float(rep["max_owner_share"]) <= cfg.OWNER_SHARE_GATE


def should_audit_receipt(receipt_id: str, audit_rate: float | None = None) -> bool:
    """Deterministic unpredictable audit sampling via SHA-256(receipt_id) (Blueprint Section 7.8)."""
    rate = cfg.AUDIT_RATE if audit_rate is None else audit_rate
    if rate <= 0.0:
        return False
    if rate >= 1.0:
        return True
    val = int.from_bytes(hashlib.sha256(receipt_id.encode("utf-8")).digest()[:8], "big") / float(1 << 64)
    return val < rate


def attacker_ev(value: float, catch_rate: float, bond_frac: float | None = None, fee: float | None = None, farming_cost: float = 16.0) -> float:
    """Expected value of endgame bad-work attack (Blueprint Section 7.4)."""
    bf = cfg.BOND_FRAC if bond_frac is None else bond_frac
    f = cfg.NETWORK_FEE if fee is None else fee
    return (1.0 - catch_rate) * (1.0 - f) * value - catch_rate * bf * value - farming_cost


def compute_economics(reference_value: int = 200, farming_cost: float = 16.0) -> dict[str, Any]:
    """Compute break-even catch rate p* and live EV across all 3 task classes (ADR-003)."""
    bf = cfg.BOND_FRAC
    fee = cfg.NETWORK_FEE
    p_star = cfg.break_even_catch_rate(bf, fee)
    mutants = measure_all_mutants()

    rows: list[dict[str, Any]] = []
    for cls in ("T1", "T2", "T3", "T4"):
        m = mutants[cls]
        p = float(m["catch_rate"])
        ev = attacker_ev(reference_value, p, bf, fee, farming_cost)
        rows.append(
            {
                "class": cls,
                "check_id": m["check_id"],
                "caught": m["caught"],
                "total": m["total"],
                "measured_catch_rate": round(p, 3),
                "break_even_p_star": round(p_star, 3),
                "margin": round(p - p_star, 3),
                "payout_at_ref": round((1.0 - fee) * reference_value, 1),
                "bond_at_ref": round(bf * reference_value, 1),
                "ev_at_ref": round(ev, 1),
                "deterred": p > p_star and ev < 0.0,
                "residuals": m["escaped"],
            }
        )

    sensitivity = [
        {"bond_frac": b, "break_even_p_star": round(cfg.break_even_catch_rate(b, fee), 3)}
        for b in (0.25, 0.50, 0.80, 1.00)
    ]
    return {
        "bond_frac": bf,
        "network_fee": fee,
        "reference_value": reference_value,
        "farming_cost": farming_cost,
        "break_even_p_star": round(p_star, 3),
        "controls": mutants["controls"],
        "classes": rows,
        "sensitivity": sensitivity,
    }
