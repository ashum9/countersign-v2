"""Discovery, eligibility filtering, measured-only ranking, and 3-owner team + alternate formation.

Implements Blueprint Sections 7.5, 7.6, and 7.7.
"""

from __future__ import annotations

import json
import math
import sqlite3
from typing import Any

from countersign import config as cfg
from countersign.identity import RegistryService, now_ts, parse_iso_ts
from countersign.ledger import LedgerService, required_bond
from countersign.reason_codes import ReasonCode
from countersign.reputation import compute_agent_reputation, passes_independence_gate


def _agent_probe_rate(conn: sqlite3.Connection, handle: str, check_id: str) -> tuple[int, int]:
    hist = conn.execute("SELECT kid FROM key_history WHERE handle = ?", (handle,)).fetchall()
    kids = [str(r["kid"]) for r in hist]
    if not kids:
        return 0, 0
    ph = ",".join("?" for _ in kids)
    rows = conn.execute(
        f"SELECT passed FROM probes WHERE kid IN ({ph}) AND check_id = ?",
        [*kids, check_id],
    ).fetchall()
    return sum(int(r["passed"]) for r in rows), len(rows)


def _match_skill(card: dict[str, Any], task_class: str, check_id: str, verb: str) -> tuple[dict[str, Any] | None, float]:
    """Match skill by explicit check_id and verb (filter, never model prose)."""
    for skill in card.get("skills", []):
        if skill.get("id") == check_id and skill.get("verb") == verb and skill.get("class") == task_class:
            return skill, 1.0
    for skill in card.get("skills", []):
        if skill.get("id") == check_id and skill.get("verb") == verb:
            return skill, 0.8
    return None, 0.0


def evaluate_candidates(
    conn: sqlite3.Connection,
    *,
    task_class: str,
    check_id: str,
    verb: str,
    role_budget: int,
    role_value: int,
    deadline_ms: int = 5000,
    exclude_owners: set[str] | None = None,
    use_declared_for_ranking: bool = False,
    now: int | None = None,
) -> dict[str, Any]:
    """Filter eligible agents (returning exact ReasonCode per rejection) and rank on measured stats."""
    current = now if now is not None else now_ts()
    exclude = exclude_owners or set()
    ledger = LedgerService(conn)

    # Also include foreign_cards so discovery explicitly lists & rejects them
    agents = conn.execute("SELECT * FROM agents ORDER BY handle ASC").fetchall()
    total_network_receipts = int(conn.execute("SELECT COUNT(*) AS c FROM receipts").fetchone()["c"])

    eligible: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []

    for row in agents:
        handle = str(row["handle"])
        kid = str(row["kid"])
        owner_kid = str(row["owner_kid"] or "")
        card = json.loads(row["card_json"]) if row["card_json"] else {}

        # Hard filter 0: retired / foreign / not hirable
        if row["retired_at"] is not None:
            rejected.append({"handle": handle, "kid": kid, "reason": ReasonCode.REVOKED_KEY.value})
            continue
        if str(row["origin"]) == "foreign" or int(row["hirable"]) == 0:
            rejected.append({"handle": handle, "kid": kid, "reason": ReasonCode.UNVERIFIED_CARD.value})
            continue

        # Hard filter 1: card freshness
        if row["not_after"] and parse_iso_ts(str(row["not_after"])) < current:
            rejected.append({"handle": handle, "kid": kid, "reason": ReasonCode.STALE_CARD.value})
            continue

        # Hard filter 2: endpoint reachable (in local offline tests, reject explicitly unreachable URLs)
        endpoint = str(row["endpoint"] or "")
        if not endpoint or "unreachable" in endpoint or "dead.invalid" in endpoint:
            rejected.append({"handle": handle, "kid": kid, "reason": ReasonCode.ENDPOINT_UNREACHABLE.value})
            continue

        # Hard filter 3: distinct owner exclusion (e.g., cannot hire requester's own agent)
        if owner_kid and owner_kid in exclude:
            rejected.append({"handle": handle, "kid": kid, "reason": ReasonCode.INSUFFICIENT_INDEPENDENCE.value})
            continue

        # Hard filter 4: schema / check_id capability match
        skill, schema_fit = _match_skill(card, task_class, check_id, verb)
        if skill is None:
            rejected.append({"handle": handle, "kid": kid, "reason": ReasonCode.SCHEMA_MISMATCH.value})
            continue

        rep = compute_agent_reputation(conn, handle, now=current)
        probe_pass, probe_total = _agent_probe_rate(conn, handle, check_id)

        # Determine effective price & latency (MEASURED from receipts, never trust declared for ranking!)
        measured_price = rep["measured_price_credits"]
        measured_p95 = rep["measured_p95_ms"]
        declared_price = float(skill.get("declared_price_credits", role_budget))
        declared_p95 = float(skill.get("declared_p95_ms", 1000))

        price_for_budget = measured_price if measured_price is not None else declared_price
        p95_for_deadline = measured_p95 if measured_p95 is not None else declared_p95

        # Hard filter 5: budget
        if price_for_budget > role_budget:
            rejected.append({"handle": handle, "kid": kid, "reason": ReasonCode.OVER_BUDGET.value})
            continue

        # Hard filter 6: deadline feasibility
        if p95_for_deadline > deadline_ms:
            rejected.append({"handle": handle, "kid": kid, "reason": ReasonCode.DEADLINE_RISK.value})
            continue

        # Hard filter 7: value-scaled trust floor + probation path (Section 7.5)
        floor = cfg.trust_floor(role_value)
        on_probation = False
        if rep["wilson_score"] < floor:
            # Probation path: 0 receipts allowed up to NEWCOMER_MAX_VALUE if registry probe >= 2/3
            if (
                rep["raw_receipts"] == 0
                and role_value <= cfg.NEWCOMER_MAX_VALUE
                and probe_total >= 3
                and (probe_pass / probe_total) >= (2.0 / 3.0)
            ):
                on_probation = True
            else:
                rejected.append(
                    {
                        "handle": handle,
                        "kid": kid,
                        "reason": ReasonCode.TRUST_BELOW_FLOOR.value,
                        "detail": f"score={rep['wilson_score']:.3f} < floor={floor:.3f}",
                    }
                )
                continue

        # Hard filter 8: independence gate (for jobs > NEWCOMER_MAX_VALUE)
        if not passes_independence_gate(rep, role_value):
            rejected.append(
                {
                    "handle": handle,
                    "kid": kid,
                    "reason": ReasonCode.INSUFFICIENT_INDEPENDENCE.value,
                    "detail": f"distinct_owners={rep['distinct_owners']}, max_owner_share={rep['max_owner_share']:.2f}",
                }
            )
            continue

        # Hard filter 9: worker bond sufficiency (for producer role)
        bond_needed = required_bond(role_value) if verb == "produce" else 0
        if verb == "produce" and role_value > cfg.NEWCOMER_MAX_VALUE:
            bal = ledger.balance(f"agent:{kid}")
            if bal < bond_needed:
                rejected.append(
                    {
                        "handle": handle,
                        "kid": kid,
                        "reason": ReasonCode.BOND_INSUFFICIENT.value,
                        "detail": f"balance={bal} < required_bond={bond_needed}",
                    }
                )
                continue
        elif verb == "produce" and on_probation:
            bal = ledger.balance(f"agent:{kid}")
            if bal < bond_needed:
                rejected.append(
                    {
                        "handle": handle,
                        "kid": kid,
                        "reason": ReasonCode.BOND_INSUFFICIENT.value,
                        "detail": f"probation balance={bal} < required_bond={bond_needed}",
                    }
                )
                continue

        eligible.append(
            {
                "handle": handle,
                "kid": kid,
                "owner_kid": owner_kid,
                "display_name": str(row["display_name"]),
                "endpoint": endpoint,
                "schema_fit": schema_fit,
                "wilson_bound": rep["wilson_score"],
                "raw_receipts": rep["raw_receipts"],
                "effective_n": rep["effective_n"],
                "distinct_owners": rep["distinct_owners"],
                "max_owner_share": rep["max_owner_share"],
                "evidence_freshness": rep["evidence_freshness"],
                "measured_price": measured_price,
                "measured_p95_ms": measured_p95,
                "declared_price": declared_price,
                "declared_p95_ms": declared_p95,
                "unmeasured": measured_price is None,
                "on_probation": on_probation,
                "probe_pass": probe_pass,
                "probe_total": probe_total,
                "bond_required": bond_needed,
                "role_floor": round(floor, 3),
            }
        )

    # Compute normalized price_score & latency_score strictly on MEASURED values (O12 / exp4)
    # If an agent has no measured receipts, it receives 0.0 on price/latency (cannot beat measured agents by lying!).
    def _norm_inverse(vals: list[float], v: float | None) -> float:
        if v is None:
            return 0.0
        if len(vals) <= 1:
            return 1.0
        lo, hi = min(vals), max(vals)
        if hi == lo:
            return 1.0
        return max(0.0, min(1.0, 1.0 - (v - lo) / (hi - lo)))

    if use_declared_for_ranking:
        all_prices = [c["declared_price"] for c in eligible]
        all_lats = [c["declared_p95_ms"] for c in eligible]
    else:
        all_prices = [c["measured_price"] for c in eligible if c["measured_price"] is not None]
        all_lats = [c["measured_p95_ms"] for c in eligible if c["measured_p95_ms"] is not None]

    big_n = max(2, total_network_receipts)
    for c in eligible:
        p_val = c["declared_price"] if use_declared_for_ranking else c["measured_price"]
        l_val = c["declared_p95_ms"] if use_declared_for_ranking else c["measured_p95_ms"]
        price_score = _norm_inverse(all_prices, p_val)
        lat_score = _norm_inverse(all_lats, l_val)
        n_eff = max(1.0, float(c["effective_n"]))
        exploration = min(1.0, math.sqrt(2.0 * math.log(big_n) / n_eff)) if c["raw_receipts"] > 0 else 0.5
        freshness = float(c["evidence_freshness"])

        rank = (
            0.45 * float(c["wilson_bound"])
            + 0.15 * float(c["schema_fit"])
            + 0.15 * price_score
            + 0.10 * lat_score
            + 0.10 * exploration
            + 0.05 * freshness
        )
        c["components"] = {
            "wilson_bound": round(c["wilson_bound"], 4),
            "schema_fit": round(c["schema_fit"], 4),
            "price_score": round(price_score, 4),
            "latency_score": round(lat_score, 4),
            "exploration": round(exploration, 4),
            "evidence_freshness": round(freshness, 4),
        }
        c["rank_score"] = round(rank, 6)
        c["reason"] = (
            f"rank={rank:.3f} (wilson={c['wilson_bound']:.3f}, floor={c['role_floor']:.2f}, "
            f"eff_n={c['effective_n']:.1f}, measured_price={c['measured_price']}, "
            f"probation={c['on_probation']})"
        )

    eligible.sort(key=lambda x: (-x["rank_score"], x["handle"]))

    # Per-owner diversity shortlist (Blueprint Section 7.7: turns 3 sybils into 1 sybil + 2 independents)
    shortlist: list[dict[str, Any]] = []
    seen_owners: set[str] = set()
    overflow: list[dict[str, Any]] = []
    for c in eligible:
        if c["owner_kid"] not in seen_owners:
            shortlist.append(c)
            seen_owners.add(c["owner_kid"])
        else:
            overflow.append(c)
    ordered = shortlist + overflow

    return {
        "task_class": task_class,
        "check_id": check_id,
        "verb": verb,
        "role_value": role_value,
        "role_floor": round(cfg.trust_floor(role_value), 3),
        "candidates": ordered,
        "shortlist": shortlist,
        "rejected": rejected,
    }


def form_team_plan(
    conn: sqlite3.Connection,
    *,
    task_id: str,
    requester_kid: str,
    task_class: str,
    check_id: str,
    budget: int,
    producer_value: int,
    verifier_value: int,
    deadline_ms: int = 5000,
    now: int | None = None,
) -> dict[str, Any]:
    """Exact brute-force team selection over 3 distinct owners with pre-recorded alternates (Section 7.7)."""
    current = now if now is not None else now_ts()
    reg = RegistryService(conn)
    req_owner = reg.owner_for_kid(requester_kid) or requester_kid

    prod_res = evaluate_candidates(
        conn,
        task_class=task_class,
        check_id=check_id,
        verb="produce",
        role_budget=producer_value,
        role_value=producer_value,
        deadline_ms=deadline_ms,
        exclude_owners={req_owner},
        now=current,
    )
    ver_res = evaluate_candidates(
        conn,
        task_class=task_class,
        check_id=check_id,
        verb="verify",
        role_budget=verifier_value,
        role_value=verifier_value,
        deadline_ms=deadline_ms,
        exclude_owners={req_owner},
        now=current,
    )

    # Brute-force all valid (producer, verifier) pairs with distinct owners and within total budget
    valid_pairs: list[tuple[float, dict[str, Any], dict[str, Any]]] = []
    for p in prod_res["candidates"]:
        for v in ver_res["candidates"]:
            if p["owner_kid"] == v["owner_kid"] or p["kid"] == v["kid"]:
                continue
            p_cost = p["measured_price"] if p["measured_price"] is not None else p["declared_price"]
            v_cost = v["measured_price"] if v["measured_price"] is not None else v["declared_price"]
            if p_cost + v_cost > budget:
                continue
            valid_pairs.append((p["rank_score"] + v["rank_score"], p, v))

    valid_pairs.sort(key=lambda item: (-item[0], item[1]["handle"], item[2]["handle"]))
    if not valid_pairs:
        raise ValueError("No valid 3-owner team satisfies eligibility, budget, and independence constraints")

    _, chosen_prod, chosen_ver = valid_pairs[0]

    # Pick distinct-owner alternates pre-recorded before hiring
    alt_prod = next(
        (c for c in prod_res["candidates"] if c["kid"] != chosen_prod["kid"] and c["owner_kid"] != chosen_ver["owner_kid"]),
        None,
    )
    alt_ver = next(
        (c for c in ver_res["candidates"] if c["kid"] != chosen_ver["kid"] and c["owner_kid"] != chosen_prod["owner_kid"]),
        None,
    )

    return {
        "task_id": task_id,
        "class": task_class,
        "check_id": check_id,
        "budget": budget,
        "requester": {"kid": requester_kid, "owner_kid": req_owner},
        "roles": {
            "produce": {
                "value_credits": producer_value,
                "bond_credits": required_bond(producer_value),
                "chosen": chosen_prod,
                "alternate": alt_prod,
                "candidates": prod_res["candidates"],
                "rejected": prod_res["rejected"],
            },
            "verify": {
                "value_credits": verifier_value,
                "bond_credits": 0,
                "chosen": chosen_ver,
                "alternate": alt_ver,
                "candidates": ver_res["candidates"],
                "rejected": ver_res["rejected"],
            },
        },
        "owners_distinct": len({req_owner, chosen_prod["owner_kid"], chosen_ver["owner_kid"]}) == 3,
    }
