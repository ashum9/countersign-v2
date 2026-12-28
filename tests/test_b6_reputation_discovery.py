"""Block B6 verification gate: Wilson, decay, ADR-001 weighting, measured discovery, team plan & live economics."""

from __future__ import annotations

from pathlib import Path

from countersign.checks import CHECK_ID_T1
from countersign.crypto import KeyPair
from countersign.db import connect, reset_runtime
from countersign.discovery import evaluate_candidates, form_team_plan
from countersign.identity import RegistryService, make_agent_card, make_owner_credential, owner_credential_hash, utc_iso
from countersign.ledger import LedgerService
from countersign.reputation import (
    compute_agent_reputation,
    compute_economics,
    decay_weight,
    wilson_lower_bound,
)


def _insert_receipt(
    conn,
    idx: int,
    worker_kid: str,
    worker_handle: str,
    worker_owner: str,
    req_owner: str,
    ver_owner: str,
    verdict: str = "pass",
    reproducible: int = 1,
    value_credits: int = 14,
    latency_ms: int = 400,
    ts_str: str = "2026-12-28T05:00:00Z",
) -> None:
    conn.execute(
        """
        INSERT INTO receipts(
            id, task_id, attempt, role, class, requester, worker, verifier,
            requester_handle, worker_handle, verifier_handle,
            requester_owner, worker_owner, verifier_owner,
            input_hash, output_hash, value_credits, bond_credits,
            verdict, reason_codes, verifier_kind, reproducible,
            delivery_sig, verdict_sig, overturned, accept_to_deliver_ms, ts, log_seq
        ) VALUES (?, ?, 1, 'produce', 'T1', 'z6MkReq', ?, 'z6MkVer', 'req', ?, 'ver', ?, ?, ?, 'sha256:00', 'sha256:11', ?, 11, ?, '[]', 'third_party_deterministic', ?, 'sigd', 'sigv', 0, ?, ?, ?)
        """,
        (
            f"r_{idx}",
            f"t_{idx}",
            worker_kid,
            worker_handle,
            req_owner,
            worker_owner,
            ver_owner,
            value_credits,
            verdict,
            reproducible,
            latency_ms,
            ts_str,
            idx,
        ),
    )


def test_b6_wilson_decay_and_adr001_failure_asymmetry(tmp_path: Path) -> None:
    # Blueprint Section 7.2 Wilson table
    assert round(wilson_lower_bound(1, 0), 3) == 0.207
    assert round(wilson_lower_bound(4, 0), 3) == 0.510
    assert round(wilson_lower_bound(16, 0), 3) == 0.806
    assert round(wilson_lower_bound(20, 0), 3) == 0.839
    assert round(wilson_lower_bound(35, 0), 3) == 0.901

    # Decay sum over 365 daily receipts = 122.5
    assert round(sum(decay_weight(d) for d in range(365)), 1) == 122.5

    # Verify ADR-001 exact behavior on SQLite receipts:
    # 20 clean -> 0.839; +5 unconfirmed requester-model fails -> 0.804; +5 confirmed 3-owner fails -> 0.409
    db_path = tmp_path / "countersign.db"
    reset_runtime(db_path=db_path, artifacts_dir=tmp_path / "a", keys_dir=tmp_path / "k")
    conn = connect(db_path)
    try:
        now = 1766898000
        ts = utc_iso(now)
        for i in range(1, 21):
            _insert_receipt(conn, i, "z6MkW1", "worker-1", "ownW", f"ownR{i % 2}", "ownV", "pass", 1, ts_str=ts)
            _insert_receipt(conn, 100 + i, "z6MkW2", "worker-2", "ownW2", f"ownR{i % 2}", "ownV", "pass", 1, ts_str=ts)
        conn.commit()
        assert round(compute_agent_reputation(conn, "worker-1", now=now)["wilson_score"], 3) == 0.839

        # Add 5 unconfirmed requester-model fails (2 owners: req_owner == ver_owner, reproducible=0)
        for j in range(5):
            _insert_receipt(conn, 200 + j, "z6MkW1", "worker-1", "ownW", "ownGrief", "ownGrief", "fail", 0, ts_str=ts)
        # Add 5 confirmed 3-owner fails (reproducible=1) to worker-2
        for j in range(5):
            _insert_receipt(conn, 300 + j, "z6MkW2", "worker-2", "ownW2", "ownR0", "ownV", "fail", 1, ts_str=ts)
        conn.commit()

        assert round(compute_agent_reputation(conn, "worker-1", now=now)["wilson_score"], 3) == 0.804
        assert round(compute_agent_reputation(conn, "worker-2", now=now)["wilson_score"], 3) == 0.409

        # Self-dealt receipts carry exact 0.0 weight
        for k in range(10):
            _insert_receipt(conn, 400 + k, "z6MkSelf", "self-dealer", "ownS", "ownS", "ownV", "pass", 1, ts_str=ts)
        conn.commit()
        rep_self = compute_agent_reputation(conn, "self-dealer", now=now)
        assert rep_self["wilson_score"] == 0.0
        assert rep_self["self_dealt_flagged"] == 10
    finally:
        conn.close()


def test_b6_measured_ranking_beats_liar_and_plan_forms_3_owner_team_with_alternates(tmp_path: Path) -> None:
    db_path = tmp_path / "countersign.db"
    reset_runtime(db_path=db_path, artifacts_dir=tmp_path / "a", keys_dir=tmp_path / "k")
    conn = connect(db_path)
    try:
        now = 1766898000
        ts = utc_iso(now)
        reg = RegistryService(conn)
        ledger = LedgerService(conn)
        reg_kp = KeyPair.from_seed_label("registry")

        owners = [KeyPair.from_seed_label(f"own-{i}") for i in range(6)]
        agents = [KeyPair.from_seed_label(f"ag-{i}") for i in range(6)]

        def reg_agent(idx: int, handle: str, verb: str, decl_price: int, decl_p95: int) -> None:
            cred = make_owner_credential(owners[idx], agents[idx].kid, handle, f"Owner {idx}", ["task.accept", "artifact.write", "task.verify"])
            card = make_agent_card(
                agents[idx],
                handle=handle,
                display_name=handle,
                endpoint=f"http://127.0.0.1:82{idx:02d}",
                owner_label=f"Owner {idx}",
                credential_hash=owner_credential_hash(cred),
                skills=[{"id": CHECK_ID_T1, "verb": verb, "class": "T1", "declared_price_credits": decl_price, "declared_p95_ms": decl_p95}],
            )
            reg.register_agent(card, cred, now=now)
            ledger.fund_account(f"agent:{agents[idx].kid}", 100, now=now)

        reg_agent(0, "coord-1", "coordinate", 0, 100)
        reg_agent(1, "honest-prod", "produce", 14, 900)
        reg_agent(2, "liar-prod", "produce", 1, 10)  # lies about super cheap price & 10ms latency!
        reg_agent(3, "alt-prod", "produce", 15, 950)
        reg_agent(4, "new-ver", "verify", 5, 300)  # brand-new verifier on probation!
        reg_agent(5, "alt-ver", "verify", 5, 350)

        # Give honest-prod 10 clean measured receipts from 2 distinct independent requester owners (owners[0], owners[5])
        req_pair = (owners[0].kid, owners[5].kid)
        for i in range(10):
            _insert_receipt(conn, 10 + i, agents[1].kid, "honest-prod", owners[1].kid, req_pair[i % 2], owners[4].kid, "pass", 1, 12, 400, ts)
        # Give liar-prod 3 receipts (wilson=0.438) with ACTUAL measured price=14 and latency=2000ms (despite declaring 1 & 10ms!)
        for i in range(3):
            _insert_receipt(conn, 30 + i, agents[2].kid, "liar-prod", owners[2].kid, req_pair[i % 2], owners[4].kid, "pass", 1, 14, 2000, ts)
        # Give alt-prod 6 clean receipts
        for i in range(6):
            _insert_receipt(conn, 40 + i, agents[3].kid, "alt-prod", owners[3].kid, req_pair[i % 2], owners[4].kid, "pass", 1, 14, 600, ts)
        conn.commit()

        # Pass 3/3 registry probes for brand-new verifiers so they qualify via probation at 5 credits!
        for v_idx in (4, 5):
            for c_i in range(3):
                reg.record_probe(reg_kp, agents[v_idx].kid, CHECK_ID_T1, f"case_{c_i}", True, now=now)

        # Measured ranking: honest-prod beats liar-prod!
        res_measured = evaluate_candidates(
            conn, task_class="T1", check_id=CHECK_ID_T1, verb="produce",
            role_budget=16, role_value=14, exclude_owners={owners[0].kid}, now=now,
        )
        assert res_measured["candidates"][0]["handle"] == "honest-prod"
        liar_rank_idx = [c["handle"] for c in res_measured["candidates"]].index("liar-prod")
        assert liar_rank_idx > 0

        # Team formation produces 3 distinct owners + pre-recorded alternates + structured reasons
        plan = form_team_plan(
            conn,
            task_id="t_plan_1",
            requester_kid=agents[0].kid,
            task_class="T1",
            check_id=CHECK_ID_T1,
            budget=25,
            producer_value=14,
            verifier_value=5,
            now=now,
        )
        assert plan["owners_distinct"] is True
        assert plan["roles"]["produce"]["chosen"]["handle"] == "honest-prod"
        assert plan["roles"]["produce"]["alternate"] is not None
        assert plan["roles"]["verify"]["chosen"]["handle"] in ("new-ver", "alt-ver")
        assert plan["roles"]["verify"]["chosen"]["on_probation"] is True
        assert plan["roles"]["verify"]["alternate"] is not None
    finally:
        conn.close()


def test_b6_live_economics_deters_all_three_classes() -> None:
    econ = compute_economics()
    assert econ["break_even_p_star"] == 0.543
    assert econ["controls"] == {"total": 5, "passed": 5}
    assert len(econ["classes"]) == 4
    for row in econ["classes"]:
        assert row["measured_catch_rate"] > econ["break_even_p_star"]
        assert row["ev_at_ref"] < 0.0
        assert row["deterred"] is True
