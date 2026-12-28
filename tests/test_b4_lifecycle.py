"""Block B4 verification gate: Task lifecycle, 3-owner receipts, double-entry ledger, bond slash & alternate recovery."""

from __future__ import annotations

from pathlib import Path

from countersign.artifacts import ArtifactStore
from countersign.checks import CHECK_ID_T1, generate_t1_corpus, solve_t1
from countersign.crypto import KeyPair
from countersign.db import connect, reset_runtime
from countersign.identity import RegistryService, make_agent_card, make_owner_credential, owner_credential_hash
from countersign.ledger import POOL_INSURANCE, LedgerService, required_bond
from countersign.log import LogService
from countersign.reason_codes import ReasonCode
from countersign.tasks import TaskError, TaskService, sign_delivery_commitment
import pytest


def _register(reg: RegistryService, owner: KeyPair, agent: KeyPair, handle: str, verb: str, price: int, now: int) -> None:
    cred = make_owner_credential(
        owner,
        agent.kid,
        handle,
        f"Owner-{handle}",
        ["task.accept", "artifact.write", "input.read", "task.verify"],
        spend_cap_credits=200,
    )
    card = make_agent_card(
        agent,
        handle=handle,
        display_name=handle,
        endpoint=f"http://127.0.0.1:8100/{handle}",
        owner_label=f"Owner-{handle}",
        credential_hash=owner_credential_hash(cred),
        skills=[
            {
                "id": CHECK_ID_T1,
                "verb": verb,
                "class": "T1",
                "declared_price_credits": price,
                "declared_p95_ms": 500,
            }
        ],
    )
    reg.register_agent(card, cred, now=now)


def test_b4_three_agents_t1_pass_ledger_zero_and_commit_before_verdict(tmp_path: Path) -> None:
    db_path = tmp_path / "countersign.db"
    reset_runtime(db_path=db_path, artifacts_dir=tmp_path / "artifacts", keys_dir=tmp_path / "keys")
    conn = connect(db_path)
    try:
        now = 1766890000
        reg = RegistryService(conn)
        ledger = LedgerService(conn)
        log = LogService(conn)
        artifacts = ArtifactStore(tmp_path / "artifacts")
        tasks = TaskService(conn, log, artifacts)

        own_a, own_b, own_c = (KeyPair.from_seed_label(s) for s in ("own-a", "own-b", "own-c"))
        coord, prod, ver = (KeyPair.from_seed_label(s) for s in ("coord", "prod", "ver"))
        _register(reg, own_a, coord, "coordinator-1", "coordinate", 0, now)
        _register(reg, own_b, prod, "producer-1", "produce", 14, now)
        _register(reg, own_c, ver, "verifier-1", "verify", 5, now)

        ledger.fund_account(f"owner:{own_a.kid}", 200, now=now)
        ledger.fund_account(f"agent:{prod.kid}", 100, now=now)

        corpus = generate_t1_corpus()
        t = tasks.create_task(
            requester_kid=coord.kid,
            task_class="T1",
            check_id=CHECK_ID_T1,
            budget=25,
            deadline="2026-12-28T19:00:00Z",
            value=14,
            input_hash=corpus["input_hash"],
            task_id="t_b4_pass",
            now=now,
        )
        prod_lease = tasks.issue_lease(
            task_id=t["id"],
            issuer_kid=coord.kid,
            role="produce",
            subject_kid=prod.kid,
            scopes=["artifact.write", f"input.read:{corpus['input_hash']}"],
            budget=14,
            exp=now + 600,
            now=now,
        )
        tasks.issue_lease(
            task_id=t["id"],
            issuer_kid=coord.kid,
            role="verify",
            subject_kid=ver.kid,
            scopes=["task.verify"],
            budget=5,
            exp=now + 600,
            now=now,
        )

        # Attempting accept without bond for role > 5 credits must fail
        with pytest.raises(TaskError) as no_bond_err:
            tasks.accept_task(task_id=t["id"], worker_kid=prod.kid, lease_id=prod_lease["id"], now=now)
        assert no_bond_err.value.code == ReasonCode.BOND_INSUFFICIENT

        bond_amt = required_bond(14)  # round(14 * 0.80) = 11
        tasks.post_bond(task_id=t["id"], worker_kid=prod.kid, amount=bond_amt, role_value=14, now=now)
        assert ledger.balance(f"agent:{prod.kid}") == 100 - bond_amt

        tasks.accept_task(task_id=t["id"], worker_kid=prod.kid, lease_id=prod_lease["id"], now=now)

        artifact = solve_t1(corpus)
        out_hash = artifacts.put_json(artifact)
        deliv_sig = sign_delivery_commitment(prod, t["id"], 1, out_hash)
        deliv = tasks.commit_delivery(
            task_id=t["id"],
            worker_kid=prod.kid,
            artifact=artifact,
            delivery_sig=deliv_sig,
            now=now,
        )

        # Duplicate delivery rejected
        with pytest.raises(TaskError) as dup_deliv:
            tasks.commit_delivery(task_id=t["id"], worker_kid=prod.kid, artifact=artifact, delivery_sig=deliv_sig, now=now)
        assert dup_deliv.value.code == ReasonCode.ALREADY_DELIVERED

        settled = tasks.verify_and_settle(task_id=t["id"], verifier_kp=ver, corpus=corpus, now=now)
        assert settled["verdict"] == "pass"
        assert settled["reason_codes"] == []
        assert settled["score_before"] == 0.0
        assert round(settled["score_after"], 3) == 0.207  # 1 clean receipt Wilson lower bound!

        # Verify delivery.commit strictly precedes verdict in append-only event log
        deliv_seq = conn.execute("SELECT seq FROM events WHERE task_id = ? AND kind = 'delivery.commit'", (t["id"],)).fetchone()["seq"]
        verdict_seq = conn.execute("SELECT seq FROM events WHERE task_id = ? AND kind = 'verdict'", (t["id"],)).fetchone()["seq"]
        assert deliv_seq < verdict_seq

        # Double-entry invariant: sum(delta) == 0 and bond returned in full
        assert ledger.total_delta_sum() == 0
        assert ledger.balance(f"bond:{t['id']}:1") == 0
        assert ledger.balance(f"escrow:{t['id']}") == 0
        assert ledger.balance(f"agent:{prod.kid}") == 100 + 13  # 14 - 1 network fee, bond returned!
        assert ledger.balance(f"agent:{ver.kid}") == 5

        # Review attaches with zero weight (score unchanged to 4 decimals)
        rev = tasks.add_review(receipt_id=settled["receipt_id"], reviewer_kid=coord.kid, rating=5, comment="great", now=now)
        assert rev["weight"] == 0.0
        assert rev["score_before"] == rev["score_after"]
    finally:
        conn.close()


def test_b4_bad_work_slashes_to_pool_and_alternate_completes_attempt_2(tmp_path: Path) -> None:
    db_path = tmp_path / "countersign.db"
    reset_runtime(db_path=db_path, artifacts_dir=tmp_path / "artifacts", keys_dir=tmp_path / "keys")
    conn = connect(db_path)
    try:
        now = 1766890000
        reg = RegistryService(conn)
        ledger = LedgerService(conn)
        log = LogService(conn)
        artifacts = ArtifactStore(tmp_path / "artifacts")
        tasks = TaskService(conn, log, artifacts)

        own_a, own_b, own_c, own_d = (KeyPair.from_seed_label(s) for s in ("oa", "ob", "oc", "od"))
        coord, bad_prod, ver, alt_prod = (KeyPair.from_seed_label(s) for s in ("c", "badp", "v", "altp"))
        _register(reg, own_a, coord, "coord-1", "coordinate", 0, now)
        _register(reg, own_b, bad_prod, "rogue-prod", "produce", 14, now)
        _register(reg, own_c, ver, "ver-1", "verify", 5, now)
        _register(reg, own_d, alt_prod, "alt-prod", "produce", 14, now)

        ledger.fund_account(f"owner:{own_a.kid}", 200, now=now)
        ledger.fund_account(f"agent:{bad_prod.kid}", 50, now=now)
        ledger.fund_account(f"agent:{alt_prod.kid}", 50, now=now)

        corpus = generate_t1_corpus()
        t = tasks.create_task(
            requester_kid=coord.kid,
            task_class="T1",
            check_id=CHECK_ID_T1,
            budget=35,
            deadline="2026-12-28T19:00:00Z",
            value=14,
            input_hash=corpus["input_hash"],
            task_id="t_b4_fail_retry",
            now=now,
        )
        req_bal_after_escrow = ledger.balance(f"owner:{own_a.kid}")

        # Attempt 1: rogue-prod posts bond and delivers wrong grand total
        l1 = tasks.issue_lease(
            task_id=t["id"], issuer_kid=coord.kid, role="produce", subject_kid=bad_prod.kid,
            scopes=["artifact.write"], budget=14, exp=now + 600, now=now,
        )
        tasks.issue_lease(
            task_id=t["id"], issuer_kid=coord.kid, role="verify", subject_kid=ver.kid,
            scopes=["task.verify"], budget=5, exp=now + 600, now=now,
        )
        bond_amt = required_bond(14)  # 11
        tasks.post_bond(task_id=t["id"], worker_kid=bad_prod.kid, amount=bond_amt, role_value=14, now=now)
        tasks.accept_task(task_id=t["id"], worker_kid=bad_prod.kid, lease_id=l1["id"], now=now)

        bad_artifact = solve_t1(corpus)
        bad_artifact["grand_total_cents"] += 500
        bad_hash = artifacts.put_json(bad_artifact)
        tasks.commit_delivery(
            task_id=t["id"],
            worker_kid=bad_prod.kid,
            artifact=bad_artifact,
            delivery_sig=sign_delivery_commitment(bad_prod, t["id"], 1, bad_hash),
            now=now,
        )
        res1 = tasks.verify_and_settle(task_id=t["id"], verifier_kp=ver, corpus=corpus, now=now)
        assert res1["verdict"] == "fail"
        assert ReasonCode.SUM_MISMATCH.value in res1["reason_codes"]

        # Bond slashed strictly to pool:insurance, NEVER to requester!
        assert ledger.balance(POOL_INSURANCE) == bond_amt
        assert ledger.balance(f"owner:{own_a.kid}") == req_bal_after_escrow
        assert ledger.balance(f"agent:{bad_prod.kid}") == 50 - bond_amt
        assert ledger.total_delta_sum() == 0

        # Attempt 2: failed receipt stays immutable, alternate producer finishes the same task!
        l2 = tasks.issue_lease(
            task_id=t["id"], issuer_kid=coord.kid, role="produce", subject_kid=alt_prod.kid,
            scopes=["artifact.write"], budget=14, exp=now + 600, now=now,
        )
        assert l2["attempt"] == 2
        tasks.issue_lease(
            task_id=t["id"], issuer_kid=coord.kid, role="verify", subject_kid=ver.kid,
            scopes=["task.verify"], budget=5, exp=now + 600, now=now,
        )
        tasks.post_bond(task_id=t["id"], worker_kid=alt_prod.kid, amount=bond_amt, role_value=14, now=now)
        tasks.accept_task(task_id=t["id"], worker_kid=alt_prod.kid, lease_id=l2["id"], now=now)

        good_artifact = solve_t1(corpus)
        good_hash = artifacts.put_json(good_artifact)
        tasks.commit_delivery(
            task_id=t["id"],
            worker_kid=alt_prod.kid,
            artifact=good_artifact,
            delivery_sig=sign_delivery_commitment(alt_prod, t["id"], 2, good_hash),
            now=now,
        )
        res2 = tasks.verify_and_settle(task_id=t["id"], verifier_kp=ver, corpus=corpus, now=now)
        assert res2["verdict"] == "pass"
        assert ledger.total_delta_sum() == 0

        # Both the failed receipt (attempt 1) and passing receipt (attempt 2) exist immutably
        rcpts = conn.execute("SELECT attempt, verdict FROM receipts WHERE task_id = ? ORDER BY attempt", (t["id"],)).fetchall()
        assert [(r["attempt"], r["verdict"]) for r in rcpts] == [(1, "fail"), (2, "pass")]
    finally:
        conn.close()
