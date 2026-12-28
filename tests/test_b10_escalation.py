"""Block B10 verification gate: Escalation overturns false fail, degrades verifier reliability, bounty pays from pool."""

from __future__ import annotations

from pathlib import Path

import pytest

from countersign.artifacts import ArtifactStore
from countersign.checks import CHECK_ID_T1, generate_t1_corpus, solve_t1
from countersign.crypto import KeyPair
from countersign.db import connect, reset_runtime
from countersign.identity import RegistryService, make_agent_card, make_owner_credential, owner_credential_hash
from countersign.ledger import POOL_INSURANCE, LedgerService, required_bond
from countersign.log import LogService
from countersign.reason_codes import ReasonCode
from countersign.reputation import owner_verdict_reliability
from countersign.tasks import TaskError, TaskService, sign_delivery_commitment


def test_b10_escalation_recovery_and_self_funding_audit_bounty(tmp_path: Path) -> None:
    db_path = tmp_path / "countersign.db"
    reset_runtime(db_path=db_path, artifacts_dir=tmp_path / "a", keys_dir=tmp_path / "k")
    conn = connect(db_path)
    try:
        now = 1766890000
        reg = RegistryService(conn)
        ledger = LedgerService(conn)
        log = LogService(conn)
        artifacts = ArtifactStore(tmp_path / "a")
        tasks = TaskService(conn, log, artifacts)

        owners = [KeyPair.from_seed_label(f"b10-o{i}") for i in range(5)]
        agents = [KeyPair.from_seed_label(f"b10-a{i}") for i in range(5)]
        handles = ["coord", "worker", "bad-ver", "good-ver", "auditor"]
        for i, h in enumerate(handles):
            cred = make_owner_credential(owners[i], agents[i].kid, h, f"O{i}", ["task.accept", "artifact.write", "task.verify"], iat=now)
            card = make_agent_card(agents[i], h, h, f"http://127.0.0.1:85{i:02d}", f"O{i}", owner_credential_hash(cred), [])
            reg.register_agent(card, cred, now=now)
            ledger.fund_account(f"owner:{owners[i].kid}", 200, now=now)
            ledger.fund_account(f"agent:{agents[i].kid}", 100, now=now)

        corpus = generate_t1_corpus()

        # 1. Seed pool:insurance via a real slashed bond on a bad task
        tasks.create_task(requester_kid=agents[0].kid, task_class="T1", check_id=CHECK_ID_T1, budget=25, deadline="2026-12-28T19:00:00Z", value=14, input_hash=corpus["input_hash"], task_id="t_slash", now=now)
        ls = tasks.issue_lease(task_id="t_slash", issuer_kid=agents[0].kid, role="produce", subject_kid=agents[1].kid, scopes=["artifact.write"], budget=14, exp=now + 600, now=now)
        tasks.post_bond(task_id="t_slash", worker_kid=agents[1].kid, amount=required_bond(14), role_value=14, now=now)
        tasks.accept_task(task_id="t_slash", worker_kid=agents[1].kid, lease_id=ls["id"], now=now)
        bad_art = solve_t1(corpus)
        bad_art["grand_total_cents"] += 100
        bh = artifacts.put_json(bad_art)
        tasks.commit_delivery(task_id="t_slash", worker_kid=agents[1].kid, artifact=bad_art, delivery_sig=sign_delivery_commitment(agents[1], "t_slash", 1, bh), now=now)
        tasks.verify_and_settle(task_id="t_slash", verifier_kp=agents[3], corpus=corpus, now=now)
        assert ledger.balance(POOL_INSURANCE) == 11

        # 2. False fail against valid work -> escalation overturns it & drops bad-ver owner reliability!
        tasks.create_task(requester_kid=agents[0].kid, task_class="T1", check_id=CHECK_ID_T1, budget=20, deadline="2026-12-28T19:00:00Z", value=5, input_hash=corpus["input_hash"], task_id="t_grief", now=now)
        lg = tasks.issue_lease(task_id="t_grief", issuer_kid=agents[0].kid, role="produce", subject_kid=agents[1].kid, scopes=["artifact.write"], budget=5, exp=now + 600, now=now)
        tasks.accept_task(task_id="t_grief", worker_kid=agents[1].kid, lease_id=lg["id"], now=now)
        clean_art = solve_t1(corpus)
        ch = artifacts.put_json(clean_art)
        tasks.commit_delivery(task_id="t_grief", worker_kid=agents[1].kid, artifact=clean_art, delivery_sig=sign_delivery_commitment(agents[1], "t_grief", 1, ch), now=now)
        false_fail = tasks.verify_and_settle(task_id="t_grief", verifier_kp=agents[2], corpus=corpus, force_unconfirmed_fail=True, now=now)
        assert owner_verdict_reliability(conn, owners[2].kid) == 1.0

        esc = tasks.escalate_receipt(receipt_id=false_fail["receipt_id"], requester_kid=agents[1].kid, second_verifier_kp=agents[3], corpus=corpus, now=now)
        assert esc["outcome"] == "overturned"
        assert esc["score_after"] > esc["score_before"]
        # Original bad-ver owner reliability drops to floor 0.25!
        assert owner_verdict_reliability(conn, owners[2].kid) == 0.25

        # Duplicate escalation rejected
        with pytest.raises(TaskError) as dup_esc:
            tasks.escalate_receipt(receipt_id=false_fail["receipt_id"], requester_kid=agents[1].kid, second_verifier_kp=agents[3], corpus=corpus, now=now)
        assert dup_esc.value.code == ReasonCode.ALREADY_ESCALATED

        # 3. Audit bounty: passed receipt whose artifact is swapped -> auditor catches mismatch and gets paid from pool:insurance!
        tasks.create_task(requester_kid=agents[0].kid, task_class="T1", check_id=CHECK_ID_T1, budget=20, deadline="2026-12-28T19:00:00Z", value=5, input_hash=corpus["input_hash"], task_id="t_pass", now=now)
        lp = tasks.issue_lease(task_id="t_pass", issuer_kid=agents[0].kid, role="produce", subject_kid=agents[1].kid, scopes=["artifact.write"], budget=5, exp=now + 600, now=now)
        tasks.accept_task(task_id="t_pass", worker_kid=agents[1].kid, lease_id=lp["id"], now=now)
        ch2 = artifacts.put_json(clean_art)
        tasks.commit_delivery(task_id="t_pass", worker_kid=agents[1].kid, artifact=clean_art, delivery_sig=sign_delivery_commitment(agents[1], "t_pass", 1, ch2), now=now)
        passed = tasks.verify_and_settle(task_id="t_pass", verifier_kp=agents[3], corpus=corpus, now=now)

        # Corrupt artifact after pass
        artifacts.path_for(passed["receipt"]["output_hash"]).write_bytes(b"corrupt")
        aud_before = ledger.balance(f"agent:{agents[4].kid}")
        pool_before = ledger.balance(POOL_INSURANCE)
        bounty = tasks.claim_audit_bounty(receipt_id=passed["receipt_id"], auditor_kp=agents[4], corpus=corpus, bounty_amount=5, now=now)
        assert bounty["found_mismatch"] is True
        assert ledger.balance(f"agent:{agents[4].kid}") == aud_before + 5
        assert ledger.balance(POOL_INSURANCE) == pool_before - 5
        assert ledger.total_delta_sum() == 0

        # Second bounty claim on same receipt rejected (one bounty per receipt)
        with pytest.raises(TaskError) as dup_bnt:
            tasks.claim_audit_bounty(receipt_id=passed["receipt_id"], auditor_kp=agents[4], corpus=corpus, bounty_amount=5, now=now)
        assert dup_bnt.value.code == ReasonCode.ALREADY_SETTLED
    finally:
        conn.close()
