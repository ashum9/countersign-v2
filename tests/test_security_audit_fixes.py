"""Regression tests for deep end-to-end security & correctness audit findings."""

from __future__ import annotations

import warnings
from pathlib import Path

import pytest

warnings.filterwarnings("ignore", message=".*starlette.testclient.*", category=DeprecationWarning)
from fastapi.testclient import TestClient

from countersign.agents.runner import BASE_URL, signed_post
from countersign.artifacts import ArtifactStore
from countersign.checks import (
    CHECK_ID_T1,
    CHECK_ID_T2,
    CHECK_ID_T3,
    CHECK_ID_T4,
    generate_t1_corpus,
    generate_t2_corpus,
    generate_t3_corpus,
    generate_t4_corpus,
    run_check,
    solve_t1,
    solve_t2,
    solve_t3,
    solve_t4,
)
from countersign.crypto import KeyPair
from countersign.db import connect, reset_runtime
from countersign.gateway import ToolGateway, make_approval
from countersign.identity import (
    RegistryError,
    RegistryService,
    make_agent_card,
    make_owner_credential,
    make_rotation_statement,
    owner_credential_hash,
)
from countersign.ledger import POOL_INSURANCE, LedgerError, LedgerService, required_bond
from countersign.log import LogService
from countersign.reason_codes import ReasonCode
from countersign.server import create_app
from countersign.tasks import TaskError, TaskService, sign_delivery_commitment
from countersign.transport import RawHTTPRequest, sign_http_request, tag_for, verify_request


def _reg_agent(reg: RegistryService, owner: KeyPair, agent: KeyPair, handle: str, *, now: int, may_rotate: bool = True, scopes: list[str] | None = None) -> None:
    cred = make_owner_credential(
        owner,
        agent.kid,
        handle,
        handle,
        scopes or ["task.accept", "artifact.write", "task.verify", "tool.spend", "tool.read_csv"],
        spend_cap_credits=200,
        may_rotate=may_rotate,
        iat=now,
    )
    card = make_agent_card(agent, handle, handle, f"http://127.0.0.1:8600/{handle}", handle, owner_credential_hash(cred), [])
    reg.register_agent(card, cred, now=now)


def test_audit_rotation_may_rotate_scoped_to_specific_agent(tmp_path: Path) -> None:
    """Agent with may_rotate=False cannot borrow sibling agent's may_rotate=True under same owner."""
    db_path = tmp_path / "c.db"
    reset_runtime(db_path=db_path, artifacts_dir=tmp_path / "a", keys_dir=tmp_path / "k")
    conn = connect(db_path)
    try:
        now = 1766890000
        reg = RegistryService(conn)
        owner = KeyPair.from_seed_label("aud-own")
        a_no_rot = KeyPair.from_seed_label("aud-no-rot")
        a_yes_rot = KeyPair.from_seed_label("aud-yes-rot")
        new_key = KeyPair.from_seed_label("aud-new-key")

        _reg_agent(reg, owner, a_no_rot, "no-rot", now=now, may_rotate=False)
        _reg_agent(reg, owner, a_yes_rot, "yes-rot", now=now + 10, may_rotate=True)

        stmt = make_rotation_statement(a_no_rot, owner, "no-rot", new_key.kid, seq_num=2, iat=now + 20)
        with pytest.raises(RegistryError) as exc:
            reg.submit_rotation(stmt, now=now + 20)
        assert exc.value.code == ReasonCode.OWNER_CREDENTIAL_INVALID

        # Double revoke in the same second succeeds cleanly without UNIQUE constraint crash
        res1 = reg.revoke_key(owner, a_yes_rot.kid, reason="r1", now=now + 30)
        res2 = reg.revoke_key(owner, a_yes_rot.kid, reason="r1", now=now + 30)
        assert res1["revoked"] is True and res2["revoked"] is True
    finally:
        conn.close()


def test_audit_gateway_approval_subject_amount_owner_and_multi_payload(tmp_path: Path) -> None:
    db_path = tmp_path / "c.db"
    reset_runtime(db_path=db_path, artifacts_dir=tmp_path / "a", keys_dir=tmp_path / "k")
    conn = connect(db_path)
    try:
        now = 1766890000
        reg = RegistryService(conn)
        ledger = LedgerService(conn)
        log = LogService(conn)
        gw = ToolGateway(conn, log)
        tasks = TaskService(conn, log, ArtifactStore(tmp_path / "a"))

        oa, ob, oc = KeyPair.from_seed_label("gw-oa"), KeyPair.from_seed_label("gw-ob"), KeyPair.from_seed_label("gw-oc")
        coord, prod1, prod2 = KeyPair.from_seed_label("gw-c"), KeyPair.from_seed_label("gw-p1"), KeyPair.from_seed_label("gw-p2")
        _reg_agent(reg, oa, coord, "coord", now=now)
        _reg_agent(reg, ob, prod1, "prod1", now=now)
        _reg_agent(reg, oc, prod2, "prod2", now=now)
        ledger.fund_account(f"owner:{oa.kid}", 500, now=now)

        corpus = generate_t1_corpus()
        tasks.create_task(requester_kid=coord.kid, task_class="T1", check_id=CHECK_ID_T1, budget=200, deadline="2026-12-28T19:00:00Z", value=100, input_hash=corpus["input_hash"], task_id="t_gw", now=now)
        lease = tasks.issue_lease(task_id="t_gw", issuer_kid=coord.kid, role="produce", subject_kid=prod1.kid, scopes=["tool.spend"], budget=200, exp=now + 600, now=now)

        # Cross-owner approval storage refused
        bogus_apr = make_approval(oc, prod1.kid, "t_gw", {"a": 1}, amount_credits=60, exp=now + 300)
        ok_store, code_store = gw.store_approval(bogus_apr, expected_owner_kid=oc.kid, now=now)
        assert not ok_store and code_store == ReasonCode.OWNER_CREDENTIAL_INVALID

        # Inline approval for prod2 replayed by prod1 refused
        other_subj_apr = make_approval(ob, prod2.kid, "t_gw", {"a": 1}, amount_credits=60, exp=now + 300)
        dec_subj = gw.execute(lease_id=lease["id"], actor_kid=prod1.kid, scope="tool.spend", action_payload={"a": 1}, spend_credits=60, approval=other_subj_apr, now=now)
        assert not dec_subj.allowed and dec_subj.reason == ReasonCode.SCOPE_NOT_HELD

        # Underfunded approval (amount_credits=10) cannot authorize spend_credits=60
        low_apr = make_approval(ob, prod1.kid, "t_gw", {"a": 2}, amount_credits=10, exp=now + 300)
        dec_amt = gw.execute(lease_id=lease["id"], actor_kid=prod1.kid, scope="tool.spend", action_payload={"a": 2}, spend_credits=60, approval=low_apr, now=now)
        assert not dec_amt.allowed and dec_amt.reason == ReasonCode.SPEND_CAP_EXCEEDED

        # Two distinct stored approvals on the same task both succeed!
        apr_a = make_approval(ob, prod1.kid, "t_gw", {"tx": "A"}, amount_credits=60, exp=now + 300)
        apr_b = make_approval(ob, prod1.kid, "t_gw", {"tx": "B"}, amount_credits=60, exp=now + 300)
        assert gw.store_approval(apr_a, expected_owner_kid=ob.kid, now=now)[0] is True
        assert gw.store_approval(apr_b, expected_owner_kid=ob.kid, now=now + 1)[0] is True
        assert gw.execute(lease_id=lease["id"], actor_kid=prod1.kid, scope="tool.spend", action_payload={"tx": "A"}, spend_credits=60, now=now + 2).allowed is True
        assert gw.execute(lease_id=lease["id"], actor_kid=prod1.kid, scope="tool.spend", action_payload={"tx": "B"}, spend_credits=60, now=now + 2).allowed is True
    finally:
        conn.close()


def test_audit_ledger_settle_pass_is_atomic_on_shortfall(tmp_path: Path) -> None:
    db_path = tmp_path / "c.db"
    reset_runtime(db_path=db_path, artifacts_dir=tmp_path / "a", keys_dir=tmp_path / "k")
    conn = connect(db_path)
    try:
        ledger = LedgerService(conn)
        ledger.fund_account("owner:o", 100, now=1766890000)
        ledger.hold_escrow("owner:o", "t_short", 10, now=1766890000)
        with pytest.raises(LedgerError):
            ledger.settle_pass(
                task_id="t_short", attempt=1, receipt_id="r1",
                worker_account="agent:w", verifier_account="agent:v", requester_account="owner:o",
                worker_price=8, verifier_price=5, now=1766890000,
            )
        # Rolled back atomically: zero payout to worker or fee, escrow intact!
        assert ledger.balance("agent:w") == 0
        assert ledger.balance("escrow:t_short") == 10
        assert ledger.total_delta_sum() == 0
    finally:
        conn.close()


def test_audit_task_authz_self_verify_stop_lease_and_bounty_atomicity(tmp_path: Path) -> None:
    db_path = tmp_path / "c.db"
    reset_runtime(db_path=db_path, artifacts_dir=tmp_path / "a", keys_dir=tmp_path / "k")
    conn = connect(db_path)
    try:
        now = 1766890000
        reg = RegistryService(conn)
        ledger = LedgerService(conn)
        log = LogService(conn)
        artifacts = ArtifactStore(tmp_path / "a")
        tasks = TaskService(conn, log, artifacts)

        oa, ob, oc, od = [KeyPair.from_seed_label(f"ta-o{i}") for i in range(4)]
        coord, prod, ver, rival = [KeyPair.from_seed_label(f"ta-a{i}") for i in range(4)]
        for o, a, h in ((oa, coord, "coord"), (ob, prod, "prod"), (oc, ver, "ver"), (od, rival, "rival")):
            _reg_agent(reg, o, a, h, now=now)
            ledger.fund_account(f"owner:{o.kid}", 200, now=now)
            ledger.fund_account(f"agent:{a.kid}", 100, now=now)

        corpus = generate_t1_corpus()
        tasks.create_task(requester_kid=coord.kid, task_class="T1", check_id=CHECK_ID_T1, budget=25, deadline="2026-12-28T19:00:00Z", value=5, input_hash=corpus["input_hash"], task_id="t_az", now=now)

        # Rival cannot issue lease or stop another owner's task
        with pytest.raises(TaskError) as e_lease:
            tasks.issue_lease(task_id="t_az", issuer_kid=rival.kid, role="produce", subject_kid=prod.kid, scopes=["artifact.write"], budget=5, exp=now + 600, now=now)
        assert e_lease.value.code == ReasonCode.OWNER_CREDENTIAL_INVALID

        with pytest.raises(TaskError) as e_stop:
            tasks.stop_task(task_id="t_az", owner_kid=rival.kid, reason="grief", now=now)
        assert e_stop.value.code == ReasonCode.OWNER_CREDENTIAL_INVALID

        lease = tasks.issue_lease(task_id="t_az", issuer_kid=coord.kid, role="produce", subject_kid=prod.kid, scopes=["artifact.write"], budget=5, exp=now + 600, now=now)
        tasks.accept_task(task_id="t_az", worker_kid=prod.kid, lease_id=lease["id"], now=now)
        art = solve_t1(corpus)
        h = artifacts.put_json(art)
        tasks.commit_delivery(task_id="t_az", worker_kid=prod.kid, artifact=art, delivery_sig=sign_delivery_commitment(prod, "t_az", 1, h), now=now)

        # Worker CANNOT verify or pass its own work (even at 5 cr)!
        with pytest.raises(TaskError) as e_self:
            tasks.verify_and_settle(task_id="t_az", verifier_kp=prod, corpus=corpus, now=now)
        assert e_self.value.code == ReasonCode.INSUFFICIENT_INDEPENDENCE

        settled = tasks.verify_and_settle(task_id="t_az", verifier_kp=ver, corpus=corpus, now=now)
        assert settled["verdict"] == "pass"

        # Tamper artifact on disk; empty pool:insurance -> bounty fails WITHOUT flipping overturned=1!
        artifacts.path_for(settled["receipt"]["output_hash"]).write_bytes(b"swapped")
        assert ledger.balance(POOL_INSURANCE) == 0

        # Worker itself cannot claim bounty on own fraud
        with pytest.raises(TaskError) as e_self_bnt:
            tasks.claim_audit_bounty(receipt_id=settled["receipt_id"], auditor_kp=prod, corpus=corpus, bounty_amount=5, now=now)
        assert e_self_bnt.value.code == ReasonCode.INSUFFICIENT_INDEPENDENCE

        # Independent rival tries bounty when pool is empty -> raises OVER_BUDGET, receipt remains overturned=0
        with pytest.raises(TaskError) as e_empty:
            tasks.claim_audit_bounty(receipt_id=settled["receipt_id"], auditor_kp=rival, corpus=corpus, bounty_amount=5, now=now)
        assert e_empty.value.code == ReasonCode.OVER_BUDGET
        row = conn.execute("SELECT overturned FROM receipts WHERE id = ?", (settled["receipt_id"],)).fetchone()
        assert int(row["overturned"]) == 0
    finally:
        conn.close()


def test_audit_api_qualify_transport_nan_bool_checks_and_mcp_errors(tmp_path: Path) -> None:
    db_path = tmp_path / "countersign.db"
    art_dir = tmp_path / "artifacts"
    keys_dir = tmp_path / "keys"
    reset_runtime(db_path=db_path, artifacts_dir=art_dir, keys_dir=keys_dir, clean_keys=True)
    app = create_app(db_path=db_path, artifacts_dir=art_dir, keys_dir=keys_dir)
    try:
        now = 1766890000
        app.state.get_now = lambda: now
        owner = KeyPair.from_seed_label("api-own")
        agent = KeyPair.from_seed_label("api-ag")
        with TestClient(app, base_url=BASE_URL) as client:
            cred = make_owner_credential(owner, agent.kid, "ag", "own", ["task.accept", "artifact.write"], iat=now)
            card = make_agent_card(agent, "ag", "ag", "http://127.0.0.1:8700/ag", "own", owner_credential_hash(cred), [])
            assert signed_post(client, agent, "/registry/agents", "/registry/agents", {"card": card, "owner_credential": cred}, created=now).status_code == 200

            # Self-reported passed=True probe MUST be rejected (403)!
            r_fake = signed_post(
                client, agent, "/registry/qualify", "/registry/qualify",
                {"kid": agent.kid, "check_id": CHECK_ID_T4, "cases": [{"case": "c1", "passed": True}, {"case": "c2", "passed": True}]},
                created=now,
            )
            assert r_fake.status_code == 403 and r_fake.json()["reason_code"] == "owner_credential_invalid"

            # Submitting real verified T4 artifacts passes deterministically!
            good_t4 = solve_t4(generate_t4_corpus())
            r_real = signed_post(
                client, agent, "/registry/qualify", "/registry/qualify",
                {"kid": agent.kid, "check_id": CHECK_ID_T4, "cases": [{"case": "c1", "artifact": good_t4}, {"case": "c2", "artifact": good_t4}]},
                created=now,
            )
            assert r_real.status_code == 200 and r_real.json()["passed"] == 2

            # Transport rejects NaN JSON body & bool epoch cleanly with 400 schema (never 500)
            nan_raw = b'{"body":{"x":NaN},"jti":"n1","epoch":1}'
            hdrs_nan, _ = sign_http_request(agent, "POST", f"{BASE_URL}/discovery/query", {}, tag_for("/discovery/query"), nonce="n1", created=now, raw_body_override=nan_raw)
            vr_nan = verify_request(RawHTTPRequest("POST", f"{BASE_URL}/discovery/query", hdrs_nan, nan_raw), "/discovery/query", app.state.conn, now=now)
            assert not vr_nan.ok and vr_nan.reason == ReasonCode.SCHEMA

            bool_ep_raw = b'{"body":{},"jti":"n2","epoch":true}'
            hdrs_ep, _ = sign_http_request(agent, "POST", f"{BASE_URL}/discovery/query", {}, tag_for("/discovery/query"), nonce="n2", created=now, raw_body_override=bool_ep_raw)
            vr_ep = verify_request(RawHTTPRequest("POST", f"{BASE_URL}/discovery/query", hdrs_ep, bool_ep_raw), "/discovery/query", app.state.conn, now=now)
            assert not vr_ep.ok and vr_ep.reason == ReasonCode.SCHEMA

            # MCP invalid JSON / missing params return clean JSON-RPC errors (never 500)
            r_mcp_bad = client.post("/mcp", content=b"{not-json", headers={"Content-Type": "application/json"})
            assert r_mcp_bad.status_code == 400 and r_mcp_bad.json()["error"]["code"] == -32700
            r_mcp_missing = client.post("/mcp", json={"method": "tools/call", "params": {"name": "countersign_discover", "arguments": {}}})
            assert r_mcp_missing.status_code == 400 and r_mcp_missing.json()["error"]["code"] == -32602

            # Invalid playground handle / non-numeric price rejected cleanly
            r_bad_h = client.post("/api/playground/register", json={"handle": "../evil!", "display_name": "Bad", "price": 5})
            assert r_bad_h.status_code == 400 and r_bad_h.json()["reason_code"] == "schema"
            r_bad_p = client.post("/api/playground/register", json={"handle": "good-one", "display_name": "Good", "price": "abc"})
            assert r_bad_p.status_code == 400 and r_bad_p.json()["reason_code"] == "schema"

        # Bool-as-int rejection across all 4 deterministic checks
        c1 = generate_t1_corpus()
        a1 = solve_t1(c1)
        a1["row_count"] = True
        assert not run_check(CHECK_ID_T1, c1, a1).passed

        c2 = generate_t2_corpus()
        a2 = solve_t2(c2)
        a2["records"][0]["vendor"]["citation"]["start"] = False
        assert not run_check(CHECK_ID_T2, c2, a2).passed

        c3 = generate_t3_corpus()
        a3 = solve_t3(c3)
        a3["claims"][0]["citation"]["start"] = False
        assert not run_check(CHECK_ID_T3, c3, a3).passed

        c4 = generate_t4_corpus()
        a4 = solve_t4(c4)
        a4["finding_count"] = False
        assert not run_check(CHECK_ID_T4, c4, a4).passed
    finally:
        app.state.conn.close()
