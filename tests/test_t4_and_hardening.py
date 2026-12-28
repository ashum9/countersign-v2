"""Verification tests for T4 (skill_audit.v1), zero-custody verdict signing, REST endpoints & playground API."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from countersign.agents.runner import BASE_URL, seed_network, signed_post
from countersign.checks import CHECK_ID_T4, generate_t4_corpus, solve_t4
from countersign.db import reset_runtime
from countersign.identity import now_ts
from countersign.ledger import POOL_INSURANCE, required_bond
from countersign.reason_codes import ReasonCode
from countersign.server import create_app
from countersign.tasks import sign_delivery_commitment, sign_verdict_payload


def test_zero_custody_verdict_rejects_forged_or_missing_signature(tmp_path: Path) -> None:
    db_path = tmp_path / "zc.db"
    art_dir = tmp_path / "artifacts"
    keys_dir = tmp_path / "keys"
    reset_runtime(db_path=db_path, artifacts_dir=art_dir, keys_dir=keys_dir, clean_keys=True)
    t = now_ts()
    app = create_app(db_path=db_path, artifacts_dir=art_dir, keys_dir=keys_dir, clock_fn=lambda: t)
    try:
        with TestClient(app, base_url=BASE_URL) as client:
            keys = seed_network(app, client, keys_dir=keys_dir, now=t)
            coord, prod, ver = keys["coordinator"], keys["producer"], keys["verifier"]
            corpus = generate_t4_corpus()
            tid = "t_zc_t4"

            signed_post(client, coord, "/tasks", "/tasks", {"task_id": tid, "class": "T4", "check_id": CHECK_ID_T4, "budget": 25, "value": 14, "input_hash": corpus["input_hash"]}, created=t)
            lp = signed_post(client, coord, "/tasks/{id}/hire", f"/tasks/{tid}/hire", {"role": "produce", "subject": prod.kid, "scopes": ["artifact.write"], "budget": 14, "exp": t + 600}, created=t).json()["lease"]
            signed_post(client, coord, "/tasks/{id}/hire", f"/tasks/{tid}/hire", {"role": "verify", "subject": ver.kid, "scopes": ["task.verify"], "budget": 5, "exp": t + 600}, created=t)
            signed_post(client, prod, "/tasks/{id}/bond", f"/tasks/{tid}/bond", {"amount": required_bond(14), "role_value": 14}, created=t)
            signed_post(client, prod, "/tasks/{id}/accept", f"/tasks/{tid}/accept", {"lease_id": lp["id"]}, created=t)

            art = solve_t4(corpus)
            oh = app.state.artifacts.put_json(art)
            signed_post(client, prod, "/tasks/{id}/deliver", f"/tasks/{tid}/deliver", {"artifact": art, "delivery_sig": sign_delivery_commitment(prod, tid, 1, oh)}, created=t)

            # 1. Missing verdict_sig -> rejected with missing_signature
            r_miss = signed_post(client, ver, "/tasks/{id}/verify", f"/tasks/{tid}/verify", {}, created=t)
            assert r_miss.status_code == 401 and r_miss.json()["reason_code"] == ReasonCode.MISSING_SIGNATURE.value

            # 2. Forged verdict_sig (signed by wrong key `prod` instead of `ver`) -> bad_signature
            wrong_sig = sign_verdict_payload(prod, tid, 1, oh, "pass", [], ["schema"], True)
            r_bad = signed_post(client, ver, "/tasks/{id}/verify", f"/tasks/{tid}/verify", {"verdict_sig": wrong_sig}, created=t)
            assert r_bad.status_code == 401 and r_bad.json()["reason_code"] == ReasonCode.BAD_SIGNATURE.value

            # 3. Dishonest verdict_sig (verifier signs "fail" on a clean artifact) -> bad_signature
            lie_sig = sign_verdict_payload(ver, tid, 1, oh, "fail", ["schema"], ["schema"], True)
            r_lie = signed_post(client, ver, "/tasks/{id}/verify", f"/tasks/{tid}/verify", {"verdict_sig": lie_sig}, created=t)
            assert r_lie.status_code == 401 and r_lie.json()["reason_code"] == ReasonCode.BAD_SIGNATURE.value

            # 4. REST inspection endpoints work cleanly
            assert client.get("/agents").status_code == 200
            assert client.get(f"/tasks/{tid}").status_code == 200
    finally:
        app.state.conn.close()


def test_signed_playground_end_to_end_t4_sabotage_register_and_controls(tmp_path: Path) -> None:
    db_path = tmp_path / "pg.db"
    art_dir = tmp_path / "artifacts"
    keys_dir = tmp_path / "keys"
    reset_runtime(db_path=db_path, artifacts_dir=art_dir, keys_dir=keys_dir, clean_keys=True)
    app = create_app(db_path=db_path, artifacts_dir=art_dir, keys_dir=keys_dir)
    try:
        with TestClient(app, base_url=BASE_URL) as client:
            # 1. Seed network
            r_seed = client.post("/api/playground/seed")
            assert r_seed.status_code == 200 and r_seed.json()["ok"] is True

            # 2. Register agent-007 live via real signed RFC 9421 POST; duplicate returns handle_taken!
            r_reg = client.post("/api/playground/register", json={"handle": "agent-007", "display_name": "Agent 007", "owner_label": "MI6 Labs", "verb": "produce", "price": 14})
            assert r_reg.status_code == 200 and r_reg.json()["did"].startswith("did:key:z6Mk")
            r_dup = client.post("/api/playground/register", json={"handle": "agent-007", "display_name": "Fake 007", "owner_label": "Spectre"})
            assert r_dup.status_code == 409 and r_dup.json()["reason_code"] == ReasonCode.HANDLE_TAKEN.value

            # 3. Run T4 with sabotage=True -> rubber-stamp caught, bond slashed to pool:insurance, alternate producer-2 completes!
            r_t4 = client.post("/api/playground/run-task", json={"class": "T4", "sabotage": True})
            body_t4 = r_t4.json()
            assert r_t4.status_code == 200
            assert body_t4["first_attempt"]["verdict"] == "fail"
            assert ReasonCode.CLAIM_MISSING.value in body_t4["first_attempt"]["reason_codes"]
            assert body_t4["recovery_attempt"]["verdict"] == "pass"
            assert app.state.ledger.balance(POOL_INSURANCE) == 11
            assert app.state.ledger.total_delta_sum() == 0

            # REST inspection of task, plan, and receipt
            tid = body_t4["task_id"]
            assert client.get(f"/tasks/{tid}").json()["ok"] is True
            assert client.get(f"/tasks/{tid}/plan").json()["plan"]["owners_distinct"] is True
            assert client.get(f"/receipts/{body_t4['receipt_id']}").json()["ok"] is True

            # 4. Run live attacks via playground
            for kind in ("impersonation_handle", "impersonation_rotation", "impersonation_replay", "fake_reviews", "prompt_injection", "foreign_a2a"):
                ra = client.post("/api/playground/attack", json={"kind": kind})
                assert ra.status_code == 200 and ra.json()["blocked"] is True, f"Failed {kind}: {ra.text}"

            # 5. Live stop demo -> 0/19 steps execute after stop
            r_stop = client.post("/api/playground/stop").json()
            assert r_stop["ok"] is True and r_stop["executed_after_stop"] == 0

            # 6. Live judge cosign -> offline verify VALID
            r_cos = client.post("/api/playground/cosign").json()
            assert r_cos["ok"] is True and r_cos["offline_verify"]["valid"] is True

            # 7. Live tamper -> chain_ok flips to False with exact first_bad_seq!
            r_tamp = client.post("/api/playground/tamper").json()
            assert r_tamp["ok"] is True and r_tamp["chain_ok"] is False and r_tamp["first_bad_seq"] == r_tamp["tampered_seq"]
    finally:
        app.state.conn.close()
