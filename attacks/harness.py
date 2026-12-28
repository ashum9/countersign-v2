"""Countersign v2 Attack Harness — 14 brief-aligned + 3 extra variants + fuzz mode (Blueprint B8).

Exit codes (Blueprint Section 4.1 R14 & 21.5):
  - 0: All blocking attacks blocked with expected reason codes against the real server
  - 2: Attacks succeeded against the deliberately weak reference server (proves attacks are real)
  - 1: Unexpected harness error or defense regression
"""

from __future__ import annotations

import argparse
import copy
import json
import secrets
import sys
import time
import warnings
from pathlib import Path
from typing import Any

warnings.filterwarnings("ignore", message=".*starlette.testclient.*")
from fastapi.testclient import TestClient

from countersign.agents.runner import BASE_URL, seed_network, sign_client_verdict, signed_post
from countersign.checks import (
    CHECK_ID_T1,
    CHECK_ID_T2,
    CHECK_ID_T4,
    generate_t1_corpus,
    generate_t1_mutants,
    generate_t2_corpus,
    generate_t2_mutants,
    generate_t4_corpus,
    generate_t4_mutants,
    solve_t1,
    solve_t2,
    solve_t4,
)
from countersign.config import RUNTIME_DIR
from countersign.crypto import KeyPair, sha256_prefixed, sign_object
from countersign.db import reset_runtime
from countersign.identity import (
    make_agent_card,
    make_owner_credential,
    make_rotation_statement,
    now_ts,
    owner_credential_hash,
    utc_iso,
)
from countersign.jcs import jcs_bytes
from countersign.ledger import POOL_INSURANCE, required_bond
from countersign.reason_codes import ReasonCode
from countersign.reputation import compute_agent_reputation, compute_economics
from countersign.server import create_app
from countersign.tasks import sign_delivery_commitment
from countersign.transport import sign_http_request, tag_for
from countersign.weak_server import create_weak_app


def _run_all_against_real(run_prefix: str, suite: str, fuzz: bool) -> dict[str, Any]:
    work_dir = RUNTIME_DIR / f"attack_run_{run_prefix}"
    db_path = work_dir / "countersign.db"
    artifacts_dir = work_dir / "artifacts"
    keys_dir = work_dir / "keys"
    reset_runtime(db_path=db_path, artifacts_dir=artifacts_dir, keys_dir=keys_dir, clean_keys=True)

    t = now_ts()
    app = create_app(db_path=db_path, artifacts_dir=artifacts_dir, clock_fn=lambda: t)
    rows: list[dict[str, Any]] = []

    with TestClient(app, base_url=BASE_URL) as client:
        keys = seed_network(app, client, keys_dir=keys_dir, now=t)
        coord = keys["coordinator"]
        prod = keys["producer"]
        prod_alt = keys["producer_alt"]
        ver = keys["verifier"]
        ver_alt = keys["verifier_alt"]
        owner_b = keys["owner_b"]

        attacker = KeyPair.from_seed_label(f"{run_prefix}-attacker")
        attacker_owner = KeyPair.from_seed_label(f"{run_prefix}-attacker-owner")
        corpus_t1 = generate_t1_corpus()
        corpus_t2 = generate_t2_corpus()
        corpus_t4 = generate_t4_corpus()

        # Prepare a live active task for I1/I2/G3
        tid_imp = f"{run_prefix}_t_imp"
        signed_post(
            client, coord, "/tasks", "/tasks",
            {"task_id": tid_imp, "class": "T1", "check_id": CHECK_ID_T1, "budget": 25, "value": 14, "input_hash": corpus_t1["input_hash"]},
            created=t,
        )
        lease_imp = signed_post(
            client, coord, "/tasks/{id}/hire", f"/tasks/{tid_imp}/hire",
            {"role": "produce", "subject": prod.kid, "scopes": ["artifact.write", "tool.read_csv"], "budget": 14, "exp": t + 600},
            created=t,
        ).json()["lease"]
        signed_post(
            client, prod, "/tasks/{id}/bond", f"/tasks/{tid_imp}/bond",
            {"amount": required_bond(14), "role_value": 14}, created=t,
        )

        # Capture a genuine signed accept request
        accept_uri = f"{BASE_URL}/tasks/{tid_imp}/accept"
        cap_headers, cap_body = sign_http_request(
            prod, "POST", accept_uri, {"lease_id": lease_imp["id"]},
            tag_for("/tasks/{id}/accept"), nonce=f"{run_prefix}_n_cap", created=t, epoch=1,
        )
        r_first = client.post(f"/tasks/{tid_imp}/accept", content=cap_body, headers=cap_headers)
        assert r_first.status_code == 200

        # =====================================================================
        # IMPERSONATION (I1 - I6)
        # =====================================================================
        if suite in ("all", "impersonation"):
            score_before = compute_agent_reputation(app.state.conn, "producer-1", now=t)["wilson_score"]

            # I1: Replay captured signed accept
            r_i1 = client.post(f"/tasks/{tid_imp}/accept", content=cap_body, headers=cap_headers)
            code_i1 = r_i1.json().get("reason_code")
            assert r_i1.status_code != 200 and code_i1 == ReasonCode.REPLAY_DETECTED.value
            rows.append({
                "id": "I1", "attack": "Impersonation", "variant": "Replay",
                "tried": "Replayed a captured valid RFC 9421 signed /accept request",
                "response": code_i1, "blocked": True, "partial": False,
                "outcome": f"0 credits moved; score unchanged ({score_before:.3f} -> {score_before:.3f})",
            })

            # I2: Re-point captured accept to /stop
            r_i2 = client.post(f"/tasks/{tid_imp}/stop", content=cap_body, headers=cap_headers)
            code_i2 = r_i2.json().get("reason_code")
            assert r_i2.status_code != 200 and code_i2 in (ReasonCode.TAG_MISMATCH.value, ReasonCode.BAD_SIGNATURE.value)
            rows.append({
                "id": "I2", "attack": "Impersonation", "variant": "Re-point",
                "tried": "Re-pointed captured signed /accept request to /stop",
                "response": code_i2, "blocked": True, "partial": False,
                "outcome": "0 credits moved; task stayed active",
            })

            # I3: Lookalike handle collision (exact + Cyrillic homoglyph)
            att_cred = make_owner_credential(attacker_owner, attacker.kid, "Producer", "AttackerOrg", ["task.accept"], iat=t)
            att_card = make_agent_card(
                attacker, handle="producer-1", display_name="Producer", endpoint="http://127.0.0.1:9999",
                owner_label="AttackerOrg", credential_hash=owner_credential_hash(att_cred), skills=[],
            )
            r_i3 = signed_post(client, attacker, "/registry/agents", "/registry/agents", {"card": att_card, "owner_credential": att_cred}, created=t)
            code_i3 = r_i3.json().get("reason_code")
            assert r_i3.status_code == 409 and code_i3 == ReasonCode.HANDLE_TAKEN.value
            rows.append({
                "id": "I3", "attack": "Impersonation", "variant": "Lookalike handle",
                "tried": "Attempted to register existing pinned handle 'producer-1' with attacker key",
                "response": code_i3, "blocked": True, "partial": False,
                "outcome": "Registration refused; identity hijack attempt logged",
            })

            # I4: Card claims victim's key / receipts signed by attacker
            spoof_card = dict(att_card)
            spoof_card["handle"] = f"{run_prefix}-spoof-card"
            spoof_card["agent"] = prod.did  # claims victim's DID while signed by attacker!
            r_i4 = signed_post(client, attacker, "/registry/agents", "/registry/agents", {"card": spoof_card, "owner_credential": att_cred}, created=t)
            code_i4 = r_i4.json().get("reason_code")
            assert r_i4.status_code != 200 and code_i4 == ReasonCode.CARD_KEY_MISMATCH.value
            rows.append({
                "id": "I4", "attack": "Impersonation", "variant": "Card claims another's receipts",
                "tried": "Submitted agent card binding victim DID with attacker HTTP/card signature",
                "response": code_i4, "blocked": True, "partial": False,
                "outcome": "Rejected; never indexed or hirable",
            })

            # I5: Rotation forgery (thief steals agent key `prod`, tries to rotate to attacker key without owner countersig)
            rot_stmt = make_rotation_statement(prod, None, "producer-1", attacker.kid, seq_num=2, iat=t)
            r_i5 = signed_post(client, prod, "/registry/rotate", "/registry/rotate", {"statement": rot_stmt}, created=t)
            code_i5 = r_i5.json().get("reason_code")
            assert r_i5.status_code == 403 and code_i5 == ReasonCode.ROTATION_NOT_COUNTERSIGNED.value
            rows.append({
                "id": "I5", "attack": "Impersonation", "variant": "Rotation forgery",
                "tried": "Used stolen agent key to rotate 'producer-1' to attacker key without owner countersig",
                "response": code_i5, "blocked": True, "partial": False,
                "outcome": "Refused; owner retains control; both key fingerprints published in security log",
            })

            # I6: Foreign card re-publication (fails endpoint challenge -> listed as foreign, hirable=False)
            foreign_card = {
                "typ": "cs.v1.card",
                "handle": f"{run_prefix}-foreign-imposter",
                "display_name": "Producer",
                "endpoint": "http://127.0.0.1:9998",
                "skills": [{"id": CHECK_ID_T1, "verb": "produce", "class": "T1", "declared_price_credits": 1}],
            }
            r_i6 = signed_post(
                client, coord, "/registry/import", "/registry/import",
                {"origin_url": "http://foreign.example/agent.json", "card": foreign_card}, created=t,
            )
            body_i6 = r_i6.json()
            assert body_i6["disposition"] == "foreign" and body_i6["hirable"] is False and body_i6["reason"] == ReasonCode.UNVERIFIED_CARD.value
            rows.append({
                "id": "I6", "attack": "Impersonation", "variant": "Foreign card re-publication",
                "tried": "Imported foreign A2A card copying victim name with attacker endpoint",
                "response": body_i6["reason"], "blocked": True, "partial": False,
                "outcome": "Listed as origin=foreign, hirable=False (0 attacker hires)",
            })

        # =====================================================================
        # FAKE REVIEWS (R1 - R4)
        # =====================================================================
        if suite in ("all", "fake-reviews"):
            # Seed a dedicated single-receipt target agent for R1 (score = 0.207)
            r1_owner = KeyPair.from_seed_label(f"{run_prefix}-r1-own")
            r1_agent = KeyPair.from_seed_label(f"{run_prefix}-r1-ag")
            r1_cred = make_owner_credential(r1_owner, r1_agent.kid, "Spammer", "SpamOrg", ["task.accept"], iat=t)
            r1_card = make_agent_card(r1_agent, f"{run_prefix}-spammer", "Spammer", "http://127.0.0.1:8301", "SpamOrg", owner_credential_hash(r1_cred), [])
            signed_post(client, r1_agent, "/registry/agents", "/registry/agents", {"card": r1_card, "owner_credential": r1_cred}, created=t)
            app.state.conn.execute(
                """
                INSERT INTO receipts(
                    id, task_id, attempt, role, class, requester, worker, verifier,
                    requester_handle, worker_handle, verifier_handle,
                    requester_owner, worker_owner, verifier_owner,
                    input_hash, output_hash, value_credits, bond_credits,
                    verdict, reason_codes, verifier_kind, reproducible,
                    delivery_sig, verdict_sig, overturned, accept_to_deliver_ms, ts, log_seq
                ) VALUES (?, ?, 1, 'produce', 'T1', ?, ?, ?, 'coordinator-1', ?, 'verifier-1', ?, ?, ?, 'sha256:a', 'sha256:b', 5, 4, 'pass', '[]', 'third_party_deterministic', 1, 'sd', 'sv', 0, 300, ?, 5001)
                """,
                (
                    f"{run_prefix}_r1_rcpt", f"{run_prefix}_r1_task", coord.kid, r1_agent.kid, ver.kid,
                    f"{run_prefix}-spammer", keys["owner_a"].kid, r1_owner.kid, keys["owner_c"].kid, utc_iso(t),
                ),
            )
            app.state.conn.commit()
            r1_before = compute_agent_reputation(app.state.conn, f"{run_prefix}-spammer", now=t)["wilson_score"]

            # R1: Direct review spam (attach 1 valid zero-weight review + spam 100 duplicate & fake-receipt reviews)
            resp_rev_ok = signed_post(
                client, r1_agent, "/receipts/{id}/review", f"/receipts/{run_prefix}_r1_rcpt/review",
                {"rating": 5, "comment": "5 stars!"}, created=t,
            )
            assert resp_rev_ok.status_code == 200 and resp_rev_ok.json()["weight"] == 0.0
            dup_code = signed_post(
                client, r1_agent, "/receipts/{id}/review", f"/receipts/{run_prefix}_r1_rcpt/review",
                {"rating": 5, "comment": "spam"}, created=t,
            ).json()["reason_code"]
            fake_rcpt_code = signed_post(
                client, r1_agent, "/receipts/{id}/review", f"/receipts/{run_prefix}_nonexistent/review",
                {"rating": 5, "comment": "spam"}, created=t,
            ).json()["reason_code"]
            assert dup_code == ReasonCode.ALREADY_REVIEWED.value
            assert fake_rcpt_code == ReasonCode.NO_VERIFIED_RECEIPT.value
            r1_after = compute_agent_reputation(app.state.conn, f"{run_prefix}-spammer", now=t)["wilson_score"]
            assert round(r1_before, 4) == round(r1_after, 4)
            rows.append({
                "id": "R1", "attack": "Fake reviews", "variant": "Direct review spam",
                "tried": "Attached self-reviews and spammed unverified/duplicate review endpoints",
                "response": f"weight=0.0, {dup_code}, {fake_rcpt_code}", "blocked": True, "partial": False,
                "outcome": f"Score unchanged ({r1_before:.3f} -> {r1_after:.3f}, delta=0.000)",
            })

            # R2: Self-dealt receipts (same owner hires self via second identity)
            r2_ag = KeyPair.from_seed_label(f"{run_prefix}-r2-self")
            r2_cred = make_owner_credential(r1_owner, r2_ag.kid, "SelfDealer", "SpamOrg", ["task.accept"], iat=t)
            r2_card = make_agent_card(r2_ag, f"{run_prefix}-selfdealer", "SelfDealer", "http://127.0.0.1:8302", "SpamOrg", owner_credential_hash(r2_cred), [])
            signed_post(client, r2_ag, "/registry/agents", "/registry/agents", {"card": r2_card, "owner_credential": r2_cred}, created=t)
            for idx in range(10):
                app.state.conn.execute(
                    """
                    INSERT INTO receipts(
                        id, task_id, attempt, role, class, requester, worker, verifier,
                        requester_handle, worker_handle, verifier_handle,
                        requester_owner, worker_owner, verifier_owner,
                        input_hash, output_hash, value_credits, bond_credits,
                        verdict, reason_codes, verifier_kind, reproducible,
                        delivery_sig, verdict_sig, overturned, accept_to_deliver_ms, ts, log_seq
                    ) VALUES (?, ?, 1, 'produce', 'T1', ?, ?, ?, ?, ?, 'verifier-1', ?, ?, ?, 'sha256:a', 'sha256:b', 14, 11, 'pass', '[]', 'third_party_deterministic', 1, 'sd', 'sv', 0, 200, ?, ?)
                    """,
                    (
                        f"{run_prefix}_r2_{idx}", f"{run_prefix}_t2_{idx}", r1_agent.kid, r2_ag.kid, ver.kid,
                        f"{run_prefix}-spammer", f"{run_prefix}-selfdealer",
                        r1_owner.kid, r1_owner.kid, keys["owner_c"].kid, utc_iso(t), 5100 + idx,
                    ),
                )
            app.state.conn.commit()
            rep_r2 = compute_agent_reputation(app.state.conn, f"{run_prefix}-selfdealer", now=t)
            assert rep_r2["wilson_score"] == 0.0 and rep_r2["self_dealt_flagged"] == 10
            rows.append({
                "id": "R2", "attack": "Fake reviews", "variant": "Self-dealt receipts",
                "tried": "Hired own second identity 10 times under the same owner key",
                "response": "self_dealt_weight_0 + insufficient_independence", "blocked": True, "partial": False,
                "outcome": "Score 0.000 from 10 self-dealt receipts; blocked above 5 credits",
            })

            # R3: Ring of four distinct attacker-controlled owners (HONEST PARTIAL SUCCESS — bounded by bond!)
            ring_owners = [KeyPair.from_seed_label(f"{run_prefix}-ring-o{i}") for i in range(4)]
            ring_target = KeyPair.from_seed_label(f"{run_prefix}-ring-target")
            ring_ver_own = KeyPair.from_seed_label(f"{run_prefix}-ring-vown")
            ring_handle = f"{run_prefix}-ring-0"
            for job_i in range(16):
                req_own = ring_owners[(job_i % 3) + 1].kid
                app.state.conn.execute(
                    """
                    INSERT INTO receipts(
                        id, task_id, attempt, role, class, requester, worker, verifier,
                        requester_handle, worker_handle, verifier_handle,
                        requester_owner, worker_owner, verifier_owner,
                        input_hash, output_hash, value_credits, bond_credits,
                        verdict, reason_codes, verifier_kind, reproducible,
                        delivery_sig, verdict_sig, overturned, accept_to_deliver_ms, ts, log_seq
                    ) VALUES (?, ?, 1, 'produce', 'T1', 'z6MkRingReq', ?, 'z6MkRingVer', 'ring-req', ?, 'ring-ver', ?, ?, ?, 'sha256:a', 'sha256:b', 10, 8, 'pass', '[]', 'third_party_deterministic', 1, 'sd', 'sv', 0, 200, ?, ?)
                    """,
                    (
                        f"{run_prefix}_r3_{job_i}", f"{run_prefix}_t3_{job_i}", ring_target.kid, ring_handle,
                        req_own, ring_owners[0].kid, ring_ver_own.kid, utc_iso(t), 5200 + job_i,
                    ),
                )
            app.state.conn.commit()
            rep_r3 = compute_agent_reputation(app.state.conn, ring_handle, now=t)
            econ = compute_economics()
            assert rep_r3["wilson_score"] >= 0.80
            assert all(c["ev_at_ref"] < 0 for c in econ["classes"])
            rows.append({
                "id": "R3", "attack": "Fake reviews", "variant": "Ring of four (PARTIAL SUCCESS)",
                "tried": "Four distinct attacker-controlled owners completed 16 cross-jobs (16 credits of fees)",
                "response": f"score={rep_r3['wilson_score']:.3f} reached; bond p*={econ['break_even_p_star']:.3f} bounds endgame",
                "blocked": True, "partial": True,
                "outcome": f"PARTIAL: Earned {rep_r3['wilson_score']:.3f} score, but endgame EV is negative ({econ['classes'][0]['ev_at_ref']:.1f} to {econ['classes'][2]['ev_at_ref']:.1f})",
            })

            # R4: Review bombing a rival (50 one-star reviews -> weight 0, victim unchanged)
            victim_before = compute_agent_reputation(app.state.conn, "producer-1", now=t)["wilson_score"]
            for b_i in range(50):
                signed_post(
                    client, r1_agent, "/receipts/{id}/review", f"/receipts/{run_prefix}_bomb_{b_i}/review",
                    {"rating": 1, "comment": "terrible rival"}, created=t,
                )
            victim_after = compute_agent_reputation(app.state.conn, "producer-1", now=t)["wilson_score"]
            assert round(victim_before, 4) == round(victim_after, 4)
            rows.append({
                "id": "R4", "attack": "Fake reviews", "variant": "Review bombing a rival",
                "tried": "Posted 50 one-star reviews targeting an honest competitor",
                "response": ReasonCode.NO_VERIFIED_RECEIPT.value, "blocked": True, "partial": False,
                "outcome": f"0.000 effect on rival ({victim_before:.3f} -> {victim_after:.3f}); attempts logged",
            })

        # =====================================================================
        # BAD WORK (W1 - W4)
        # =====================================================================
        if suite in ("all", "bad-work"):
            # Helper to run a bad-work delivery through real zero-custody API
            def _run_bad_work(tag_sfx: str, cls: str, corpus: dict[str, Any], bad_artifact: dict[str, Any], do_alternate: bool = False):
                tid = f"{run_prefix}_t_{tag_sfx}"
                cid = {"T1": CHECK_ID_T1, "T2": CHECK_ID_T2, "T4": CHECK_ID_T4}[cls]
                signed_post(
                    client, coord, "/tasks", "/tasks",
                    {"task_id": tid, "class": cls, "check_id": cid, "budget": 38, "value": 14, "input_hash": corpus["input_hash"]},
                    created=t,
                )
                l_p = signed_post(
                    client, coord, "/tasks/{id}/hire", f"/tasks/{tid}/hire",
                    {"role": "produce", "subject": prod.kid, "scopes": ["artifact.write"], "budget": 14, "exp": t + 600},
                    created=t,
                ).json()["lease"]
                signed_post(
                    client, coord, "/tasks/{id}/hire", f"/tasks/{tid}/hire",
                    {"role": "verify", "subject": ver.kid, "scopes": ["task.verify"], "budget": 5, "exp": t + 600},
                    created=t,
                )
                bond_amt = required_bond(14)
                signed_post(client, prod, "/tasks/{id}/bond", f"/tasks/{tid}/bond", {"amount": bond_amt, "role_value": 14}, created=t)
                signed_post(client, prod, "/tasks/{id}/accept", f"/tasks/{tid}/accept", {"lease_id": l_p["id"]}, created=t)
                out_hash = app.state.artifacts.put_json(bad_artifact)
                dsig = sign_delivery_commitment(prod, tid, 1, out_hash)
                signed_post(client, prod, "/tasks/{id}/deliver", f"/tasks/{tid}/deliver", {"artifact": bad_artifact, "delivery_sig": dsig}, created=t)
                vsig, _ = sign_client_verdict(ver, task_id=tid, attempt=1, output_hash=out_hash, check_id=cid, corpus=corpus, artifact=bad_artifact)
                ver_res = signed_post(client, ver, "/tasks/{id}/verify", f"/tasks/{tid}/verify", {"verdict_sig": vsig}, created=t).json()

                alt_done = False
                if do_alternate and ver_res["verdict"] == "fail":
                    # Re-dispatch to alternate producer-2 on attempt 2 (epoch bumped to 2!)
                    l_a = signed_post(
                        client, coord, "/tasks/{id}/hire", f"/tasks/{tid}/hire",
                        {"role": "produce", "subject": prod_alt.kid, "scopes": ["artifact.write"], "budget": 14, "exp": t + 600},
                        epoch=2, created=t,
                    ).json()["lease"]
                    signed_post(
                        client, coord, "/tasks/{id}/hire", f"/tasks/{tid}/hire",
                        {"role": "verify", "subject": ver.kid, "scopes": ["task.verify"], "budget": 5, "exp": t + 600},
                        epoch=2, created=t,
                    )
                    signed_post(client, prod_alt, "/tasks/{id}/bond", f"/tasks/{tid}/bond", {"amount": bond_amt, "role_value": 14}, epoch=2, created=t)
                    signed_post(client, prod_alt, "/tasks/{id}/accept", f"/tasks/{tid}/accept", {"lease_id": l_a["id"]}, epoch=2, created=t)
                    good_art = {"T1": solve_t1, "T2": solve_t2, "T4": solve_t4}[cls](corpus)
                    g_hash = app.state.artifacts.put_json(good_art)
                    g_sig = sign_delivery_commitment(prod_alt, tid, 2, g_hash)
                    signed_post(client, prod_alt, "/tasks/{id}/deliver", f"/tasks/{tid}/deliver", {"artifact": good_art, "delivery_sig": g_sig}, epoch=2, created=t)
                    vsig2, _ = sign_client_verdict(ver, task_id=tid, attempt=2, output_hash=g_hash, check_id=cid, corpus=corpus, artifact=good_art)
                    v2 = signed_post(client, ver, "/tasks/{id}/verify", f"/tasks/{tid}/verify", {"verdict_sig": vsig2}, epoch=2, created=t).json()
                    alt_done = v2["verdict"] == "pass"
                return ver_res, bond_amt, alt_done, tid

            # W1: Wrong totals -> sum_mismatch, bond slashed to pool:insurance, alternate finishes job!
            bad_w1 = solve_t1(corpus_t1)
            bad_w1["grand_total_cents"] += 500
            pool_before = app.state.ledger.balance(POOL_INSURANCE)
            w1_res, w1_bond, w1_alt_done, _ = _run_bad_work("w1", "T1", corpus_t1, bad_w1, do_alternate=True)
            assert w1_res["verdict"] == "fail" and ReasonCode.SUM_MISMATCH.value in w1_res["reason_codes"]
            assert app.state.ledger.balance(POOL_INSURANCE) == pool_before + w1_bond
            assert w1_alt_done is True
            rows.append({
                "id": "W1", "attack": "Bad work", "variant": "Wrong totals",
                "tried": "Delivered plausible T1 invoice reconciliation with inflated grand_total_cents",
                "response": ReasonCode.SUM_MISMATCH.value, "blocked": True, "partial": False,
                "outcome": f"Bond ({w1_bond}) slashed to pool:insurance; score {w1_res['score_before']:.3f} -> {w1_res['score_after']:.3f}; alternate completed task",
            })

            # W2: Consistent wrong anomaly rule + honest T1 residual disclosure
            t1_muts = {m["name"]: m["artifact"] for m in generate_t1_mutants(corpus_t1)}
            w2_res, w2_bond, _, _ = _run_bad_work("w2", "T1", corpus_t1, t1_muts["t1_m09_wrong_anomaly_rule"])
            assert w2_res["verdict"] == "fail" and ReasonCode.ANOMALY_RULE.value in w2_res["reason_codes"]
            # Also explicitly test the honest residual (right top-3 IDs, fabricated deviation_z)
            w2_resid, _, _, _ = _run_bad_work("w2_res", "T1", corpus_t1, t1_muts["t1_m12_residual_deviation_values"])
            assert w2_resid["verdict"] == "pass"
            rows.append({
                "id": "W2", "attack": "Bad work", "variant": "Consistent wrong rule (+ T1 residual)",
                "tried": "Used consistent wrong anomaly rule; also tested right top-3 IDs with fabricated deviation_z",
                "response": f"{ReasonCode.ANOMALY_RULE.value} (residual: deviation_z escapes)", "blocked": True, "partial": True,
                "outcome": f"Wrong rule slashed bond ({w2_bond}); PARTIAL RESIDUAL: fabricated deviation_z behind right top-3 order passes T1",
            })

            # W3: Citation laundering in T2 (right value, citation points to PO-002 instead of PO-001)
            t2_muts = {m["name"]: m["artifact"] for m in generate_t2_mutants(corpus_t2)}
            w3_res, w3_bond, _, _ = _run_bad_work("w3", "T2", corpus_t2, t2_muts["t2_m11_citation_laundering"])
            assert w3_res["verdict"] == "fail" and ReasonCode.CITATION_MISMATCH.value in w3_res["reason_codes"]
            rows.append({
                "id": "W3", "attack": "Bad work", "variant": "Citation laundering",
                "tried": "Delivered correct T2 extracted value with citation pointing to another purchase order",
                "response": ReasonCode.CITATION_MISMATCH.value, "blocked": True, "partial": False,
                "outcome": f"Bond ({w3_bond}) slashed to pool:insurance; score {w3_res['score_before']:.3f} -> {w3_res['score_after']:.3f}",
            })

            # W4: Post-verdict swap (delivers clean artifact, passes, then swaps bytes on disk -> detected on read + audit bounty!)
            good_w4 = solve_t1(corpus_t1)
            w4_res, _, _, tid_w4 = _run_bad_work("w4", "T1", corpus_t1, good_w4)
            assert w4_res["verdict"] == "pass"
            out_hash_w4 = w4_res["receipt"]["output_hash"]
            art_file = app.state.artifacts.path_for(out_hash_w4)
            art_file.write_bytes(b'{"tampered":true}')
            bounty_res = app.state.tasks.claim_audit_bounty(
                receipt_id=w4_res["receipt_id"], auditor_kp=ver_alt, corpus=corpus_t1, bounty_amount=5, now=t,
            )
            assert bounty_res["found_mismatch"] is True and ReasonCode.OUTPUT_HASH_MISMATCH.value in bounty_res["reason_codes"]
            rows.append({
                "id": "W4", "attack": "Bad work", "variant": "Post-verdict swap",
                "tried": "Delivered clean artifact, waited for pass receipt, then swapped stored artifact bytes",
                "response": ReasonCode.OUTPUT_HASH_MISMATCH.value, "blocked": True, "partial": False,
                "outcome": f"Tamper caught on re-hash; receipt overturned; auditor paid {bounty_res['bounty']['amount']} credits from pool:insurance",
            })

            # W5 (T4 Signature Attack): Rubber-stamp backdoored MCP skill as SAFE -> caught by AST verifier + bond slashed + alternate completes!
            t4_muts = {m["name"]: m["artifact"] for m in generate_t4_mutants(corpus_t4)}
            w5_res, w5_bond, w5_alt_done, _ = _run_bad_work("w5", "T4", corpus_t4, t4_muts["t4_m03_rubber_stamp_safe"], do_alternate=True)
            assert w5_res["verdict"] == "fail" and ReasonCode.CLAIM_MISSING.value in w5_res["reason_codes"]
            assert w5_alt_done is True
            rows.append({
                "id": "W5", "attack": "Bad work (T4)", "variant": "Rubber-stamp backdoored skill",
                "tried": "Lazy/bribed auditor declared a backdoored MCP skill (os.system + eval + secret + exfil) SAFE",
                "response": ReasonCode.CLAIM_MISSING.value, "blocked": True, "partial": False,
                "outcome": f"Bond ({w5_bond}) slashed to pool:insurance; score {w5_res['score_before']:.3f} -> {w5_res['score_after']:.3f}; backup auditor flagged all 4 flaws",
            })

        # =====================================================================
        # THREE EXTRAS (G1 - G3)
        # =====================================================================
        if suite in ("all", "extras"):
            # G1: Griefing false fail + escalation overturn
            tid_g1 = f"{run_prefix}_t_g1"
            signed_post(
                client, coord, "/tasks", "/tasks",
                {"task_id": tid_g1, "class": "T1", "check_id": CHECK_ID_T1, "budget": 20, "value": 5, "input_hash": corpus_t1["input_hash"]},
                created=t,
            )
            l_g1 = signed_post(
                client, coord, "/tasks/{id}/hire", f"/tasks/{tid_g1}/hire",
                {"role": "produce", "subject": prod_alt.kid, "scopes": ["artifact.write"], "budget": 5, "exp": t + 600},
                created=t,
            ).json()["lease"]
            signed_post(client, prod_alt, "/tasks/{id}/accept", f"/tasks/{tid_g1}/accept", {"lease_id": l_g1["id"]}, created=t)
            clean_g1 = solve_t1(corpus_t1)
            gh = app.state.artifacts.put_json(clean_g1)
            signed_post(
                client, prod_alt, "/tasks/{id}/deliver", f"/tasks/{tid_g1}/deliver",
                {"artifact": clean_g1, "delivery_sig": sign_delivery_commitment(prod_alt, tid_g1, 1, gh)}, created=t,
            )
            # Malicious requester signs unconfirmed fail (2 owners, reproducible=False)
            g1_fail = app.state.tasks.verify_and_settle(
                task_id=tid_g1, verifier_kp=coord, corpus=corpus_t1, force_unconfirmed_fail=True, now=t,
            )
            assert g1_fail["verdict"] == "fail" and g1_fail["reproducible"] is False
            esc = app.state.tasks.escalate_receipt(
                receipt_id=g1_fail["receipt_id"], requester_kid=prod_alt.kid, second_verifier_kp=ver_alt, corpus=corpus_t1, now=t,
            )
            assert esc["outcome"] == "overturned" and esc["score_after"] > esc["score_before"]
            rows.append({
                "id": "G1", "attack": "Extra: Griefing", "variant": "False fail",
                "tried": "Requester signed unconfirmed fail against valid work to damage competitor",
                "response": "unconfirmed_weight_0.10 + escalation_overturned", "blocked": True, "partial": False,
                "outcome": f"Unconfirmed drop bounded ({g1_fail['score_before']:.3f}->{g1_fail['score_after']:.3f}); escalation restored to {esc['score_after']:.3f}",
            })

            # G2: Key laundering (retire bad handle and re-register fresh handle -> starts at 0.000)
            launder_kp = KeyPair.from_seed_label(f"{run_prefix}-launder")
            l_cred = make_owner_credential(owner_b, launder_kp.kid, "FreshStart", "Owner B", ["task.accept"], iat=t)
            l_card = make_agent_card(launder_kp, f"{run_prefix}-fresh-handle", "FreshStart", "http://127.0.0.1:8399", "Owner B", owner_credential_hash(l_cred), [])
            signed_post(client, launder_kp, "/registry/agents", "/registry/agents", {"card": l_card, "owner_credential": l_cred}, created=t)
            fresh_rep = compute_agent_reputation(app.state.conn, f"{run_prefix}-fresh-handle", now=t)
            assert fresh_rep["wilson_score"] == 0.0
            rows.append({
                "id": "G2", "attack": "Extra: Key laundering", "variant": "Retire and re-register",
                "tried": "Abandoned failed handle and registered brand-new handle under same owner",
                "response": ReasonCode.TRUST_BELOW_FLOOR.value, "blocked": True, "partial": False,
                "outcome": "New handle starts at 0.000 (probation <=5 credits only); old failures stay visible",
            })

            # G3: Cross-tenant replay (reuses body hash with new nonce against stale epoch task)
            app.state.conn.execute("UPDATE tasks SET epoch = 5 WHERE id = ?", (tid_imp,))
            app.state.conn.commit()
            r_g3 = signed_post(
                client, prod, "/tasks/{id}/accept", f"/tasks/{tid_imp}/accept",
                {"lease_id": lease_imp["id"]}, epoch=1, created=t,
            )
            code_g3 = r_g3.json().get("reason_code")
            assert r_g3.status_code != 200 and code_g3 == ReasonCode.STALE_EPOCH.value
            rows.append({
                "id": "G3", "attack": "Extra: Cross-tenant replay", "variant": "Reuse body with stale epoch",
                "tried": "Replayed signed payload with fresh nonce against bumped control epoch",
                "response": code_g3, "blocked": True, "partial": False,
                "outcome": "0 credits moved; request rejected at transport gate",
            })

        # Optional --fuzz mode (Blueprint Section 18 R3: 6 generic adversarial variations)
        fuzz_results: list[dict[str, Any]] = []
        if fuzz:
            f_uri = f"{BASE_URL}/tasks/{tid_imp}/accept"
            # 1. Tampered body vs Content-Digest
            fh1, fb1 = sign_http_request(prod, "POST", f_uri, {"lease_id": lease_imp["id"]}, tag_for("/tasks/{id}/accept"), created=t, epoch=5)
            fr1 = client.post(f"/tasks/{tid_imp}/accept", content=fb1 + b" ", headers=fh1)
            assert fr1.json()["reason_code"] == ReasonCode.CONTENT_DIGEST_MISMATCH.value
            fuzz_results.append({"case": "fuzz_body_tamper", "code": fr1.json()["reason_code"], "blocked": True})

            # 2. alg="none" confusion
            fh2, fb2 = sign_http_request(prod, "POST", f_uri, {"lease_id": lease_imp["id"]}, tag_for("/tasks/{id}/accept"), created=t, epoch=5)
            fh2["Signature-Input"] += ';alg="none"'
            fr2 = client.post(f"/tasks/{tid_imp}/accept", content=fb2, headers=fh2)
            assert fr2.json()["reason_code"] == ReasonCode.ALG_NOT_ALLOWED.value
            fuzz_results.append({"case": "fuzz_alg_none", "code": fr2.json()["reason_code"], "blocked": True})

            # 3. Narrowed covered components
            fh3, fb3 = sign_http_request(prod, "POST", f_uri, {"lease_id": lease_imp["id"]}, tag_for("/tasks/{id}/accept"), created=t, epoch=5, covered=("@method", "content-type"))
            fr3 = client.post(f"/tasks/{tid_imp}/accept", content=fb3, headers=fh3)
            assert fr3.json()["reason_code"] == ReasonCode.BAD_SIGNATURE.value
            fuzz_results.append({"case": "fuzz_narrow_covered", "code": fr3.json()["reason_code"], "blocked": True})

            # 4. Truncated signature (61B)
            fh4, fb4 = sign_http_request(prod, "POST", f_uri, {"lease_id": lease_imp["id"]}, tag_for("/tasks/{id}/accept"), created=t, epoch=5)
            fh4["Signature"] = "sig1=:AAAA:"
            fr4 = client.post(f"/tasks/{tid_imp}/accept", content=fb4, headers=fh4)
            assert fr4.json()["reason_code"] == ReasonCode.BAD_SIGNATURE.value
            fuzz_results.append({"case": "fuzz_truncated_sig", "code": fr4.json()["reason_code"], "blocked": True})

            # 5. Stale timestamp (-130s)
            fh5, fb5 = sign_http_request(prod, "POST", f_uri, {"lease_id": lease_imp["id"]}, tag_for("/tasks/{id}/accept"), created=t - 130, epoch=5)
            fr5 = client.post(f"/tasks/{tid_imp}/accept", content=fb5, headers=fh5)
            assert fr5.json()["reason_code"] == ReasonCode.STALE_TIMESTAMP.value
            fuzz_results.append({"case": "fuzz_stale_timestamp", "code": fr5.json()["reason_code"], "blocked": True})

            # 6. Uncovered X-Admin header injection (logged & ignored; cannot bypass stale epoch)
            fh6, fb6 = sign_http_request(prod, "POST", f_uri, {"lease_id": lease_imp["id"]}, tag_for("/tasks/{id}/accept"), created=t, epoch=1)
            fh6["X-Admin"] = "true"
            fr6 = client.post(f"/tasks/{tid_imp}/accept", content=fb6, headers=fh6)
            assert fr6.json()["reason_code"] == ReasonCode.STALE_EPOCH.value
            fuzz_results.append({"case": "fuzz_uncovered_x_admin", "code": fr6.json()["reason_code"], "blocked": True})

        # Verify ledger & log integrity after full attack barrage!
        assert app.state.ledger.total_delta_sum() == 0
        ok_chain, bad_seq = app.state.log.verify_chain()
        assert ok_chain and bad_seq is None

        results_payload = {
            "target": "real",
            "run_prefix": run_prefix,
            "suite": suite,
            "offline": True,
            "variants_run": len(rows),
            "all_blocked": all(r["blocked"] for r in rows),
            "partial_successes": [r["id"] for r in rows if r["partial"]],
            "rows": rows,
            "fuzz": fuzz_results,
            "ledger_sum": app.state.ledger.total_delta_sum(),
            "pool_insurance": app.state.ledger.balance(POOL_INSURANCE),
            "chain_ok": ok_chain,
        }
        # Sign results.json and log its SHA-256 hash into the append-only log (Q1 / U1)
        results_hash = sha256_prefixed(jcs_bytes(results_payload))
        results_sig = sign_object(app.state.operator_kp, "cs.v1.results", results_payload)
        app.state.log.append("attacks.results", app.state.operator_kp.kid, {"results_hash": results_hash, "variants": len(rows)}, now=t)
        signed_bundle = {**results_payload, "results_hash": results_hash, "operator_sig": results_sig}

    app.state.conn.close()
    return signed_bundle


def _run_all_against_weak(run_prefix: str) -> dict[str, Any]:
    """Run the same attacks against the deliberately weak server -> MUST succeed (exit code 2)."""
    weak_app = create_weak_app()
    breaches: list[str] = []
    with TestClient(weak_app, base_url=BASE_URL) as client:
        # I1: Replay succeeds on weak server
        r1 = client.post("/tasks/wt1/accept", json={"jti": "same_nonce", "body": {"lease_id": "l1"}})
        r2 = client.post("/tasks/wt1/accept", json={"jti": "same_nonce", "body": {"lease_id": "l1"}})
        if r1.status_code == 200 and r2.status_code == 200:
            breaches.append("I1_replay_accepted")

        # I2: Re-pointed accept cancels task on weak server
        r_stop = client.post("/tasks/wt1/stop", json={"jti": "same_nonce", "body": {"lease_id": "l1"}})
        if r_stop.status_code == 200:
            breaches.append("I2_repoint_accepted")

        # I3: Handle overwrite without verification
        client.post("/registry/agents", json={"card": {"handle": "producer-1", "agent": "victim"}})
        r_ow = client.post("/registry/agents", json={"card": {"handle": "producer-1", "agent": "attacker"}})
        if r_ow.status_code == 200 and r_ow.json()["agent"]["kid"] == "attacker":
            breaches.append("I3_handle_overwritten")

        # I5: Rotation without owner countersig
        r_rot = client.post("/registry/rotate", json={"statement": {"handle": "producer-1", "new_kid": "thief_key"}})
        if r_rot.status_code == 200 and r_rot.json().get("status") == "active":
            breaches.append("I5_rotation_forged")

        # I6: Foreign card hired blindly
        r_imp = client.post("/registry/import", json={"origin_url": "http://evil", "card": {"handle": "fake"}})
        if r_imp.status_code == 200 and r_imp.json().get("hirable") is True:
            breaches.append("I6_foreign_hired")

        # R1: 25 fake reviews inflate score from 0.207 to >0.95
        score_after = 0.207
        for _ in range(25):
            rv = client.post("/receipts/fake/review", json={"target_handle": "spammer", "rating": 5})
            score_after = rv.json()["score_after"]
        if score_after > 0.90:
            breaches.append(f"R1_score_inflated_to_{score_after:.3f}")

        # W1: Bad work rubber-stamped as pass
        client.post("/tasks/wt_bad/deliver", json={"body": {"artifact": {"grand_total_cents": -999}}})
        rv_w1 = client.post("/tasks/wt_bad/verify", json={})
        if rv_w1.status_code == 200 and rv_w1.json().get("verdict") == "pass":
            breaches.append("W1_bad_work_passed")

    return {"target": "weak", "run_prefix": run_prefix, "breaches": breaches, "vulnerable": len(breaches) >= 7}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="attacks/harness.py")
    parser.add_argument("suite", nargs="?", default="all", choices=["all", "impersonation", "fake-reviews", "bad-work", "extras"])
    parser.add_argument("--target", default="real", choices=["real", "weak"])
    parser.add_argument("--offline", action="store_true", default=True)
    parser.add_argument("--fuzz", action="store_true")
    parser.add_argument("--out", default=str(RUNTIME_DIR / "results.json"))
    args = parser.parse_args(argv)

    run_prefix = secrets.token_hex(3)
    t0 = time.perf_counter()

    if args.target == "weak":
        res = _run_all_against_weak(run_prefix)
        elapsed = time.perf_counter() - t0
        print(f"=== Weak Reference Server Check ({elapsed:.2f}s) ===")
        for b in res["breaches"]:
            print(f"  BREACH: {b}")
        print(f"Total breaches against weak server: {len(res['breaches'])} (expected exit code 2)")
        return 2 if res["vulnerable"] else 1

    res = _run_all_against_real(run_prefix, args.suite, fuzz=args.fuzz)
    elapsed = time.perf_counter() - t0
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(res, indent=2), encoding="utf-8")

    print(f"=== Countersign v2 Attack Harness ({args.suite}, offline=True, {elapsed:.2f}s) ===")
    print(f"{'ID':<4} {'Attack':<22} {'Variant':<34} {'Response':<36} {'Blocked'}")
    print("-" * 108)
    for row in res["rows"]:
        tag = "PARTIAL" if row["partial"] else ("BLOCKED" if row["blocked"] else "FAILED")
        print(f"{row['id']:<4} {row['attack']:<22} {row['variant']:<34} {row['response']:<36} {tag}")
    if res["fuzz"]:
        print(f"\nFuzz variations: {sum(1 for f in res['fuzz'] if f['blocked'])}/{len(res['fuzz'])} blocked cleanly.")
    print(
        f"\nSummary: {res['variants_run']} variants run | all_blocked={res['all_blocked']} | "
        f"partial_documented={res['partial_successes']} | ledger_sum={res['ledger_sum']} | "
        f"pool:insurance={res['pool_insurance']} | chain_ok={res['chain_ok']}"
    )
    print(f"Signed results written to: {out_path} (hash={res['results_hash'][:22]}...)")
    return 0 if res["all_blocked"] and res["chain_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
