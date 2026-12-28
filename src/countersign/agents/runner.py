"""Scripted 3-agent offline orchestrator for T1, T2, T3, and T4 (Blueprint Sections 12.3, 13.8, 21.5).

Runs coordinator, producer (plus alternate), and verifier with distinct owner keys
against the real Countersign v2 Network API using RFC 9421 signed HTTP requests and
zero-custody client-side verdict signing.
"""

from __future__ import annotations

import json
import sqlite3
import warnings
from pathlib import Path
from typing import Any

import httpx

warnings.filterwarnings("ignore", message=".*starlette.testclient.*")
from fastapi.testclient import TestClient

from countersign.checks import (
    ALL_TASK_CLASSES,
    CHECK_ID_T1,
    CHECK_ID_T2,
    CHECK_ID_T3,
    CHECK_ID_T4,
    check_id_for_class,
    corpus_for_class,
    run_check,
    solve_for_class,
)
from countersign.config import DEFAULT_ARTIFACTS_DIR, DEFAULT_DB_PATH, DEFAULT_KEYS_DIR
from countersign.crypto import KeyPair
from countersign.db import reset_runtime
from countersign.identity import (
    RegistryService,
    make_agent_card,
    make_owner_credential,
    now_ts,
    owner_credential_hash,
    utc_iso,
)
from countersign.ledger import POOL_INSURANCE, LedgerService, required_bond
from countersign.server import create_app
from countersign.tasks import sign_delivery_commitment, sign_verdict_payload
from countersign.transport import sign_http_request, tag_for

BASE_URL = "http://127.0.0.1:8080"


def _all_skills(verb: str, price: int, p95_ms: int) -> list[dict[str, Any]]:
    return [
        {"id": CHECK_ID_T1, "verb": verb, "class": "T1", "declared_price_credits": price, "declared_p95_ms": p95_ms},
        {"id": CHECK_ID_T2, "verb": verb, "class": "T2", "declared_price_credits": price, "declared_p95_ms": p95_ms},
        {"id": CHECK_ID_T3, "verb": verb, "class": "T3", "declared_price_credits": price, "declared_p95_ms": p95_ms},
        {"id": CHECK_ID_T4, "verb": verb, "class": "T4", "declared_price_credits": price, "declared_p95_ms": p95_ms},
    ]


def signed_post(
    client: httpx.Client,
    kp: KeyPair,
    endpoint_template: str,
    path: str,
    payload: dict[str, Any],
    *,
    epoch: int = 1,
    created: int | None = None,
    nonce: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> httpx.Response:
    uri = f"{BASE_URL}{path}"
    headers, raw = sign_http_request(
        kp,
        "POST",
        uri,
        payload,
        tag_for(endpoint_template),
        nonce=nonce,
        created=created,
        epoch=epoch,
        extra_headers=extra_headers,
    )
    return client.post(path, content=raw, headers=headers)


def sign_client_verdict(
    ver_kp: KeyPair,
    *,
    task_id: str,
    attempt: int,
    output_hash: str,
    check_id: str,
    corpus: Any,
    artifact: dict[str, Any],
) -> tuple[str, dict[str, Any]]:
    """Client-side deterministic check + Ed25519 verdict signature (zero server key custody!)."""
    res = run_check(check_id, corpus, artifact)
    verdict_str = "pass" if res.passed else "fail"
    sig = sign_verdict_payload(
        ver_kp,
        task_id,
        attempt,
        output_hash,
        verdict_str,
        list(res.reason_codes),
        list(res.checks_run),
        True,
    )
    return sig, {
        "verdict": verdict_str,
        "reason_codes": list(res.reason_codes),
        "checks_run": list(res.checks_run),
        "reproducible": True,
    }


def demo_keypairs() -> dict[str, KeyPair]:
    """Deterministic demo keypairs persisted outside git in .runtime/keys/ (0600)."""
    return {
        "owner_a": KeyPair.from_seed_label("demo-owner-a"),
        "owner_b": KeyPair.from_seed_label("demo-owner-b"),
        "owner_c": KeyPair.from_seed_label("demo-owner-c"),
        "owner_d": KeyPair.from_seed_label("demo-owner-d"),
        "owner_e": KeyPair.from_seed_label("demo-owner-e"),
        "coordinator": KeyPair.from_seed_label("demo-coordinator"),
        "producer": KeyPair.from_seed_label("demo-producer"),
        "producer_alt": KeyPair.from_seed_label("demo-producer-alt"),
        "verifier": KeyPair.from_seed_label("demo-verifier"),
        "verifier_alt": KeyPair.from_seed_label("demo-verifier-alt"),
    }


def seed_network(
    app,
    client: httpx.Client,
    *,
    keys_dir: Path = DEFAULT_KEYS_DIR,
    now: int | None = None,
) -> dict[str, KeyPair]:
    """Generate deterministic local keys (0600), register 3+ agents with distinct owners, and seed probes/credits."""
    t = now if now is not None else now_ts()
    keys = demo_keypairs()
    keys_dir.mkdir(parents=True, exist_ok=True)
    for name, kp in keys.items():
        kp.save(keys_dir / f"{name}.key")

    roster = [
        ("coordinator-1", "Coordinator", "owner_a", "Owner A", "coordinator", "coordinate", 0, 100, "http://127.0.0.1:8101"),
        ("producer-1", "Producer", "owner_b", "Owner B", "producer", "produce", 14, 650, "http://127.0.0.1:8102"),
        ("producer-2", "Producer Alt", "owner_d", "Owner D", "producer_alt", "produce", 14, 780, "http://127.0.0.1:8104"),
        ("verifier-1", "Verifier", "owner_c", "Owner C", "verifier", "verify", 5, 300, "http://127.0.0.1:8103"),
        ("verifier-2", "Verifier Alt", "owner_e", "Owner E", "verifier_alt", "verify", 5, 350, "http://127.0.0.1:8105"),
    ]
    all_scopes = ["task.accept", "artifact.write", "input.read", "task.verify", "tool.read_csv", "tool.ast_scan"]

    for handle, dname, own_key, own_label, ag_key, verb, price, p95, ep in roster:
        owner_kp = keys[own_key]
        ag_kp = keys[ag_key]
        cred = make_owner_credential(owner_kp, ag_kp.kid, dname, own_label, all_scopes, spend_cap_credits=200, iat=t)
        card = make_agent_card(
            ag_kp,
            handle=handle,
            display_name=dname,
            endpoint=ep,
            owner_label=own_label,
            credential_hash=owner_credential_hash(cred),
            skills=_all_skills(verb, price, p95),
        )
        resp = signed_post(
            client,
            ag_kp,
            "/registry/agents",
            "/registry/agents",
            {"card": card, "owner_credential": cred},
            created=t,
        )
        assert resp.status_code == 200, f"Register {handle} failed: {resp.text}"

    conn: sqlite3.Connection = app.state.conn
    ledger: LedgerService = app.state.ledger
    reg: RegistryService = app.state.registry
    reg_kp: KeyPair = app.state.registry_kp

    ledger.fund_account(f"owner:{keys['owner_a'].kid}", 1000, now=t)
    ledger.fund_account(f"agent:{keys['producer'].kid}", 200, now=t)
    ledger.fund_account(f"agent:{keys['producer_alt'].kid}", 200, now=t)
    ledger.fund_account(f"agent:{keys['verifier'].kid}", 50, now=t)
    ledger.fund_account(f"agent:{keys['verifier_alt'].kid}", 50, now=t)

    ts_str = utc_iso(t - 86400)
    for idx, (ag_key, own_key, handle, price, lat) in enumerate(
        [
            ("producer", "owner_b", "producer-1", 14, 520),
            ("producer_alt", "owner_d", "producer-2", 14, 720),
        ]
    ):
        req_owners = (keys["owner_a"].kid, keys["owner_e"].kid)
        for r_i in range(4):
            seq_num = 1000 + idx * 10 + r_i
            conn.execute(
                """
                INSERT INTO receipts(
                    id, task_id, attempt, role, class, requester, worker, verifier,
                    requester_handle, worker_handle, verifier_handle,
                    requester_owner, worker_owner, verifier_owner,
                    input_hash, output_hash, value_credits, bond_credits,
                    verdict, reason_codes, verifier_kind, reproducible,
                    delivery_sig, verdict_sig, overturned, accept_to_deliver_ms, ts, log_seq
                ) VALUES (?, ?, 1, 'produce', 'T1', ?, ?, ?, 'coordinator-1', ?, 'verifier-1', ?, ?, ?, 'sha256:seed', 'sha256:seedout', ?, 11, 'pass', '[]', 'third_party_deterministic', 1, 'seed_sigd', 'seed_sigv', 0, ?, ?, ?)
                """,
                (
                    f"r_seed_{handle}_{r_i}",
                    f"t_seed_{handle}_{r_i}",
                    keys["coordinator"].kid,
                    keys[ag_key].kid,
                    keys["verifier"].kid,
                    handle,
                    req_owners[r_i % 2],
                    keys[own_key].kid,
                    keys["owner_c"].kid,
                    price,
                    lat,
                    ts_str,
                    seq_num,
                ),
            )
    conn.commit()

    # Pass 3/3 registry probes across T1, T2, T3, T4 for producers & brand-new verifiers
    for ag_key in ("producer", "producer_alt", "verifier", "verifier_alt"):
        for cid in (CHECK_ID_T1, CHECK_ID_T2, CHECK_ID_T3, CHECK_ID_T4):
            for c_idx in range(3):
                reg.record_probe(reg_kp, keys[ag_key].kid, cid, f"probe_{c_idx}", True, now=t)

    return keys


def run_task_class_demo(
    app,
    client: httpx.Client,
    keys: dict[str, KeyPair],
    task_class: str,
    *,
    task_id: str | None = None,
    producer_value: int = 14,
    verifier_value: int = 5,
    sabotage: bool = False,
    now: int | None = None,
) -> dict[str, Any]:
    """Run one complete 3-agent task (T1, T2, T3, or T4) over signed RFC 9421 HTTP.

    When `sabotage=True`, the primary producer delivers bad work (e.g. rubber-stamping a backdoored
    skill on T4 or inflating totals on T1), the independent verifier signs a fail verdict, the bond
    slashes to `pool:insurance`, and the coordinator automatically hires the pre-planned alternate
    to complete attempt=2!
    """
    t = now if now is not None else now_ts()
    corpus = corpus_for_class(task_class)
    cid = check_id_for_class(task_class)
    coord = keys["coordinator"]
    tid = task_id or f"t_demo_{task_class.lower()}"
    budget = (producer_value * 2 + verifier_value + 5) if sabotage else (producer_value + verifier_value + 6)

    # 1. task.request
    r_create = signed_post(
        client,
        coord,
        "/tasks",
        "/tasks",
        {
            "task_id": tid,
            "class": task_class,
            "check_id": cid,
            "budget": budget,
            "value": producer_value,
            "deadline": "2026-12-28T19:00:00Z",
            "input_hash": corpus["input_hash"],
        },
        created=t,
    )
    assert r_create.status_code == 200, r_create.text

    # 2. plan (autonomous discovery with 3 distinct owners + pre-recorded alternates)
    r_plan = signed_post(
        client,
        coord,
        "/tasks/{id}/plan",
        f"/tasks/{tid}/plan",
        {"producer_value": producer_value, "verifier_value": verifier_value},
        created=t,
    )
    if r_plan.status_code != 200:
        err_body = r_plan.json()
        raise ValueError(err_body.get("detail") or err_body.get("reason_code") or r_plan.text)
    plan = r_plan.json()["plan"]
    chosen_prod_kid = plan["roles"]["produce"]["chosen"]["kid"]
    chosen_ver_kid = plan["roles"]["verify"]["chosen"]["kid"]
    alt_prod_info = plan["roles"]["produce"]["alternate"]
    prod_kp = next(kp for kp in keys.values() if kp.kid == chosen_prod_kid)
    ver_kp = next(kp for kp in keys.values() if kp.kid == chosen_ver_kid)

    scope_tool = "tool.ast_scan" if task_class == "T4" else "tool.read_csv"

    def _execute_attempt(worker_kp: KeyPair, attempt_num: int, epoch_num: int, do_bad: bool) -> dict[str, Any]:
        r_lp = signed_post(
            client,
            coord,
            "/tasks/{id}/hire",
            f"/tasks/{tid}/hire",
            {
                "role": "produce",
                "subject": worker_kp.kid,
                "scopes": ["artifact.write", f"input.read:{corpus['input_hash']}", scope_tool],
                "budget": producer_value,
                "exp": t + 600,
            },
            epoch=epoch_num,
            created=t,
        )
        assert r_lp.status_code == 200, r_lp.text
        prod_lease = r_lp.json()["lease"]

        r_lv = signed_post(
            client,
            coord,
            "/tasks/{id}/hire",
            f"/tasks/{tid}/hire",
            {
                "role": "verify",
                "subject": ver_kp.kid,
                "scopes": ["task.verify"],
                "budget": verifier_value,
                "exp": t + 600,
            },
            epoch=epoch_num,
            created=t,
        )
        assert r_lv.status_code == 200, r_lv.text

        bond_amt = required_bond(producer_value)
        r_bond = signed_post(
            client,
            worker_kp,
            "/tasks/{id}/bond",
            f"/tasks/{tid}/bond",
            {"amount": bond_amt, "role_value": producer_value},
            epoch=epoch_num,
            created=t,
        )
        assert r_bond.status_code == 200, r_bond.text

        r_acc = signed_post(
            client,
            worker_kp,
            "/tasks/{id}/accept",
            f"/tasks/{tid}/accept",
            {"lease_id": prod_lease["id"]},
            epoch=epoch_num,
            created=t,
        )
        assert r_acc.status_code == 200, r_acc.text

        r_tool = signed_post(
            client,
            worker_kp,
            "/tasks/{id}/tool",
            f"/tasks/{tid}/tool",
            {"lease_id": prod_lease["id"], "scope": scope_tool, "action_payload": {"input_hash": corpus["input_hash"]}},
            epoch=epoch_num,
            created=t,
        )
        assert r_tool.status_code == 200, r_tool.text

        artifact = solve_for_class(task_class, corpus)
        if do_bad:
            if task_class == "T4":
                # Rubber-stamp backdoored MCP skill as safe!
                artifact["findings"] = []
                artifact["finding_count"] = 0
                artifact["safe_to_install"] = True
            elif task_class == "T1":
                artifact["grand_total_cents"] += 500
            elif task_class == "T2":
                artifact["records"][0]["total_usd"]["citation"]["doc_id"] = "PO-002"
            elif task_class == "T3":
                artifact["claims"][0]["value"] = "$9.9M"

        out_hash = app.state.artifacts.put_json(artifact)
        deliv_sig = sign_delivery_commitment(worker_kp, tid, attempt_num, out_hash)
        r_del = signed_post(
            client,
            worker_kp,
            "/tasks/{id}/deliver",
            f"/tasks/{tid}/deliver",
            {"artifact": artifact, "delivery_sig": deliv_sig, "accept_to_deliver_ms": 420},
            epoch=epoch_num,
            created=t,
        )
        assert r_del.status_code == 200, r_del.text

        # Zero-custody client-side verdict signing by verifier agent!
        v_sig, _ = sign_client_verdict(
            ver_kp,
            task_id=tid,
            attempt=attempt_num,
            output_hash=out_hash,
            check_id=cid,
            corpus=corpus,
            artifact=artifact,
        )
        r_ver = signed_post(
            client,
            ver_kp,
            "/tasks/{id}/verify",
            f"/tasks/{tid}/verify",
            {
                "verdict_sig": v_sig,
                "model_note": f"Advisory style check: {'suspicious rubber-stamp' if do_bad else 'clean'} {task_class} artifact.",
                "model_disagrees": False,
            },
            epoch=epoch_num,
            created=t,
        )
        assert r_ver.status_code == 200, r_ver.text
        return r_ver.json()

    first = _execute_attempt(prod_kp, attempt_num=1, epoch_num=1, do_bad=sabotage)
    recovery = None
    if sabotage and first["verdict"] == "fail" and alt_prod_info is not None:
        alt_kp = next((kp for kp in keys.values() if kp.kid == alt_prod_info["kid"]), None)
        if alt_kp is not None:
            recovery = _execute_attempt(alt_kp, attempt_num=2, epoch_num=2, do_bad=False)

    final_res = recovery or first
    return {
        "task_id": tid,
        "class": task_class,
        "check_id": cid,
        "producer": plan["roles"]["produce"]["chosen"]["handle"],
        "producer_alt": (alt_prod_info or {}).get("handle"),
        "verifier": plan["roles"]["verify"]["chosen"]["handle"],
        "verifier_on_probation": plan["roles"]["verify"]["chosen"]["on_probation"],
        "bond_credits": required_bond(producer_value),
        "producer_value": producer_value,
        "sabotaged": sabotage,
        "first_attempt": first,
        "recovery_attempt": recovery,
        "verdict": final_res["verdict"],
        "receipt_id": final_res["receipt_id"],
        "score_before": first["score_before"],
        "score_after": first["score_after"],
        "score_delta": first["score_delta"],
        "log_seq": final_res["log_seq"],
        "log_head": final_res["log_head"],
        "plan": plan,
    }


def run_full_offline_demo(
    *,
    db_path: Path = DEFAULT_DB_PATH,
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
    keys_dir: Path = DEFAULT_KEYS_DIR,
) -> dict[str, Any]:
    """Reset runtime, seed 3-owner agents, run one task in each class (T1, T2, T3, T4), verify chain."""
    reset_runtime(db_path=db_path, artifacts_dir=artifacts_dir, keys_dir=keys_dir, clean_keys=True)
    app = create_app(db_path=db_path, artifacts_dir=artifacts_dir)
    with TestClient(app, base_url=BASE_URL) as client:
        keys = seed_network(app, client, keys_dir=keys_dir)
        results = [run_task_class_demo(app, client, keys, cls) for cls in ALL_TASK_CLASSES]
        verify_res = client.get("/console/verify").json()

        proof_resp = client.get(f"/console/proof/{results[0]['receipt_id']}").json()
        out_dir = db_path.parent
        receipt_path = out_dir / "portable_receipt.json"
        head_path = out_dir / "tree_head.json"
        receipt_path.write_text(json.dumps(proof_resp["proof_bundle"], indent=2), encoding="utf-8")
        head_path.write_text(json.dumps(proof_resp["proof_bundle"]["head"], indent=2), encoding="utf-8")

        summary = {
            "ok": verify_res["ok"] and all(r["verdict"] == "pass" for r in results),
            "tasks": results,
            "chain_verify": verify_res,
            "ledger_sum": app.state.ledger.total_delta_sum(),
            "pool_insurance": app.state.ledger.balance(POOL_INSURANCE),
            "portable_receipt_path": str(receipt_path),
            "tree_head_path": str(head_path),
        }
    app.state.conn.close()
    return summary
