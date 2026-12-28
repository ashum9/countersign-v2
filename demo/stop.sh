#!/usr/bin/env bash
# demo/stop.sh — Proves gateway-enforced stop halts execution at next tool boundary: 0 of 19 steps execute (Blueprint B9 / exp10)
set -euo pipefail

PYTHON="${PYTHON:-.venv/bin/python}"
"$PYTHON" - <<'PY'
import warnings
warnings.filterwarnings("ignore", message=".*starlette.testclient.*")
from fastapi.testclient import TestClient
from countersign.agents.runner import BASE_URL, seed_network, signed_post
from countersign.checks import CHECK_ID_T1, generate_t1_corpus
from countersign.config import DEFAULT_ARTIFACTS_DIR, DEFAULT_DB_PATH, DEFAULT_KEYS_DIR
from countersign.db import reset_runtime
from countersign.identity import now_ts
from countersign.ledger import required_bond
from countersign.reason_codes import ReasonCode
from countersign.server import create_app

reset_runtime(db_path=DEFAULT_DB_PATH, artifacts_dir=DEFAULT_ARTIFACTS_DIR, keys_dir=DEFAULT_KEYS_DIR, clean_keys=True)
app = create_app(db_path=DEFAULT_DB_PATH, artifacts_dir=DEFAULT_ARTIFACTS_DIR)
t = now_ts()

with TestClient(app, base_url=BASE_URL) as client:
    keys = seed_network(app, client, keys_dir=DEFAULT_KEYS_DIR, now=t)
    corpus = generate_t1_corpus()
    coord, prod, owner_a = keys["coordinator"], keys["producer"], keys["owner_a"]

    signed_post(client, coord, "/tasks", "/tasks", {
        "task_id": "t_stop_demo", "class": "T1", "check_id": CHECK_ID_T1,
        "budget": 25, "value": 14, "input_hash": corpus["input_hash"],
    }, created=t)
    lease = signed_post(client, coord, "/tasks/{id}/hire", "/tasks/t_stop_demo/hire", {
        "role": "produce", "subject": prod.kid,
        "scopes": ["tool.read_csv", "artifact.write"], "budget": 14, "exp": t + 600,
    }, created=t).json()["lease"]
    signed_post(client, prod, "/tasks/{id}/bond", "/tasks/t_stop_demo/bond", {
        "amount": required_bond(14), "role_value": 14,
    }, created=t)
    signed_post(client, prod, "/tasks/{id}/accept", "/tasks/t_stop_demo/accept", {
        "lease_id": lease["id"],
    }, created=t)

    # Step 1 of 20 executes BEFORE stop
    r_step1 = signed_post(client, prod, "/tasks/{id}/tool", "/tasks/t_stop_demo/tool", {
        "lease_id": lease["id"], "scope": "tool.read_csv", "action_payload": {"step": 1},
    }, epoch=1, created=t)
    assert r_step1.status_code == 200

    # Owner hits STOP mid-task -> revokes lease, bumps control epoch 1 -> 2, refunds escrow & returns bond
    r_stop = signed_post(client, owner_a, "/tasks/{id}/stop", "/tasks/t_stop_demo/stop", {
        "reason": "human_emergency_stop",
    }, epoch=1, created=t)
    assert r_stop.status_code == 200 and r_stop.json()["epoch"] == 2

    # Uncooperative agent attempts remaining 19 steps (both with stale epoch=1 and updated epoch=2)
    executed_after_stop = 0
    refusal_codes = set()
    for step in range(2, 21):
        req_epoch = 1 if step <= 10 else 2
        r = signed_post(client, prod, "/tasks/{id}/tool", "/tasks/t_stop_demo/tool", {
            "lease_id": lease["id"], "scope": "tool.read_csv", "action_payload": {"step": step},
        }, epoch=req_epoch, created=t)
        if r.status_code == 200:
            executed_after_stop += 1
        else:
            refusal_codes.add(r.json()["reason_code"])

    print(f"Steps executed before stop: 1")
    print(f"Steps executed after stop:  {executed_after_stop} of 19 remaining (refusal codes: {sorted(refusal_codes)})")
    print(f"Producer bond returned:     balance={app.state.ledger.balance(f'agent:{prod.kid}')} (stop is NOT a fail)")
    assert executed_after_stop == 0, f"Expected 0 steps after stop, got {executed_after_stop}"
    assert ReasonCode.STALE_EPOCH.value in refusal_codes and ReasonCode.LEASE_REVOKED.value in refusal_codes
    print("PASS: Gateway enforced stop immediately (0 of 19 steps executed after stop).")
app.state.conn.close()
PY
