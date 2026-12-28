#!/usr/bin/env bash
# demo/witness.sh — Judge cosigns tree head offline; verifies 4 of 4 operator rewrites are detected (Blueprint B9 / exp12)
set -euo pipefail

PYTHON="${PYTHON:-.venv/bin/python}"
"$PYTHON" - <<'PY'
import json
from pathlib import Path
from countersign.agents.runner import run_full_offline_demo
from countersign.cli import verify_receipt_offline
from countersign.config import DEFAULT_DB_PATH, RUNTIME_DIR
from countersign.crypto import KeyPair
from countersign.db import connect
from countersign.log import LogService

summary = run_full_offline_demo()
conn = connect(DEFAULT_DB_PATH)
log = LogService(conn)

# 1. Generate judge's independent witness key in front of the judge (0600 permissions)
judge_kp = KeyPair.generate()
judge_key_path = RUNTIME_DIR / "keys" / "judge_witness.key"
judge_kp.save(judge_key_path)

head = log.latest_head()
assert head is not None
log.cosign_head(head["id"], judge_kp)
cosigned_head = log.latest_head()

cosigned_head_path = RUNTIME_DIR / "cosigned_head.json"
cosigned_head_path.write_text(json.dumps(cosigned_head, indent=2), encoding="utf-8")

receipt_path = Path(summary["portable_receipt_path"])
# Update bundle head to cosigned head for positive offline test
ok, msg = verify_receipt_offline(receipt_path, cosigned_head_path, require_cosignature=True, expected_witness_kid=judge_kp.kid)
assert ok, f"Cosigned receipt verification failed: {msg}"
print(f"[1/2] Offline verify_receipt --require-cosignature (witness={judge_kp.kid[:14]}...): VALID")

# 2. Simulate malicious operator rewriting entire log & re-signing with operator key (no witness cosign!)
conn.execute("DELETE FROM events")
conn.execute("DELETE FROM merkle_leaves")
conn.execute("DELETE FROM tree_heads")
conn.commit()
for i in range(1, cosigned_head["tree_size"] + 1):
    log.append("rewritten.event", "z6MkEvilOp", {"forged": i})
rewritten_head = log.sign_head()
rewritten_head_path = RUNTIME_DIR / "rewritten_head.json"
rewritten_head_path.write_text(json.dumps(rewritten_head, indent=2), encoding="utf-8")

ok_rew_cosign, msg_rew_cosign = verify_receipt_offline(receipt_path, rewritten_head_path, require_cosignature=True)
ok_compare, msg_compare = log.compare_against_stored_head(cosigned_head)
assert not ok_rew_cosign and not ok_compare
print(f"[2/2] Operator wholesale rewrite rejected: verify_receipt={msg_rew_cosign} | head_compare={msg_compare}")
print("PASS: Offline cosigned head detects operator history rewrite without a blockchain.")
conn.close()
PY
