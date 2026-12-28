"""Block B7 verification gate: Section 14.5 hash vector, RFC 9162 Merkle proofs (1..64), tamper & cosigned head (exp3, exp12)."""

from __future__ import annotations

from pathlib import Path

import pytest

from countersign.crypto import KeyPair
from countersign.db import connect, reset_runtime
from countersign.log import (
    GENESIS_PREV_HASH,
    LogService,
    compute_event_hash,
    merkle_consistency_proof,
    merkle_inclusion_proof,
    merkle_leaf_hash,
    merkle_root_from_leaf_hashes,
    verify_merkle_consistency,
    verify_merkle_inclusion,
    verify_signed_head,
)


def test_b7_section_14_5_event_hash_test_vector() -> None:
    h1 = compute_event_hash(GENESIS_PREV_HASH, 1, "task.request", "z6MkReq", b'{"budget":40}')
    assert h1 == "47a32e3de843695f2a216fb7bde41df8966320bd9f26ee27e319da0727b5c045"
    h2 = compute_event_hash(h1, 2, "hire", "z6MkReq", b'{"role":"extract"}')
    assert h2 == "999310cb4f5f4f0ad2b1b6ad9264b874e3a87e7ac742a7bbcb21100fff44f02d"


def test_b7_rfc9162_merkle_inclusion_and_consistency_exhaustive_1_to_64() -> None:
    # Exhaustively verify inclusion proof for EVERY leaf of EVERY tree size 1..64 (exp3)
    raw_leaves = [f"leaf-{i}".encode("utf-8") for i in range(64)]
    hashed_leaves = [merkle_leaf_hash(d) for d in raw_leaves]

    for size in range(1, 65):
        sub = hashed_leaves[:size]
        root = merkle_root_from_leaf_hashes(sub).hex()
        for idx in range(size):
            proof = merkle_inclusion_proof(sub, idx)
            assert verify_merkle_inclusion(raw_leaves[idx], idx, size, proof, root) is True
            # Tampered leaf data must fail
            assert verify_merkle_inclusion(raw_leaves[idx] + b"X", idx, size, proof, root) is False

    # Verify consistency proofs across representative pairs (old_size <= new_size)
    full_root = merkle_root_from_leaf_hashes(hashed_leaves).hex()
    for old_size in (1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 47, 63, 64):
        old_root = merkle_root_from_leaf_hashes(hashed_leaves[:old_size]).hex()
        cproof = merkle_consistency_proof(hashed_leaves, old_size)
        assert verify_merkle_consistency(old_size, 64, old_root, full_root, cproof) is True
        if old_size < 64:
            # Altered old root must fail consistency proof
            assert verify_merkle_consistency(old_size, 64, "00" * 32, full_root, cproof) is False


def test_b7_tamper_detection_and_cosigned_head_detects_4_of_4_rewrites(tmp_path: Path) -> None:
    db_path = tmp_path / "countersign.db"
    reset_runtime(db_path=db_path, artifacts_dir=tmp_path / "a", keys_dir=tmp_path / "k")
    conn = connect(db_path)
    try:
        op_kp = KeyPair.from_seed_label("operator-b7")
        witness_kp = KeyPair.from_seed_label("judge-witness-b7")
        log = LogService(conn, operator_kp=op_kp)

        for i in range(1, 16):
            log.append("task.event", "z6MkActor", {"step": i}, task_id="t_log")
        head = log.sign_head()
        cosign = log.cosign_head(head["id"], witness_kp)
        cosigned_head = log.latest_head()
        assert cosigned_head is not None and cosigned_head["cosign"]["witness_kid"] == witness_kp.kid
        assert verify_signed_head(cosigned_head, require_cosignature=True, expected_witness_kid=witness_kp.kid)[0] is True

        # Inclusion proof verifies offline
        proof_pkg = log.proof_for_seq(7)
        assert verify_merkle_inclusion(
            bytes.fromhex(proof_pkg["event_hash"]),
            proof_pkg["leaf_index"],
            proof_pkg["head"]["tree_size"],
            proof_pkg["proof"],
            proof_pkg["head"]["root"],
        )

        # Rewrite 1 (append 1 event): consistent!
        log.append("task.event", "z6MkActor", {"step": 16}, task_id="t_log")
        ok_append, msg_append = log.compare_against_stored_head(cosigned_head)
        assert ok_append is True and msg_append == "consistent"

        # Rewrite 2 (edit one event directly in SQLite): detected at exact edited sequence!
        conn.execute("UPDATE events SET payload = '{\"step\":999,\"ts\":\"2026-12-28T05:00:00Z\"}' WHERE seq = 8")
        conn.commit()
        ok_chain, bad_seq = log.verify_chain()
        assert ok_chain is False and bad_seq == 8
        ok_edit, _ = log.compare_against_stored_head(cosigned_head)
        assert ok_edit is False

        # Rewrite 3 (truncate 10 events & re-sign): detected against cosigned head!
        conn.execute("DELETE FROM events WHERE seq > 5")
        conn.execute("DELETE FROM merkle_leaves WHERE pos >= 5")
        conn.execute("DELETE FROM tree_heads")
        conn.commit()
        log.sign_head()
        ok_trunc, msg_trunc = log.compare_against_stored_head(cosigned_head)
        assert ok_trunc is False and "truncated" in msg_trunc

        # Rewrite 4 (wholesale rewrite of all 15 events + operator re-signs):
        # Reader with no head wouldn't notice, BUT cosigned head detects it AND witness refuses to equivocate!
        conn.execute("DELETE FROM events")
        conn.execute("DELETE FROM merkle_leaves")
        conn.execute("DELETE FROM tree_heads")
        conn.commit()
        for i in range(1, 16):
            log.append("task.event", "z6MkActor", {"step": i + 1000}, task_id="t_rewritten")
        rewritten_head = log.sign_head()
        # Local chain looks valid on its own, proving why cosigned head is load-bearing!
        assert log.verify_chain() == (True, None)
        # Rewritten head fails --require-cosignature
        assert verify_signed_head(rewritten_head, require_cosignature=True)[0] is False
        # Stored cosigned head contradicts rewritten tree!
        ok_rew, msg_rew = log.compare_against_stored_head(cosigned_head)
        assert ok_rew is False and "mismatch" in msg_rew

        # Witness anti-equivocation: re-insert original cosigned head and verify witness refuses to sign rewritten root at same size
        conn.execute(
            "INSERT INTO tree_heads(id, tree_size, root, prev_head, sig, ts) VALUES (?, ?, ?, ?, ?, ?)",
            (999, cosigned_head["tree_size"], cosigned_head["root"], cosigned_head["prev_head"], cosigned_head["sig"], cosigned_head["ts"]),
        )
        conn.execute(
            "INSERT OR REPLACE INTO head_cosigns(head_id, witness_kid, sig, ts) VALUES (?, ?, ?, ?)",
            (999, cosign["witness_kid"], cosign["sig"], cosign["ts"]),
        )
        conn.commit()
        with pytest.raises(ValueError, match="two distinct roots"):
            log.cosign_head(rewritten_head["id"], witness_kp)
    finally:
        conn.close()
