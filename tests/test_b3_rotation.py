"""Block B3 verification gate: Owner-countersigned key rotation, notice window, veto, 5-link chain (exp9)."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from countersign.config import ROTATION_NOTICE_WINDOW_S
from countersign.crypto import KeyPair
from countersign.db import connect, reset_runtime
from countersign.identity import (
    RegistryError,
    RegistryService,
    make_agent_card,
    make_owner_credential,
    make_rotation_statement,
    owner_credential_hash,
)
from countersign.reason_codes import ReasonCode
from countersign.transport import RawHTTPRequest, sign_http_request, tag_for, verify_request


def _init_registry_with_agent(tmp_path: Path):
    db_path = tmp_path / "countersign.db"
    reset_runtime(db_path=db_path, artifacts_dir=tmp_path / "a", keys_dir=tmp_path / "k")
    conn = connect(db_path)
    reg = RegistryService(conn)
    owner = KeyPair.from_seed_label("owner-b3")
    k1 = KeyPair.from_seed_label("agent-b3-k1")
    cred = make_owner_credential(owner, k1.kid, "Producer", "Owner B3", ["task.accept"], may_rotate=True)
    card = make_agent_card(
        k1,
        handle="producer-b3",
        display_name="Producer",
        endpoint="http://127.0.0.1:8102",
        owner_label="Owner B3",
        credential_hash=owner_credential_hash(cred),
        skills=[],
    )
    reg.register_agent(card, cred, now=1766890000)
    return conn, reg, owner, k1


def test_b3_rotation_scenarios_and_old_key_rejection(tmp_path: Path) -> None:
    conn, reg, owner, k1 = _init_registry_with_agent(tmp_path)
    try:
        t0 = 1766890000
        k2 = KeyPair.from_seed_label("agent-b3-k2")
        rogue_owner = KeyPair.from_seed_label("rogue-owner")

        # Scenario 1 (I5): Thief steals agent key k1 and attempts rotation WITHOUT owner countersig
        stmt_no_owner = make_rotation_statement(k1, None, "producer-b3", k2.kid, seq_num=2, iat=t0)
        with pytest.raises(RegistryError) as e1:
            reg.submit_rotation(stmt_no_owner, now=t0)
        assert e1.value.code == ReasonCode.ROTATION_NOT_COUNTERSIGNED

        # Scenario 2: Thief forges owner countersignature with wrong owner key
        stmt_bad_owner = make_rotation_statement(k1, rogue_owner, "producer-b3", k2.kid, seq_num=2, iat=t0)
        with pytest.raises(RegistryError) as e2:
            reg.submit_rotation(stmt_bad_owner, now=t0)
        assert e2.value.code == ReasonCode.ROTATION_BAD_OWNER_SIGNATURE

        # Scenario 3: Rotation signed only by new key (invalid old_sig) -> bad_signature
        stmt_new_only = make_rotation_statement(k2, owner, "producer-b3", k2.kid, seq_num=2, iat=t0)
        stmt_new_only["old_kid"] = k1.kid
        with pytest.raises(RegistryError) as e3:
            reg.submit_rotation(stmt_new_only, now=t0)
        assert e3.value.code == ReasonCode.BAD_SIGNATURE

        # Scenario 4: Legitimate owner-countersigned rotation enters 24h notice window
        stmt_ok = make_rotation_statement(k1, owner, "producer-b3", k2.kid, seq_num=2, iat=t0)
        res = reg.submit_rotation(stmt_ok, now=t0)
        assert res["status"] == "pending"

        # Inside notice window: new key k2 is refused with rotation_in_notice_window
        uri = "http://127.0.0.1:8080/discovery/query"
        ep = "/discovery/query"
        h_k2_early, b_k2_early = sign_http_request(k2, "POST", uri, {"class": "T1"}, tag_for(ep), nonce="r1", created=t0 + 60)
        v_early = verify_request(RawHTTPRequest("POST", uri, h_k2_early, b_k2_early), ep, conn, now=t0 + 60)
        assert not v_early.ok and v_early.reason == ReasonCode.ROTATION_IN_NOTICE_WINDOW

        # Inside notice window: old key k1 STILL works and can veto if unexpected
        h_k1_during, b_k1_during = sign_http_request(k1, "POST", uri, {"class": "T1"}, tag_for(ep), nonce="r2", created=t0 + 60)
        v_during = verify_request(RawHTTPRequest("POST", uri, h_k1_during, b_k1_during), ep, conn, now=t0 + 60)
        assert v_during.ok is True

        # Fork attempt while pending -> rotation_forks_chain
        k_fork = KeyPair.from_seed_label("agent-b3-fork")
        stmt_fork = make_rotation_statement(k1, owner, "producer-b3", k_fork.kid, seq_num=2, iat=t0 + 10)
        with pytest.raises(RegistryError) as e_fork:
            reg.submit_rotation(stmt_fork, now=t0 + 10)
        assert e_fork.value.code == ReasonCode.ROTATION_FORKS_CHAIN

        # After 24h notice window: rotation activates -> k2 works, old key k1 is REJECTED immediately!
        t_after = t0 + ROTATION_NOTICE_WINDOW_S + 5
        h_k2_after, b_k2_after = sign_http_request(k2, "POST", uri, {"class": "T1"}, tag_for(ep), nonce="r3", created=t_after)
        v_k2 = verify_request(RawHTTPRequest("POST", uri, h_k2_after, b_k2_after), ep, conn, now=t_after)
        assert v_k2.ok is True
        assert v_k2.kid == k2.kid
        assert v_k2.handle == "producer-b3"

        h_k1_after, b_k1_after = sign_http_request(k1, "POST", uri, {"class": "T1"}, tag_for(ep), nonce="r4", created=t_after)
        v_k1 = verify_request(RawHTTPRequest("POST", uri, h_k1_after, b_k1_after), ep, conn, now=t_after)
        assert not v_k1.ok and v_k1.reason == ReasonCode.REVOKED_KEY

        # Handle still maps to both keys in key_history
        agent_info = reg.get_agent_by_handle("producer-b3", now=t_after)
        assert agent_info["kid"] == k2.kid
        assert len(agent_info["key_history"]) == 2
        assert agent_info["key_history"][0]["status"] == "retired"
        assert agent_info["key_history"][1]["status"] == "active"
    finally:
        conn.close()


def test_b3_veto_and_five_link_chain(tmp_path: Path) -> None:
    conn, reg, owner, k1 = _init_registry_with_agent(tmp_path)
    try:
        t = 1766890000
        k_bad = KeyPair.from_seed_label("agent-b3-vetoed")
        stmt = make_rotation_statement(k1, owner, "producer-b3", k_bad.kid, seq_num=2, iat=t)
        reg.submit_rotation(stmt, now=t)
        # Old key vetoes inside notice window
        veto = reg.veto_rotation("producer-b3", k1, now=t + 30)
        assert veto["status"] == "vetoed"
        assert reg.current_key(k1.kid, now=t + ROTATION_NOTICE_WINDOW_S + 10) == k1.public_bytes

        # After vetoing seq=2, owner can still cleanly rotate to a new key at seq=3
        k_good = KeyPair.from_seed_label("agent-b3-after-veto")
        stmt_after_veto = make_rotation_statement(k1, owner, "producer-b3", k_good.kid, seq_num=3, iat=t + 40)
        res_after = reg.submit_rotation(stmt_after_veto, now=t + 40 + ROTATION_NOTICE_WINDOW_S + 5)
        assert res_after["status"] == "active"
        assert reg.current_key(k_good.kid, now=t + 40 + ROTATION_NOTICE_WINDOW_S + 10) == k_good.public_bytes
        assert reg.is_revoked(k1.kid, now=t + 40 + ROTATION_NOTICE_WINDOW_S + 10) is True

        # 5-link rotation chain (exp9)
        t_start = time.perf_counter()
        cur_kp = k1
        base_t = t + ROTATION_NOTICE_WINDOW_S + 100
        # After veto, seq 2 was used by vetoed row; active tip is seq 1 -> wait: let's verify next seq!
        # Next rotation on a fresh chain to test 5 consecutive links cleanly
        k_chain = [KeyPair.from_seed_label(f"chain-k{i}") for i in range(6)]
        owner2 = KeyPair.from_seed_label("owner-chain")
        cred = make_owner_credential(owner2, k_chain[0].kid, "ChainAgent", "Owner Chain", ["task.accept"], may_rotate=True)
        card = make_agent_card(
            k_chain[0],
            handle="chain-agent",
            display_name="ChainAgent",
            endpoint="http://127.0.0.1:8199",
            owner_label="Owner Chain",
            credential_hash=owner_credential_hash(cred),
            skills=[],
        )
        reg.register_agent(card, cred, now=base_t)
        for i in range(5):
            st = make_rotation_statement(k_chain[i], owner2, "chain-agent", k_chain[i + 1].kid, seq_num=i + 2, iat=base_t + i * 90000)
            res = reg.submit_rotation(st, now=base_t + (i + 1) * 90000)
            assert res["status"] == "active"
        elapsed_ms = (time.perf_counter() - t_start) * 1000.0
        assert reg.current_key(k_chain[5].kid, now=base_t + 6 * 90000) == k_chain[5].public_bytes
        for old_kp in k_chain[:5]:
            assert reg.is_revoked(old_kp.kid, now=base_t + 6 * 90000) is True
        assert elapsed_ms < 500.0
    finally:
        conn.close()
