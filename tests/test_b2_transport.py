"""Block B2 verification gate: RFC 9421 + RFC 9530 single verification path & all 8 exp8 failure classes."""

from __future__ import annotations

from pathlib import Path

from countersign.config import MAX_PAYLOAD_BYTES, NONCE_WINDOW_S
from countersign.crypto import KeyPair
from countersign.db import connect, reset_runtime
from countersign.identity import RegistryService, make_agent_card, make_owner_credential, owner_credential_hash
from countersign.jcs import jcs_bytes
from countersign.reason_codes import ReasonCode
from countersign.transport import RawHTTPRequest, sign_http_request, tag_for, verify_request


def _setup_registered_agent(tmp_path: Path):
    db_path = tmp_path / "countersign.db"
    reset_runtime(db_path=db_path, artifacts_dir=tmp_path / "a", keys_dir=tmp_path / "k")
    conn = connect(db_path)
    reg = RegistryService(conn)
    owner = KeyPair.from_seed_label("owner-b2")
    agent = KeyPair.from_seed_label("agent-b2")
    cred = make_owner_credential(owner, agent.kid, "Worker", "Owner B2", ["task.accept"])
    card = make_agent_card(
        agent,
        handle="worker-b2",
        display_name="Worker",
        endpoint="http://127.0.0.1:8102",
        owner_label="Owner B2",
        credential_hash=owner_credential_hash(cred),
        skills=[],
    )
    reg.register_agent(card, cred)
    # Seed a task at epoch=7
    conn.execute(
        """
        INSERT INTO tasks(id, requester, class, state, check_id, budget, deadline, value, input_hash, epoch, attempt, created_at)
        VALUES ('t_84f2', 'z6MkCoord', 'T1', 'active', 'invoice_recon.v1', 60, '2026-12-28T19:00:00Z', 60, 'sha256:00', 7, 1, '2026-12-28T05:00:00Z')
        """
    )
    conn.commit()
    return conn, owner, agent


def test_b2_valid_request_and_all_exp8_failure_classes(tmp_path: Path) -> None:
    conn, owner, agent = _setup_registered_agent(tmp_path)
    try:
        now = 1766890000
        uri = "http://127.0.0.1:8080/tasks/t_84f2/accept"
        endpoint = "/tasks/{id}/accept"
        tag = tag_for(endpoint)

        # 0. Valid request passes
        headers, body = sign_http_request(agent, "POST", uri, {"lease_id": "l_1"}, tag, nonce="n1", created=now, epoch=7)
        res = verify_request(RawHTTPRequest("POST", uri, headers, body, task_id="t_84f2"), endpoint, conn, now=now)
        assert res.ok is True
        assert res.kid == agent.kid
        assert res.handle == "worker-b2"
        assert res.payload == {"lease_id": "l_1"}

        # 1. Replay of same nonce fails with replay_detected
        res_rep = verify_request(RawHTTPRequest("POST", uri, headers, body, task_id="t_84f2"), endpoint, conn, now=now + 1)
        assert not res_rep.ok and res_rep.reason == ReasonCode.REPLAY_DETECTED

        # 2. Body tampered with digest checked -> content_digest_mismatch
        h2, b2 = sign_http_request(agent, "POST", uri, {"lease_id": "l_2"}, tag, nonce="n2", created=now, epoch=7)
        tampered_b2 = b2.replace(b"l_2", b"l_9")
        res_tamper = verify_request(RawHTTPRequest("POST", uri, h2, tampered_b2, task_id="t_84f2"), endpoint, conn, now=now)
        assert not res_tamper.ok and res_tamper.reason == ReasonCode.CONTENT_DIGEST_MISMATCH
        # Nonce 'n2' must NOT be burned by failed request!
        res_n2_ok = verify_request(RawHTTPRequest("POST", uri, h2, b2, task_id="t_84f2"), endpoint, conn, now=now)
        assert res_n2_ok.ok is True

        # 2b. O7 meta-test: prove removing digest check lets tampered body pass signature!
        h2b, b2b = sign_http_request(agent, "POST", uri, {"lease_id": "l_3"}, tag, nonce="n2b", created=now, epoch=7)
        tampered_b2b = b2b.replace(b"l_3", b"l_8")
        res_unchecked = verify_request(
            RawHTTPRequest("POST", uri, h2b, tampered_b2b, task_id="t_84f2"),
            endpoint,
            conn,
            now=now,
            check_digest=False,
        )
        assert res_unchecked.ok is True  # proves why digest-first check is load-bearing!

        # 3. Re-pointed signature to another endpoint (/stop) -> tag_mismatch or bad_signature
        h3, b3 = sign_http_request(agent, "POST", uri, {"lease_id": "l_4"}, tag, nonce="n3", created=now, epoch=7)
        stop_uri = "http://127.0.0.1:8080/tasks/t_84f2/stop"
        res_repoint = verify_request(
            RawHTTPRequest("POST", stop_uri, h3, b3, task_id="t_84f2"),
            "/tasks/{id}/stop",
            conn,
            now=now,
        )
        assert not res_repoint.ok and res_repoint.reason == ReasonCode.TAG_MISMATCH

        # Re-pointed with matching tag to different URL -> bad_signature (@target-uri covered!)
        other_uri = "http://127.0.0.1:8080/tasks/t_other/accept"
        res_repoint_uri = verify_request(
            RawHTTPRequest("POST", other_uri, h3, b3, task_id="t_other"),
            endpoint,
            conn,
            now=now,
        )
        assert not res_repoint_uri.ok and res_repoint_uri.reason == ReasonCode.BAD_SIGNATURE

        # 4. Narrowed covered set (omits content-digest) -> bad_signature
        h4, b4 = sign_http_request(
            agent,
            "POST",
            uri,
            {"lease_id": "l_5"},
            tag,
            nonce="n4",
            created=now,
            epoch=7,
            covered=("@method", "@target-uri", "content-type"),
        )
        res_narrow = verify_request(RawHTTPRequest("POST", uri, h4, b4, task_id="t_84f2"), endpoint, conn, now=now)
        assert not res_narrow.ok and res_narrow.reason == ReasonCode.BAD_SIGNATURE

        # 5. Uncovered x-admin: true header added after signing -> logged as ignored, never trusted
        logged_uncovered: list[tuple[str, str]] = []
        h5, b5 = sign_http_request(agent, "POST", uri, {"lease_id": "l_6"}, tag, nonce="n5", created=now, epoch=7)
        h5["X-Admin"] = "true"
        res_uncov = verify_request(
            RawHTTPRequest("POST", uri, h5, b5, task_id="t_84f2"),
            endpoint,
            conn,
            now=now,
            on_uncovered_header=lambda k, h: logged_uncovered.append((k, h)),
        )
        assert res_uncov.ok is True
        assert "x-admin" in res_uncov.ignored_headers
        assert logged_uncovered == [(agent.kid, "x-admin")]

        # 6. Stale timestamp (> 120s) -> stale_timestamp (also verify -110s passes, -130s fails)
        h6a, b6a = sign_http_request(agent, "POST", uri, {"a": 1}, tag, nonce="n6a", created=now - 110, epoch=7)
        assert verify_request(RawHTTPRequest("POST", uri, h6a, b6a, task_id="t_84f2"), endpoint, conn, now=now).ok is True
        h6b, b6b = sign_http_request(agent, "POST", uri, {"a": 1}, tag, nonce="n6b", created=now - 130, epoch=7)
        res_stale = verify_request(RawHTTPRequest("POST", uri, h6b, b6b, task_id="t_84f2"), endpoint, conn, now=now)
        assert not res_stale.ok and res_stale.reason == ReasonCode.STALE_TIMESTAMP

        # 7. Stale epoch (epoch 6 < task epoch 7) -> stale_epoch
        h7, b7 = sign_http_request(agent, "POST", uri, {"a": 1}, tag, nonce="n7", created=now, epoch=6)
        res_epoch = verify_request(RawHTTPRequest("POST", uri, h7, b7, task_id="t_84f2"), endpoint, conn, now=now)
        assert not res_epoch.ok and res_epoch.reason == ReasonCode.STALE_EPOCH

        # 8. Algorithm confusion (alg="none") -> alg_not_allowed
        h8, b8 = sign_http_request(agent, "POST", uri, {"a": 1}, tag, nonce="n8", created=now, epoch=7)
        h8["Signature-Input"] = h8["Signature-Input"] + ';alg="none"'
        res_alg = verify_request(RawHTTPRequest("POST", uri, h8, b8, task_id="t_84f2"), endpoint, conn, now=now)
        assert not res_alg.ok and res_alg.reason == ReasonCode.ALG_NOT_ALLOWED

        # 9. Missing signature -> missing_signature
        res_missing = verify_request(
            RawHTTPRequest("POST", uri, {"Content-Digest": h8["Content-Digest"], "Content-Type": "application/json"}, b8),
            endpoint,
            conn,
            now=now,
        )
        assert not res_missing.ok and res_missing.reason == ReasonCode.MISSING_SIGNATURE

        # 10. Unregistered key -> key_not_registered
        rogue = KeyPair.from_seed_label("unregistered-rogue")
        h9, b9 = sign_http_request(rogue, "POST", uri, {"a": 1}, tag, nonce="n9", created=now, epoch=7)
        res_unreg = verify_request(RawHTTPRequest("POST", uri, h9, b9, task_id="t_84f2"), endpoint, conn, now=now)
        assert not res_unreg.ok and res_unreg.reason == ReasonCode.KEY_NOT_REGISTERED

        # 11. Oversized payload (> 2 MB) -> payload_too_large (413)
        res_big = verify_request(
            RawHTTPRequest("POST", uri, {}, b"x" * (MAX_PAYLOAD_BYTES + 1)),
            endpoint,
            conn,
            now=now,
        )
        assert not res_big.ok and res_big.reason == ReasonCode.PAYLOAD_TOO_LARGE and res_big.http_status == 413

        # 12. Revoked key -> revoked_key
        RegistryService(conn).revoke_key(owner, agent.kid, reason="compromised", now=now)
        h10, b10 = sign_http_request(agent, "POST", uri, {"a": 1}, tag, nonce="n10", created=now, epoch=7)
        res_rev = verify_request(RawHTTPRequest("POST", uri, h10, b10, task_id="t_84f2"), endpoint, conn, now=now)
        assert not res_rev.ok and res_rev.reason == ReasonCode.REVOKED_KEY
    finally:
        conn.close()
