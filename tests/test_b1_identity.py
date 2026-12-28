"""Block B1 verification gate: JCS, Ed25519, did:key, strict base64, cards, handle pinning, owner creds."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from countersign.crypto import (
    KeyPair,
    b64std_decode_strict,
    b64std_encode,
    b64url_decode_strict,
    b64url_encode,
    decode_kid,
    sign_object,
    verify_object,
)
from countersign.db import connect, reset_runtime
from countersign.identity import (
    RegistryError,
    RegistryService,
    make_agent_card,
    make_owner_credential,
    owner_credential_hash,
)
from countersign.jcs import jcs_bytes, jcs_str
from countersign.reason_codes import ReasonCode


def _sample_skills() -> list[dict]:
    return [
        {
            "id": "invoice_recon.v1",
            "verb": "produce",
            "class": "T1",
            "input_schema": {"type": "object"},
            "output_schema": {"type": "object"},
            "declared_price_credits": 14,
            "declared_p95_ms": 900,
            "limits": {"max_rows": 2000, "no_network": True},
        }
    ]


def test_jcs_canonicalization_and_float_traps() -> None:
    # Key order irrelevant
    assert jcs_bytes({"b": 1, "a": 2}) == jcs_bytes({"a": 2, "b": 1}) == b'{"a":2,"b":1}'
    # ADR-004: -0.0 -> 0, 1.0 -> 1, large floats -> ES6 scientific notation
    assert jcs_str({"neg_zero": -0.0, "whole": 1.0, "big": 1e21, "small": 1e-7}) == (
        '{"big":1e+21,"neg_zero":0,"small":1e-7,"whole":1}'
    )
    # NaN and Infinity must be rejected
    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            jcs_bytes({"x": bad})
    # Re-serialized pretty JSON differs from JCS canonical bytes (exp2)
    pretty = json.dumps({"b": 1, "a": 2}, indent=2).encode("utf-8")
    assert pretty != jcs_bytes({"b": 1, "a": 2})


def test_crypto_did_key_permissions_and_strict_base64(tmp_path: Path) -> None:
    kp = KeyPair.generate()
    assert kp.kid.startswith("z6Mk")
    assert kp.did == f"did:key:{kp.kid}"
    assert decode_kid(kp.did) == kp.public_bytes
    assert decode_kid(kp.kid) == kp.public_bytes

    # File persistence must enforce 0600 permissions
    key_file = kp.save(tmp_path / "agent.key")
    mode = stat.S_IMODE(os.stat(key_file).st_mode)
    assert mode == 0o600
    loaded = KeyPair.load(key_file)
    assert loaded.kid == kp.kid
    assert loaded.private_bytes() == kp.private_bytes()

    # Domain separation prevents cross-type signature replay (exp2)
    payload = {"task_id": "t_1", "amount": 10}
    sig = sign_object(kp, "cs.v1.accept", payload)
    assert verify_object(kp.did, "cs.v1.accept", payload, sig) is True
    assert verify_object(kp.did, "cs.v1.deliver", payload, sig) is False
    # One-field change invalidates signature
    assert verify_object(kp.did, "cs.v1.accept", {"task_id": "t_1", "amount": 11}, sig) is False

    # Strict base64url rejects truncated signatures & non-canonical padding (exp11)
    assert len(b64url_decode_strict(sig, expected_len=64)) == 64
    truncated = sig[:-4]  # 61 bytes instead of 64
    with pytest.raises(ValueError):
        b64url_decode_strict(truncated, expected_len=64)
    # Non-canonical unpadded base64url rejected
    with pytest.raises(ValueError):
        b64url_decode_strict(sig.rstrip("="))
    # Strict standard base64 round-trip
    raw32 = b"\xab" * 32
    enc32 = b64std_encode(raw32)
    assert b64std_decode_strict(enc32, expected_len=32) == raw32
    with pytest.raises(ValueError):
        b64std_decode_strict(enc32[:-1])


def test_registry_two_agents_handle_pinning_and_card_key_mismatch(tmp_path: Path) -> None:
    db_path = tmp_path / "countersign.db"
    reset_runtime(db_path=db_path, artifacts_dir=tmp_path / "a", keys_dir=tmp_path / "k")
    conn = connect(db_path)
    try:
        reg = RegistryService(conn)
        owner_a = KeyPair.from_seed_label("owner-a")
        owner_b = KeyPair.from_seed_label("owner-b")
        agent_1 = KeyPair.from_seed_label("agent-1")
        agent_2 = KeyPair.from_seed_label("agent-2")
        attacker = KeyPair.from_seed_label("attacker")

        # Register agent 1
        cred1 = make_owner_credential(owner_a, agent_1.kid, "Producer", "Owner A", ["task.accept", "artifact.write"])
        card1 = make_agent_card(
            agent_1,
            handle="producer-1",
            display_name="Producer",
            endpoint="http://127.0.0.1:8102",
            owner_label="Owner A",
            credential_hash=owner_credential_hash(cred1),
            skills=_sample_skills(),
        )
        res1 = reg.register_agent(card1, cred1)
        assert res1["handle"] == "producer-1"
        assert res1["kid"] == agent_1.kid
        assert reg.current_key(agent_1.kid) == agent_1.public_bytes

        # Register agent 2
        cred2 = make_owner_credential(owner_b, agent_2.kid, "Verifier", "Owner B", ["task.verify"])
        card2 = make_agent_card(
            agent_2,
            handle="verifier-1",
            display_name="Verifier",
            endpoint="http://127.0.0.1:8103",
            owner_label="Owner B",
            credential_hash=owner_credential_hash(cred2),
            skills=_sample_skills(),
        )
        res2 = reg.register_agent(card2, cred2)
        assert res2["handle"] == "verifier-1"

        # Gate check 1: Card signed by another key returns card_key_mismatch
        bad_card = dict(card1)
        bad_card["handle"] = "producer-spoof"
        bad_card["agent"] = attacker.did  # claims attacker DID, keeps agent_1's sig
        bad_cred = make_owner_credential(owner_a, attacker.kid, "Spoof", "Owner A", ["task.accept"])
        bad_card["owner"] = {"label": "Owner A", "credential_hash": owner_credential_hash(bad_cred)}
        with pytest.raises(RegistryError) as exc_info:
            reg.register_agent(bad_card, bad_cred)
        assert exc_info.value.code == ReasonCode.CARD_KEY_MISMATCH

        # Gate check 2: Re-registering existing handle with a new key returns handle_taken
        dup_cred = make_owner_credential(owner_b, attacker.kid, "Producer", "Owner B", ["task.accept"])
        dup_card = make_agent_card(
            attacker,
            handle="producer-1",
            display_name="Producer",
            endpoint="http://127.0.0.1:9999",
            owner_label="Owner B",
            credential_hash=owner_credential_hash(dup_cred),
            skills=_sample_skills(),
        )
        with pytest.raises(RegistryError) as exc_info2:
            reg.register_agent(dup_card, dup_cred)
        assert exc_info2.value.code == ReasonCode.HANDLE_TAKEN

        # Homoglyph handle collision (Cyrillic 'о' in producer-1) also returns handle_taken
        homoglyph_card = make_agent_card(
            attacker,
            handle="pr\u043educer-1",
            display_name="Producer",
            endpoint="http://127.0.0.1:9999",
            owner_label="Owner B",
            credential_hash=owner_credential_hash(dup_cred),
            skills=_sample_skills(),
        )
        with pytest.raises(RegistryError) as exc_info3:
            reg.register_agent(homoglyph_card, dup_cred)
        assert exc_info3.value.code == ReasonCode.HANDLE_TAKEN
    finally:
        conn.close()
