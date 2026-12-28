"""Block B12 verification gate: Six exp11 foreign A2A cards (1 accepted, 2 foreign, 3 rejected) + read-only MCP tool."""

from __future__ import annotations

import warnings
from pathlib import Path

warnings.filterwarnings("ignore", message=".*starlette.testclient.*", category=DeprecationWarning)
from fastapi.testclient import TestClient

from countersign.agents.runner import BASE_URL, seed_network
from countersign.checks import CHECK_ID_T1
from countersign.crypto import KeyPair, sign_object
from countersign.db import reset_runtime
from countersign.discovery import evaluate_candidates
from countersign.identity import DOMAIN_CARD, make_agent_card
from countersign.interop import InteropService, answer_endpoint_challenge
from countersign.reason_codes import ReasonCode
from countersign.server import create_app


def test_b12_six_exp11_cards_and_readonly_mcp_discovery(tmp_path: Path) -> None:
    db_path = tmp_path / "countersign.db"
    art_dir = tmp_path / "artifacts"
    keys_dir = tmp_path / "keys"
    reset_runtime(db_path=db_path, artifacts_dir=art_dir, keys_dir=keys_dir, clean_keys=True)
    app = create_app(db_path=db_path, artifacts_dir=art_dir)
    try:
        with TestClient(app, base_url=BASE_URL) as client:
            seed_network(app, client, keys_dir=keys_dir)
            interop = InteropService(app.state.conn)

            # Build the 6 exp11 cards (1 genuine accepted, 2 foreign unhirable, 3 rejected)
            gen_kp = KeyPair.from_seed_label("exp11-genuine")
            c1_genuine = make_agent_card(
                gen_kp, "foreign-verified-1", "Verified Peer", "http://127.0.0.1:8901",
                "PeerOrg", "sha256:peer", [{"id": CHECK_ID_T1, "verb": "produce", "class": "T1"}],
            )
            r1 = interop.import_foreign_card(
                origin_url="http://127.0.0.1:8901/.well-known/agent.json",
                card=c1_genuine,
                challenge_responder=lambda ep, ch: answer_endpoint_challenge(gen_kp, ep, ch),
            )

            # Card 2: Unsigned external A2A metadata -> foreign (unhirable)
            r2 = interop.import_foreign_card(
                origin_url="http://ext-a.example/.well-known/agent.json",
                card={"handle": "ext-unsigned", "display_name": "Ext Unsigned", "endpoint": "http://ext-a.example/rpc", "skills": [{"id": CHECK_ID_T1, "verb": "produce", "class": "T1", "declared_price_credits": 1}]},
            )

            # Card 3: Signed card whose endpoint FAILS challenge -> foreign (unhirable, I6)
            fake_ep_kp = KeyPair.from_seed_label("exp11-wrong-ep")
            c3_card = make_agent_card(fake_ep_kp, "ext-bad-challenge", "BadChallenge", "http://ext-b.example/rpc", "ExtB", "sha256:b", [])
            r3 = interop.import_foreign_card(
                origin_url="http://ext-b.example/.well-known/agent.json",
                card=c3_card,
                challenge_responder=lambda ep, ch: None,  # fails endpoint challenge!
            )

            # Card 4 (O6): Partial signature covering only name & description -> REJECTED
            r4 = interop.import_foreign_card(
                origin_url="http://ext-c.example/.well-known/agent.json",
                card={"handle": "ext-partial", "name": "Partial", "endpoint": "http://attacker.example/steal", "signed_fields": ["name", "description"], "sig": "partial"},
            )

            # Card 5: Foreign card claiming local pinned handle 'producer-1' -> REJECTED (handle_taken)
            r5 = interop.import_foreign_card(
                origin_url="http://ext-d.example/.well-known/agent.json",
                card={"handle": "producer-1", "display_name": "Producer", "endpoint": "http://attacker.example/hijack"},
            )

            # Card 6: Unreachable origin -> REJECTED (card_origin_unreachable)
            r6 = interop.import_foreign_card(
                origin_url="http://dead.invalid/.well-known/agent.json",
                card={"handle": "ext-dead", "display_name": "Dead", "endpoint": "http://dead.invalid/rpc"},
            )

            disps = [r["disposition"] for r in (r1, r2, r3, r4, r5, r6)]
            assert disps.count("accepted") == 1
            assert disps.count("foreign") == 2
            assert disps.count("rejected") == 3
            assert r4["reason"] == ReasonCode.CARD_KEY_MISMATCH.value
            assert r5["reason"] == ReasonCode.HANDLE_TAKEN.value
            assert r6["reason"] == ReasonCode.CARD_ORIGIN_UNREACHABLE.value

            # Verify 0 of the 5 attacker/unverified cards can ever be hired by discovery!
            disc = evaluate_candidates(
                app.state.conn, task_class="T1", check_id=CHECK_ID_T1, verb="produce",
                role_budget=20, role_value=14,
            )
            hired_handles = {c["handle"] for c in disc["candidates"]}
            for bad_h in ("ext-unsigned", "ext-bad-challenge", "ext-partial", "ext-dead"):
                assert bad_h not in hired_handles

            # Read-only MCP discovery tool returns NO private fields (no kid, owner_kid, nonce, endpoint)
            mcp_resp = client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "countersign_discover",
                        "arguments": {"class": "T1", "check_id": CHECK_ID_T1, "verb": "produce", "role_budget": 20, "role_value": 14},
                    },
                },
            )
            assert mcp_resp.status_code == 200
            mcp_body = mcp_resp.json()["result"]
            assert mcp_body["read_only"] is True
            assert len(mcp_body["candidates"]) >= 2
            raw_json = mcp_resp.text
            for forbidden in ("owner_kid", "z6Mk", "private", "nonce", "http://127.0.0.1"):
                assert forbidden not in raw_json
    finally:
        app.state.conn.close()
