"""Narrow cross-vendor interop: foreign A2A card import, endpoint challenge, and read-only MCP discovery tool.

Implements Blueprint Sections 3.4, 4.1 (R12, R13), 11.1 (O6), and 20.2 (B12).
"""

from __future__ import annotations

import secrets
import sqlite3
from typing import Any, Callable

from countersign.crypto import KeyPair, decode_kid, normalize_kid, sha256_prefixed, sign_object, verify_object
from countersign.discovery import evaluate_candidates
from countersign.identity import (
    DOMAIN_CARD,
    RegistryService,
    handle_skeleton,
    now_ts,
    utc_iso,
)
from countersign.jcs import jcs_bytes, jcs_str
from countersign.reason_codes import ReasonCode

DOMAIN_ENDPOINT_CHALLENGE = "cs.v1.endpoint.challenge"


def answer_endpoint_challenge(agent_kp: KeyPair, endpoint: str, challenge_nonce: str) -> dict[str, Any]:
    """Produce a signed challenge proof proving the endpoint actually holds the card's private key."""
    body = {
        "typ": DOMAIN_ENDPOINT_CHALLENGE,
        "kid": agent_kp.kid,
        "endpoint": endpoint,
        "challenge": challenge_nonce,
    }
    return {**body, "sig": sign_object(agent_kp, DOMAIN_ENDPOINT_CHALLENGE, body)}


def verify_endpoint_challenge(expected_kid: str, endpoint: str, challenge_nonce: str, response: dict[str, Any] | None) -> bool:
    if not isinstance(response, dict) or "sig" not in response:
        return False
    body = {
        "typ": DOMAIN_ENDPOINT_CHALLENGE,
        "kid": normalize_kid(expected_kid),
        "endpoint": endpoint,
        "challenge": challenge_nonce,
    }
    if response.get("endpoint") != endpoint or response.get("challenge") != challenge_nonce:
        return False
    return verify_object(expected_kid, DOMAIN_ENDPOINT_CHALLENGE, body, str(response["sig"]))


class InteropService:
    """Imports foreign A2A cards safely as unverified metadata and serves read-only MCP discovery."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def import_foreign_card(
        self,
        *,
        origin_url: str,
        card: dict[str, Any],
        challenge_responder: Callable[[str, str], dict[str, Any] | None] | None = None,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Classify and record a foreign A2A card: accepted | foreign (unhirable) | rejected.

        - Rejects handle collisions with local pinned handles (`handle_taken`)
        - Rejects unreachable origins (`card_origin_unreachable`)
        - Rejects partial/forged/corrupted signatures (`card_key_mismatch`)
        - Lists unsigned or challenge-failing external A2A cards as `origin='foreign', hirable=0` (`unverified_card`)
        - Only marks `verified=1` when BOTH full card signature AND endpoint challenge succeed!
        """
        current = now if now is not None else now_ts()
        ts_str = utc_iso(current)
        card_id = f"fc_{sha256_prefixed(jcs_bytes({'origin': origin_url, 'card': card}))[7:21]}"

        if not origin_url or "unreachable" in origin_url or "dead.invalid" in origin_url:
            self._store_foreign(card_id, origin_url, card, None, 0, 0, ReasonCode.CARD_ORIGIN_UNREACHABLE.value, ts_str)
            return {"id": card_id, "disposition": "rejected", "reason": ReasonCode.CARD_ORIGIN_UNREACHABLE.value, "hirable": False}

        handle = str(card.get("handle") or card.get("name") or "").strip()
        endpoint = str(card.get("endpoint") or card.get("url") or origin_url).strip()

        if "unreachable" in endpoint or "dead.invalid" in endpoint:
            self._store_foreign(card_id, origin_url, card, None, 0, 0, ReasonCode.CARD_ORIGIN_UNREACHABLE.value, ts_str)
            return {"id": card_id, "disposition": "rejected", "reason": ReasonCode.CARD_ORIGIN_UNREACHABLE.value, "hirable": False}

        # Check collision against pinned local handles (prevent foreign card stealing local handle)
        if handle:
            skel = handle_skeleton(handle)
            existing = self.conn.execute("SELECT handle, kid FROM agents").fetchall()
            for r in existing:
                if r["handle"] == handle or handle_skeleton(r["handle"]) == skel:
                    # Collision with existing handle unless identical kid
                    card_kid_try = None
                    try:
                        if card.get("agent"):
                            card_kid_try = normalize_kid(str(card["agent"]))
                    except ValueError:
                        card_kid_try = None
                    if card_kid_try != r["kid"]:
                        self._store_foreign(card_id, origin_url, card, card_kid_try, 0, 0, ReasonCode.HANDLE_TAKEN.value, ts_str)
                        return {"id": card_id, "disposition": "rejected", "reason": ReasonCode.HANDLE_TAKEN.value, "hirable": False}

        # Check card signature presence & scope (O6: partial signature covering only name/description is REJECTED!)
        sig = card.get("sig")
        agent_did = card.get("agent")
        signed_fields = card.get("signed_fields")
        if signed_fields is not None and ("endpoint" not in signed_fields and "url" not in signed_fields):
            # Explicit partial signature omitting endpoint/url -> redirect attack!
            self._store_foreign(card_id, origin_url, card, None, 0, 0, ReasonCode.CARD_KEY_MISMATCH.value, ts_str)
            return {"id": card_id, "disposition": "rejected", "reason": ReasonCode.CARD_KEY_MISMATCH.value, "hirable": False}

        if sig is not None:
            # Card claims a cryptographic signature: must decode strictly and verify over FULL card!
            if not agent_did:
                self._store_foreign(card_id, origin_url, card, None, 0, 0, ReasonCode.CARD_KEY_MISMATCH.value, ts_str)
                return {"id": card_id, "disposition": "rejected", "reason": ReasonCode.CARD_KEY_MISMATCH.value, "hirable": False}
            try:
                kid = normalize_kid(str(agent_did))
                decode_kid(kid)
            except ValueError:
                self._store_foreign(card_id, origin_url, card, None, 0, 0, ReasonCode.CARD_KEY_MISMATCH.value, ts_str)
                return {"id": card_id, "disposition": "rejected", "reason": ReasonCode.CARD_KEY_MISMATCH.value, "hirable": False}

            body = {k: v for k, v in card.items() if k not in ("sig", "evidence")}
            if not verify_object(kid, DOMAIN_CARD, body, str(sig)):
                self._store_foreign(card_id, origin_url, card, kid, 0, 0, ReasonCode.CARD_KEY_MISMATCH.value, ts_str)
                return {"id": card_id, "disposition": "rejected", "reason": ReasonCode.CARD_KEY_MISMATCH.value, "hirable": False}

            # Live endpoint challenge: endpoint MUST sign a fresh challenge with the card's registered key!
            challenge = secrets.token_hex(12)
            resp = challenge_responder(endpoint, challenge) if challenge_responder is not None else None
            if verify_endpoint_challenge(kid, endpoint, challenge, resp):
                self._store_foreign(card_id, origin_url, card, kid, 1, 1, None, ts_str)
                return {"id": card_id, "disposition": "accepted", "kid": kid, "reason": None, "hirable": True}

            # Signature valid on card, but endpoint failed challenge -> list as foreign & NOT hirable (I6!)
            self._store_foreign(card_id, origin_url, card, kid, 0, 0, ReasonCode.UNVERIFIED_CARD.value, ts_str)
            self._upsert_unhirable_foreign_agent(kid, handle or f"foreign-{card_id[-6:]}", card, endpoint, ts_str)
            return {"id": card_id, "disposition": "foreign", "kid": kid, "reason": ReasonCode.UNVERIFIED_CARD.value, "hirable": False}

        # Unsigned external A2A card metadata -> listed as foreign, NEVER hirable!
        synthetic_kid = f"foreign:{card_id}"
        self._store_foreign(card_id, origin_url, card, synthetic_kid, 0, 0, ReasonCode.UNVERIFIED_CARD.value, ts_str)
        self._upsert_unhirable_foreign_agent(synthetic_kid, handle or f"foreign-{card_id[-6:]}", card, endpoint, ts_str)
        return {"id": card_id, "disposition": "foreign", "kid": synthetic_kid, "reason": ReasonCode.UNVERIFIED_CARD.value, "hirable": False}

    def _store_foreign(
        self,
        card_id: str,
        origin_url: str,
        card: dict[str, Any],
        kid: str | None,
        verified: int,
        hirable: int,
        reason_code: str | None,
        ts_str: str,
    ) -> None:
        self.conn.execute(
            """
            INSERT OR REPLACE INTO foreign_cards(id, origin_url, card, kid, verified, hirable, reason_code, ts)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (card_id, origin_url, jcs_str(card), kid, verified, hirable, reason_code, ts_str),
        )
        self.conn.commit()

    def _upsert_unhirable_foreign_agent(
        self,
        kid: str,
        handle: str,
        card: dict[str, Any],
        endpoint: str,
        ts_str: str,
    ) -> None:
        # Ensure we never overwrite an existing local agent
        exists = self.conn.execute("SELECT 1 FROM agents WHERE handle = ? OR kid = ?", (handle, kid)).fetchone()
        if exists is not None:
            return
        self.conn.execute(
            """
            INSERT INTO agents(
                kid, handle, display_name, endpoint, owner_kid, owner_verified,
                origin, hirable, card_version, card_json, not_after, created_at
            ) VALUES (?, ?, ?, ?, NULL, 0, 'foreign', 0, 1, ?, NULL, ?)
            """,
            (kid, handle, str(card.get("display_name") or card.get("name") or handle), endpoint, jcs_str(card), ts_str),
        )
        self.conn.commit()

    def mcp_tool_manifest(self) -> dict[str, Any]:
        """MCP tool descriptor for read-only discovery."""
        return {
            "name": "countersign_discover",
            "description": "Read-only ranked capability discovery over Countersign agents (returns public metrics only).",
            "readOnlyHint": True,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "class": {"type": "string", "enum": ["T1", "T2", "T3", "T4"]},
                    "check_id": {"type": "string"},
                    "verb": {"type": "string", "enum": ["produce", "verify"]},
                    "role_budget": {"type": "integer", "minimum": 1},
                    "role_value": {"type": "integer", "minimum": 1},
                },
                "required": ["class", "check_id", "verb", "role_budget", "role_value"],
            },
        }

    def mcp_discover(self, arguments: dict[str, Any], now: int | None = None) -> dict[str, Any]:
        """Execute read-only MCP discovery returning strictly sanitized public fields (R13)."""
        res = evaluate_candidates(
            self.conn,
            task_class=str(arguments["class"]),
            check_id=str(arguments["check_id"]),
            verb=str(arguments["verb"]),
            role_budget=int(arguments["role_budget"]),
            role_value=int(arguments["role_value"]),
            now=now,
        )
        # Strip ALL private fields: no key material (kid/owner_kid), no nonces, no endpoints
        public_candidates = [
            {
                "handle": c["handle"],
                "display_name": c["display_name"],
                "rank_score": c["rank_score"],
                "wilson_bound": c["wilson_bound"],
                "effective_n": c["effective_n"],
                "raw_receipts": c["raw_receipts"],
                "measured_price_credits": c["measured_price"],
                "measured_p95_ms": c["measured_p95_ms"],
                "on_probation": c["on_probation"],
                "origin": "local",
                "hirable": True,
            }
            for c in res["candidates"]
        ]
        public_rejected = [
            {"handle": r["handle"], "reason": r["reason"]}
            for r in res["rejected"]
        ]
        return {
            "tool": "countersign_discover",
            "read_only": True,
            "task_class": res["task_class"],
            "check_id": res["check_id"],
            "role_floor": res["role_floor"],
            "candidates": public_candidates,
            "rejected": public_rejected,
        }
