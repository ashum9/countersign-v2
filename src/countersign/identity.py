"""Identity, signed cards, owner credentials, handle pinning, revocation, and key rotation.

Implements Blueprint Sections 7.10, 13.1, 14.1, and 14.4.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import unicodedata
from datetime import datetime, timezone
from typing import Any

from countersign.config import ROTATION_NOTICE_WINDOW_S
from countersign.crypto import (
    KeyPair,
    decode_kid,
    kid_to_did,
    normalize_kid,
    sha256_prefixed,
    sign_object,
    verify_object,
)
from countersign.jcs import jcs_bytes, jcs_str
from countersign.reason_codes import ReasonCode

DOMAIN_CARD = "cs.v1.card"
DOMAIN_OWNER_BINDING = "cs.v1.owner.binding"
DOMAIN_REVOKE = "cs.v1.revoke"
DOMAIN_ROTATE = "cs.v1.rotate"
DOMAIN_ROTATE_OWNER = "cs.v1.rotate.owner"
DOMAIN_ROTATE_VETO = "cs.v1.rotate.veto"
DOMAIN_PROBE = "cs.v1.probe"

# Basic confusable mapping (UTS #39 subset for demo lookalike protection)
_CONFUSABLE_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic а
        "\u0435": "e",  # Cyrillic е
        "\u043e": "o",  # Cyrillic о
        "\u0440": "p",  # Cyrillic р
        "\u0441": "c",  # Cyrillic с
        "\u0443": "y",  # Cyrillic у
        "\u0445": "x",  # Cyrillic х
        "\u0456": "i",  # Cyrillic і
        "\u03bf": "o",  # Greek ο
        "\u03b1": "a",  # Greek α
        "\u2010": "-",  # Hyphen
        "\u2011": "-",  # Non-breaking hyphen
        "\u2212": "-",  # Minus sign
    }
)


def handle_skeleton(handle: str) -> str:
    """Normalize a handle for lookalike/homoglyph collision detection."""
    nfkc = unicodedata.normalize("NFKC", handle).strip().lower()
    return nfkc.translate(_CONFUSABLE_MAP)


def utc_iso(ts: int | float | None = None) -> str:
    if ts is None:
        dt = datetime.now(timezone.utc)
    else:
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_ts(value: str) -> float:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def now_ts() -> int:
    return int(datetime.now(timezone.utc).timestamp())


def make_owner_credential(
    owner_kp: KeyPair,
    agent_kid: str,
    display_name: str,
    owner_label: str,
    scopes: list[str],
    spend_cap_credits: int = 200,
    may_rotate: bool = True,
    may_delegate: bool = False,
    iat: int | None = None,
    not_after: str = "2027-01-31T00:00:00Z",
    nonce: str | None = None,
) -> dict[str, Any]:
    """Build and sign a VC-shaped owner binding credential (Blueprint Section 14.4)."""
    issued_at = iat if iat is not None else now_ts()
    body = {
        "typ": DOMAIN_OWNER_BINDING,
        "issuer": owner_kp.did,
        "subject": kid_to_did(agent_kid),
        "claims": {
            "display_name": display_name,
            "owner_label": owner_label,
            "scopes": list(scopes),
            "spend_cap_credits": int(spend_cap_credits),
            "may_rotate": bool(may_rotate),
            "may_delegate": bool(may_delegate),
        },
        "nonce": nonce or secrets.token_hex(8),
        "iat": int(issued_at),
        "not_after": not_after,
    }
    sig = sign_object(owner_kp, DOMAIN_OWNER_BINDING, body)
    return {**body, "sig": sig}


def owner_credential_hash(cred: dict[str, Any]) -> str:
    """Stable SHA-256 hash of a signed owner credential."""
    return sha256_prefixed(jcs_bytes(cred))


def verify_owner_credential(
    cred: dict[str, Any],
    expected_agent_kid: str | None = None,
    now: int | None = None,
) -> tuple[bool, ReasonCode | None]:
    """Verify structure, expiry, subject binding, and Ed25519 owner signature."""
    if not isinstance(cred, dict):
        return False, ReasonCode.OWNER_CREDENTIAL_INVALID
    required = {"typ", "issuer", "subject", "claims", "nonce", "iat", "not_after", "sig"}
    if not required.issubset(cred.keys()):
        return False, ReasonCode.OWNER_CREDENTIAL_INVALID
    if cred.get("typ") != DOMAIN_OWNER_BINDING:
        return False, ReasonCode.OWNER_CREDENTIAL_INVALID
    claims = cred.get("claims")
    if not isinstance(claims, dict) or not isinstance(claims.get("scopes"), list):
        return False, ReasonCode.OWNER_CREDENTIAL_INVALID

    try:
        decode_kid(cred["issuer"])
        subj_kid = normalize_kid(cred["subject"])
        decode_kid(subj_kid)
    except ValueError:
        return False, ReasonCode.OWNER_CREDENTIAL_INVALID

    if expected_agent_kid is not None and subj_kid != normalize_kid(expected_agent_kid):
        return False, ReasonCode.OWNER_CREDENTIAL_INVALID

    current = now if now is not None else now_ts()
    try:
        if parse_iso_ts(cred["not_after"]) < current:
            return False, ReasonCode.OWNER_CREDENTIAL_INVALID
    except ValueError:
        return False, ReasonCode.OWNER_CREDENTIAL_INVALID

    body = {k: v for k, v in cred.items() if k != "sig"}
    if not verify_object(cred["issuer"], DOMAIN_OWNER_BINDING, body, cred["sig"]):
        return False, ReasonCode.OWNER_CREDENTIAL_INVALID
    return True, None


def make_agent_card(
    agent_kp: KeyPair,
    handle: str,
    display_name: str,
    endpoint: str,
    owner_label: str,
    credential_hash: str,
    skills: list[dict[str, Any]],
    version: int = 1,
    not_after: str = "2027-01-31T00:00:00Z",
) -> dict[str, Any]:
    """Build and sign an agent card (evidence is attached by the registry, never agent-signed)."""
    body = {
        "typ": DOMAIN_CARD,
        "version": int(version),
        "agent": agent_kp.did,
        "handle": handle,
        "display_name": display_name,
        "endpoint": endpoint,
        "owner": {
            "label": owner_label,
            "credential_hash": credential_hash,
        },
        "skills": skills,
        "not_after": not_after,
    }
    sig = sign_object(agent_kp, DOMAIN_CARD, body)
    return {**body, "sig": sig}


def verify_agent_card(
    card: dict[str, Any],
    expected_kid: str | None = None,
    now: int | None = None,
) -> tuple[bool, ReasonCode | None]:
    """Verify agent card signature, key binding, and expiry."""
    if not isinstance(card, dict):
        return False, ReasonCode.CARD_KEY_MISMATCH
    required = {"typ", "version", "agent", "handle", "display_name", "endpoint", "owner", "skills", "not_after", "sig"}
    if not required.issubset(card.keys()):
        return False, ReasonCode.CARD_KEY_MISMATCH
    if card.get("typ") != DOMAIN_CARD:
        return False, ReasonCode.CARD_KEY_MISMATCH

    try:
        card_kid = normalize_kid(card["agent"])
        decode_kid(card_kid)
    except ValueError:
        return False, ReasonCode.CARD_KEY_MISMATCH

    if expected_kid is not None and card_kid != normalize_kid(expected_kid):
        return False, ReasonCode.CARD_KEY_MISMATCH

    current = now if now is not None else now_ts()
    try:
        if parse_iso_ts(card["not_after"]) < current:
            return False, ReasonCode.STALE_CARD
    except ValueError:
        return False, ReasonCode.STALE_CARD

    # Evidence is populated by the registry; agent signature covers agent-authored fields only.
    body = {k: v for k, v in card.items() if k not in ("sig", "evidence")}
    if not verify_object(card["agent"], DOMAIN_CARD, body, card["sig"]):
        return False, ReasonCode.CARD_KEY_MISMATCH
    return True, None


def make_rotation_statement(
    old_kp: KeyPair,
    owner_kp: KeyPair | None,
    handle: str,
    new_kid: str,
    seq_num: int,
    iat: int | None = None,
    notice_window_s: int = ROTATION_NOTICE_WINDOW_S,
) -> dict[str, Any]:
    """Construct a handle key-rotation statement signed by old key + countersigned by owner key."""
    issued_at = iat if iat is not None else now_ts()
    body = {
        "typ": DOMAIN_ROTATE,
        "handle": handle,
        "old_kid": old_kp.kid,
        "new_kid": normalize_kid(new_kid),
        "seq": int(seq_num),
        "iat": int(issued_at),
        "effective_after": int(issued_at) + int(notice_window_s),
    }
    stmt: dict[str, Any] = {
        **body,
        "old_sig": sign_object(old_kp, DOMAIN_ROTATE, body),
    }
    if owner_kp is not None:
        stmt["owner_kid"] = owner_kp.kid
        stmt["owner_sig"] = sign_object(owner_kp, DOMAIN_ROTATE_OWNER, {**body, "old_sig": stmt["old_sig"]})
    return stmt


class RegistryError(Exception):
    """Structured rejection carrying a stable ReasonCode."""

    def __init__(self, code: ReasonCode, detail: str = "") -> None:
        super().__init__(detail or code.value)
        self.code = code
        self.detail = detail or code.value


class RegistryService:
    """SQLite-backed handle, key history, card, owner credential, and probe registry."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def register_agent(
        self,
        card: dict[str, Any],
        owner_credential: dict[str, Any],
        now: int | None = None,
    ) -> dict[str, Any]:
        """Pin handle to key history after validating agent card & owner credential."""
        current = now if now is not None else now_ts()

        ok_card, card_err = verify_agent_card(card, now=current)
        if not ok_card:
            raise RegistryError(card_err or ReasonCode.CARD_KEY_MISMATCH, "Agent card failed verification")

        agent_kid = normalize_kid(card["agent"])
        ok_cred, cred_err = verify_owner_credential(owner_credential, expected_agent_kid=agent_kid, now=current)
        if not ok_cred:
            raise RegistryError(cred_err or ReasonCode.OWNER_CREDENTIAL_INVALID, "Owner credential invalid")

        owner_section = card.get("owner") or {}
        if owner_section.get("credential_hash") != owner_credential_hash(owner_credential):
            raise RegistryError(
                ReasonCode.OWNER_CREDENTIAL_INVALID,
                "Card owner.credential_hash does not match supplied owner credential",
            )

        handle = str(card["handle"]).strip()
        if not handle:
            raise RegistryError(ReasonCode.HANDLE_TAKEN, "Handle cannot be empty")
        if not isinstance(card.get("skills"), list):
            raise RegistryError(ReasonCode.SCHEMA, "Card skills must be a list")
        if isinstance(card.get("version"), bool) or not isinstance(card.get("version"), int) or int(card["version"]) < 1:
            raise RegistryError(ReasonCode.SCHEMA, "Card version must be a positive integer")

        # Handle pinning & lookalike protection: handle cannot be re-pointed
        target_skel = handle_skeleton(handle)
        existing_handles = self.conn.execute("SELECT handle, kid FROM agents").fetchall()
        for row in existing_handles:
            if row["handle"] == handle or handle_skeleton(row["handle"]) == target_skel:
                if row["kid"] != agent_kid:
                    raise RegistryError(ReasonCode.HANDLE_TAKEN, f"Handle {handle!r} is already pinned")
                # Same handle & same key: allow card version update only if strictly newer
                existing_agent = self.conn.execute(
                    "SELECT card_version FROM agents WHERE handle = ?", (row["handle"],)
                ).fetchone()
                if existing_agent and int(card["version"]) <= int(existing_agent["card_version"]):
                    raise RegistryError(ReasonCode.HANDLE_TAKEN, f"Handle {handle!r} already registered")
                self.conn.execute(
                    """
                    UPDATE agents
                    SET display_name = ?, endpoint = ?, card_version = ?, card_json = ?, not_after = ?
                    WHERE handle = ?
                    """,
                    (
                        card["display_name"],
                        card["endpoint"],
                        int(card["version"]),
                        jcs_str({k: v for k, v in card.items() if k != "evidence"}),
                        card["not_after"],
                        row["handle"],
                    ),
                )
                self.conn.commit()
                return self.get_agent_by_handle(row["handle"], now=current)

        # Also prevent claiming a historically retired handle (including lookalike homoglyphs)
        hist_rows = self.conn.execute("SELECT handle FROM key_history").fetchall()
        for hr in hist_rows:
            if hr["handle"] == handle or handle_skeleton(str(hr["handle"])) == target_skel:
                raise RegistryError(ReasonCode.HANDLE_TAKEN, f"Handle {handle!r} exists in key history")

        # Prevent key reuse across distinct handles
        key_row = self.conn.execute("SELECT handle FROM key_history WHERE kid = ?", (agent_kid,)).fetchone()
        if key_row is not None:
            raise RegistryError(ReasonCode.CARD_KEY_MISMATCH, "Key is already bound to another handle")

        owner_kid = normalize_kid(owner_credential["issuer"])
        cred_id = f"cred_{owner_credential_hash(owner_credential)[7:23]}"
        ts_str = utc_iso(current)

        clean_card = {k: v for k, v in card.items() if k != "evidence"}
        self.conn.execute(
            """
            INSERT INTO agents(
                kid, handle, display_name, endpoint, owner_kid, owner_verified,
                origin, hirable, card_version, card_json, not_after, created_at
            ) VALUES (?, ?, ?, ?, ?, 1, 'local', 1, ?, ?, ?, ?)
            """,
            (
                agent_kid,
                handle,
                card["display_name"],
                card["endpoint"],
                owner_kid,
                int(card["version"]),
                jcs_str(clean_card),
                card["not_after"],
                ts_str,
            ),
        )
        self.conn.execute(
            """
            INSERT INTO key_history(handle, kid, from_seq, to_seq, status, effective_after, statement)
            VALUES (?, ?, 1, NULL, 'active', 0, NULL)
            """,
            (handle, agent_kid),
        )
        self.conn.execute(
            """
            INSERT OR REPLACE INTO credentials(id, typ, issuer, subject, claims, sig, iat, not_after)
            VALUES (?, 'owner_binding', ?, ?, ?, ?, ?, ?)
            """,
            (
                cred_id,
                owner_kid,
                agent_kid,
                jcs_str(owner_credential["claims"]),
                owner_credential["sig"],
                int(owner_credential["iat"]),
                owner_credential["not_after"],
            ),
        )
        self.conn.commit()
        return self.get_agent_by_handle(handle, now=current)

    def submit_rotation(self, statement: dict[str, Any], now: int | None = None) -> dict[str, Any]:
        """Submit a key-rotation statement signed by old key + countersigned by owner key (B3)."""
        current = now if now is not None else now_ts()
        required = {"typ", "handle", "old_kid", "new_kid", "seq", "iat", "effective_after", "old_sig"}
        if not isinstance(statement, dict) or not required.issubset(statement.keys()):
            raise RegistryError(ReasonCode.BAD_SIGNATURE, "Malformed rotation statement")
        if statement.get("typ") != DOMAIN_ROTATE:
            raise RegistryError(ReasonCode.BAD_SIGNATURE, "Invalid rotation statement type")

        handle = str(statement["handle"])
        old_kid = normalize_kid(statement["old_kid"])
        try:
            new_kid = normalize_kid(statement["new_kid"])
            decode_kid(old_kid)
            decode_kid(new_kid)
        except ValueError as exc:
            raise RegistryError(ReasonCode.BAD_SIGNATURE, str(exc)) from exc

        if old_kid == new_kid:
            raise RegistryError(ReasonCode.ROTATION_FORKS_CHAIN, "New key must differ from old key")

        # Require owner countersignature (thief with only agent key cannot rotate)
        if not statement.get("owner_sig"):
            raise RegistryError(
                ReasonCode.ROTATION_NOT_COUNTERSIGNED,
                "Rotation requires owner key countersignature",
            )

        # Look up handle & current key history
        agent = self.conn.execute("SELECT * FROM agents WHERE handle = ?", (handle,)).fetchone()
        if agent is None:
            raise RegistryError(ReasonCode.KEY_NOT_REGISTERED, f"Unknown handle {handle!r}")
        if self.is_revoked(old_kid, now=current):
            raise RegistryError(ReasonCode.REVOKED_KEY, "Old key is already revoked")

        # Ensure owner binding permits rotation for THIS SPECIFIC HANDLE (never another handle of same owner!)
        cred_row = self.conn.execute(
            """
            SELECT issuer, claims FROM credentials
            WHERE typ = 'owner_binding' AND issuer = ?
              AND subject IN (SELECT kid FROM key_history WHERE handle = ?)
            ORDER BY iat DESC LIMIT 1
            """,
            (agent["owner_kid"], handle),
        ).fetchone()
        if cred_row is None:
            raise RegistryError(ReasonCode.OWNER_CREDENTIAL_INVALID, "Missing owner credential for handle")
        claims = json.loads(cred_row["claims"])
        if not claims.get("may_rotate", False):
            raise RegistryError(ReasonCode.OWNER_CREDENTIAL_INVALID, "Owner credential forbids rotation")

        # Validate integer fields strictly (reject bools / malformed strings cleanly)
        for int_field in ("seq", "iat", "effective_after"):
            v = statement.get(int_field)
            if isinstance(v, bool) or not isinstance(v, int):
                raise RegistryError(ReasonCode.BAD_SIGNATURE, f"Rotation field {int_field!r} must be an integer")

        # Check active chain tip — prevent forking the key history
        tip = self.conn.execute(
            """
            SELECT * FROM key_history
            WHERE handle = ? AND status = 'active'
            ORDER BY from_seq DESC LIMIT 1
            """,
            (handle,),
        ).fetchone()
        if tip is None or tip["kid"] != old_kid:
            raise RegistryError(ReasonCode.ROTATION_FORKS_CHAIN, "Rotation old_kid does not match current active tip")

        pending = self.conn.execute(
            "SELECT * FROM key_history WHERE handle = ? AND status = 'pending'",
            (handle,),
        ).fetchone()
        if pending is not None:
            raise RegistryError(ReasonCode.ROTATION_FORKS_CHAIN, "A pending rotation already exists for this handle")

        max_seq_row = self.conn.execute(
            "SELECT MAX(from_seq) AS max_seq FROM key_history WHERE handle = ?",
            (handle,),
        ).fetchone()
        expected_seq = int(max_seq_row["max_seq"]) + 1 if max_seq_row and max_seq_row["max_seq"] is not None else 2
        if int(statement["seq"]) != expected_seq:
            raise RegistryError(
                ReasonCode.ROTATION_FORKS_CHAIN,
                f"Expected rotation seq {expected_seq}, got {statement['seq']}",
            )

        # Prevent reusing an already-seen key anywhere in key_history
        reused = self.conn.execute("SELECT 1 FROM key_history WHERE kid = ?", (new_kid,)).fetchone()
        if reused is not None:
            raise RegistryError(ReasonCode.ROTATION_FORKS_CHAIN, "Target new_kid already appears in key history")

        # Verify old agent key signature over canonical rotation body
        body = {
            "typ": statement["typ"],
            "handle": handle,
            "old_kid": old_kid,
            "new_kid": new_kid,
            "seq": int(statement["seq"]),
            "iat": int(statement["iat"]),
            "effective_after": int(statement["effective_after"]),
        }
        if not verify_object(old_kid, DOMAIN_ROTATE, body, statement["old_sig"]):
            raise RegistryError(ReasonCode.BAD_SIGNATURE, "Old agent key signature on rotation failed")

        # Verify owner countersignature against the handle's pinned owner_kid (never trust message owner_kid!)
        owner_payload = {**body, "old_sig": statement["old_sig"]}
        if not verify_object(agent["owner_kid"], DOMAIN_ROTATE_OWNER, owner_payload, statement["owner_sig"]):
            raise RegistryError(
                ReasonCode.ROTATION_BAD_OWNER_SIGNATURE,
                "Owner countersignature does not verify for pinned owner_kid",
            )

        effective_after = int(statement["effective_after"])
        if effective_after < int(statement["iat"]) + ROTATION_NOTICE_WINDOW_S:
            # Enforce notice window unless caller explicitly set effective_after >= iat + notice window
            # (tests advance 'now' past effective_after rather than shortening the signed statement)
            effective_after = int(statement["iat"]) + ROTATION_NOTICE_WINDOW_S

        stmt_json = jcs_str(statement)
        self.conn.execute(
            """
            INSERT INTO key_history(handle, kid, from_seq, to_seq, status, effective_after, statement)
            VALUES (?, ?, ?, NULL, 'pending', ?, ?)
            """,
            (handle, new_kid, expected_seq, effective_after, stmt_json),
        )
        cred_id = f"rot_{sha256_prefixed(jcs_bytes(statement))[7:23]}"
        self.conn.execute(
            """
            INSERT INTO credentials(id, typ, issuer, subject, claims, sig, iat, not_after)
            VALUES (?, 'rotate', ?, ?, ?, ?, ?, NULL)
            """,
            (cred_id, agent["owner_kid"], new_kid, stmt_json, statement["owner_sig"], int(statement["iat"])),
        )
        self.conn.commit()

        # Activate immediately if current clock is already past effective_after
        if current >= effective_after:
            return self.activate_due_rotations(handle=handle, now=current)

        return {
            "status": "pending",
            "handle": handle,
            "old_kid": old_kid,
            "new_kid": new_kid,
            "seq": expected_seq,
            "effective_after": effective_after,
        }

    def veto_rotation(self, handle: str, signer_kp: KeyPair, now: int | None = None) -> dict[str, Any]:
        """Allow the old key or owner key to veto a pending rotation during the notice window."""
        current = now if now is not None else now_ts()
        pending = self.conn.execute(
            "SELECT * FROM key_history WHERE handle = ? AND status = 'pending'",
            (handle,),
        ).fetchone()
        if pending is None:
            raise RegistryError(ReasonCode.ROTATION_FORKS_CHAIN, "No pending rotation to veto")
        if current >= int(pending["effective_after"]):
            raise RegistryError(ReasonCode.ROTATION_FORKS_CHAIN, "Notice window already elapsed")

        agent = self.conn.execute("SELECT kid, owner_kid FROM agents WHERE handle = ?", (handle,)).fetchone()
        if agent is None or signer_kp.kid not in (agent["kid"], agent["owner_kid"]):
            raise RegistryError(ReasonCode.BAD_SIGNATURE, "Only current key or owner key may veto rotation")

        self.conn.execute(
            "UPDATE key_history SET status = 'vetoed', to_seq = from_seq WHERE handle = ? AND from_seq = ?",
            (handle, pending["from_seq"]),
        )
        self.conn.commit()
        return {"status": "vetoed", "handle": handle, "vetoed_kid": pending["kid"]}

    def activate_due_rotations(self, handle: str | None = None, now: int | None = None) -> dict[str, Any]:
        """Promote any pending rotation whose notice window has elapsed; retire old key immediately."""
        current = now if now is not None else now_ts()
        if handle is not None:
            rows = self.conn.execute(
                "SELECT * FROM key_history WHERE handle = ? AND status = 'pending' AND effective_after <= ?",
                (handle, current),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM key_history WHERE status = 'pending' AND effective_after <= ?",
                (current,),
            ).fetchall()

        activated: list[dict[str, Any]] = []
        for row in rows:
            h = row["handle"]
            new_kid = row["kid"]
            new_seq = int(row["from_seq"])
            old_row = self.conn.execute(
                "SELECT kid, from_seq FROM key_history WHERE handle = ? AND status = 'active'",
                (h,),
            ).fetchone()
            old_kid = old_row["kid"] if old_row else None

            if old_row is not None:
                self.conn.execute(
                    "UPDATE key_history SET status = 'retired', to_seq = ? WHERE handle = ? AND from_seq = ?",
                    (new_seq, h, old_row["from_seq"]),
                )
            self.conn.execute(
                "UPDATE key_history SET status = 'active' WHERE handle = ? AND from_seq = ?",
                (h, new_seq),
            )
            self.conn.execute(
                "UPDATE agents SET kid = ? WHERE handle = ?",
                (new_kid, h),
            )
            activated.append({"handle": h, "old_kid": old_kid, "new_kid": new_kid, "seq": new_seq, "status": "active"})

        if activated:
            self.conn.commit()
        if handle is not None and activated:
            return activated[0]
        return {"activated": activated}

    def revoke_key(self, owner_kp: KeyPair, agent_kid: str, reason: str = "owner_revoked", now: int | None = None) -> dict[str, Any]:
        """Record an owner-signed revocation credential for an agent key."""
        current = now if now is not None else now_ts()
        kid = normalize_kid(agent_kid)
        row = self.conn.execute("SELECT handle, owner_kid FROM agents WHERE kid = ?", (kid,)).fetchone()
        if row is None:
            hist = self.conn.execute("SELECT handle FROM key_history WHERE kid = ?", (kid,)).fetchone()
            if hist is None:
                raise RegistryError(ReasonCode.KEY_NOT_REGISTERED, f"Unknown key {kid}")
            row = self.conn.execute("SELECT handle, owner_kid FROM agents WHERE handle = ?", (hist["handle"],)).fetchone()
        if row is None or owner_kp.kid != row["owner_kid"]:
            raise RegistryError(ReasonCode.OWNER_CREDENTIAL_INVALID, "Only the pinned owner key may revoke")

        claims = {"reason": reason, "handle": row["handle"], "revoked_kid": kid}
        body = {"typ": DOMAIN_REVOKE, "issuer": owner_kp.did, "subject": kid_to_did(kid), "claims": claims, "iat": current}
        sig = sign_object(owner_kp, DOMAIN_REVOKE, body)
        cred_id = f"rev_{sha256_prefixed(jcs_bytes(body))[7:23]}"
        self.conn.execute(
            """
            INSERT OR REPLACE INTO credentials(id, typ, issuer, subject, claims, sig, iat, not_after)
            VALUES (?, 'revoke', ?, ?, ?, ?, ?, NULL)
            """,
            (cred_id, owner_kp.kid, kid, jcs_str(claims), sig, current),
        )
        self.conn.execute(
            "UPDATE key_history SET status = 'retired', to_seq = COALESCE(to_seq, from_seq) WHERE kid = ?",
            (kid,),
        )
        self.conn.execute("UPDATE agents SET retired_at = ?, hirable = 0 WHERE kid = ?", (utc_iso(current), kid))
        self.conn.commit()
        return {"revoked": True, "kid": kid, "handle": row["handle"], "credential_id": cred_id}

    def resolve_key_status(self, kid_or_did: str, now: int | None = None) -> tuple[bytes | None, ReasonCode | None]:
        """Resolve a keyid from registry state (never trust the message alone).

        Returns (raw_32B_public_key, None) if currently active, else (None, ReasonCode).
        """
        current = now if now is not None else now_ts()
        try:
            kid = normalize_kid(kid_or_did)
            pub = decode_kid(kid)
        except ValueError:
            return None, ReasonCode.KEY_NOT_REGISTERED

        # Promote any rotation whose notice window has elapsed before checking key status
        self.activate_due_rotations(now=current)

        # Explicit revocation check
        rev = self.conn.execute(
            "SELECT 1 FROM credentials WHERE typ = 'revoke' AND subject = ?",
            (kid,),
        ).fetchone()
        if rev is not None:
            return None, ReasonCode.REVOKED_KEY

        # Check handle key_history
        hist = self.conn.execute(
            "SELECT handle, status, effective_after FROM key_history WHERE kid = ? ORDER BY from_seq DESC LIMIT 1",
            (kid,),
        ).fetchone()
        if hist is None:
            # Allow known owner keys (who sign owner approvals, stops, revocations)
            owner_row = self.conn.execute(
                "SELECT 1 FROM agents WHERE owner_kid = ? LIMIT 1",
                (kid,),
            ).fetchone()
            if owner_row is not None:
                return pub, None
            return None, ReasonCode.KEY_NOT_REGISTERED

        status = hist["status"]
        if status == "pending":
            return None, ReasonCode.ROTATION_IN_NOTICE_WINDOW
        if status in ("retired", "vetoed"):
            return None, ReasonCode.REVOKED_KEY

        # Ensure this kid is still the active key for its handle in agents
        agent = self.conn.execute("SELECT kid, retired_at FROM agents WHERE handle = ?", (hist["handle"],)).fetchone()
        if agent is None or agent["retired_at"] is not None or agent["kid"] != kid:
            return None, ReasonCode.REVOKED_KEY

        return pub, None

    def current_key(self, kid_or_did: str, now: int | None = None) -> bytes | None:
        pub, err = self.resolve_key_status(kid_or_did, now=now)
        return pub if err is None else None

    def is_revoked(self, kid_or_did: str, now: int | None = None) -> bool:
        _, err = self.resolve_key_status(kid_or_did, now=now)
        return err == ReasonCode.REVOKED_KEY

    def handle_for_kid(self, kid_or_did: str) -> str | None:
        kid = normalize_kid(kid_or_did)
        row = self.conn.execute(
            "SELECT handle FROM key_history WHERE kid = ? ORDER BY from_seq DESC LIMIT 1",
            (kid,),
        ).fetchone()
        return row["handle"] if row else None

    def owner_for_kid(self, kid_or_did: str) -> str | None:
        kid = normalize_kid(kid_or_did)
        handle = self.handle_for_kid(kid)
        if handle is None:
            return None
        row = self.conn.execute("SELECT owner_kid FROM agents WHERE handle = ?", (handle,)).fetchone()
        return row["owner_kid"] if row else None

    def record_probe(
        self,
        registry_kp: KeyPair,
        agent_kid: str,
        check_id: str,
        case_name: str,
        passed: bool,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Record a registry-signed capability probe result (agents cannot write their own probes)."""
        current = now if now is not None else now_ts()
        kid = normalize_kid(agent_kid)
        ts_str = utc_iso(current)
        body = {
            "typ": DOMAIN_PROBE,
            "kid": kid,
            "check_id": check_id,
            "case": case_name,
            "passed": bool(passed),
            "ts": ts_str,
        }
        sig = sign_object(registry_kp, DOMAIN_PROBE, body)
        probe_id = f"prb_{sha256_prefixed(jcs_bytes(body))[7:23]}"
        self.conn.execute(
            """
            INSERT INTO probes(id, kid, check_id, case_name, passed, sig, ts)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (probe_id, kid, check_id, case_name, 1 if passed else 0, sig, ts_str),
        )
        self.conn.commit()
        return {**body, "id": probe_id, "sig": sig}

    def get_agent_by_handle(self, handle: str, now: int | None = None) -> dict[str, Any]:
        current = now if now is not None else now_ts()
        self.activate_due_rotations(handle=handle, now=current)
        row = self.conn.execute("SELECT * FROM agents WHERE handle = ?", (handle,)).fetchone()
        if row is None:
            raise RegistryError(ReasonCode.KEY_NOT_REGISTERED, f"Handle {handle!r} not found")
        if row["not_after"] and parse_iso_ts(row["not_after"]) < current:
            raise RegistryError(ReasonCode.STALE_CARD, f"Card for {handle!r} is expired")

        # Attach registry-controlled probe & receipt evidence
        history = [
            dict(r)
            for r in self.conn.execute(
                "SELECT kid, from_seq, to_seq, status, effective_after FROM key_history WHERE handle = ? ORDER BY from_seq",
                (handle,),
            ).fetchall()
        ]
        kids = [h["kid"] for h in history]
        placeholders = ",".join("?" for _ in kids) or "''"
        probe_rows = self.conn.execute(
            f"SELECT passed, ts FROM probes WHERE kid IN ({placeholders})",
            kids,
        ).fetchall()
        probed_total = len(probe_rows)
        probed_pass = sum(int(r["passed"]) for r in probe_rows)
        qualified_at = max((r["ts"] for r in probe_rows), default=None)

        receipt_rows = self.conn.execute(
            """
            SELECT value_credits, accept_to_deliver_ms
            FROM receipts
            WHERE (worker_handle = ? OR worker IN ({placeholders})) AND verdict = 'pass' AND overturned = 0
            """.format(placeholders=placeholders),
            [handle, *kids],
        ).fetchall()
        prices = [int(r["value_credits"]) for r in receipt_rows]
        latencies = sorted(int(r["accept_to_deliver_ms"]) for r in receipt_rows if r["accept_to_deliver_ms"] is not None)
        measured_price = (sum(prices) / len(prices)) if prices else None
        measured_p95 = latencies[int(0.95 * (len(latencies) - 1))] if latencies else None

        card = json.loads(row["card_json"])
        card["evidence"] = {
            "probed_pass": probed_pass,
            "probed_total": probed_total,
            "verified_receipts": len(receipt_rows),
            "measured_price_credits": measured_price,
            "measured_p95_ms": measured_p95,
            "qualified_by": "registry" if probed_total > 0 else None,
            "qualified_at": qualified_at,
        }
        return {
            "kid": row["kid"],
            "did": kid_to_did(row["kid"]),
            "handle": row["handle"],
            "display_name": row["display_name"],
            "endpoint": row["endpoint"],
            "owner_kid": row["owner_kid"],
            "owner_verified": bool(row["owner_verified"]),
            "origin": row["origin"],
            "hirable": bool(row["hirable"]),
            "card_version": row["card_version"],
            "retired_at": row["retired_at"],
            "card": card,
            "key_history": history,
        }
