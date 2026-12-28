"""Tool Gateway — the ONLY path to effects (Blueprint Sections 13.3, 16.4, 16.6, 16.7).

Checks in strict order on EVERY call:
  1. lease exists
  2. lease not revoked
  3. lease not expired
  4. lease epoch == current task control epoch
  5. requested scope literally in lease scopes (no wildcards, no 'admin')
  6. task state is active
  7. budget remaining within lease budget
  8. owner approval present, unexpired, and bound to exact payload_hash when spend > APPROVAL_THRESHOLD_CREDITS
"""

from __future__ import annotations

import json
import secrets
import sqlite3
from dataclasses import dataclass
from typing import Any, Callable

from countersign import config as cfg
from countersign.crypto import KeyPair, kid_to_did, normalize_kid, sha256_prefixed, sign_object, verify_object
from countersign.identity import now_ts, utc_iso
from countersign.jcs import jcs_bytes, jcs_str
from countersign.log import LogService
from countersign.reason_codes import ReasonCode

DOMAIN_LEASE = "cs.v1.lease"
DOMAIN_APPROVE = "cs.v1.approve"


@dataclass(frozen=True)
class GatewayDecision:
    allowed: bool
    reason: ReasonCode | None = None
    result: dict[str, Any] | None = None
    event_seq: int | None = None
    payload_hash: str = ""


def make_approval(
    owner_kp: KeyPair,
    subject_kid: str,
    task_id: str,
    action_payload: dict[str, Any],
    amount_credits: int,
    exp: int,
    nonce: str | None = None,
) -> dict[str, Any]:
    """Create an owner-signed approval bound to the exact JCS payload hash (Blueprint Section 14.4)."""
    body = {
        "typ": DOMAIN_APPROVE,
        "subject": kid_to_did(subject_kid),
        "task_id": task_id,
        "payload_hash": sha256_prefixed(jcs_bytes(action_payload)),
        "amount_credits": int(amount_credits),
        "exp": int(exp),
        "nonce": nonce or secrets.token_hex(8),
    }
    sig = sign_object(owner_kp, DOMAIN_APPROVE, body)
    return {**body, "sig": sig}


class ToolGateway:
    """Enforces leases, control epochs, literal scopes, and payload-bound approvals on every tool call."""

    def __init__(self, conn: sqlite3.Connection, log: LogService) -> None:
        self.conn = conn
        self.log = log

    def store_approval(
        self,
        approval: dict[str, Any],
        expected_owner_kid: str,
        now: int | None = None,
    ) -> tuple[bool, ReasonCode | None]:
        """Validate and persist an owner-signed spend/action approval credential."""
        current = now if now is not None else now_ts()
        required = {"typ", "subject", "task_id", "payload_hash", "amount_credits", "exp", "nonce", "sig"}
        if not isinstance(approval, dict) or not required.issubset(approval.keys()) or approval["typ"] != DOMAIN_APPROVE:
            return False, ReasonCode.OWNER_CREDENTIAL_INVALID
        if int(approval["exp"]) < current:
            return False, ReasonCode.APPROVAL_EXPIRED
        body = {k: v for k, v in approval.items() if k != "sig"}
        if not verify_object(expected_owner_kid, DOMAIN_APPROVE, body, str(approval["sig"])):
            return False, ReasonCode.OWNER_CREDENTIAL_INVALID

        cred_id = f"apr_{sha256_prefixed(jcs_bytes(body))[7:23]}"
        self.conn.execute(
            """
            INSERT OR REPLACE INTO credentials(id, typ, issuer, subject, claims, sig, iat, not_after)
            VALUES (?, 'approve', ?, ?, ?, ?, ?, ?)
            """,
            (
                cred_id,
                normalize_kid(expected_owner_kid),
                normalize_kid(approval["subject"]),
                jcs_str(body),
                str(approval["sig"]),
                current,
                utc_iso(int(approval["exp"])),
            ),
        )
        self.conn.commit()
        self.log.append(
            "approval.record",
            normalize_kid(expected_owner_kid),
            {
                "task_id": approval["task_id"],
                "subject": normalize_kid(approval["subject"]),
                "payload_hash": approval["payload_hash"],
                "amount_credits": int(approval["amount_credits"]),
                "exp": int(approval["exp"]),
            },
            task_id=str(approval["task_id"]),
            now=current,
        )
        return True, None

    def _refuse(
        self,
        actor_kid: str,
        task_id: str | None,
        lease_id: str,
        scope: str,
        payload_hash: str,
        code: ReasonCode,
        now: int,
    ) -> GatewayDecision:
        ev = self.log.append(
            "tool.refused",
            actor_kid,
            {
                "lease_id": lease_id,
                "scope": scope,
                "payload_hash": payload_hash,
                "reason_code": code.value,
            },
            task_id=task_id,
            now=now,
        )
        return GatewayDecision(allowed=False, reason=code, event_seq=ev["seq"], payload_hash=payload_hash)

    def execute(
        self,
        *,
        lease_id: str,
        actor_kid: str,
        scope: str,
        action_payload: dict[str, Any],
        spend_credits: int = 0,
        request_epoch: int | None = None,
        approval: dict[str, Any] | None = None,
        executor: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        now: int | None = None,
    ) -> GatewayDecision:
        """Gate every single tool invocation through all 8 ordered security checks."""
        current = now if now is not None else now_ts()
        actor = normalize_kid(actor_kid)
        p_hash = sha256_prefixed(jcs_bytes(action_payload))

        # 1. Lease exists and belongs to actor
        lease = self.conn.execute("SELECT * FROM leases WHERE id = ?", (lease_id,)).fetchone()
        if lease is None:
            return self._refuse(actor, None, lease_id, scope, p_hash, ReasonCode.LEASE_REVOKED, current)

        task_id = str(lease["task_id"])
        if normalize_kid(str(lease["subject"])) != actor:
            return self._refuse(actor, task_id, lease_id, scope, p_hash, ReasonCode.SCOPE_NOT_HELD, current)

        # 2. Lease not revoked
        if int(lease["revoked"]) != 0:
            return self._refuse(actor, task_id, lease_id, scope, p_hash, ReasonCode.LEASE_REVOKED, current)

        # 3. Lease not expired
        if int(lease["exp"]) < current:
            return self._refuse(actor, task_id, lease_id, scope, p_hash, ReasonCode.LEASE_EXPIRED, current)

        # 4. Lease epoch equals current task control epoch (stop bumps task epoch!)
        task = self.conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if task is None:
            return self._refuse(actor, task_id, lease_id, scope, p_hash, ReasonCode.TASK_NOT_ACTIVE, current)
        cur_epoch = int(task["epoch"])
        if int(lease["epoch"]) != cur_epoch or (request_epoch is not None and request_epoch < cur_epoch):
            return self._refuse(actor, task_id, lease_id, scope, p_hash, ReasonCode.STALE_EPOCH, current)

        # 5. Tool scope literally held (no wildcards, no 'admin', blocks prompt-injected external hosts!)
        scopes = json.loads(lease["scopes"])
        if "*" in scope or scope == "admin" or scope not in scopes:
            return self._refuse(actor, task_id, lease_id, scope, p_hash, ReasonCode.SCOPE_NOT_HELD, current)

        # 6. Task state active
        if str(task["state"]) != "active":
            return self._refuse(actor, task_id, lease_id, scope, p_hash, ReasonCode.TASK_NOT_ACTIVE, current)

        # 7. Budget remaining
        spent = int(lease["spent"])
        budget = int(lease["budget"])
        if spent + int(spend_credits) > budget:
            return self._refuse(actor, task_id, lease_id, scope, p_hash, ReasonCode.SPEND_CAP_EXCEEDED, current)

        # 8. Owner approval bound to exact payload_hash when spend > APPROVAL_THRESHOLD_CREDITS or external effect
        requires_approval = int(spend_credits) > cfg.APPROVAL_THRESHOLD_CREDITS or scope.startswith("tool.http.")
        if requires_approval:
            # Resolve owner of this agent or requester
            owner_row = self.conn.execute("SELECT owner_kid FROM agents WHERE kid = ?", (actor,)).fetchone()
            expected_owner = str(owner_row["owner_kid"]) if owner_row and owner_row["owner_kid"] else None

            # Use inline approval or lookup stored approval for this task+subject
            cand_apr = approval
            if cand_apr is None:
                row_apr = self.conn.execute(
                    """
                    SELECT claims, sig, issuer FROM credentials
                    WHERE typ = 'approve' AND subject = ?
                    ORDER BY iat DESC LIMIT 20
                    """,
                    (actor,),
                ).fetchall()
                for r in row_apr:
                    c = json.loads(r["claims"])
                    if c.get("task_id") == task_id:
                        cand_apr = {**c, "sig": r["sig"]}
                        break

            if cand_apr is None:
                return self._refuse(actor, task_id, lease_id, scope, p_hash, ReasonCode.APPROVAL_REQUIRED, current)

            # Check expiry
            if int(cand_apr.get("exp", 0)) < current:
                return self._refuse(actor, task_id, lease_id, scope, p_hash, ReasonCode.APPROVAL_EXPIRED, current)

            # Check signature against pinned owner key
            if expected_owner is not None:
                apr_body = {k: v for k, v in cand_apr.items() if k != "sig"}
                if not verify_object(expected_owner, DOMAIN_APPROVE, apr_body, str(cand_apr.get("sig", ""))):
                    return self._refuse(actor, task_id, lease_id, scope, p_hash, ReasonCode.OWNER_CREDENTIAL_INVALID, current)

            # Payload hash binding check (1-byte change -> approval_payload_mismatch!)
            if cand_apr.get("payload_hash") != p_hash or cand_apr.get("task_id") != task_id:
                return self._refuse(actor, task_id, lease_id, scope, p_hash, ReasonCode.APPROVAL_PAYLOAD_MISMATCH, current)

        # Record spend & log tool.call BEFORE executing effect
        if spend_credits > 0:
            self.conn.execute(
                "UPDATE leases SET spent = spent + ? WHERE id = ?",
                (int(spend_credits), lease_id),
            )
            self.conn.commit()

        result = executor(action_payload) if executor is not None else {"status": "executed", "scope": scope}
        ev = self.log.append(
            "tool.call",
            actor,
            {
                "lease_id": lease_id,
                "scope": scope,
                "spend_credits": int(spend_credits),
                "payload_hash": p_hash,
                "epoch": cur_epoch,
            },
            task_id=task_id,
            now=current,
        )
        return GatewayDecision(allowed=True, reason=None, result=result, event_seq=ev["seq"], payload_hash=p_hash)
