"""Task lifecycle, receipts, reviews, stop control, escalation, and audit bounties.

Implements Blueprint Sections 13.8, 14.1, 14.6, 14.8, 16.7, 16.8, and ADR-002 (attempt-based alternate recovery).
"""

from __future__ import annotations

import json
import secrets
import sqlite3
from typing import Any

from countersign import config as cfg
from countersign.artifacts import ArtifactError, ArtifactStore
from countersign.checks import CHECK_REGISTRY, run_check
from countersign.crypto import KeyPair, kid_to_did, normalize_kid, sha256_prefixed, sign_object, verify_object
from countersign.identity import RegistryService, now_ts, utc_iso
from countersign.jcs import jcs_bytes, jcs_str
from countersign.ledger import LedgerError, LedgerService, required_bond
from countersign.log import LogService
from countersign.reason_codes import ReasonCode
from countersign.reputation import compute_agent_reputation

DOMAIN_DELIVERY = "cs.v1.delivery"
DOMAIN_VERDICT = "cs.v1.verdict"


class TaskError(Exception):
    def __init__(self, code: ReasonCode, detail: str = "", http_status: int = 400) -> None:
        super().__init__(detail or code.value)
        self.code = code
        self.detail = detail or code.value
        self.http_status = http_status


def sign_delivery_commitment(worker_kp: KeyPair, task_id: str, attempt: int, output_hash: str) -> str:
    return sign_object(
        worker_kp,
        DOMAIN_DELIVERY,
        {"task_id": task_id, "attempt": int(attempt), "worker": worker_kp.kid, "output_hash": output_hash},
    )


def sign_verdict_payload(
    verifier_kp: KeyPair,
    task_id: str,
    attempt: int,
    delivery_hash: str,
    verdict: str,
    reason_codes: list[str],
    checks_run: list[str],
    reproducible: bool,
) -> str:
    return sign_object(
        verifier_kp,
        DOMAIN_VERDICT,
        {
            "task_id": task_id,
            "attempt": int(attempt),
            "delivery_hash": delivery_hash,
            "verifier": verifier_kp.kid,
            "verdict": verdict,
            "reason_codes": list(reason_codes),
            "checks_run": list(checks_run),
            "reproducible": bool(reproducible),
        },
    )


class TaskService:
    """Orchestrates task creation, planning, leases, bonds, deliveries, verdicts, receipts, stops & escalations."""

    def __init__(self, conn: sqlite3.Connection, log: LogService, artifacts: ArtifactStore) -> None:
        self.conn = conn
        self.log = log
        self.artifacts = artifacts
        self.registry = RegistryService(conn)
        self.ledger = LedgerService(conn)

    def create_task(
        self,
        *,
        requester_kid: str,
        task_class: str,
        check_id: str,
        budget: int,
        deadline: str,
        value: int,
        input_hash: str,
        task_id: str | None = None,
        now: int | None = None,
    ) -> dict[str, Any]:
        current = now if now is not None else now_ts()
        if isinstance(budget, bool) or not isinstance(budget, int) or budget <= 0:
            raise TaskError(ReasonCode.SCHEMA, "Task budget must be a positive integer", 400)
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise TaskError(ReasonCode.SCHEMA, "Task value must be a positive integer", 400)
        if check_id not in CHECK_REGISTRY:
            raise TaskError(ReasonCode.CHECK_UNKNOWN, f"Unknown check_id {check_id!r}", 400)
        if CHECK_REGISTRY[check_id] != task_class:
            raise TaskError(ReasonCode.SCHEMA_MISMATCH, f"check_id {check_id} does not match class {task_class}", 400)

        tid = task_id or f"t_{secrets.token_hex(4)}"
        req_kid = normalize_kid(requester_kid)
        req_handle = self.registry.handle_for_kid(req_kid) or req_kid
        req_owner = self.registry.owner_for_kid(req_kid) or req_kid

        # Hold task budget in escrow from requester's owner account
        try:
            self.ledger.hold_escrow(f"owner:{req_owner}", tid, int(budget), now=current)
        except LedgerError as exc:
            raise TaskError(exc.code, exc.detail, 400) from exc

        ts_str = utc_iso(current)
        self.conn.execute(
            """
            INSERT INTO tasks(id, requester, requester_handle, class, state, check_id, budget, deadline, value, input_hash, epoch, attempt, created_at)
            VALUES (?, ?, ?, ?, 'created', ?, ?, ?, ?, ?, 1, 1, ?)
            """,
            (tid, req_kid, req_handle, task_class, check_id, int(budget), deadline, int(value), input_hash, ts_str),
        )
        self.conn.commit()
        ev = self.log.append(
            "task.request",
            req_kid,
            {
                "task_id": tid,
                "class": task_class,
                "check_id": check_id,
                "budget": int(budget),
                "value": int(value),
                "input_hash": input_hash,
            },
            task_id=tid,
            now=current,
        )
        return {"id": tid, "state": "created", "epoch": 1, "attempt": 1, "log_seq": ev["seq"]}

    def _require_task_requester_or_owner(self, task: sqlite3.Row, actor_kid: str) -> None:
        actor = normalize_kid(actor_kid)
        req_kid = normalize_kid(str(task["requester"]))
        req_owner = self.registry.owner_for_kid(req_kid) or req_kid
        if actor not in (req_kid, req_owner):
            raise TaskError(ReasonCode.OWNER_CREDENTIAL_INVALID, "Only task requester or its owner is authorized", 403)

    def save_plan(self, task_id: str, requester_kid: str, plan: dict[str, Any], now: int | None = None) -> dict[str, Any]:
        current = now if now is not None else now_ts()
        task = self.conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if task is None:
            raise TaskError(ReasonCode.TASK_NOT_ACTIVE, f"Task {task_id} not found", 404)
        self._require_task_requester_or_owner(task, requester_kid)
        self.conn.execute(
            "UPDATE tasks SET state = 'planned', plan_json = ? WHERE id = ?",
            (jcs_str(plan), task_id),
        )
        self.conn.commit()
        ev = self.log.append(
            "plan",
            normalize_kid(requester_kid),
            {
                "task_id": task_id,
                "producer": plan["roles"]["produce"]["chosen"]["handle"],
                "producer_alt": (plan["roles"]["produce"]["alternate"] or {}).get("handle"),
                "verifier": plan["roles"]["verify"]["chosen"]["handle"],
                "verifier_alt": (plan["roles"]["verify"]["alternate"] or {}).get("handle"),
                "owners_distinct": plan.get("owners_distinct", True),
            },
            task_id=task_id,
            now=current,
        )
        return {"task_id": task_id, "state": "planned", "log_seq": ev["seq"]}

    def issue_lease(
        self,
        *,
        task_id: str,
        issuer_kid: str,
        role: str,
        subject_kid: str,
        scopes: list[str],
        budget: int,
        exp: int,
        parent: str | None = None,
        now: int | None = None,
    ) -> dict[str, Any]:
        current = now if now is not None else now_ts()
        task = self.conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if task is None:
            raise TaskError(ReasonCode.TASK_NOT_ACTIVE, "Task not found", 404)
        if str(task["state"]) in ("settled", "cancelled"):
            raise TaskError(ReasonCode.TASK_NOT_ACTIVE, f"Task is {task['state']}", 409)
        self._require_task_requester_or_owner(task, issuer_kid)

        # Enforce owner credential scope & spend cap at lease issuance (Blueprint Section 16.4)
        subj = normalize_kid(subject_kid)
        cred_row = self.conn.execute(
            "SELECT claims FROM credentials WHERE typ = 'owner_binding' AND subject = ? ORDER BY iat DESC LIMIT 1",
            (subj,),
        ).fetchone()
        if cred_row is not None:
            claims = json.loads(cred_row["claims"])
            cap = int(claims.get("spend_cap_credits", 10**9))
            if int(budget) > cap:
                raise TaskError(ReasonCode.SPEND_CAP_EXCEEDED, f"Lease budget {budget} > owner spend cap {cap}", 403)
            allowed_prefixes = set(claims.get("scopes", []))
            for sc in scopes:
                base_sc = sc.split(":", 1)[0]
                if sc not in allowed_prefixes and base_sc not in allowed_prefixes:
                    raise TaskError(ReasonCode.SCOPE_NOT_HELD, f"Owner credential does not allow scope {sc}", 403)

        attempt = int(task["attempt"])
        lease_id = f"l_{secrets.token_hex(4)}"
        try:
            self.conn.execute(
                """
                INSERT INTO leases(id, task_id, attempt, role, subject, scopes, budget, spent, exp, epoch, parent, revoked)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, 0)
                """,
                (lease_id, task_id, attempt, role, subj, jcs_str(scopes), int(budget), int(exp), int(task["epoch"]), parent),
            )
            self.conn.execute("UPDATE tasks SET state = 'active' WHERE id = ? AND state IN ('created', 'planned')", (task_id,))
            self.conn.commit()
        except sqlite3.IntegrityError as exc:
            raise TaskError(ReasonCode.ROLE_TAKEN, f"Role {role} already leased for attempt {attempt}", 409) from exc

        ev = self.log.append(
            "lease.issue",
            normalize_kid(issuer_kid),
            {
                "lease_id": lease_id,
                "task_id": task_id,
                "attempt": attempt,
                "role": role,
                "subject": subj,
                "scopes": scopes,
                "budget": int(budget),
                "epoch": int(task["epoch"]),
            },
            task_id=task_id,
            now=current,
        )
        return {
            "id": lease_id,
            "task_id": task_id,
            "attempt": attempt,
            "role": role,
            "subject": subj,
            "epoch": int(task["epoch"]),
            "log_seq": ev["seq"],
        }

    def post_bond(
        self,
        *,
        task_id: str,
        worker_kid: str,
        amount: int,
        role_value: int | None = None,
        now: int | None = None,
    ) -> dict[str, Any]:
        current = now if now is not None else now_ts()
        task = self.conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if task is None:
            raise TaskError(ReasonCode.TASK_NOT_ACTIVE, "Task not found", 404)
        attempt = int(task["attempt"])
        w_kid = normalize_kid(worker_kid)

        # Determine required bond for produce role (from plan or role_value/task.value)
        if role_value is None:
            if task["plan_json"]:
                plan = json.loads(task["plan_json"])
                role_value = int(plan["roles"]["produce"]["value_credits"])
            else:
                role_value = int(task["value"])

        expected = required_bond(role_value)
        bond_id = f"b_{secrets.token_hex(4)}"
        try:
            bond = self.ledger.post_bond(
                bond_id=bond_id,
                task_id=task_id,
                attempt=attempt,
                worker_kid=w_kid,
                worker_account=f"agent:{w_kid}",
                amount=int(amount),
                expected_amount=expected,
                now=current,
            )
        except LedgerError as exc:
            raise TaskError(exc.code, exc.detail, 400) from exc

        ev = self.log.append(
            "bond.post",
            w_kid,
            {"bond_id": bond_id, "task_id": task_id, "attempt": attempt, "amount": int(amount)},
            task_id=task_id,
            now=current,
        )
        return {**bond, "log_seq": ev["seq"]}

    def accept_task(self, *, task_id: str, worker_kid: str, lease_id: str, now: int | None = None) -> dict[str, Any]:
        current = now if now is not None else now_ts()
        task = self.conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if task is None or str(task["state"]) != "active":
            raise TaskError(ReasonCode.TASK_NOT_ACTIVE, "Task is not active", 409)
        attempt = int(task["attempt"])
        w_kid = normalize_kid(worker_kid)

        lease = self.conn.execute(
            "SELECT * FROM leases WHERE id = ? AND task_id = ? AND attempt = ? AND role = 'produce'",
            (lease_id, task_id, attempt),
        ).fetchone()
        if lease is None:
            raise TaskError(ReasonCode.LEASE_REVOKED, "Producer lease not found for current attempt", 403)
        if int(lease["revoked"]) != 0:
            raise TaskError(ReasonCode.LEASE_REVOKED, "Lease has been revoked", 403)
        if int(lease["exp"]) < current:
            raise TaskError(ReasonCode.LEASE_EXPIRED, "Lease expired", 403)
        if normalize_kid(str(lease["subject"])) != w_kid:
            raise TaskError(ReasonCode.ROLE_TAKEN, "Lease belongs to another worker", 409)

        # Require posted bond when role value > NEWCOMER_MAX_VALUE (R4)
        role_val = int(lease["budget"])
        bond = self.conn.execute(
            "SELECT * FROM bonds WHERE task_id = ? AND attempt = ? AND state = 'held'",
            (task_id, attempt),
        ).fetchone()
        if role_val > cfg.NEWCOMER_MAX_VALUE and bond is None:
            raise TaskError(ReasonCode.BOND_INSUFFICIENT, "Worker must post bond before accepting role > 5 credits", 400)

        ev = self.log.append(
            "task.accept",
            w_kid,
            {"task_id": task_id, "attempt": attempt, "lease_id": lease_id, "epoch": int(task["epoch"])},
            task_id=task_id,
            now=current,
        )
        return {"accepted": True, "task_id": task_id, "attempt": attempt, "lease_id": lease_id, "log_seq": ev["seq"]}

    def commit_delivery(
        self,
        *,
        task_id: str,
        worker_kid: str,
        artifact: dict[str, Any],
        delivery_sig: str,
        accept_to_deliver_ms: int = 250,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Commit worker's output_hash BEFORE any verdict exists (commit-reveal, R4)."""
        current = now if now is not None else now_ts()
        task = self.conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if task is None or str(task["state"]) != "active":
            raise TaskError(ReasonCode.TASK_NOT_ACTIVE, "Task is not active", 409)
        attempt = int(task["attempt"])
        w_kid = normalize_kid(worker_kid)

        lease = self.conn.execute(
            "SELECT * FROM leases WHERE task_id = ? AND attempt = ? AND role = 'produce' AND revoked = 0",
            (task_id, attempt),
        ).fetchone()
        if lease is None or normalize_kid(str(lease["subject"])) != w_kid:
            raise TaskError(ReasonCode.LEASE_REVOKED, "Active producer lease required to deliver", 403)

        existing = self.conn.execute(
            "SELECT 1 FROM deliveries WHERE task_id = ? AND attempt = ?",
            (task_id, attempt),
        ).fetchone()
        if existing is not None:
            raise TaskError(ReasonCode.ALREADY_DELIVERED, "Delivery already committed for this attempt", 409)

        try:
            output_hash = self.artifacts.put_json(artifact)
        except ArtifactError as exc:
            raise TaskError(exc.code, exc.detail, 413 if exc.code == ReasonCode.PAYLOAD_TOO_LARGE else 400) from exc

        # Verify worker's delivery commitment signature
        if not verify_object(
            w_kid,
            DOMAIN_DELIVERY,
            {"task_id": task_id, "attempt": attempt, "worker": w_kid, "output_hash": output_hash},
            delivery_sig,
        ):
            raise TaskError(ReasonCode.BAD_SIGNATURE, "Delivery commitment signature failed", 401)

        ev = self.log.append(
            "delivery.commit",
            w_kid,
            {
                "task_id": task_id,
                "attempt": attempt,
                "output_hash": output_hash,
                "accept_to_deliver_ms": int(accept_to_deliver_ms),
            },
            task_id=task_id,
            now=current,
        )
        deliv_id = f"del_{secrets.token_hex(4)}"
        self.conn.execute(
            """
            INSERT INTO deliveries(id, task_id, attempt, worker, output_hash, delivery_sig, log_seq, ts)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (deliv_id, task_id, attempt, w_kid, output_hash, delivery_sig, ev["seq"], utc_iso(current)),
        )
        self.conn.commit()
        return {"id": deliv_id, "task_id": task_id, "attempt": attempt, "output_hash": output_hash, "log_seq": ev["seq"]}

    def verify_and_settle(
        self,
        *,
        task_id: str,
        corpus: Any,
        verifier_kp: KeyPair | None = None,
        verifier_kid: str | None = None,
        verdict_sig: str | None = None,
        model_note: str | None = None,
        model_disagrees: bool = False,
        force_unconfirmed_fail: bool = False,
        accept_to_deliver_ms: int = 250,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Run pinned deterministic check, verify/record signed verdict & 3-owner receipt, and settle escrow/bond.

        Supports zero-custody HTTP mode (verifier signs verdict client-side and passes `verifier_kid` + `verdict_sig`;
        server verifies signature strictly against the verifier's public key and deterministic check output).
        """
        current = now if now is not None else now_ts()
        if verifier_kp is None and not verifier_kid:
            raise TaskError(ReasonCode.MISSING_SIGNATURE, "Either verifier_kp or verifier_kid + verdict_sig is required", 401)
        task = self.conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if task is None:
            raise TaskError(ReasonCode.TASK_NOT_ACTIVE, "Task not found", 404)
        if str(task["state"]) == "settled":
            raise TaskError(ReasonCode.ALREADY_SETTLED, "Task is already settled", 409)
        if str(task["state"]) != "active":
            raise TaskError(ReasonCode.TASK_NOT_ACTIVE, f"Task state is {task['state']}", 409)

        attempt = int(task["attempt"])
        deliv = self.conn.execute(
            "SELECT * FROM deliveries WHERE task_id = ? AND attempt = ?",
            (task_id, attempt),
        ).fetchone()
        if deliv is None:
            raise TaskError(ReasonCode.ARTIFACT_MISSING, "No committed delivery exists to verify", 400)

        existing_rcpt = self.conn.execute(
            "SELECT 1 FROM receipts WHERE task_id = ? AND role = 'produce' AND attempt = ?",
            (task_id, attempt),
        ).fetchone()
        if existing_rcpt is not None:
            raise TaskError(ReasonCode.ALREADY_SETTLED, "Receipt already settled for this attempt", 409)

        req_kid = str(task["requester"])
        wrk_kid = str(deliv["worker"])
        ver_kid = verifier_kp.kid if verifier_kp is not None else normalize_kid(str(verifier_kid))

        req_owner = self.registry.owner_for_kid(req_kid) or req_kid
        wrk_owner = self.registry.owner_for_kid(wrk_kid) or wrk_kid
        ver_owner = self.registry.owner_for_kid(ver_kid) or ver_kid

        # A worker (or its owner) may NEVER verify or pass its own work!
        if ver_owner == wrk_owner:
            raise TaskError(
                ReasonCode.INSUFFICIENT_INDEPENDENCE,
                "Worker owner cannot verify its own delivery",
                403,
            )

        # R5: Above newcomer threshold, requester cannot self-verify unless explicitly testing unconfirmed griefing below threshold
        if ver_owner == req_owner and int(task["value"]) > cfg.NEWCOMER_MAX_VALUE and not force_unconfirmed_fail:
            raise TaskError(
                ReasonCode.INSUFFICIENT_INDEPENDENCE,
                "Verifier owner must be distinct from requester above value threshold",
                403,
            )

        # Read artifact via content-addressed store (re-hashes on read -> detects W4 swap!)
        output_hash = str(deliv["output_hash"])
        try:
            artifact = self.artifacts.get_json(output_hash)
            check_res = run_check(str(task["check_id"]), corpus, artifact)
            passed = check_res.passed
            reason_codes = list(check_res.reason_codes)
            checks_run = list(check_res.checks_run)
        except ArtifactError as exc:
            passed = False
            reason_codes = [exc.code.value]
            checks_run = ["artifact_rehash"]

        # Optional requester-model griefing simulation (unconfirmed fail: reproducible=False -> 0.10 weight, no bond slash!)
        if force_unconfirmed_fail:
            verdict_str = "fail"
            reproducible = False
            verifier_kind = "requester_model"
            reason_codes = reason_codes or [ReasonCode.CHECK_FAILED.value]
        else:
            verdict_str = "pass" if passed else "fail"
            reproducible = True
            verifier_kind = "third_party_deterministic" if len({req_owner, wrk_owner, ver_owner}) == 3 else "two_owner_deterministic"

        verdict_obj = {
            "task_id": task_id,
            "attempt": int(attempt),
            "delivery_hash": output_hash,
            "verifier": ver_kid,
            "verdict": verdict_str,
            "reason_codes": list(reason_codes),
            "checks_run": list(checks_run),
            "reproducible": bool(reproducible),
        }
        if verifier_kp is not None:
            resolved_verdict_sig = sign_object(verifier_kp, DOMAIN_VERDICT, verdict_obj)
        else:
            if not verdict_sig:
                raise TaskError(ReasonCode.MISSING_SIGNATURE, "Client-signed verdict_sig is required", 401)
            if not verify_object(ver_kid, DOMAIN_VERDICT, verdict_obj, verdict_sig):
                raise TaskError(
                    ReasonCode.BAD_SIGNATURE,
                    "Client verdict_sig failed verification against verifier public key or deterministic check output",
                    401,
                )
            resolved_verdict_sig = verdict_sig
        verdict_sig = resolved_verdict_sig
        verdict_id = f"v_{secrets.token_hex(4)}"
        ts_str = utc_iso(current)

        self.conn.execute(
            """
            INSERT INTO verdicts(
                id, task_id, attempt, delivery_hash, verifier, verdict,
                reason_codes, checks_run, reproducible, model_note, model_disagrees, sig, ts
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                verdict_id,
                task_id,
                attempt,
                output_hash,
                ver_kid,
                verdict_str,
                jcs_str(reason_codes),
                jcs_str(checks_run),
                1 if reproducible else 0,
                model_note,
                1 if model_disagrees else 0,
                verdict_sig,
                ts_str,
            ),
        )
        self.log.append(
            "verdict",
            ver_kid,
            {
                "verdict_id": verdict_id,
                "task_id": task_id,
                "attempt": attempt,
                "verdict": verdict_str,
                "reason_codes": reason_codes,
                "checks_run": checks_run,
                "reproducible": reproducible,
                "model_note": model_note,
                "model_disagrees": bool(model_disagrees),
            },
            task_id=task_id,
            now=current,
        )

        # Compute role prices & bond
        prod_lease = self.conn.execute(
            "SELECT budget FROM leases WHERE task_id = ? AND attempt = ? AND role = 'produce'",
            (task_id, attempt),
        ).fetchone()
        ver_lease = self.conn.execute(
            "SELECT budget FROM leases WHERE task_id = ? AND attempt = ? AND role = 'verify'",
            (task_id, attempt),
        ).fetchone()
        prod_price = int(prod_lease["budget"]) if prod_lease else int(task["value"])
        ver_price = int(ver_lease["budget"]) if ver_lease else 0
        bond_row = self.conn.execute(
            "SELECT amount FROM bonds WHERE task_id = ? AND attempt = ?",
            (task_id, attempt),
        ).fetchone()
        bond_amt = int(bond_row["amount"]) if bond_row else 0

        req_handle = self.registry.handle_for_kid(req_kid) or req_kid
        wrk_handle = self.registry.handle_for_kid(wrk_kid) or wrk_kid
        ver_handle = self.registry.handle_for_kid(ver_kid) or ver_kid

        before_score = compute_agent_reputation(self.conn, wrk_handle, now=current)["wilson_score"]

        receipt_id = f"r_{secrets.token_hex(4)}"
        ledger_moves: list[dict[str, Any]] = []

        if verdict_str == "pass":
            ledger_moves = self.ledger.settle_pass(
                task_id=task_id,
                attempt=attempt,
                receipt_id=receipt_id,
                worker_account=f"agent:{wrk_kid}",
                verifier_account=f"agent:{ver_kid}",
                requester_account=f"owner:{req_owner}",
                worker_price=prod_price,
                verifier_price=ver_price,
                now=current,
            )
            self.conn.execute("UPDATE tasks SET state = 'settled' WHERE id = ?", (task_id,))
        else:
            # Reproducible 3-owner fail slashes bond strictly to pool:insurance (never requester!)
            if reproducible and len({req_owner, wrk_owner, ver_owner}) == 3:
                ledger_moves.extend(self.ledger.slash_bond(task_id, attempt, receipt_id, now=current))
            else:
                # Unconfirmed fail cannot steal worker's bond!
                ledger_moves.extend(self.ledger.return_bond(task_id, attempt, f"agent:{wrk_kid}", receipt_id=receipt_id, now=current))

            # Pay verifier for catching bad work if verifier lease exists & escrow allows
            if ver_price > 0 and self.ledger.balance(f"escrow:{task_id}") >= ver_price:
                ledger_moves.extend(
                    self.ledger.transfer(
                        f"escrow:{task_id}",
                        f"agent:{ver_kid}",
                        ver_price,
                        "payout_verifier",
                        task_id=task_id,
                        receipt_id=receipt_id,
                        now=current,
                    )
                )

            # Revoke failed leases and advance task attempt so coordinator can hire the pre-planned alternate!
            self.conn.execute("UPDATE leases SET revoked = 1 WHERE task_id = ? AND attempt = ?", (task_id, attempt))
            self.conn.execute(
                "UPDATE tasks SET attempt = attempt + 1, epoch = epoch + 1, state = 'planned' WHERE id = ?",
                (task_id,),
            )

        self.log.append(
            "escrow.move",
            "network",
            {"task_id": task_id, "receipt_id": receipt_id, "verdict": verdict_str, "moves": ledger_moves},
            task_id=task_id,
            now=current,
        )

        # Log receipt event FIRST so we get exact log_seq
        rcpt_wire = {
            "typ": "cs.v1.receipt",
            "id": receipt_id,
            "task_id": task_id,
            "attempt": attempt,
            "role": "produce",
            "class": str(task["class"]),
            "requester": kid_to_did(req_kid),
            "worker": kid_to_did(wrk_kid),
            "verifier": kid_to_did(ver_kid),
            "owners": {"requester": req_owner, "worker": wrk_owner, "verifier": ver_owner},
            "input_hash": str(task["input_hash"]),
            "output_hash": output_hash,
            "value_credits": prod_price,
            "bond_credits": bond_amt,
            "verdict": verdict_str,
            "reason_codes": reason_codes,
            "verifier_kind": verifier_kind,
            "reproducible": reproducible,
            "delivery_sig": str(deliv["delivery_sig"]),
            "verdict_sig": verdict_sig,
            "ts": ts_str,
        }
        rcpt_ev = self.log.append("receipt", "network", rcpt_wire, task_id=task_id, now=current)

        self.conn.execute(
            """
            INSERT INTO receipts(
                id, task_id, attempt, role, class, requester, worker, verifier,
                requester_handle, worker_handle, verifier_handle,
                requester_owner, worker_owner, verifier_owner,
                input_hash, output_hash, value_credits, bond_credits,
                verdict, reason_codes, verifier_kind, reproducible,
                delivery_sig, verdict_sig, escalated_from, overturned,
                accept_to_deliver_ms, ts, log_seq
            ) VALUES (?, ?, ?, 'produce', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?, ?)
            """,
            (
                receipt_id,
                task_id,
                attempt,
                str(task["class"]),
                req_kid,
                wrk_kid,
                ver_kid,
                req_handle,
                wrk_handle,
                ver_handle,
                req_owner,
                wrk_owner,
                ver_owner,
                str(task["input_hash"]),
                output_hash,
                prod_price,
                bond_amt,
                verdict_str,
                jcs_str(reason_codes),
                verifier_kind,
                1 if reproducible else 0,
                str(deliv["delivery_sig"]),
                verdict_sig,
                int(accept_to_deliver_ms),
                ts_str,
                rcpt_ev["seq"],
            ),
        )
        self.conn.commit()

        # Issue a signed tree head capturing this receipt
        head = self.log.sign_head(now=current)
        after_score = compute_agent_reputation(self.conn, wrk_handle, now=current)["wilson_score"]

        return {
            "receipt_id": receipt_id,
            "verdict_id": verdict_id,
            "verdict": verdict_str,
            "reason_codes": reason_codes,
            "reproducible": reproducible,
            "worker_handle": wrk_handle,
            "score_before": round(before_score, 6),
            "score_after": round(after_score, 6),
            "score_delta": round(after_score - before_score, 6),
            "log_seq": rcpt_ev["seq"],
            "log_head": head["head_hash"],
            "ledger_moves": ledger_moves,
            "receipt": {**rcpt_wire, "log_seq": rcpt_ev["seq"], "log_head": f"sha256:{head['head_hash']}"},
        }

    def add_review(
        self,
        *,
        receipt_id: str,
        reviewer_kid: str,
        rating: int,
        comment: str = "",
        now: int | None = None,
    ) -> dict[str, Any]:
        """Attach an optional zero-weight review to an existing verified receipt (R6, R7)."""
        current = now if now is not None else now_ts()
        rcpt = self.conn.execute("SELECT * FROM receipts WHERE id = ?", (receipt_id,)).fetchone()
        if rcpt is None:
            raise TaskError(ReasonCode.NO_VERIFIED_RECEIPT, f"No verified receipt {receipt_id!r}", 404)

        existing = self.conn.execute("SELECT 1 FROM reviews WHERE receipt_id = ?", (receipt_id,)).fetchone()
        if existing is not None:
            raise TaskError(ReasonCode.ALREADY_REVIEWED, f"Receipt {receipt_id!r} already reviewed", 409)

        wrk_handle = str(rcpt["worker_handle"])
        score_before = compute_agent_reputation(self.conn, wrk_handle, now=current)["wilson_score"]
        rev_id = f"rev_{secrets.token_hex(4)}"
        ts_str = utc_iso(current)
        self.conn.execute(
            "INSERT INTO reviews(id, receipt_id, reviewer, rating, comment, ts) VALUES (?, ?, ?, ?, ?, ?)",
            (rev_id, receipt_id, normalize_kid(reviewer_kid), int(rating), comment, ts_str),
        )
        self.conn.commit()
        self.log.append(
            "review",
            normalize_kid(reviewer_kid),
            {"review_id": rev_id, "receipt_id": receipt_id, "rating": int(rating), "weight": 0.0},
            task_id=str(rcpt["task_id"]),
            now=current,
        )
        score_after = compute_agent_reputation(self.conn, wrk_handle, now=current)["wilson_score"]
        return {
            "review_id": rev_id,
            "receipt_id": receipt_id,
            "weight": 0.0,
            "score_before": round(score_before, 4),
            "score_after": round(score_after, 4),
        }

    def stop_task(self, *, task_id: str, owner_kid: str, reason: str = "owner_stop", now: int | None = None) -> dict[str, Any]:
        """Owner-signed stop: revoke all leases, bump control epoch, refund escrow, return bond (R9)."""
        current = now if now is not None else now_ts()
        task = self.conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if task is None:
            raise TaskError(ReasonCode.TASK_NOT_ACTIVE, "Task not found", 404)
        if str(task["state"]) == "settled":
            raise TaskError(ReasonCode.ALREADY_SETTLED, "Cannot stop an already settled task", 409)

        self._require_task_requester_or_owner(task, owner_kid)
        actor = normalize_kid(owner_kid)
        req_owner = self.registry.owner_for_kid(str(task["requester"])) or str(task["requester"])
        new_epoch = int(task["epoch"]) + 1
        attempt = int(task["attempt"])

        self.conn.execute("UPDATE leases SET revoked = 1 WHERE task_id = ?", (task_id,))
        self.conn.execute("UPDATE tasks SET state = 'cancelled', epoch = ? WHERE id = ?", (new_epoch, task_id))
        self.conn.commit()

        # Refund escrow and return held bond (a stop is NOT a fail!)
        moves: list[dict[str, Any]] = []
        moves.extend(self.ledger.refund_escrow(f"owner:{req_owner}", task_id, now=current))
        bond = self.conn.execute(
            "SELECT worker FROM bonds WHERE task_id = ? AND attempt = ? AND state = 'held'",
            (task_id, attempt),
        ).fetchone()
        if bond is not None:
            moves.extend(self.ledger.return_bond(task_id, attempt, f"agent:{bond['worker']}", now=current))

        self.log.append(
            "lease.revoke",
            actor,
            {"task_id": task_id, "new_epoch": new_epoch, "reason": reason},
            task_id=task_id,
            now=current,
        )
        ev = self.log.append(
            "task.cancelled",
            actor,
            {"task_id": task_id, "new_epoch": new_epoch, "reason": reason, "refunded_moves": len(moves)},
            task_id=task_id,
            now=current,
        )
        return {"task_id": task_id, "state": "cancelled", "epoch": new_epoch, "log_seq": ev["seq"]}

    def escalate_receipt(
        self,
        *,
        receipt_id: str,
        requester_kid: str,
        corpus: Any,
        second_verifier_kp: KeyPair | None = None,
        second_verifier_kid: str | None = None,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Dispute a failed receipt: independent second verifier re-runs the pinned check (B10)."""
        current = now if now is not None else now_ts()
        sec_kid = second_verifier_kp.kid if second_verifier_kp is not None else normalize_kid(str(second_verifier_kid or ""))
        if not sec_kid:
            raise TaskError(ReasonCode.MISSING_SIGNATURE, "Second verifier identity required", 401)
        rcpt = self.conn.execute("SELECT * FROM receipts WHERE id = ?", (receipt_id,)).fetchone()
        if rcpt is None:
            raise TaskError(ReasonCode.NO_VERIFIED_RECEIPT, "Receipt not found", 404)
        if str(rcpt["verdict"]) != "fail":
            raise TaskError(ReasonCode.NOT_ESCALATABLE, "Only failed receipts can be escalated", 400)

        existing = self.conn.execute("SELECT 1 FROM escalations WHERE receipt_id = ?", (receipt_id,)).fetchone()
        if existing is not None:
            raise TaskError(ReasonCode.ALREADY_ESCALATED, "Receipt already escalated", 409)

        second_owner = self.registry.owner_for_kid(sec_kid) or sec_kid
        if second_owner in (str(rcpt["verifier_owner"]), str(rcpt["worker_owner"])):
            raise TaskError(ReasonCode.INSUFFICIENT_INDEPENDENCE, "Second verifier must have a distinct owner", 403)

        task = self.conn.execute("SELECT * FROM tasks WHERE id = ?", (rcpt["task_id"],)).fetchone()
        assert task is not None
        wrk_handle = str(rcpt["worker_handle"])
        score_before = compute_agent_reputation(self.conn, wrk_handle, now=current)["wilson_score"]

        # Re-run pinned deterministic check on committed artifact
        try:
            artifact = self.artifacts.get_json(str(rcpt["output_hash"]))
            res = run_check(str(task["check_id"]), corpus, artifact)
            second_passed = res.passed
            second_codes = list(res.reason_codes)
        except ArtifactError as exc:
            second_passed = False
            second_codes = [exc.code.value]

        outcome = "overturned" if second_passed else "confirmed"
        esc_id = f"esc_{secrets.token_hex(4)}"
        ts_str = utc_iso(current)

        self.conn.execute(
            """
            INSERT INTO escalations(id, receipt_id, requester, second_verifier, state, outcome, ts)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (esc_id, receipt_id, normalize_kid(requester_kid), sec_kid, outcome, jcs_str(second_codes), ts_str),
        )
        if outcome == "overturned":
            self.conn.execute("UPDATE receipts SET overturned = 1 WHERE id = ?", (receipt_id,))
        self.conn.commit()

        self.log.append(
            "escalation.resolved",
            sec_kid,
            {
                "escalation_id": esc_id,
                "receipt_id": receipt_id,
                "outcome": outcome,
                "second_reason_codes": second_codes,
                "original_verifier_owner": str(rcpt["verifier_owner"]),
            },
            task_id=str(rcpt["task_id"]),
            now=current,
        )
        score_after = compute_agent_reputation(self.conn, wrk_handle, now=current)["wilson_score"]
        return {
            "escalation_id": esc_id,
            "receipt_id": receipt_id,
            "outcome": outcome,
            "score_before": round(score_before, 6),
            "score_after": round(score_after, 6),
        }

    def claim_audit_bounty(
        self,
        *,
        receipt_id: str,
        corpus: Any,
        auditor_kp: KeyPair | None = None,
        auditor_kid: str | None = None,
        bounty_amount: int = 5,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Third-party auditor re-runs a passed receipt; if mismatch/tamper found, pays bounty from pool:insurance (B10)."""
        current = now if now is not None else now_ts()
        aud_kid = auditor_kp.kid if auditor_kp is not None else normalize_kid(str(auditor_kid or ""))
        if not aud_kid:
            raise TaskError(ReasonCode.MISSING_SIGNATURE, "Auditor identity required", 401)
        rcpt = self.conn.execute("SELECT * FROM receipts WHERE id = ?", (receipt_id,)).fetchone()
        if rcpt is None:
            raise TaskError(ReasonCode.NO_VERIFIED_RECEIPT, "Receipt not found", 404)
        if str(rcpt["verdict"]) != "pass":
            raise TaskError(ReasonCode.NOT_ESCALATABLE, "Audit bounties apply to passed receipts", 400)

        task = self.conn.execute("SELECT * FROM tasks WHERE id = ?", (rcpt["task_id"],)).fetchone()
        assert task is not None

        try:
            artifact = self.artifacts.get_json(str(rcpt["output_hash"]))
            res = run_check(str(task["check_id"]), corpus, artifact)
            mismatch = not res.passed
            codes = list(res.reason_codes)
        except ArtifactError as exc:
            mismatch = True
            codes = [exc.code.value]

        if not mismatch:
            return {"found_mismatch": False, "receipt_id": receipt_id, "bounty_paid": 0}

        aud_owner = self.registry.owner_for_kid(aud_kid) or aud_kid
        if aud_owner in (str(rcpt["worker_owner"]), str(rcpt["verifier_owner"])):
            raise TaskError(
                ReasonCode.INSUFFICIENT_INDEPENDENCE,
                "Original worker or verifier owner cannot claim audit bounty on own receipt",
                403,
            )

        # Pay bounty BEFORE committing overturned flag so failed/duplicate claims never mutate receipt state!
        finding_hash = sha256_prefixed(jcs_bytes({"receipt_id": receipt_id, "reason_codes": codes}))
        bounty_id = f"bnt_{secrets.token_hex(4)}"
        try:
            bounty = self.ledger.pay_audit_bounty(
                bounty_id=bounty_id,
                receipt_id=receipt_id,
                auditor_kid=aud_kid,
                auditor_account=f"agent:{aud_kid}",
                amount=int(bounty_amount),
                finding_hash=finding_hash,
                now=current,
            )
        except LedgerError as exc:
            raise TaskError(exc.code, exc.detail, 409) from exc

        self.conn.execute("UPDATE receipts SET overturned = 1 WHERE id = ?", (receipt_id,))
        self.conn.commit()

        self.log.append(
            "audit.bounty",
            aud_kid,
            {"bounty_id": bounty_id, "receipt_id": receipt_id, "amount": bounty["amount"], "reason_codes": codes},
            task_id=str(rcpt["task_id"]),
            now=current,
        )
        return {"found_mismatch": True, "receipt_id": receipt_id, "reason_codes": codes, "bounty": bounty}
