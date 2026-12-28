"""Double-entry credit ledger: escrow, worker bonds, fees, and insurance pool (Blueprint Section 13.4).

Invariants enforced in code AND SQLite schema:
  - Every transfer writes balanced rows such that sum(delta) == 0 globally.
  - Slashed worker bonds credit ONLY `pool:insurance`, NEVER the requester.
  - Escrow balance equals sum of held amounts for open tasks.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from countersign.config import BOND_FRAC, NETWORK_FEE
from countersign.identity import now_ts, utc_iso
from countersign.reason_codes import ReasonCode

POOL_INSURANCE = "pool:insurance"
FEE_NETWORK = "fee:network"
MINT_GENESIS = "mint:genesis"


class LedgerError(Exception):
    def __init__(self, code: ReasonCode, detail: str = "") -> None:
        super().__init__(detail or code.value)
        self.code = code
        self.detail = detail or code.value


def required_bond(role_value: int, bond_frac: float | None = None) -> int:
    """Compute required integer bond credits for a role payout value."""
    from countersign import config as cfg

    frac = cfg.BOND_FRAC if bond_frac is None else bond_frac
    return int(round(role_value * frac))


class LedgerService:
    """Double-entry synthetic credit ledger backed by SQLite."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def balance(self, account: str) -> int:
        row = self.conn.execute(
            "SELECT COALESCE(SUM(delta), 0) AS bal FROM ledger WHERE account = ?",
            (account,),
        ).fetchone()
        return int(row["bal"])

    def total_delta_sum(self) -> int:
        row = self.conn.execute("SELECT COALESCE(SUM(delta), 0) AS total FROM ledger").fetchone()
        return int(row["total"])

    def transfer(
        self,
        from_account: str,
        to_account: str,
        amount: int,
        memo: str,
        *,
        task_id: str | None = None,
        receipt_id: str | None = None,
        now: int | None = None,
        require_funds: bool = True,
        commit: bool = True,
    ) -> list[dict[str, Any]]:
        """Execute a balanced two-row double-entry credit transfer."""
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
            raise ValueError("Transfer amount must be a non-negative integer")
        if amount == 0:
            return []

        # Structural slash destination guard (mirrors SQLite CHECK constraint)
        if memo.startswith("slash") and to_account != POOL_INSURANCE:
            raise LedgerError(
                ReasonCode.BOND_WRONG_AMOUNT,
                f"Slash destination must be {POOL_INSURANCE}, never {to_account}",
            )

        if require_funds and from_account != MINT_GENESIS:
            avail = self.balance(from_account)
            if avail < amount:
                raise LedgerError(
                    ReasonCode.BOND_INSUFFICIENT if memo.startswith("bond") else ReasonCode.OVER_BUDGET,
                    f"Insufficient balance in {from_account}: have {avail}, need {amount}",
                )

        ts = utc_iso(now if now is not None else now_ts())
        self.conn.execute(
            "INSERT INTO ledger(ts, task_id, receipt_id, account, delta, memo) VALUES (?, ?, ?, ?, ?, ?)",
            (ts, task_id, receipt_id, from_account, -amount, memo),
        )
        self.conn.execute(
            "INSERT INTO ledger(ts, task_id, receipt_id, account, delta, memo) VALUES (?, ?, ?, ?, ?, ?)",
            (ts, task_id, receipt_id, to_account, amount, memo),
        )
        if commit:
            self.conn.commit()
        return [
            {"ts": ts, "task_id": task_id, "receipt_id": receipt_id, "account": from_account, "delta": -amount, "memo": memo},
            {"ts": ts, "task_id": task_id, "receipt_id": receipt_id, "account": to_account, "delta": amount, "memo": memo},
        ]

    def fund_account(self, account: str, amount: int, now: int | None = None) -> list[dict[str, Any]]:
        """Seed synthetic test credits from mint:genesis (preserves sum(delta) == 0)."""
        return self.transfer(MINT_GENESIS, account, amount, "seed_credits", now=now, require_funds=False)

    def hold_escrow(self, owner_account: str, task_id: str, amount: int, now: int | None = None) -> list[dict[str, Any]]:
        return self.transfer(owner_account, f"escrow:{task_id}", amount, "escrow_hold", task_id=task_id, now=now)

    def refund_escrow(self, owner_account: str, task_id: str, amount: int | None = None, now: int | None = None) -> list[dict[str, Any]]:
        escrow_acct = f"escrow:{task_id}"
        amt = self.balance(escrow_acct) if amount is None else amount
        if amt <= 0:
            return []
        return self.transfer(escrow_acct, owner_account, amt, "escrow_refund", task_id=task_id, now=now)

    def post_bond(
        self,
        bond_id: str,
        task_id: str,
        attempt: int,
        worker_kid: str,
        worker_account: str,
        amount: int,
        expected_amount: int,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Lock worker bond credits for a specific (task_id, attempt)."""
        if amount != expected_amount:
            raise LedgerError(
                ReasonCode.BOND_WRONG_AMOUNT,
                f"Bond amount {amount} != required {expected_amount}",
            )
        existing = self.conn.execute(
            "SELECT 1 FROM bonds WHERE task_id = ? AND attempt = ?",
            (task_id, attempt),
        ).fetchone()
        if existing is not None:
            raise LedgerError(ReasonCode.BOND_ALREADY_POSTED, f"Bond already posted for {task_id} attempt {attempt}")

        bond_acct = f"bond:{task_id}:{attempt}"
        if amount > 0:
            self.transfer(worker_account, bond_acct, amount, "bond_post", task_id=task_id, now=now)

        self.conn.execute(
            "INSERT INTO bonds(id, task_id, attempt, worker, amount, state, receipt_id) VALUES (?, ?, ?, ?, ?, 'held', NULL)",
            (bond_id, task_id, attempt, worker_kid, amount),
        )
        self.conn.commit()
        return {"id": bond_id, "task_id": task_id, "attempt": attempt, "worker": worker_kid, "amount": amount, "state": "held"}

    def return_bond(
        self,
        task_id: str,
        attempt: int,
        worker_account: str,
        receipt_id: str | None = None,
        now: int | None = None,
    ) -> list[dict[str, Any]]:
        row = self.conn.execute(
            "SELECT * FROM bonds WHERE task_id = ? AND attempt = ?",
            (task_id, attempt),
        ).fetchone()
        if row is None or row["state"] != "held":
            return []
        amt = int(row["amount"])
        moves = []
        if amt > 0:
            moves = self.transfer(
                f"bond:{task_id}:{attempt}",
                worker_account,
                amt,
                "bond_return",
                task_id=task_id,
                receipt_id=receipt_id,
                now=now,
            )
        self.conn.execute(
            "UPDATE bonds SET state = 'returned', receipt_id = COALESCE(?, receipt_id) WHERE id = ?",
            (receipt_id, row["id"]),
        )
        self.conn.commit()
        return moves

    def slash_bond(
        self,
        task_id: str,
        attempt: int,
        receipt_id: str,
        now: int | None = None,
    ) -> list[dict[str, Any]]:
        """Slash held worker bond strictly to pool:insurance (NEVER to the requester)."""
        row = self.conn.execute(
            "SELECT * FROM bonds WHERE task_id = ? AND attempt = ?",
            (task_id, attempt),
        ).fetchone()
        if row is None or row["state"] != "held":
            return []
        amt = int(row["amount"])
        moves = []
        if amt > 0:
            moves = self.transfer(
                f"bond:{task_id}:{attempt}",
                POOL_INSURANCE,
                amt,
                "slash_bond",
                task_id=task_id,
                receipt_id=receipt_id,
                now=now,
            )
        self.conn.execute(
            "UPDATE bonds SET state = 'slashed', receipt_id = ? WHERE id = ?",
            (receipt_id, row["id"]),
        )
        self.conn.commit()
        return moves

    def settle_pass(
        self,
        task_id: str,
        attempt: int,
        receipt_id: str,
        worker_account: str,
        verifier_account: str,
        requester_account: str,
        worker_price: int,
        verifier_price: int,
        now: int | None = None,
    ) -> list[dict[str, Any]]:
        """Release escrow atomically on verified pass: pay worker (minus fee), pay verifier, return bond, refund unused."""
        escrow_acct = f"escrow:{task_id}"
        moves: list[dict[str, Any]] = []

        fee = max(1, int(round(worker_price * NETWORK_FEE))) if worker_price > 0 else 0
        net_worker = max(0, worker_price - fee)

        try:
            if net_worker > 0:
                moves.extend(
                    self.transfer(escrow_acct, worker_account, net_worker, "payout_worker", task_id=task_id, receipt_id=receipt_id, now=now, commit=False)
                )
            if fee > 0:
                moves.extend(
                    self.transfer(escrow_acct, FEE_NETWORK, fee, "network_fee", task_id=task_id, receipt_id=receipt_id, now=now, commit=False)
                )
            if verifier_price > 0:
                moves.extend(
                    self.transfer(escrow_acct, verifier_account, verifier_price, "payout_verifier", task_id=task_id, receipt_id=receipt_id, now=now, commit=False)
                )

            # Return worker bond in full on pass
            row = self.conn.execute(
                "SELECT * FROM bonds WHERE task_id = ? AND attempt = ?",
                (task_id, attempt),
            ).fetchone()
            if row is not None and row["state"] == "held":
                amt = int(row["amount"])
                if amt > 0:
                    moves.extend(
                        self.transfer(f"bond:{task_id}:{attempt}", worker_account, amt, "bond_return", task_id=task_id, receipt_id=receipt_id, now=now, commit=False)
                    )
                self.conn.execute(
                    "UPDATE bonds SET state = 'returned', receipt_id = COALESCE(?, receipt_id) WHERE id = ?",
                    (receipt_id, row["id"]),
                )

            # Refund any unspent escrow remainder to requester
            leftover = self.balance(escrow_acct)
            if leftover > 0:
                moves.extend(
                    self.transfer(escrow_acct, requester_account, leftover, "escrow_change", task_id=task_id, receipt_id=receipt_id, now=now, commit=False)
                )
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise
        return moves

    def pay_audit_bounty(
        self,
        bounty_id: str,
        receipt_id: str,
        auditor_kid: str,
        auditor_account: str,
        amount: int,
        finding_hash: str,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Pay an audit bounty from pool:insurance (one bounty per receipt)."""
        existing = self.conn.execute(
            "SELECT 1 FROM audit_bounties WHERE receipt_id = ?",
            (receipt_id,),
        ).fetchone()
        if existing is not None:
            raise LedgerError(ReasonCode.ALREADY_SETTLED, f"Bounty already paid for receipt {receipt_id}")

        avail = self.balance(POOL_INSURANCE)
        payout = min(amount, avail)
        if payout <= 0:
            raise LedgerError(ReasonCode.OVER_BUDGET, "Insurance pool has insufficient balance for bounty")

        self.transfer(POOL_INSURANCE, auditor_account, payout, "audit_bounty", receipt_id=receipt_id, now=now)
        ts = utc_iso(now if now is not None else now_ts())
        self.conn.execute(
            """
            INSERT INTO audit_bounties(id, receipt_id, auditor, amount, finding_hash, ts)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (bounty_id, receipt_id, auditor_kid, payout, finding_hash, ts),
        )
        self.conn.commit()
        return {
            "id": bounty_id,
            "receipt_id": receipt_id,
            "auditor": auditor_kid,
            "amount": payout,
            "finding_hash": finding_hash,
            "ts": ts,
        }
