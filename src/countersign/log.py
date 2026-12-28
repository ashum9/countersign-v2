"""Append-only hash chain (Section 14.5 vector), RFC 9162 Merkle tree, signed heads & judge cosignature.

Implements Blueprint Sections 7.9, 13.5, 13.6, and 14.5.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import struct
from typing import Any

from countersign.crypto import KeyPair, sha256_bytes, sha256_hex, sign_object, verify_object
from countersign.identity import now_ts, utc_iso
from countersign.jcs import jcs_bytes, jcs_str

GENESIS_PREV_HASH = "00" * 32
DOMAIN_TREE_HEAD = "cs.v1.tree.head"
DOMAIN_HEAD_COSIGN = "cs.v1.head.cosign"


def compute_event_hash(prev_hash_hex: str, seq: int, kind: str, actor: str, payload: dict[str, Any] | bytes) -> str:
    """Exact Section 14.5 preimage:
    prev_hash_bytes(32) || 0x00 || seq_be64 || 0x00 || kind_utf8 || 0x00 || actor_utf8 || 0x00 || jcs(payload)
    """
    prev_bytes = bytes.fromhex(prev_hash_hex)
    if len(prev_bytes) != 32:
        raise ValueError("prev_hash must be 32 bytes (64 hex chars)")
    payload_bytes = payload if isinstance(payload, bytes) else jcs_bytes(payload)
    preimage = (
        prev_bytes
        + b"\x00"
        + struct.pack(">Q", seq)
        + b"\x00"
        + kind.encode("utf-8")
        + b"\x00"
        + actor.encode("utf-8")
        + b"\x00"
        + payload_bytes
    )
    return hashlib.sha256(preimage).hexdigest()


# =============================================================================
# RFC 9162 Certificate Transparency v2 Merkle Tree (0x00 leaf / 0x01 node)
# =============================================================================

def merkle_leaf_hash(data: bytes) -> bytes:
    """RFC 9162 Section 2.1: MTH({d(0)}) = SHA-256(0x00 || d(0))."""
    return sha256_bytes(b"\x00" + data)


def merkle_node_hash(left: bytes, right: bytes) -> bytes:
    """RFC 9162 Section 2.1: SHA-256(0x01 || left || right)."""
    return sha256_bytes(b"\x01" + left + right)


def _largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def merkle_root_from_leaf_hashes(leaf_hashes: list[bytes]) -> bytes:
    """Compute RFC 9162 Merkle Tree Hash (MTH) over pre-hashed 32-byte leaves."""
    n = len(leaf_hashes)
    if n == 0:
        return sha256_bytes(b"")
    if n == 1:
        return leaf_hashes[0]
    k = _largest_power_of_two_less_than(n)
    return merkle_node_hash(
        merkle_root_from_leaf_hashes(leaf_hashes[:k]),
        merkle_root_from_leaf_hashes(leaf_hashes[k:]),
    )


def merkle_inclusion_proof(leaf_hashes: list[bytes], index: int) -> list[str]:
    """RFC 9162 Section 2.1.3.2 PATH(m, D[n]) — audit path as hex strings."""
    n = len(leaf_hashes)
    if index < 0 or index >= n:
        raise IndexError(f"Leaf index {index} out of range for tree size {n}")

    def _path(m: int, sub: list[bytes]) -> list[bytes]:
        length = len(sub)
        if length == 1:
            return []
        k = _largest_power_of_two_less_than(length)
        if m < k:
            return _path(m, sub[:k]) + [merkle_root_from_leaf_hashes(sub[k:])]
        return _path(m - k, sub[k:]) + [merkle_root_from_leaf_hashes(sub[:k])]

    return [h.hex() for h in _path(index, leaf_hashes)]


def verify_merkle_inclusion(
    leaf_data: bytes,
    index: int,
    tree_size: int,
    proof_hex: list[str],
    expected_root_hex: str,
) -> bool:
    """Verify an RFC 9162 inclusion proof offline (Blueprint Section 13.6)."""
    if index < 0 or index >= tree_size or tree_size <= 0:
        return False
    try:
        fn = index
        sn = tree_size - 1
        r = merkle_leaf_hash(leaf_data)
        for p_hex in proof_hex:
            p = bytes.fromhex(p_hex)
            if len(p) != 32:
                return False
            if sn == 0:
                return False
            if (fn & 1) == 1 or fn == sn:
                r = merkle_node_hash(p, r)
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                r = merkle_node_hash(r, p)
            fn >>= 1
            sn >>= 1
        return sn == 0 and r.hex() == expected_root_hex
    except ValueError:
        return False


def merkle_consistency_proof(leaf_hashes: list[bytes], old_size: int) -> list[str]:
    """RFC 9162 Section 2.1.4.2 SUBPROOF(m, D[n], true) proving tree append-only growth."""
    n = len(leaf_hashes)
    if old_size < 0 or old_size > n:
        raise ValueError(f"Invalid old_size={old_size} for tree_size={n}")
    if old_size == 0 or old_size == n:
        return []

    def _subproof(m: int, sub: list[bytes], complete: bool) -> list[bytes]:
        length = len(sub)
        if m == length:
            return [] if complete else [merkle_root_from_leaf_hashes(sub)]
        k = _largest_power_of_two_less_than(length)
        if m <= k:
            return _subproof(m, sub[:k], complete) + [merkle_root_from_leaf_hashes(sub[k:])]
        return _subproof(m - k, sub[k:], False) + [merkle_root_from_leaf_hashes(sub[:k])]

    return [h.hex() for h in _subproof(old_size, leaf_hashes, True)]


def verify_merkle_consistency(
    old_size: int,
    new_size: int,
    old_root_hex: str,
    new_root_hex: str,
    proof_hex: list[str],
) -> bool:
    """Verify RFC 9162 consistency proof between (old_size, old_root) and (new_size, new_root)."""
    if old_size < 0 or new_size < old_size:
        return False
    if old_size == 0:
        return True
    if old_size == new_size:
        return old_root_hex == new_root_hex and len(proof_hex) == 0
    if not proof_hex:
        return False

    try:
        proof = [bytes.fromhex(h) for h in proof_hex]
        if any(len(p) != 32 for p in proof):
            return False

        # If old_size is an exact power of two, prepend old_root per RFC 9162 Section 2.1.4.2
        if (old_size & (old_size - 1)) == 0:
            proof = [bytes.fromhex(old_root_hex)] + proof

        fn = old_size - 1
        sn = new_size - 1
        while (fn & 1) == 1:
            fn >>= 1
            sn >>= 1

        fr = proof[0]
        sr = proof[0]
        for c in proof[1:]:
            if sn == 0:
                return False
            if (fn & 1) == 1 or fn == sn:
                fr = merkle_node_hash(c, fr)
                sr = merkle_node_hash(c, sr)
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                sr = merkle_node_hash(sr, c)
            fn >>= 1
            sn >>= 1

        return sn == 0 and fr.hex() == old_root_hex and sr.hex() == new_root_hex
    except ValueError:
        return False


# =============================================================================
# SQLite-Backed Append-Only Event Log + Tree Heads + Judge Cosignature
# =============================================================================

def head_body_dict(tree_size: int, root: str, prev_head: str, operator_kid: str) -> dict[str, Any]:
    return {
        "typ": DOMAIN_TREE_HEAD,
        "tree_size": int(tree_size),
        "root": root,
        "prev_head": prev_head,
        "operator_kid": operator_kid,
    }


def compute_head_hash(head_obj: dict[str, Any]) -> str:
    body = head_body_dict(
        int(head_obj["tree_size"]),
        str(head_obj["root"]),
        str(head_obj["prev_head"]),
        str(head_obj["operator_kid"]),
    )
    return sha256_hex(jcs_bytes(body))


def verify_signed_head(
    head: dict[str, Any],
    *,
    require_cosignature: bool = False,
    expected_witness_kid: str | None = None,
) -> tuple[bool, str]:
    """Verify operator signature and optional independent witness cosignature on a tree head."""
    try:
        body = head_body_dict(
            int(head["tree_size"]),
            str(head["root"]),
            str(head["prev_head"]),
            str(head["operator_kid"]),
        )
    except (KeyError, ValueError, TypeError):
        return False, "malformed_head"

    if not verify_object(body["operator_kid"], DOMAIN_TREE_HEAD, body, str(head.get("sig", ""))):
        return False, "bad_operator_head_signature"

    if require_cosignature:
        cosign = head.get("cosign")
        if not isinstance(cosign, dict):
            return False, "missing_cosignature"
        witness_kid = str(cosign.get("witness_kid", ""))
        if expected_witness_kid and witness_kid != expected_witness_kid:
            return False, "witness_kid_mismatch"
        cosign_body = {
            "typ": DOMAIN_HEAD_COSIGN,
            "tree_size": body["tree_size"],
            "root": body["root"],
            "head_hash": compute_head_hash(body),
        }
        if not verify_object(witness_kid, DOMAIN_HEAD_COSIGN, cosign_body, str(cosign.get("sig", ""))):
            return False, "bad_cosignature"

    return True, "ok"


class LogService:
    """Append-only event log with hash chain, RFC 9162 Merkle tree, signed heads, and cosigning."""

    def __init__(self, conn: sqlite3.Connection, operator_kp: KeyPair | None = None) -> None:
        self.conn = conn
        self.operator_kp = operator_kp or KeyPair.from_seed_label("countersign-operator-log-key")

    def append(
        self,
        kind: str,
        actor: str,
        payload: dict[str, Any],
        *,
        task_id: str | None = None,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Append one event to the hash chain and Merkle leaf table."""
        last = self.conn.execute("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        if last is None:
            seq = 1
            prev_hash = GENESIS_PREV_HASH
        else:
            seq = int(last["seq"]) + 1
            prev_hash = str(last["hash"])

        ts_str = utc_iso(now if now is not None else now_ts())
        payload_with_ts = dict(payload)
        payload_with_ts.setdefault("ts", ts_str)
        payload_json = jcs_str(payload_with_ts)
        event_hash = compute_event_hash(prev_hash, seq, kind, actor, payload_json.encode("utf-8"))

        # Leaf data is canonical event bytes (matching verify_receipt offline check)
        leaf_hash = merkle_leaf_hash(bytes.fromhex(event_hash)).hex()

        self.conn.execute(
            """
            INSERT INTO events(seq, ts, task_id, actor, kind, payload, prev_hash, hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (seq, ts_str, task_id, actor, kind, payload_json, prev_hash, event_hash),
        )
        self.conn.execute(
            "INSERT INTO merkle_leaves(pos, hash) VALUES (?, ?)",
            (seq - 1, leaf_hash),
        )
        self.conn.commit()
        return {
            "seq": seq,
            "ts": ts_str,
            "task_id": task_id,
            "actor": actor,
            "kind": kind,
            "payload": payload_with_ts,
            "prev_hash": prev_hash,
            "hash": event_hash,
            "leaf_hash": leaf_hash,
        }

    def leaf_hashes(self, limit: int | None = None) -> list[bytes]:
        if limit is not None:
            rows = self.conn.execute(
                "SELECT hash FROM merkle_leaves WHERE pos < ? ORDER BY pos ASC",
                (limit,),
            ).fetchall()
        else:
            rows = self.conn.execute("SELECT hash FROM merkle_leaves ORDER BY pos ASC").fetchall()
        return [bytes.fromhex(r["hash"]) for r in rows]

    def verify_chain(self) -> tuple[bool, int | None]:
        """Walk the entire hash chain and Merkle leaf bindings; returns (True, None) or (False, first_bad_seq)."""
        rows = self.conn.execute("SELECT * FROM events ORDER BY seq ASC").fetchall()
        expected_prev = GENESIS_PREV_HASH
        expected_seq = 1
        for row in rows:
            seq = int(row["seq"])
            if seq != expected_seq:
                return False, expected_seq
            if str(row["prev_hash"]) != expected_prev:
                return False, seq
            recomputed = compute_event_hash(
                expected_prev,
                seq,
                str(row["kind"]),
                str(row["actor"]),
                str(row["payload"]).encode("utf-8"),
            )
            if recomputed != str(row["hash"]):
                return False, seq
            # Verify Merkle leaf matches event hash
            leaf_row = self.conn.execute("SELECT hash FROM merkle_leaves WHERE pos = ?", (seq - 1,)).fetchone()
            expected_leaf = merkle_leaf_hash(bytes.fromhex(recomputed)).hex()
            if leaf_row is None or str(leaf_row["hash"]) != expected_leaf:
                return False, seq
            expected_prev = recomputed
            expected_seq += 1

        # Verify latest signed head against current tree if a head exists
        head = self.latest_head()
        if head is not None:
            ok_sig, _ = verify_signed_head(head)
            if not ok_sig:
                return False, int(head["tree_size"])
            leaves = self.leaf_hashes(limit=int(head["tree_size"]))
            if len(leaves) < int(head["tree_size"]):
                return False, len(leaves) + 1
            root_at_head = merkle_root_from_leaf_hashes(leaves).hex()
            if root_at_head != head["root"]:
                return False, int(head["tree_size"])
        return True, None

    def sign_head(self, now: int | None = None) -> dict[str, Any]:
        """Create and persist a signed tree head over all current Merkle leaves."""
        leaves = self.leaf_hashes()
        tree_size = len(leaves)
        root = merkle_root_from_leaf_hashes(leaves).hex()
        prev_row = self.conn.execute("SELECT * FROM tree_heads ORDER BY id DESC LIMIT 1").fetchone()
        if prev_row is None:
            prev_head = GENESIS_PREV_HASH
        else:
            prev_head = compute_head_hash(
                {
                    "tree_size": prev_row["tree_size"],
                    "root": prev_row["root"],
                    "prev_head": prev_row["prev_head"],
                    "operator_kid": self.operator_kp.kid,
                }
            )
        body = head_body_dict(tree_size, root, prev_head, self.operator_kp.kid)
        sig = sign_object(self.operator_kp, DOMAIN_TREE_HEAD, body)
        ts_str = utc_iso(now if now is not None else now_ts())
        cur = self.conn.execute(
            "INSERT INTO tree_heads(tree_size, root, prev_head, sig, ts) VALUES (?, ?, ?, ?, ?)",
            (tree_size, root, prev_head, sig, ts_str),
        )
        self.conn.commit()
        return {
            "id": cur.lastrowid,
            **body,
            "sig": sig,
            "head_hash": compute_head_hash(body),
            "ts": ts_str,
            "cosign": None,
        }

    def latest_head(self) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT * FROM tree_heads ORDER BY id DESC LIMIT 1").fetchone()
        if row is None:
            return None
        cosign_row = self.conn.execute("SELECT * FROM head_cosigns WHERE head_id = ?", (row["id"],)).fetchone()
        body = head_body_dict(int(row["tree_size"]), str(row["root"]), str(row["prev_head"]), self.operator_kp.kid)
        return {
            "id": int(row["id"]),
            **body,
            "sig": str(row["sig"]),
            "head_hash": compute_head_hash(body),
            "ts": str(row["ts"]),
            "cosign": (
                {
                    "head_id": int(cosign_row["head_id"]),
                    "witness_kid": str(cosign_row["witness_kid"]),
                    "sig": str(cosign_row["sig"]),
                    "ts": str(cosign_row["ts"]),
                }
                if cosign_row
                else None
            ),
        }

    def cosign_head(self, head_id: int, witness_kp: KeyPair, now: int | None = None) -> dict[str, Any]:
        """Witness / judge cosigns a tree head; refuses equivocation (two roots for same tree_size)."""
        row = self.conn.execute("SELECT * FROM tree_heads WHERE id = ?", (head_id,)).fetchone()
        if row is None:
            raise ValueError(f"Tree head {head_id} not found")

        # Anti-equivocation check: witness refuses to sign two distinct roots for one tree_size
        existing = self.conn.execute(
            """
            SELECT th.root FROM head_cosigns hc
            JOIN tree_heads th ON th.id = hc.head_id
            WHERE hc.witness_kid = ? AND th.tree_size = ?
            """,
            (witness_kp.kid, int(row["tree_size"])),
        ).fetchall()
        for ex in existing:
            if str(ex["root"]) != str(row["root"]):
                raise ValueError("Witness refuses to sign two distinct roots for the same tree_size")

        body = head_body_dict(int(row["tree_size"]), str(row["root"]), str(row["prev_head"]), self.operator_kp.kid)
        head_hash = compute_head_hash(body)
        cosign_body = {
            "typ": DOMAIN_HEAD_COSIGN,
            "tree_size": body["tree_size"],
            "root": body["root"],
            "head_hash": head_hash,
        }
        sig = sign_object(witness_kp, DOMAIN_HEAD_COSIGN, cosign_body)
        ts_str = utc_iso(now if now is not None else now_ts())
        self.conn.execute(
            "INSERT OR REPLACE INTO head_cosigns(head_id, witness_kid, sig, ts) VALUES (?, ?, ?, ?)",
            (head_id, witness_kp.kid, sig, ts_str),
        )
        self.conn.commit()
        return {
            "head_id": head_id,
            "witness_kid": witness_kp.kid,
            "sig": sig,
            "head_hash": head_hash,
            "tree_size": body["tree_size"],
            "root": body["root"],
            "ts": ts_str,
        }

    def proof_for_seq(self, seq: int) -> dict[str, Any]:
        """Build an offline-verifiable Merkle inclusion proof for event sequence `seq`."""
        event = self.conn.execute("SELECT * FROM events WHERE seq = ?", (seq,)).fetchone()
        if event is None:
            raise KeyError(f"Event seq {seq} not found")

        head = self.latest_head()
        if head is None or int(head["tree_size"]) < seq:
            head = self.sign_head()

        tree_size = int(head["tree_size"])
        leaves = self.leaf_hashes(limit=tree_size)
        proof_hex = merkle_inclusion_proof(leaves, seq - 1)
        return {
            "seq": seq,
            "leaf_index": seq - 1,
            "event_hash": str(event["hash"]),
            "event_kind": str(event["kind"]),
            "event_actor": str(event["actor"]),
            "event_prev_hash": str(event["prev_hash"]),
            "event_payload": json.loads(event["payload"]),
            "proof": proof_hex,
            "head": head,
        }

    def compare_against_stored_head(self, stored_head: dict[str, Any]) -> tuple[bool, str]:
        """Detect operator rewrites (append ok; edit, truncate, full rewrite detected — exp12)."""
        ok_chain, bad_seq = self.verify_chain()
        if not ok_chain:
            return False, f"chain_corrupted_at_seq_{bad_seq}"

        leaves = self.leaf_hashes()
        cur_size = len(leaves)
        old_size = int(stored_head["tree_size"])
        old_root = str(stored_head["root"])

        if cur_size < old_size:
            return False, f"tree_truncated:{cur_size}<{old_size}"

        root_at_old_size = merkle_root_from_leaf_hashes(leaves[:old_size]).hex()
        if root_at_old_size != old_root:
            return False, "history_rewritten_root_mismatch"

        cur_root = merkle_root_from_leaf_hashes(leaves).hex()
        if cur_size == old_size:
            return (cur_root == old_root), ("consistent" if cur_root == old_root else "edited_same_size")

        cproof = merkle_consistency_proof(leaves, old_size)
        if not verify_merkle_consistency(old_size, cur_size, old_root, cur_root, cproof):
            return False, "consistency_proof_failed"
        return True, "consistent"
