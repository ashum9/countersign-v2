"""Single-path RFC 9421 HTTP Message Signatures + RFC 9530 Content-Digest verification.

Implements Blueprint Sections 7.10, 7.11, 14.2, and 14.3.
Every state-changing route calls verify_request() before touching application state.
"""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
from dataclasses import dataclass, field
from typing import Any, Callable

from countersign.config import MAX_PAYLOAD_BYTES, NONCE_WINDOW_S
from countersign.crypto import (
    KeyPair,
    b64std_decode_strict,
    b64std_encode,
    decode_kid,
    ed25519_verify_raw,
    normalize_kid,
    sha256_bytes,
)
from countersign.identity import RegistryService, now_ts
from countersign.jcs import jcs_bytes
from countersign.reason_codes import ReasonCode

REQUIRED_COVERED: tuple[str, ...] = (
    "@method",
    "@target-uri",
    "content-digest",
    "content-type",
)

# Transport-level headers that are ignored without raising security warnings
_BENIGN_HEADERS: frozenset[str] = frozenset(
    {
        "host",
        "content-length",
        "connection",
        "accept",
        "accept-encoding",
        "user-agent",
        "signature",
        "signature-input",
        "idempotency-key",
        "content-digest",
        "content-type",
    }
)

ENDPOINT_TAGS: dict[str, str] = {
    "/registry/agents": "cs.v1.registry.register",
    "/registry/rotate": "cs.v1.registry.rotate",
    "/registry/veto": "cs.v1.registry.veto",
    "/registry/revoke": "cs.v1.registry.revoke",
    "/registry/qualify": "cs.v1.registry.qualify",
    "/registry/import": "cs.v1.registry.import",
    "/discovery/query": "cs.v1.discovery.query",
    "/tasks": "cs.v1.task.create",
    "/tasks/{id}/plan": "cs.v1.task.plan",
    "/tasks/{id}/hire": "cs.v1.task.hire",
    "/tasks/{id}/bond": "cs.v1.task.bond",
    "/tasks/{id}/accept": "cs.v1.task.accept",
    "/tasks/{id}/tool": "cs.v1.gateway.tool",
    "/tasks/{id}/deliver": "cs.v1.task.deliver",
    "/tasks/{id}/verify": "cs.v1.task.verify",
    "/tasks/{id}/escalate": "cs.v1.task.escalate",
    "/tasks/{id}/bounty": "cs.v1.task.bounty",
    "/tasks/{id}/approve": "cs.v1.task.approve",
    "/tasks/{id}/stop": "cs.v1.task.stop",
    "/receipts/{id}/review": "cs.v1.receipt.review",
}

_SIG_INPUT_RE = re.compile(r"^sig1=\((?P<covered>[^)]*)\)(?P<params>(?:;[a-zA-Z0-9_-]+=[^;]*)*)$")
_SIG_HEADER_RE = re.compile(r"^sig1=:(?P<b64>[A-Za-z0-9+/=]+):$")


def tag_for(endpoint: str) -> str:
    """Resolve canonical domain-separation tag for a route template."""
    if endpoint not in ENDPOINT_TAGS:
        raise KeyError(f"Unknown endpoint template: {endpoint}")
    return ENDPOINT_TAGS[endpoint]


def compute_content_digest(raw_body: bytes) -> str:
    """RFC 9530 Content-Digest header value over exact body bytes."""
    return f"sha-256=:{b64std_encode(sha256_bytes(raw_body))}:"


@dataclass(frozen=True)
class SignatureInput:
    covered: tuple[str, ...]
    created: int
    keyid: str
    nonce: str
    tag: str
    alg: str | None
    raw_params: str


@dataclass(frozen=True)
class RawHTTPRequest:
    """Normalized HTTP request container passed into verify_request()."""

    method: str
    target_uri: str
    headers: dict[str, str]
    body: bytes
    task_id: str | None = None


@dataclass(frozen=True)
class VerifiedRequest:
    """Result of verify_request(); handlers receive ONLY verified data, never raw headers."""

    ok: bool
    reason: ReasonCode | None = None
    http_status: int = 200
    kid: str = ""
    handle: str | None = None
    body: dict[str, Any] = field(default_factory=dict)
    payload: dict[str, Any] = field(default_factory=dict)
    nonce: str = ""
    created: int = 0
    tag: str = ""
    epoch: int = 0
    ignored_headers: tuple[str, ...] = ()
    detail: str = ""


def _parse_quoted(value: str) -> str:
    if len(value) < 2 or not (value.startswith('"') and value.endswith('"')):
        raise ValueError("Expected quoted string parameter")
    return value[1:-1]


def parse_signature_input(header_value: str) -> SignatureInput:
    """Parse RFC 9421 Signature-Input header strictly."""
    if not isinstance(header_value, str):
        raise ValueError("Missing Signature-Input")
    val = header_value.strip()
    m = _SIG_INPUT_RE.match(val)
    if not m:
        raise ValueError("Malformed Signature-Input header")

    covered_raw = m.group("covered").strip()
    if not covered_raw:
        raise ValueError("Empty covered components")
    covered_tokens = covered_raw.split()
    covered: list[str] = []
    for tok in covered_tokens:
        covered.append(_parse_quoted(tok))

    params_raw = m.group("params")
    params: dict[str, str] = {}
    for seg in params_raw.split(";")[1:]:
        if "=" not in seg:
            raise ValueError(f"Malformed signature parameter: {seg}")
        k, v = seg.split("=", 1)
        if k in params:
            raise ValueError(f"Duplicate signature parameter: {k}")
        params[k] = v

    for req_key in ("created", "keyid", "nonce", "tag"):
        if req_key not in params:
            raise ValueError(f"Missing required Signature-Input param: {req_key}")

    created = int(params["created"])
    keyid = _parse_quoted(params["keyid"])
    nonce = _parse_quoted(params["nonce"])
    tag = _parse_quoted(params["tag"])
    alg = _parse_quoted(params["alg"]) if "alg" in params else None

    # Exact params string after 'sig1=' for RFC 9421 @signature-params line
    raw_params = val[len("sig1=") :]
    return SignatureInput(
        covered=tuple(covered),
        created=created,
        keyid=keyid,
        nonce=nonce,
        tag=tag,
        alg=alg,
        raw_params=raw_params,
    )


def parse_signature_header(header_value: str) -> bytes:
    """Parse RFC 9421 Signature header and strictly decode 64-byte Ed25519 signature."""
    if not isinstance(header_value, str):
        raise ValueError("Missing Signature header")
    m = _SIG_HEADER_RE.match(header_value.strip())
    if not m:
        raise ValueError("Malformed Signature header")
    return b64std_decode_strict(m.group("b64"), expected_len=64)


def build_signature_base(req: RawHTTPRequest, si: SignatureInput) -> bytes:
    """Build exact RFC 9421 Section 2.5 signature base (no trailing newline)."""
    headers_lower = {k.lower(): v for k, v in req.headers.items()}
    lines: list[str] = []
    for comp in si.covered:
        if comp == "@method":
            val = req.method.upper()
        elif comp == "@target-uri":
            val = req.target_uri
        else:
            if comp.lower() not in headers_lower:
                raise ValueError(f"Covered header missing from request: {comp}")
            val = headers_lower[comp.lower()].strip()
        lines.append(f'"{comp}": {val}')
    lines.append(f'"@signature-params": {si.raw_params}')
    return "\n".join(lines).encode("utf-8")


def sign_http_request(
    kp: KeyPair,
    method: str,
    target_uri: str,
    body_payload: dict[str, Any],
    tag: str,
    *,
    nonce: str | None = None,
    created: int | None = None,
    epoch: int = 1,
    covered: tuple[str, ...] = REQUIRED_COVERED,
    extra_headers: dict[str, str] | None = None,
    wrap_envelope: bool = True,
    raw_body_override: bytes | None = None,
) -> tuple[dict[str, str], bytes]:
    """Produce RFC 9421 signed HTTP headers and canonical JCS body bytes."""
    n = nonce or secrets.token_hex(12)
    ts = int(created if created is not None else now_ts())
    if raw_body_override is not None:
        raw_body = raw_body_override
    elif wrap_envelope:
        raw_body = jcs_bytes({"body": body_payload, "jti": n, "epoch": int(epoch)})
    else:
        raw_body = jcs_bytes(body_payload)

    digest_val = compute_content_digest(raw_body)
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Content-Digest": digest_val,
    }
    if extra_headers:
        headers.update(extra_headers)

    covered_str = " ".join(f'"{c}"' for c in covered)
    raw_params = f'({covered_str});created={ts};keyid="{kp.kid}";nonce="{n}";tag="{tag}"'
    sig_input = f"sig1={raw_params}"
    si = parse_signature_input(sig_input)

    req = RawHTTPRequest(method=method.upper(), target_uri=target_uri, headers=headers, body=raw_body)
    base = build_signature_base(req, si)
    sig_b64 = b64std_encode(kp.sign(base))

    headers["Signature-Input"] = sig_input
    headers["Signature"] = f"sig1=:{sig_b64}:"
    return headers, raw_body


def _reject(
    code: ReasonCode,
    http_status: int = 401,
    detail: str = "",
    ignored_headers: tuple[str, ...] = (),
) -> VerifiedRequest:
    return VerifiedRequest(
        ok=False,
        reason=code,
        http_status=http_status,
        detail=detail or code.value,
        ignored_headers=ignored_headers,
    )


def _insert_nonce_once(conn: sqlite3.Connection, kid: str, nonce: str, exp: int, now: int) -> bool:
    """Atomic replay check: returns True iff (kid, nonce) was unused and inserted."""
    conn.execute("DELETE FROM nonces WHERE exp < ?", (now,))
    try:
        conn.execute(
            "INSERT INTO nonces(kid, nonce, exp) VALUES (?, ?, ?)",
            (kid, nonce, exp),
        )
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False


def _current_task_epoch(conn: sqlite3.Connection, task_id: str | None) -> int | None:
    if not task_id:
        return None
    row = conn.execute("SELECT epoch FROM tasks WHERE id = ?", (task_id,)).fetchone()
    return int(row["epoch"]) if row else None


def verify_request(
    req: RawHTTPRequest,
    endpoint: str,
    conn: sqlite3.Connection,
    now: int | None = None,
    *,
    allow_unregistered_bootstrap: bool = False,
    check_digest: bool = True,
    on_uncovered_header: Callable[[str, str], None] | None = None,
) -> VerifiedRequest:
    """Single verification gate for all state-changing HTTP routes (Blueprint Section 14.3).

    Order (cheap checks first, atomic nonce insert LAST):
      1. 2 MB payload cap (before JSON parsing)
      2. RFC 9530 Content-Digest check (before signature verification!)
      3. RFC 9421 Signature-Input & Signature parsing + required covered components + alg guard
      4. Domain separation tag match against endpoint
      5. Timestamp freshness (abs(now - created) <= NONCE_WINDOW_S)
      6. Registry current key & revocation / notice-window lookup
      7. Ed25519 signature verification over RFC 9421 signature base
      8. JSON body parse & optional jti/alg sanity checks
      9. Task control-epoch check
     10. Atomic (kid, nonce) insert (LAST so rejected requests never burn a nonce)
    """
    current = int(now if now is not None else now_ts())
    headers_lower = {k.lower(): v for k, v in req.headers.items()}

    # 1. Payload size cap BEFORE parsing
    if len(req.body) > MAX_PAYLOAD_BYTES:
        return _reject(ReasonCode.PAYLOAD_TOO_LARGE, 413, "Payload exceeds 2 MB cap")

    # 2. Content-Digest FIRST (O7: unchecked digest makes signature decorative)
    if check_digest:
        provided_digest = headers_lower.get("content-digest", "").strip()
        expected_digest = compute_content_digest(req.body)
        if not provided_digest or provided_digest != expected_digest:
            return _reject(ReasonCode.CONTENT_DIGEST_MISMATCH, 400, "Content-Digest does not match body bytes")

    # 3. Parse RFC 9421 headers
    sig_input_hdr = headers_lower.get("signature-input")
    sig_hdr = headers_lower.get("signature")
    if not sig_input_hdr or not sig_hdr:
        return _reject(ReasonCode.MISSING_SIGNATURE, 401, "Missing Signature-Input or Signature header")

    try:
        si = parse_signature_input(sig_input_hdr)
    except ValueError as exc:
        return _reject(ReasonCode.BAD_SIGNATURE, 401, str(exc))

    # Algorithm pinning guard: never honor alg: none or any non-ed25519 alg
    if si.alg is not None and si.alg.lower() != "ed25519":
        return _reject(ReasonCode.ALG_NOT_ALLOWED, 401, f"Algorithm {si.alg!r} is not allowed")

    # Detect and log uncovered custom headers (O8: never read for decisions)
    covered_lower = {c.lower() for c in si.covered}
    ignored = tuple(
        sorted(k for k in headers_lower if k not in covered_lower and k not in _BENIGN_HEADERS)
    )
    if ignored and on_uncovered_header is not None:
        for hdr_name in ignored:
            on_uncovered_header(si.keyid, hdr_name)

    # Require full covered component set (prevents narrowed covered-set downgrade)
    if not set(REQUIRED_COVERED).issubset(covered_lower):
        return _reject(
            ReasonCode.BAD_SIGNATURE,
            401,
            "Signature-Input omits required covered components",
            ignored_headers=ignored,
        )

    # 4. Domain separation tag check
    expected_tag = tag_for(endpoint)
    if si.tag != expected_tag:
        return _reject(
            ReasonCode.TAG_MISMATCH,
            401,
            f"Expected tag {expected_tag!r}, got {si.tag!r}",
            ignored_headers=ignored,
        )

    # 5. Timestamp freshness check
    if abs(current - si.created) > NONCE_WINDOW_S:
        return _reject(
            ReasonCode.STALE_TIMESTAMP,
            401,
            f"Timestamp skew {abs(current - si.created)}s exceeds {NONCE_WINDOW_S}s",
            ignored_headers=ignored,
        )

    # 6. Resolve key from registry (never trust message key except on explicit bootstrap route)
    registry = RegistryService(conn)
    try:
        kid = normalize_kid(si.keyid)
    except ValueError:
        return _reject(ReasonCode.KEY_NOT_REGISTERED, 401, "Malformed keyid", ignored_headers=ignored)

    pub_bytes, key_err = registry.resolve_key_status(kid, now=current)
    if key_err is not None:
        if allow_unregistered_bootstrap and key_err == ReasonCode.KEY_NOT_REGISTERED:
            try:
                pub_bytes = decode_kid(kid)
            except ValueError:
                return _reject(ReasonCode.KEY_NOT_REGISTERED, 401, "Invalid bootstrap did:key", ignored_headers=ignored)
        else:
            status_code = 403 if key_err in (ReasonCode.REVOKED_KEY, ReasonCode.ROTATION_IN_NOTICE_WINDOW) else 401
            return _reject(key_err, status_code, f"Key rejected: {key_err.value}", ignored_headers=ignored)

    assert pub_bytes is not None

    # 7. Verify Ed25519 signature over RFC 9421 signature base
    try:
        sig_bytes = parse_signature_header(sig_hdr)
        sig_base = build_signature_base(req, si)
    except ValueError as exc:
        return _reject(ReasonCode.BAD_SIGNATURE, 401, str(exc), ignored_headers=ignored)

    if not ed25519_verify_raw(pub_bytes, sig_base, sig_bytes):
        return _reject(ReasonCode.BAD_SIGNATURE, 401, "Ed25519 signature verification failed", ignored_headers=ignored)

    # 8. Parse JSON body after crypto verification (reject NaN/Infinity per RFC 8785)
    def _reject_constant(token: str) -> None:
        raise ValueError(f"Non-finite JSON constant not allowed: {token}")

    try:
        body_obj = json.loads(req.body.decode("utf-8"), parse_constant=_reject_constant)
    except Exception as exc:
        return _reject(ReasonCode.SCHEMA, 400, f"Invalid JSON body: {exc}", ignored_headers=ignored)
    if not isinstance(body_obj, dict):
        return _reject(ReasonCode.SCHEMA, 400, "JSON body must be an object", ignored_headers=ignored)

    # Reject JWS-style alg override attempts in body
    body_alg = body_obj.get("alg")
    if body_alg is not None and str(body_alg).lower() != "ed25519":
        return _reject(ReasonCode.ALG_NOT_ALLOWED, 401, "Body alg override rejected", ignored_headers=ignored)

    if "jti" in body_obj and str(body_obj["jti"]) != si.nonce:
        return _reject(ReasonCode.BAD_SIGNATURE, 401, "Body jti does not match Signature-Input nonce", ignored_headers=ignored)

    payload = body_obj["body"] if isinstance(body_obj.get("body"), dict) else body_obj
    raw_epoch = body_obj.get("epoch", 0)
    if isinstance(raw_epoch, bool) or not isinstance(raw_epoch, int) or raw_epoch < 0:
        return _reject(ReasonCode.SCHEMA, 400, "Body epoch must be a non-negative integer", ignored_headers=ignored)
    epoch = raw_epoch

    # 9. Control epoch check on task-targeted routes
    task_id = req.task_id or payload.get("task_id") or body_obj.get("task_id")
    cur_epoch = _current_task_epoch(conn, str(task_id)) if task_id else None
    if cur_epoch is not None and epoch < cur_epoch:
        return _reject(
            ReasonCode.STALE_EPOCH,
            409,
            f"Request epoch {epoch} < current task epoch {cur_epoch}",
            ignored_headers=ignored,
        )

    # 10. Atomic replay guard LAST (so rejected requests never consume a nonce)
    exp = si.created + (2 * NONCE_WINDOW_S)
    if not _insert_nonce_once(conn, kid, si.nonce, exp, current):
        return _reject(ReasonCode.REPLAY_DETECTED, 409, "Nonce already used", ignored_headers=ignored)

    handle = registry.handle_for_kid(kid)
    return VerifiedRequest(
        ok=True,
        reason=None,
        http_status=200,
        kid=kid,
        handle=handle,
        body=body_obj,
        payload=payload,
        nonce=si.nonce,
        created=si.created,
        tag=si.tag,
        epoch=epoch,
        ignored_headers=ignored,
    )
