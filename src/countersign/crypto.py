"""Ed25519 cryptography, did:key (z6Mk...) encoding, and strict base64/base64url decoding."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from countersign.jcs import jcs_bytes

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}
_ED25519_MULTICODEC_PREFIX = b"\xed\x01"
_B64_STD_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_B64_URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")


def b58_encode(data: bytes) -> str:
    """Encode bytes as Base58BTC."""
    n = int.from_bytes(data, "big")
    chars: list[str] = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(_B58_ALPHABET[rem])
    leading_zeros = len(data) - len(data.lstrip(b"\x00"))
    return ("1" * leading_zeros) + "".join(reversed(chars))


def b58_decode(text: str) -> bytes:
    """Strictly decode Base58BTC string."""
    if not text:
        raise ValueError("Empty Base58 string")
    n = 0
    for ch in text:
        val = _B58_INDEX.get(ch)
        if val is None:
            raise ValueError(f"Invalid Base58 character: {ch!r}")
        n = n * 58 + val
    leading_zeros = len(text) - len(text.lstrip("1"))
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    return (b"\x00" * leading_zeros) + raw


def b64url_encode(data: bytes) -> str:
    """Canonical padded base64url encoding (Blueprint Section 7.11)."""
    return base64.urlsafe_b64encode(data).decode("ascii")


def b64url_decode_strict(text: str, expected_len: int | None = None) -> bytes:
    """Strictly decode canonical padded base64url; rejects non-canonical padding or truncation."""
    if not isinstance(text, str) or not text or len(text) % 4 != 0 or not _B64_URL_RE.match(text):
        raise ValueError("Invalid base64url encoding")
    try:
        raw = base64.urlsafe_b64decode(text.encode("ascii"))
    except Exception as exc:
        raise ValueError("Malformed base64url payload") from exc
    if base64.urlsafe_b64encode(raw).decode("ascii") != text:
        raise ValueError("Non-canonical base64url padding or trailing bits")
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"Expected {expected_len} bytes, got {len(raw)}")
    return raw


def b64std_encode(data: bytes) -> str:
    """Canonical padded standard base64 encoding (RFC 8941 byte sequences)."""
    return base64.b64encode(data).decode("ascii")


def b64std_decode_strict(text: str, expected_len: int | None = None) -> bytes:
    """Strictly decode canonical padded standard base64; rejects truncation or bad padding."""
    if not isinstance(text, str) or not text or len(text) % 4 != 0 or not _B64_STD_RE.match(text):
        raise ValueError("Invalid standard base64 encoding")
    try:
        raw = base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError("Malformed standard base64 payload") from exc
    if base64.b64encode(raw).decode("ascii") != text:
        raise ValueError("Non-canonical standard base64 padding or trailing bits")
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"Expected {expected_len} bytes, got {len(raw)}")
    return raw


def normalize_kid(kid_or_did: str) -> str:
    """Normalize 'did:key:z6Mk...' or 'z6Mk...' to bare multibase kid 'z6Mk...'."""
    if not isinstance(kid_or_did, str) or not kid_or_did:
        raise ValueError("Empty key identifier")
    if kid_or_did.startswith("did:key:"):
        return kid_or_did[len("did:key:") :]
    return kid_or_did


def encode_kid(public_bytes: bytes) -> str:
    """Encode a 32-byte Ed25519 public key into multibase Base58BTC did:key identifier (z6Mk...)."""
    if len(public_bytes) != 32:
        raise ValueError(f"Ed25519 public key must be 32 bytes, got {len(public_bytes)}")
    return "z" + b58_encode(_ED25519_MULTICODEC_PREFIX + public_bytes)


def decode_kid(kid_or_did: str) -> bytes:
    """Decode multibase kid or did:key:z6Mk... into raw 32-byte Ed25519 public key."""
    kid = normalize_kid(kid_or_did)
    if not kid.startswith("z"):
        raise ValueError("Key id must use multibase base58btc prefix 'z'")
    raw = b58_decode(kid[1:])
    if len(raw) != 34 or raw[:2] != _ED25519_MULTICODEC_PREFIX:
        raise ValueError("Invalid Ed25519 multicodec did:key payload")
    return raw[2:]


def kid_to_did(kid_or_did: str) -> str:
    """Return full did:key:z6Mk... URI."""
    return f"did:key:{normalize_kid(kid_or_did)}"


def fingerprint(kid_or_did: str) -> str:
    """Short human-readable key fingerprint (never prints private key material)."""
    kid = normalize_kid(kid_or_did)
    return kid[:14]


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_prefixed(data: bytes) -> str:
    return f"sha256:{sha256_hex(data)}"


@dataclass(frozen=True)
class KeyPair:
    """Ed25519 keypair with derived multibase kid and did:key URI."""

    private_key: Ed25519PrivateKey
    public_bytes: bytes
    kid: str
    did: str

    @classmethod
    def generate(cls) -> KeyPair:
        sk = Ed25519PrivateKey.generate()
        return cls.from_private_key(sk)

    @classmethod
    def from_private_bytes(cls, seed: bytes) -> KeyPair:
        if len(seed) != 32:
            raise ValueError(f"Ed25519 seed must be 32 bytes, got {len(seed)}")
        return cls.from_private_key(Ed25519PrivateKey.from_private_bytes(seed))

    @classmethod
    def from_seed_label(cls, label: str) -> KeyPair:
        """Deterministic keypair for reproducible offline demos and tests."""
        return cls.from_private_bytes(hashlib.sha256(label.encode("utf-8")).digest())

    @classmethod
    def from_private_key(cls, sk: Ed25519PrivateKey) -> KeyPair:
        pub = sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        kid = encode_kid(pub)
        return cls(private_key=sk, public_bytes=pub, kid=kid, did=f"did:key:{kid}")

    def private_bytes(self) -> bytes:
        return self.private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def sign(self, message: bytes) -> bytes:
        return self.private_key.sign(message)

    def save(self, path: Path) -> Path:
        """Persist keypair outside git with strict 0600 permissions (Blueprint Section 16.2)."""
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "kid": self.kid,
            "did": self.did,
            "private_b64url": b64url_encode(self.private_bytes()),
        }
        tmp = path.with_suffix(path.suffix + ".tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
        finally:
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
        os.replace(tmp, path)
        os.chmod(path, 0o600)
        return path

    @classmethod
    def load(cls, path: Path) -> KeyPair:
        data = json.loads(path.read_text(encoding="utf-8"))
        seed = b64url_decode_strict(data["private_b64url"], expected_len=32)
        kp = cls.from_private_bytes(seed)
        if kp.kid != data["kid"]:
            raise ValueError("Key file kid mismatch")
        return kp


def ed25519_verify_raw(public_bytes: bytes, message: bytes, signature: bytes) -> bool:
    """Verify raw 64-byte Ed25519 signature using a 32-byte raw public key."""
    if len(public_bytes) != 32 or len(signature) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def ed25519_verify_kid(kid_or_did: str, message: bytes, signature: bytes) -> bool:
    """Verify raw 64-byte Ed25519 signature against a multibase kid or did:key."""
    try:
        pub = decode_kid(kid_or_did)
    except ValueError:
        return False
    return ed25519_verify_raw(pub, message, signature)


def sign_object(kp: KeyPair, domain: str, obj: dict[str, Any]) -> str:
    """Domain-separated Ed25519 signature over RFC 8785 JCS bytes (canonical padded base64url)."""
    if not domain:
        raise ValueError("Domain separation tag must be non-empty")
    preimage = domain.encode("utf-8") + b"\x00" + jcs_bytes(obj)
    return b64url_encode(kp.sign(preimage))


def verify_object(kid_or_did: str, domain: str, obj: dict[str, Any], sig_b64url: str) -> bool:
    """Verify domain-separated signature with strict 64-byte base64url decoding."""
    try:
        sig = b64url_decode_strict(sig_b64url, expected_len=64)
        pub = decode_kid(kid_or_did)
    except ValueError:
        return False
    preimage = domain.encode("utf-8") + b"\x00" + jcs_bytes(obj)
    return ed25519_verify_raw(pub, preimage, sig)
