"""Content-addressed SHA-256 artifact store with re-hash on every read (Blueprint Section 7.9, 16.5)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from countersign.config import DEFAULT_ARTIFACTS_DIR, MAX_ARTIFACT_BYTES
from countersign.crypto import sha256_hex, sha256_prefixed
from countersign.jcs import jcs_bytes
from countersign.reason_codes import ReasonCode

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class ArtifactError(Exception):
    def __init__(self, code: ReasonCode, detail: str = "") -> None:
        super().__init__(detail or code.value)
        self.code = code
        self.detail = detail or code.value


class ArtifactStore:
    """Stores bytes under sha256 hex filenames; re-hashes on read to detect post-verdict swaps (W4)."""

    def __init__(self, root: Path = DEFAULT_ARTIFACTS_DIR, max_bytes: int = MAX_ARTIFACT_BYTES) -> None:
        self.root = Path(root)
        self.max_bytes = max_bytes
        self.root.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _extract_hex(digest_ref: str) -> str:
        if not isinstance(digest_ref, str):
            raise ArtifactError(ReasonCode.ARTIFACT_MISSING, "Invalid artifact hash reference")
        h = digest_ref[len("sha256:") :] if digest_ref.startswith("sha256:") else digest_ref
        if not _SHA256_HEX_RE.match(h):
            raise ArtifactError(ReasonCode.ARTIFACT_MISSING, f"Invalid SHA-256 artifact id: {digest_ref!r}")
        return h

    def path_for(self, digest_ref: str) -> Path:
        """Safe path derived strictly from validated 64-char hex digest (never user path input)."""
        return self.root / self._extract_hex(digest_ref)

    def put_bytes(self, data: bytes) -> str:
        if len(data) > self.max_bytes:
            raise ArtifactError(ReasonCode.PAYLOAD_TOO_LARGE, f"Artifact {len(data)}B exceeds {self.max_bytes}B cap")
        digest = sha256_prefixed(data)
        expected_hex = self._extract_hex(digest)
        target = self.path_for(digest)
        if not target.exists() or sha256_hex(target.read_bytes()) != expected_hex:
            tmp = target.with_suffix(".tmp")
            tmp.write_bytes(data)
            tmp.replace(target)
        return digest

    def put_json(self, obj: Any) -> str:
        return self.put_bytes(jcs_bytes(obj))

    def get_bytes(self, digest_ref: str) -> bytes:
        target = self.path_for(digest_ref)
        if not target.exists():
            raise ArtifactError(ReasonCode.ARTIFACT_MISSING, f"Artifact {digest_ref} not found")
        raw = target.read_bytes()
        actual = sha256_hex(raw)
        expected = self._extract_hex(digest_ref)
        if actual != expected:
            raise ArtifactError(
                ReasonCode.OUTPUT_HASH_MISMATCH,
                f"Artifact tampered on disk: expected {expected[:12]}, got {actual[:12]}",
            )
        return raw

    def get_json(self, digest_ref: str) -> Any:
        raw = self.get_bytes(digest_ref)
        return json.loads(raw.decode("utf-8"))
