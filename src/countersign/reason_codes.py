"""Stable reason codes for Countersign v2 (Blueprint Sections 14.6 and 14.7).

Every refusal, attack rejection, and verification failure returns one of these
stable string codes so tests and judges never assert on brittle prose.
"""

from __future__ import annotations

from enum import StrEnum


class ReasonCode(StrEnum):
    # --- Identity (10) ---
    MISSING_SIGNATURE = "missing_signature"
    BAD_SIGNATURE = "bad_signature"
    ALG_NOT_ALLOWED = "alg_not_allowed"
    KEY_NOT_REGISTERED = "key_not_registered"
    CARD_KEY_MISMATCH = "card_key_mismatch"
    OWNER_CREDENTIAL_INVALID = "owner_credential_invalid"
    REVOKED_KEY = "revoked_key"
    HANDLE_TAKEN = "handle_taken"
    UNVERIFIED_CARD = "unverified_card"
    CARD_ORIGIN_UNREACHABLE = "card_origin_unreachable"

    # --- Rotation (4) ---
    ROTATION_NOT_COUNTERSIGNED = "rotation_not_countersigned"
    ROTATION_BAD_OWNER_SIGNATURE = "rotation_bad_owner_signature"
    ROTATION_IN_NOTICE_WINDOW = "rotation_in_notice_window"
    ROTATION_FORKS_CHAIN = "rotation_forks_chain"

    # --- Transport (6) ---
    CONTENT_DIGEST_MISMATCH = "content_digest_mismatch"
    TAG_MISMATCH = "tag_mismatch"
    REPLAY_DETECTED = "replay_detected"
    STALE_TIMESTAMP = "stale_timestamp"
    STALE_EPOCH = "stale_epoch"
    UNCOVERED_HEADER_IGNORED = "uncovered_header_ignored"

    # --- Authority (9) ---
    SCOPE_NOT_HELD = "scope_not_held"
    LEASE_EXPIRED = "lease_expired"
    LEASE_REVOKED = "lease_revoked"
    TASK_NOT_ACTIVE = "task_not_active"
    SPEND_CAP_EXCEEDED = "spend_cap_exceeded"
    APPROVAL_REQUIRED = "approval_required"
    APPROVAL_PAYLOAD_MISMATCH = "approval_payload_mismatch"
    APPROVAL_EXPIRED = "approval_expired"
    ROLE_TAKEN = "role_taken"

    # --- Discovery (8) ---
    SCHEMA_MISMATCH = "schema_mismatch"
    OVER_BUDGET = "over_budget"
    DEADLINE_RISK = "deadline_risk"
    TRUST_BELOW_FLOOR = "trust_below_floor"
    INSUFFICIENT_INDEPENDENCE = "insufficient_independence"
    BOND_INSUFFICIENT = "bond_insufficient"
    STALE_CARD = "stale_card"
    ENDPOINT_UNREACHABLE = "endpoint_unreachable"

    # --- Work (14) ---
    SCHEMA = "schema"
    ROW_COUNT = "row_count"
    SUM_MISMATCH = "sum_mismatch"
    ANOMALY_RULE = "anomaly_rule"
    DUPLICATE_IDS = "duplicate_ids"
    CITATION_MISSING = "citation_missing"
    CITATION_UNRESOLVED = "citation_unresolved"
    CITATION_MISMATCH = "citation_mismatch"
    CLAIM_MISSING = "claim_missing"
    INPUT_BINDING = "input_binding"
    OUTPUT_HASH_MISMATCH = "output_hash_mismatch"
    LATE_DELIVERY = "late_delivery"
    NO_SHOW = "no_show"
    ARTIFACT_MISSING = "artifact_missing"

    # --- Settlement (6) ---
    ALREADY_SETTLED = "already_settled"
    ALREADY_DELIVERED = "already_delivered"
    ALREADY_REVIEWED = "already_reviewed"
    NO_VERIFIED_RECEIPT = "no_verified_receipt"
    NOT_ESCALATABLE = "not_escalatable"
    BOND_WRONG_AMOUNT = "bond_wrong_amount"

    # --- Probe (2) ---
    PROBE_FAILED = "probe_failed"
    PROBE_STALE = "probe_stale"

    # --- Endpoint / Input Guard Codes (Section 14.6) ---
    CHECK_UNKNOWN = "check_unknown"
    BOND_ALREADY_POSTED = "bond_already_posted"
    PAYLOAD_TOO_LARGE = "payload_too_large"
    CHECK_FAILED = "check_failed"
    ALREADY_ESCALATED = "already_escalated"
    NOT_IN_LOG = "not_in_log"


REASON_CODE_GROUPS: dict[str, tuple[ReasonCode, ...]] = {
    "Identity": (
        ReasonCode.MISSING_SIGNATURE,
        ReasonCode.BAD_SIGNATURE,
        ReasonCode.ALG_NOT_ALLOWED,
        ReasonCode.KEY_NOT_REGISTERED,
        ReasonCode.CARD_KEY_MISMATCH,
        ReasonCode.OWNER_CREDENTIAL_INVALID,
        ReasonCode.REVOKED_KEY,
        ReasonCode.HANDLE_TAKEN,
        ReasonCode.UNVERIFIED_CARD,
        ReasonCode.CARD_ORIGIN_UNREACHABLE,
    ),
    "Rotation": (
        ReasonCode.ROTATION_NOT_COUNTERSIGNED,
        ReasonCode.ROTATION_BAD_OWNER_SIGNATURE,
        ReasonCode.ROTATION_IN_NOTICE_WINDOW,
        ReasonCode.ROTATION_FORKS_CHAIN,
    ),
    "Transport": (
        ReasonCode.CONTENT_DIGEST_MISMATCH,
        ReasonCode.TAG_MISMATCH,
        ReasonCode.REPLAY_DETECTED,
        ReasonCode.STALE_TIMESTAMP,
        ReasonCode.STALE_EPOCH,
        ReasonCode.UNCOVERED_HEADER_IGNORED,
    ),
    "Authority": (
        ReasonCode.SCOPE_NOT_HELD,
        ReasonCode.LEASE_EXPIRED,
        ReasonCode.LEASE_REVOKED,
        ReasonCode.TASK_NOT_ACTIVE,
        ReasonCode.SPEND_CAP_EXCEEDED,
        ReasonCode.APPROVAL_REQUIRED,
        ReasonCode.APPROVAL_PAYLOAD_MISMATCH,
        ReasonCode.APPROVAL_EXPIRED,
        ReasonCode.ROLE_TAKEN,
    ),
    "Discovery": (
        ReasonCode.SCHEMA_MISMATCH,
        ReasonCode.OVER_BUDGET,
        ReasonCode.DEADLINE_RISK,
        ReasonCode.TRUST_BELOW_FLOOR,
        ReasonCode.INSUFFICIENT_INDEPENDENCE,
        ReasonCode.BOND_INSUFFICIENT,
        ReasonCode.STALE_CARD,
        ReasonCode.ENDPOINT_UNREACHABLE,
    ),
    "Work": (
        ReasonCode.SCHEMA,
        ReasonCode.ROW_COUNT,
        ReasonCode.SUM_MISMATCH,
        ReasonCode.ANOMALY_RULE,
        ReasonCode.DUPLICATE_IDS,
        ReasonCode.CITATION_MISSING,
        ReasonCode.CITATION_UNRESOLVED,
        ReasonCode.CITATION_MISMATCH,
        ReasonCode.CLAIM_MISSING,
        ReasonCode.INPUT_BINDING,
        ReasonCode.OUTPUT_HASH_MISMATCH,
        ReasonCode.LATE_DELIVERY,
        ReasonCode.NO_SHOW,
        ReasonCode.ARTIFACT_MISSING,
    ),
    "Settlement": (
        ReasonCode.ALREADY_SETTLED,
        ReasonCode.ALREADY_DELIVERED,
        ReasonCode.ALREADY_REVIEWED,
        ReasonCode.NO_VERIFIED_RECEIPT,
        ReasonCode.NOT_ESCALATABLE,
        ReasonCode.BOND_WRONG_AMOUNT,
    ),
    "Probe": (
        ReasonCode.PROBE_FAILED,
        ReasonCode.PROBE_STALE,
    ),
    "API": (
        ReasonCode.CHECK_UNKNOWN,
        ReasonCode.BOND_ALREADY_POSTED,
        ReasonCode.PAYLOAD_TOO_LARGE,
        ReasonCode.CHECK_FAILED,
        ReasonCode.ALREADY_ESCALATED,
        ReasonCode.NOT_IN_LOG,
    ),
}

ALL_REASON_CODES: frozenset[str] = frozenset(code.value for code in ReasonCode)
