"""Central configuration for Countersign v2.

The first NINE constants below are the exact live-round tuning surface
(Blueprint Section 20.6). Each comment names its trade-off and the derived
number it moves so any final-round change is a single-line edit in this file.
"""

from __future__ import annotations

import os
from pathlib import Path

# =============================================================================
# THE NINE LIVE-ROUND CONSTANTS (Blueprint Section 20.6)
# =============================================================================

# 1. Base of the value-scaled trust floor:
#    TRUST_FLOOR(v) = clamp(TRUST_FLOOR_BASE + 0.70 * min(1, v / 40), TRUST_FLOOR_BASE, 0.85).
#    At 0.15: 1-credit role requires 0.17, 5-credit requires 0.24, 20-credit requires 0.50, 40+ requires 0.85.
#    Lowering lets newer agents clear higher-value roles sooner; raising increases barrier to entry.
TRUST_FLOOR_BASE: float = 0.15

# 2. Failure asymmetry multiplier applied ONLY to reproducible third-party fails.
#    At 3.0: on a 20-receipt (0.839) agent, 1 confirmed fail drops score to 0.679 and 5 drop it to 0.409.
#    Lowering to 1.0 cuts recovery time ~3x but weakens deterrence against periodic bad deliveries.
FAILURE_WEIGHT: float = 3.0

# 3. Exponential receipt decay half-life in days: w_decay = 0.5 ** (age_days / HALF_LIFE_DAYS).
#    At 90.0: 365 daily receipts sum to effective n = 122.5 (not 365).
#    Shortening makes stale records drop faster (and lowers Wilson n); lengthening slows forgetting.
HALF_LIFE_DAYS: float = 90.0

# 4. Independence gate cap on any single counterparty owner's share of positive weight
#    for jobs above NEWCOMER_MAX_VALUE (requires distinct_owners >= 2 or max_owner_share <= OWNER_SHARE_GATE).
#    At 0.80: blocks one-owner self-dealing from unlocking large jobs; setting to 1.0 disables the gate.
OWNER_SHARE_GATE: float = 0.80

# 5. Deterministic hash-sampled re-audit rate over passed receipts (funded by pool:insurance).
#    At 0.25: escape probability (1 - AUDIT_RATE)^k is 0.422 at k=3, 0.237 at k=5, 0.056 at k=10.
#    Raising increases pool bounty cost; lowering raises cheater escape odds.
AUDIT_RATE: float = 0.25

# 6. Worker bond as a fraction of role payout value: bond = round(BOND_FRAC * value).
#    Sets attacker break-even catch rate p* = (1 - NETWORK_FEE) / ((1 - NETWORK_FEE) + BOND_FRAC):
#    0.80 -> p* = 0.543; 0.25 -> p* = 0.792; 0.50 -> p* = 0.655; 1.00 -> p* = 0.487.
BOND_FRAC: float = 0.80

# 7. Maximum role value (credits) eligible for newcomer probation (probe >= 2/3, 0 prior receipts)
#    and threshold above which the independence gate and mandatory bond apply.
#    At 5: bounds first-job exposure to 5 credits (4-credit bond at 0.80).
NEWCOMER_MAX_VALUE: int = 5

# 8. Spend threshold (credits) above which an owner countersignature bound to payload_hash
#    is mandatory at the gateway before execution proceeds.
#    At 50: routine small tasks run autonomously; high-value spends require explicit human approval.
APPROVAL_THRESHOLD_CREDITS: int = 50

# 9. Allowed RFC 9421 timestamp skew |now - created| in seconds; nonces persist for 2 * NONCE_WINDOW_S.
#    At 120: tolerates 2 minutes of clock drift while keeping nonce table bounded (~10 MB/day).
NONCE_WINDOW_S: int = 120


# =============================================================================
# SECONDARY PROTOCOL & RUNTIME CONSTANTS (Not part of the 9 live-round knobs)
# =============================================================================

# Network fee deducted from settlement payout (5% -> 1 - FEE = 0.95 used in p* = 0.95 / 1.75 = 0.543)
NETWORK_FEE: float = 0.05

# Wilson 95% z-score (Blueprint Section 7.2)
WILSON_Z: float = 1.96

# Trust floor slope & ceiling
TRUST_FLOOR_SLOPE_SPAN: float = 0.70
TRUST_FLOOR_VALUE_CAP: float = 40.0
TRUST_FLOOR_MAX: float = 0.85

# Receipt weighting parameters (ADR-001: 2-owner 1/3 * unconfirmed 0.30 = 0.10 -> 5 unconf fails: 0.839 -> 0.804)
TWO_OWNER_WEIGHT: float = 1.0 / 3.0
UNCONFIRMED_FAIL_MULTIPLIER: float = 0.30
RELIABILITY_FLOOR: float = 0.25

# Key rotation notice window (24 hours; tests may pass an injected clock)
ROTATION_NOTICE_WINDOW_S: int = 86_400

# Input safety limits
MAX_PAYLOAD_BYTES: int = 2 * 1024 * 1024  # 2 MB cap before JSON parse
MAX_ARTIFACT_BYTES: int = 2 * 1024 * 1024  # 2 MB artifact store cap
MAX_CSV_ROWS: int = 5_000
MAX_CSV_FIELD_LEN: int = 4_096

# Runtime paths (outside git via .gitignore)
PROJECT_ROOT: Path = Path(__file__).resolve().parents[2]
RUNTIME_DIR: Path = Path(os.environ.get("COUNTERSIGN_RUNTIME_DIR", str(PROJECT_ROOT / ".runtime")))
DEFAULT_DB_PATH: Path = Path(os.environ.get("COUNTERSIGN_DB_PATH", str(RUNTIME_DIR / "countersign.db")))
DEFAULT_ARTIFACTS_DIR: Path = RUNTIME_DIR / "artifacts"
DEFAULT_KEYS_DIR: Path = RUNTIME_DIR / "keys"

# Local server defaults
DEFAULT_HOST: str = os.environ.get("COUNTERSIGN_HOST", "127.0.0.1")
DEFAULT_PORT: int = int(os.environ.get("COUNTERSIGN_PORT", "8080"))
WEAK_PORT: int = int(os.environ.get("COUNTERSIGN_WEAK_PORT", "8081"))


def trust_floor(role_value: float) -> float:
    """Compute value-scaled minimum Wilson score required for a role."""
    raw = TRUST_FLOOR_BASE + TRUST_FLOOR_SLOPE_SPAN * min(1.0, max(0.0, role_value) / TRUST_FLOOR_VALUE_CAP)
    return max(TRUST_FLOOR_BASE, min(TRUST_FLOOR_MAX, raw))


def break_even_catch_rate(bond_frac: float = BOND_FRAC, fee: float = NETWORK_FEE) -> float:
    """Break-even verifier catch rate p* above which cheating has negative expected value."""
    net_payout_frac = 1.0 - fee
    return net_payout_frac / (net_payout_frac + bond_frac)
