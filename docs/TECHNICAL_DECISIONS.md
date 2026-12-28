# Technical Decisions & Validation ADRs — Countersign v2

This log records both the **seven load-bearing blueprint decisions** (accepted after independent review) and **four validation ADRs** addressing discrepancies or platform traps uncovered during Phase C validation on `2026-12-28`.

---

## Core Blueprint Decisions (Validated & Accepted)

### ADR-000: Centralized Signed-Receipt Registry with Cosigned Head (Alternative A)
- **Status:** Accepted (`Confirmed` via blueprint experiments E1–E12 + local vector/crypto verification)
- **Date:** 2026-12-28
- **Context:** Need verifiable identity, capability discovery, deterministic work checking, human stop control, and tamper-evident history demonstrable offline in 15 minutes.
- **Alternatives:** (B) P2P DID + DHT/gossip; (C) On-chain ERC-8004 registries; (D) Platform-mediated marketplace; (E) External public log anchoring.
- **Decision:** Adopt Alternative A: single-process FastAPI + SQLite WAL server, RFC 9421 + RFC 9530 signed HTTP, three-owner countersigned receipts, Wilson lower bound + worker bond slashed to `pool:insurance`, gateway-enforced leases with control epochs, RFC 9162 Merkle log with offline judge cosignature.
- **Rationale:** Highest combined security (`5/5`) and 15-minute demonstrability (`5/5`); eliminates network/gas/public-posting rule hazards while providing identical rewrite detection via judge cosignature.
- **Revisit when:** Multi-operator deployment (move to external public log anchoring) or real money (payment rail + legal bond instrument).

---

## Phase-C Independent Validation ADRs (Discrepancies Caught & Resolved)

### ADR-001: Explicit Receipt Weighting Formula Reconciling Unconfirmed Failure Math
- **Status:** Accepted (Pending user confirmation if different weighting desired)
- **Date:** 2026-12-28
- **Context:** Blueprint Sections 1.3, 7.2, and 11.1 state: *"an unconfirmed failure counts 1x and is marked. Measured: five unconfirmed requester-model fails move a 0.839 agent to 0.804, while five confirmed ones move it to 0.409."*
- **Evidence (Contradiction found in Phase C):** Independently evaluated `wilson(s, f, z=1.96)` on `20` clean receipts:
  - `20` clean (`s=20, f=0`) -> `0.839` (matches)
  - `20` clean + `5` confirmed 3x fails (`s=20, f=15`) -> `0.409` (matches)
  - `20` clean + `5` fails at `1.0x` (`s=20, f=5`) -> `0.609` (**does NOT match `0.804`**)
  - `20` clean + `5` fails at `0.10x` (`s=20, f=0.50`) -> `0.8036 ≈ 0.804` (**exact match**)
- **Decision:** Define receipt weight cleanly as a transparent product of four logged factors:
  - `decay = 0.5 ** (age_days / HALF_LIFE_DAYS)`
  - `owner_mult = 1.0` (3 distinct owners), `1/3` (2 distinct owners, e.g. requester acts as verifier), `0.0` (self-dealt: `requester_owner == worker_owner` or 1 owner)
  - `reliability = clamp(owner_verdict_survival_rate, 0.25, 1.0)`
  - `outcome_mult`:
    - Pass: `1.0`
    - Reproducible fail (`reproducible == True` & third-party): `FAILURE_WEIGHT` (`3.0`)
    - Unconfirmed / non-reproducible requester-model fail (`reproducible == False`): `0.30` (combined with 2-owner `1/3` = **`0.10` effective failure weight** -> 5 unconfirmed requester-model fails move `0.839` to **`0.804`**!)
- **Trade-offs:** Slightly more explicit formula than a single `1x vs 3x` switch, but every factor is already named in Sections 7.2 and 14.8 and is decomposed visually on the Agent Profile console screen.
- **Revisit when:** If the user prefers strict `1.0x` unconfirmed weight (resulting in `0.609` rather than `0.804`).

### ADR-002: Add `attempt` Column & Strengthened SQLite `CHECK` Constraints for Alternate Retry & Slash Safety
- **Status:** Accepted (Pending user confirmation)
- **Date:** 2026-12-28
- **Context:** Blueprint Section 14.1 defines `UNIQUE(task_id, role)` on `leases` and `receipts`, and `UNIQUE(task_id)` on `bonds`. Meanwhile, Section 13.8 requires that after a failed verification, the failed receipt is never deleted, the bond stays `slashed`, and the coordinator immediately hires the pre-planned alternate to finish the task.
- **Evidence (Contradiction found in Phase C):** Retaining the failed receipt/bond/lease rows while inserting the alternate's rows for the same `task_id` would trigger SQLite `IntegrityError` under the literal Section 14.1 `UNIQUE` clauses. Additionally, `CHECK (memo IS NOT 'slash_to_requester')` only blocks one literal memo string.
- **Decision:**
  1. Add `attempt INTEGER NOT NULL DEFAULT 1` to `tasks`, `leases`, `bonds`, `verdicts`, and `receipts`. Enforce `UNIQUE(task_id, role, attempt)` on `leases` and `receipts`, and `UNIQUE(task_id, attempt)` on `bonds`.
  2. Strengthen `ledger` schema check to:
     `CHECK (memo IS NOT 'slash_to_requester' AND NOT (memo LIKE 'slash%' AND delta > 0 AND account != 'pool:insurance'))` (verified on SQLite `3.53.4`).
  3. Add `handle` binding on `receipts` (plus `status` and `effective_after` on `key_history`) so key rotation preserves handle history cleanly while `agents.kid` holds the active key.
- **Rationale:** Preserves immutable failed receipts, double-spend protection per attempt, single-timeline auditability for alternate recovery, and unbypassable schema-level slash safety.
- **Revisit when:** Never weakens any security invariant; purely resolves an implementation bug before coding.

### ADR-003: Compute Bond Economics Dynamically from Live Mutant Runs
- **Status:** Accepted
- **Date:** 2026-12-28
- **Context:** Blueprint Section 7.8/21.4 lists mutant catch rates as `T1: 11/12 (0.917)`, `T2: 12/12 (1.000)`, `T3: 11/13 (0.846)`, while Section 7.4's EV table uses `0.917 / 0.800 / 0.750`.
- **Decision:** `make economics` computes break-even `p*` directly from `config.py` (`BOND_FRAC`, `NETWORK_FEE`) and runs the live T1/T2/T3 mutant suites to print actual measured catch rates and EVs alongside a conservative stress row (`p = 0.75`), rather than hardcoding numbers.
- **Rationale:** Satisfies Blueprint Section 21.1 ("The break-even number is computed, not quoted") and live-round edit #7 (changing `BOND_FRAC` from `0.8` to `0.25` immediately updates `p*` from `0.543` to `0.792`).

### ADR-004: Strict RFC 8785 JCS Implementation & Python 3.12 Target Environment
- **Status:** Accepted (`Confirmed` locally on CPython `3.12.15`)
- **Date:** 2026-12-28
- **Context:** Blueprint Section 22.4 requires verifying interpreter float formatting and library versions before relying on them.
- **Evidence:** On CPython `3.12.15`: `json.dumps(-0.0)` emits `"-0.0"`, `json.dumps(1.0)` emits `"1.0"`, and `json.dumps(float("nan"))` succeeds by default (`"NaN"`). All three violate RFC 8785 JCS. Furthermore, Python 3.12.15 has complete binary wheels for all dependencies (`cryptography 51.0.1`, `fastapi 0.169.1`, `uvicorn 0.58.0`, `jsonschema 4.26.0`, `jinja2 3.1.6`, `httpx 0.29.0`, `pytest 9.2.0`).
- **Decision:** Pin `.venv` to Python `3.12` (supporting `>=3.11` in `pyproject.toml`), and write an explicit ~60-line RFC 8785 JCS serializer in `src/countersign/jcs.py` that rejects `NaN`/`Infinity`, normalizes `-0.0 -> 0` and integral floats, uses shortest ES6 representation, and sorts object keys by UTF-16 code units.
- **Revisit when:** Testing on Python 3.11/3.13/3.14 — add JCS float edge-case unit tests to guarantee identical canonical bytes across interpreters.

---

### ADR-005: Signature `T4` (`skill_audit.v1`) MCP Skill Security Audit, Zero-Custody Verdict Signing & Offline Mission Control
- **Status:** Accepted (`Confirmed` via `test_t4_and_hardening.py`, `test_b11_console.py`, `make economics`, and `make attacks`)
- **Date:** 2026-12-28
- **Context:** While `T1–T3` verify back-office document tasks, an AI agent social network's highest-stakes real-world supply-chain hazard is agents installing untrusted third-party skills / MCP tools. Additionally, initial server wiring held verifier private keys in `app.state.verifier_keys` instead of enforcing client-side zero-custody verdict signatures, and the initial 5-screen console was read-only.
- **Decision:**
  1. Add signature 4th task class **`T4` (`skill_audit.v1`)** in `src/countersign/checks/t4.py`: deterministic Python `ast` scanner over a 3-file synthetic MCP skill package (`mcp_invoice_helper`) checking `CWE-78` (`os.system`), `CWE-95` (`eval`/`exec`), `CWE-798` (hardcoded secrets), and `CWE-200` (undeclared outbound network exfiltration), accompanied by 12 mutants (`11/12 = 0.917`, 1 honest named residual `t4_m12_residual_severity_downgrade`), 1 clean control (`0` false positives), and attack variant **`W5`** (rubber-stamping a backdoored skill).
  2. Enforce **zero-custody client-side verdict signing**: remove `app.state.verifier_keys` completely; verifier agents sign verdict commitments client-side (`sign_client_verdict`) and `verify_and_settle()` verifies `verdict_sig` against the verifier's registered Ed25519 public key and independent deterministic check.
  3. Add signed interactive playground endpoints (`/api/playground/*` in `src/countersign/playground.py`, routing every action through real RFC 9421 `verify_request()` and `ToolGateway`) and upgrade the 5-screen console into an **Interactive Offline Mission Control** (inline SVG trust topology, native `<dialog>` agent registration, 1-click `T1–T4` launcher with sabotage toggle, 7-button Live Attack Lab, and live Stop/Tamper/Cosign controls) with zero external CDNs and zero Node build step.
- **Rationale:** Directly answers "why does an AI agent network need cryptographic receipts & bonds?" with an immediately relatable security supply-chain use case while tightening key custody and judge demonstrability.
