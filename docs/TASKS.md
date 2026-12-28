# Tasks — Countersign v2

## Status Definitions
`Todo` / `In Progress` / `Blocked` / `Review` / `Done`

## Completed Blocks (`B0–B16`)
- [x] **B0 — Skeleton, 9 Constants, 65 Reason Codes, SQLite WAL Schema & Makefile** (`Done` · `tests/test_b0_skeleton.py`)
- [x] **B1 — Identity: RFC 8785 JCS, Ed25519 `did:key`, Strict Base64, Cards, Handle Pinning & Owner Creds** (`Done` · `tests/test_b1_identity.py`)
- [x] **B2 — Transport: Single `verify_request()` (RFC 9421 + RFC 9530 Digest-First + Nonce + Epoch)** (`Done` · `tests/test_b2_transport.py`)
- [x] **B3 — Key Rotation: Owner Countersignature, 24h Notice Window, Veto & 5-Link Chain** (`Done` · `tests/test_b3_rotation.py`)
- [x] **B4 — Task Lifecycle, Double-Entry Ledger (`pool:insurance`), Artifacts, API & Scripted Agents** (`Done` · `tests/test_b4_lifecycle.py`)
- [x] **B5 — Deterministic Check Batteries (`T1`, `T2`, `T3`, `T4`), 5 Controls & 49 Mutants (`45/49` + 4 named residuals)** (`Done` · `tests/test_b5_checks_mutations.py`, `tests/test_t4_and_hardening.py`)
- [x] **B6 — Reputation Scoring (Wilson, Decay, ADR-001 Weights), Measured Discovery & Live Economics** (`Done` · `tests/test_b6_reputation_discovery.py`)
- [x] **B7 — Append-Only Hash Chain (Sec. 14.5 Vectors), RFC 9162 Merkle Proofs (`1..64`), `verify_receipt` & `demo/tamper.sh`** (`Done` · `tests/test_b7_log_merkle.py`)
- [x] **B8 — 18-Variant Attack Harness (`attacks/run.sh`, incl. `W5`), 6 Fuzz Cases & Weak Reference Server (`exit 0` / `exit 2`)** (`Done` · `tests/test_b8_attacks.py`)
- [x] **B9 — Tool Gateway, Payload-Bound Approvals, `demo/stop.sh` (`0/19` post-stop) & `demo/witness.sh` (Judge Cosign)** (`Done` · `tests/test_b9_control_cosign.py`)
- [x] **B10 — Escalation Overturn, Verifier Reliability Degradation & Self-Funding Audit Bounty** (`Done` · `tests/test_b10_escalation.py`)
- [x] **B11 — Five-Screen Offline Mission Control Console (`Network`, `Timeline`, `Profile`, `Security`, `Controls`) + Interactive Playground** (`Done` · `tests/test_b11_console.py`)
- [x] **B12 — Narrow Interop: 6 `exp11` Foreign A2A Cards & Read-Only MCP Discovery Tool** (`Done` · `tests/test_b12_interop.py`)
- [x] **B13 — 34 Hostile Security Tests (`make test-hostile`), Property/E2E Tests & `RESULTS.md`** (`Done` · `tests/test_hostile.py`, `tests/test_properties_and_e2e.py`)
- [x] **B14–B16 — `README.md`, `ONE_PAGER.md`, `AI_LOG.md`, `demo/script.md`, Rehearsals & Fresh-Clone Audit** (`Done`)

## Blockers
- None.
