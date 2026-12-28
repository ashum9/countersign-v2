# Roadmap — Countersign v2

All 17 implementation blocks (`B0–B16`) completed and verified in strict dependency order on `2026-12-28`.

## Milestones & Blocks

### M1 — Foundation & Cryptographic Identity (`B0–B3`) — `Complete`
- **B0 · Skeleton (`Complete`):** `config.py` (9 live-round constants), `reason_codes.py` (65 codes), validated `schema.sql` + `db.py` (SQLite WAL), `Makefile`, `pyproject.toml`. (`6/6` tests, `make reset` in `~4 ms`).
- **B1 · Identity (`Complete`):** `jcs.py` (RFC 8785 ES6 float rules), `crypto.py` (Ed25519, `did:key` `z6Mk...`, `0600` key save, strict base64/base64url), `identity.py` (cards, handle pinning + homoglyphs, owner credentials). (`tests/test_b1_identity.py` passed).
- **B2 · Transport (`Complete`):** `transport.py` — single `verify_request()` implementing 2 MB cap, RFC 9530 `Content-Digest` FIRST, RFC 9421 signature base, `tag`, `NONCE_WINDOW_S`, registry key lookup, `epoch`, atomic `(kid, nonce)` LAST, uncovered header logging. (`tests/test_b2_transport.py` passed).
- **B3 · Key Rotation (`Complete`):** Owner-countersigned rotation statement, 24h notice window, owner veto, `MAX(from_seq) + 1`, 5-link chain, immediate old-key rejection. (`tests/test_b3_rotation.py` passed).

### M2 — Core Protocol, Verification & Discovery (`B4–B7`) — `Complete`
- **B4 · Task Lifecycle, Ledger & API (`Complete`):** `artifacts.py`, `ledger.py` (`sum(delta) == 0`, strict `pool:insurance` slash), `tasks.py` (`attempt` alternate retry), `server.py`, `agents/runner.py`. (`tests/test_b4_lifecycle.py` passed).
- **B5 · Deterministic Check Batteries (`Complete`):** `checks/{t1,t2,t3,t4}.py` — 5 controls (`0` false positives) + 49 mutants (`45/49` caught: T1 `11/12`, T2 `12/12`, T3 `11/13`, T4 `11/12`, 4 named residuals). (`tests/test_b5_checks_mutations.py`, `tests/test_t4_and_hardening.py` passed).
- **B6 · Reputation & Discovery (`Complete`):** `reputation.py`, `discovery.py`, `make economics` (`p* = 0.543`, EV `-146.8`/`-176.0`/`-122.2`). (`tests/test_b6_reputation_discovery.py` passed).
- **B7 · Append-Only Log, RFC 9162 Merkle & Tamper Demo (`Complete`):** `log.py` (Section 14.5 vectors confirmed, exhaustive Merkle proofs `1..64`), `verify_receipt`, `demo/tamper.sh`. (`tests/test_b7_log_merkle.py` passed).

### M3 — Attack Harness, Human Control & Escalation (`B8–B10`) — `Complete`
- **B8 · Attack Harness & Weak Reference Server (`Complete`):** `weak_server.py`, `attacks/run.sh`, `attacks/harness.py` (18 variants incl. `W5` + 6 fuzz cases; `0.19s`; exits `0` real / `2` weak; signed `results.json`). (`tests/test_b8_attacks.py` passed).
- **B9 · Human Control & Judge Cosignature (`Complete`):** `gateway.py` (8 ordered checks, payload-hash-bound approvals), `demo/stop.sh` (`0` of `19` steps post-stop), `demo/witness.sh` (`4/4` rewrites caught). (`tests/test_b9_control_cosign.py` passed).
- **B10 · Escalation & Self-Funding Audit Bounty (`Complete`):** `/tasks/{id}/escalate`, `/tasks/{id}/bounty`, second independent verifier, reliability degradation (`0.25` floor), `pool:insurance` bounty payout. (`tests/test_b10_escalation.py` passed).

### M4 — Console, Interop, Hardening & Submission (`B11–B16`) — `Complete`
- **B11 · Console UI (`Complete`):** Five offline Jinja2 screens (`Network`, `Task Timeline`, `Agent Profile`, `Security`, `Owner Controls`) + single CSS file, zero external CDNs. (`tests/test_b11_console.py` passed).
- **B12 · Narrow Interop (`Complete`):** `interop.py` — 6 `exp11` foreign A2A cards (`1 accepted`, `2 foreign`, `3 rejected`, `0` attacker hires) + read-only MCP tool (`0` private fields). (`tests/test_b12_interop.py` passed).
- **B13 · 34 Hostile Tests & `RESULTS.md` (`Complete`):** `tests/test_hostile.py` (`34/34` passing), `tests/test_properties_and_e2e.py`, `RESULTS.md`.
- **B14–B16 · Submission Docs, Rehearsals & Fresh-Clone Audit (`Complete`):** `README.md`, `ONE_PAGER.md`, `AI_LOG.md`, `demo/script.md`, 8 live-round edits rehearsed, clean `/tmp` fresh-clone verified.
