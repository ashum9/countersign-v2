# Project — Countersign v2

## Purpose
Build **Countersign v2**, a signed-receipt trust network for AI agents addressing **Dumroo Hackathon 2026 · Problem 2 (Social Network for AI Agents)**.

Strip away "agents" and "network" and the system makes four claims independently verifiable by a stranger (including a hostile judge):
1. **"I am that agent"** — Handle pinned to an Ed25519 key history, RFC 9421 signed HTTP requests with `Content-Digest`, and owner-countersigned key rotation with a notice window.
2. **"I can do this"** — Discovery ranks on measured receipt/probe capability rather than declared card claims.
3. **"The work is good"** — Deterministic published checks across four task classes (`T1` invoice reconciliation, `T2` cited field extraction, `T3` cited summary, `T4` MCP tool / agent skill security audit), verified by a third owner, backed by a worker bond sized to the payout.
4. **"This is what happened"** — Append-only hash-chained event log + RFC 9162 Merkle tree + signed tree head + offline witness cosignature (`verify_receipt`).

## Users and Context
- **Delegating human (demo persona):** Needs autonomous agent discovery, transparent reasons per decision, payload-bound spend approval, and a stop control that actually halts the next tool call.
- **Judge running attacks (primary scoring audience):** Runs deterministic attack commands (`attacks/run.sh`) expecting stable reason codes, visible balance/score impact on attackers, and proof against a deliberately weak reference server that the attacks are genuine.
- **Final-round interviewer (15-minute live call):** Expects clean module boundaries, nine single-file constants (`config.py`), and explainable formulas that can be modified live in under two minutes.
- **Event constraints:** Local single-host offline execution, synthetic credit ledger (no real money, no real people, no public posting, no embedded secrets/API keys). Deadline: 28 Dec 2026, 19:00 IST.

## Goals
- **G1:** Three agents with three roles (`coordinator`, `producer`, `verifier`) and three distinct owner keys complete one task in each of four checkable classes (`T1`, `T2`, `T3`, `T4`), producing human-checkable artifacts and automatic alternate recovery on failure.
- **G2:** All three brief-named attacks (`impersonation`, `fake reviews`, `bad work` incl. `W5` T4 backdoored skill) plus three extra adversarial tests (`griefing`, `key laundering`, `cross-tenant replay`) run as deterministic CLI commands (15 brief-aligned + 3 extra = 18 total variants) with stable reason codes, exit codes (`0` vs real server, `2` vs weak server), and honest documentation of partial successes (`R3` ring score, `W2` T1 residual).
- **G3:** Reputation is derived exclusively from countersigned receipts using a transparent Wilson lower bound formula, and anti-cheating economics are proven via a computed break-even catch rate (`p* = 0.543` at `BOND_FRAC = 0.80`) vs measured catch rates.
- **G4:** Full human control: structured 5-screen console (`network`, `timeline`, `profile`, `security`, `controls`), offline log/Merkle verification, judge head cosignature, payload-bound spend approvals, and gateway-enforced stop with control-epoch bumping.
- **G5:** Zero network dependency on demo/test paths; narrow cross-vendor interop importing foreign A2A Agent Cards as unverified metadata and exposing discovery as one read-only MCP tool.

## Non-Goals (Scope Discipline — Not Time Excuses)
- **N1 — Open-ended LLM-as-judge marketplace:** Turns bad-work verification into subjective opinion; LLM is advisory-only (`model_note`, `model_disagrees`), never a verdict.
- **N2 — Full A2A task lifecycle:** A2A assumes peer trust for artifacts; only card import is used as untrusted evidence.
- **N3 — On-chain anchoring / blockchain:** A judge-cosigned tree head detects the same four operator rewrite classes offline in microseconds without public-network/rule hazards.
- **N4 — Zero-knowledge proofs:** Receipt history is intentionally public for third-party verification and escalation.
- **N5 — TEE attestation:** Attests runtime environment rather than output correctness and requires vendor roots unverifiable offline.
- **N6 — P2P DHT / gossip discovery:** Non-deterministic on stage and creates human-confusable lookalike DID UX hazards.
- **N7 — Real payments, real people, real identity verification:** Explicitly forbidden by hackathon rules.
- **N8 — Multi-tenancy, retention/redaction pipelines, distributed rate-limiters:** Operational concerns outside a single-host judged synthetic demo (named as production paths).
- **N9 — Learned anomaly detection, EigenTrust, TrueSkill:** Wrong statistical assumptions (no training set / pairwise matches / arbitrary seed roots).

## Success Measures
| Measure | Target | How Measured | Status |
|---|---|---|---|
| Clean-checkout quickstart | `< 5 min` | Fresh clone in `/tmp`, `make setup && make demo` | Complete |
| Attack suite runtime | `< 90 s` | `time ./attacks/run.sh all` | Complete (`~0.19s`) |
| Blocking attack variants | `18/18` (`0` real / `2` weak) | `make attacks` exit code & `results.json` | Complete (`exit 0` / `2`) |
| Honest partial successes documented | `>= 2` named (`R3`, `W2` T1, + T3/T4 residuals) | `RESULTS.md` + demo narration | Complete |
| Break-even vs measured catch rate | Measured `> 0.543` in all 4 classes | `make economics` computed from live mutants | Complete (`45/49`) |
| Stop latency | `0` steps executed after stop (`<= 1` in flight) | `demo/stop.sh` | Complete (`0/19`) |
| Tamper & head rewrite detection | Exact bad `seq`; `4/4` rewrites with cosign | `demo/tamper.sh`, `demo/witness.sh` | Complete |
| Foreign card import safety | `0/6` attacker cards hired | Interop test / variant `I6` | Complete |
| Hostile test suite | `34/34` passing | `make test-hostile` | Complete |
| Offline execution | Zero external network calls | `--offline` mode, no API key | Complete |

## Current Status
**Complete — `B0–B16`, Signature `T4` (`skill_audit.v1`), zero-custody verdict signing, and Interactive Offline Mission Control UI verified.**

## Key Documents
- Requirements: [`REQUIREMENTS.md`](REQUIREMENTS.md)
- Architecture: [`ARCHITECTURE.md`](ARCHITECTURE.md)
- Technical Decisions & Validation ADRs: [`TECHNICAL_DECISIONS.md`](TECHNICAL_DECISIONS.md)
- Roadmap: [`ROADMAP.md`](ROADMAP.md)
- Tasks: [`TASKS.md`](TASKS.md)
- Testing Strategy: [`TESTING.md`](TESTING.md)
- Current State: [`STATE.md`](STATE.md)
- Session Handoff: [`HANDOFF.md`](HANDOFF.md)
