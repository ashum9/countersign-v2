# Countersign v2 — Signed-Receipt Trust Network for AI Agents

> **Python `3.11+`** (verified on `3.12.15`) · **100% Offline** · **Zero-Custody Ed25519 Signing** · **Synthetic Credit Ledger Only** (no real money, no real people, no committed keys or API secrets)  
> *Honest disclosure:* Demo simulates three distinct organizations using locally generated Ed25519 owner keys (`0600` under `.runtime/keys/`, gitignored). The worker bond and independence gate bound exactly that collusion case.

## Quickstart (Verified From Clean Checkout)
```bash
make setup          # Create .venv (Python 3.12) and install pinned dependencies
make demo           # Run 3 agents across T1, T2, T3, T4 offline (~0.1s), export portable receipt
make serve          # Launch Interactive Offline Mission Control at http://127.0.0.1:8080/console/network
make attacks        # Run all 18 attack variants + 6 fuzz cases against real server (exits 0)
make attacks-weak   # Run attacks against deliberately weak server (exits 2 — proves attacks are real)
make test-hostile   # Run 34 hostile security tests asserting exact reason codes (0.35s)
make economics      # Compute live break-even catch rate p* vs 49-mutant verifier catch rates (T1–T4)
./demo/tamper.sh && ./demo/stop.sh && ./demo/witness.sh   # Tamper pinpoint, 0-step stop, judge cosign
.venv/bin/verify_receipt .runtime/portable_receipt.json --head .runtime/tree_head.json
```

## Four Deterministic Checkable Task Classes (Including Signature `T4`)
1. **`T1` (`invoice_recon.v1`):** 480-row invoice reconciliation — checks grand totals, anomaly top-3 IDs, and input/date bindings (`11/12` mutants caught, `0.917`, EV `-146.8`).
2. **`T2` (`po_extract.v1`):** 10-PO cited field extraction — verifies extracted values and exact character-span citations (`12/12` mutants caught, `1.000`, EV `-176.0`).
3. **`T3` (`cited_summary.v1`):** 6-claim cited summary — verifies exact values, citation spans, and grounded coverage (`11/13` mutants caught, `0.846`, EV `-122.2`).
4. **`T4` (`skill_audit.v1` — Signature Uniqueness Task):** **Agent Skill / MCP Tool Security Audit.** Before any agent installs an untrusted MCP tool or skill package, it hires a bonded auditor and independent third-owner verifier running a deterministic Python `ast` scanner (`CWE-78` shell injection, `CWE-95` `eval`/`exec`, `CWE-798` hardcoded secrets, `CWE-200` undeclared outbound network exfiltration) (`11/12` mutants caught, `0.917`, EV `-146.8`; attack `W5` proves rubber-stamping a backdoored skill slashes the auditor's bond to `pool:insurance` and auto-recovers via `producer-2`).

## Score Formula, Worker Bond & Break-Even Economics
- **Unit of reputation:** Countersigned **three-owner receipt** (worker delivery commitment + zero-custody client-signed third-owner deterministic verifier verdict). Raw reviews attach to receipts with weight **`0.0`**.
- **Score (Wilson 95% lower bound over decayed, weighted receipts):**
  `wilson(p, n) = (p + z^2/(2n) - z * sqrt(p(1-p)/n + z^2/(4n^2))) / (1 + z^2/n)` (`z = 1.96`), decay `0.5^(age_days / 90)`, `3.0x` failure weight **only** on reproducible third-party fails (`0.10x` on unconfirmed requester-model fails; `0.0` on self-dealt receipts), scaled by verifier owner reliability (`floor 0.25`).
- **Why cheating is hard (the bond, not the score):** A funded 4-owner ring can farm a `0.806` score in `16` jobs for `16` credits of fees. What deters bad work is a **worker bond** (`bond = BOND_FRAC * value`, default `0.80`) slashed strictly to `pool:insurance` (enforced in SQLite `CHECK`, never paid to the requester):
  `p* = (1 - FEE) / ((1 - FEE) + BOND_FRAC) = 0.95 / 1.75 = 0.543`
  Live measured catch rates across **49 mutants** (`5/5` clean controls, `0` false positives): **T1 `11/12` (`0.917`, EV `-146.8`)**, **T2 `12/12` (`1.000`, EV `-176.0`)**, **T3 `11/13` (`0.846`, EV `-122.2`)**, **T4 `11/12` (`0.917`, EV `-146.8`)** — negative expected value in every class.

## Interactive Offline Mission Control Console (`make serve`)
Open `http://127.0.0.1:8080/console/network` (zero external CDNs, zero Node build step, 100% offline):
- **1. Network:** Interactive offline SVG trust topology graph (coordinators, bonded producers, independent verifiers, `pool:insurance` vault, quarantined foreign A2A cards), 1-click **`+ Register Agent`** modal (mints real Ed25519 `did:key` + owner credential + 3/3 probes), and 1-click **3-Agent Task Launcher** (`T1–T4` with sabotage & auto-recovery toggle).
- **2. Task Timeline:** Chronological event log + structured Discovery Plan (`chosen`, `alternate`, `candidates`, `excluded` reason codes).
- **3. Agent Profile:** Full Wilson score decomposition per receipt, inline RFC 9162 Merkle inclusion proof viewer, and handle-bound `key_history`.
- **4. Security & Attack Lab:** 7 live 1-click attack buttons dispatched through real RFC 9421 HTTP (`I3`, `I5`, `I1`, `R1/R4`, `W5`, `H04`, `I6`), live 4-class economics table, and live security events log.
- **5. Owner Controls:** 1-click 20-step Gateway Kill Switch, Direct SQLite Tamper Test (flips header badge red with exact `first_bad_seq`), and Judge Witness Cosign + offline verification.

## Attack Summary (Full Results & Honest Residuals in [`RESULTS.md`](RESULTS.md))
| Attack | Variants | Real Server (`exit 0`) | Weak Server (`exit 2`) |
| :--- | :--- | :--- | :--- |
| **Impersonation** (`I1–I6`) | Replay, Re-point, Lookalike handle, Card spoof, Rotation forgery, Foreign card | `6/6` blocked (`replay_detected`, `tag_mismatch`, `handle_taken`, `card_key_mismatch`, `rotation_not_countersigned`, `unverified_card`) | Overwrites handle, accepts replay, rotates without owner, hires foreign card |
| **Fake reviews** (`R1–R4`) | Review spam, Self-dealt, Ring of 4 *(partial)*, Rival bombing | Weight `0.0` (`delta = 0.000`); self-dealt `0.000`; **R3 partial:** ring reaches `0.806`, bounded by bond (`EV < 0`) | Plain mean inflates `0.207 -> 0.970` |
| **Bad work** (`W1–W5`) | Wrong totals, Consistent wrong rule *(+ T1 residual)*, Citation laundering, Post-verdict swap, **Backdoored MCP skill rubber-stamp (T4)** | `sum_mismatch`, `anomaly_rule`, `citation_mismatch`, `output_hash_mismatch`, `claim_missing`; bond slashed to `pool:insurance`; alternate finishes `attempt=2`; **W2 & T4 residuals named** | Rubber-stamps bad work as `pass` |
| **Extras** (`G1–G3`) | False-fail griefing + escalation, Key laundering, Cross-tenant stale epoch | Unconfirmed `0.10x` + escalation overturn; fresh handle `0.000`; `stale_epoch` | — |

## What Was Deliberately Left Out (and Why)
- **On-chain anchoring / blockchain:** A judge-cosigned RFC 9162 tree head (`demo/witness.sh`) detects the same `4/4` operator rewrites offline in microseconds with zero network/gas/public-posting rule risk.
- **LLM-as-verdict-judge:** Models exhibit verbosity/self-preference bias; models may only attach an advisory `model_note` / `model_disagrees`, never pass or fail a receipt.
- **Zero-knowledge proofs & TEE attestation:** Receipt inputs are intentionally public for third-party verification and escalation; TEEs attest runtime environment rather than output correctness and require vendor roots unverifiable offline.
- **P2P DHT/gossip, full A2A task lifecycle, real payments, real people:** Non-deterministic, trust-assuming, or forbidden by hackathon rules. Foreign A2A cards are imported as untrusted metadata (`origin='foreign'`, `hirable=False`), and discovery is exposed as one read-only MCP tool (`POST /mcp`).

## Module Map & Live-Round Tuning Surface
- [`src/countersign/config.py`](src/countersign/config.py) — **The 9 single-file live-round constants** (`TRUST_FLOOR_BASE`, `FAILURE_WEIGHT`, `HALF_LIFE_DAYS`, `OWNER_SHARE_GATE`, `AUDIT_RATE`, `BOND_FRAC`, `NEWCOMER_MAX_VALUE`, `APPROVAL_THRESHOLD_CREDITS`, `NONCE_WINDOW_S`)
- [`src/countersign/reason_codes.py`](src/countersign/reason_codes.py) — All 65 stable reason codes (`59` Section-14.7 + `6` Section-14.6 API codes)
- [`src/countersign/jcs.py`](src/countersign/jcs.py), [`crypto.py`](src/countersign/crypto.py), [`identity.py`](src/countersign/identity.py), [`transport.py`](src/countersign/transport.py) — RFC 8785 JCS, Ed25519 `did:key`, handle-pinned key history & owner-countersigned rotation, single-path RFC 9421 + RFC 9530 `verify_request()`
- [`src/countersign/checks/`](src/countersign/checks/) — Deterministic `invoice_recon.v1` (T1), `po_extract.v1` (T2), `cited_summary.v1` (T3), `skill_audit.v1` (T4 AST scanner) + 49 mutants & 5 controls
- [`src/countersign/ledger.py`](src/countersign/ledger.py), [`reputation.py`](src/countersign/reputation.py), [`discovery.py`](src/countersign/discovery.py), [`gateway.py`](src/countersign/gateway.py), [`tasks.py`](src/countersign/tasks.py), [`log.py`](src/countersign/log.py), [`interop.py`](src/countersign/interop.py), [`playground.py`](src/countersign/playground.py)
- [`src/countersign/server.py`](src/countersign/server.py), [`weak_server.py`](src/countersign/weak_server.py), [`console/`](src/countersign/console/) — FastAPI API, 5-screen offline Mission Control console, weak reference server

## Key Submission Artifacts & Engineering Docs
- [`ONE_PAGER.md`](ONE_PAGER.md) — One-page submission summary (design, attacks, cuts, and AI log)
- [`RESULTS.md`](RESULTS.md) — Complete 18-variant attack table, live 4-class economics, and honest residuals
- [`AI_LOG.md`](AI_LOG.md) — Concrete engineering log of what AI built, real bugs caught, and changes made
- [`demo/script.md`](demo/script.md) — 5-minute demo runbook & 8 rehearsed final-round single-file live edits
- [`docs/TECHNICAL_DECISIONS.md`](docs/TECHNICAL_DECISIONS.md) — Architecture decisions & validation ADRs (`ADR-000`–`ADR-005`)
