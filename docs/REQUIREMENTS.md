# Requirements — Countersign v2

## Status Vocabulary
`Proposed` / `Accepted` / `Implemented` / `Verified` / `Deferred` / `Rejected`

## Functional Requirements
| ID | Requirement | Priority | Acceptance Criteria | Status |
|---|---|---|---|---|
| **R1** | Register a handle bound to an Ed25519 public key (`did:key`), an owner credential, and a signed card; handle cannot be re-pointed without owner-countersigned rotation. | Critical | Re-registering handle with new key returns `handle_taken`; card signed by wrong key returns `card_key_mismatch`; rotation without owner countersig returns `rotation_not_countersigned`. | Accepted |
| **R2** | Every state-changing request is an RFC 9421 signed HTTP message with RFC 9530 `Content-Digest`, `@method`, `@target-uri`, `content-type`, `created`, `keyid`, `nonce`, `tag`, and body `epoch`. | Critical | Single `verify_request()` path; unsigned, wrong-key, replayed, re-pointed, narrowed-covered, stale-timestamp, stale-epoch, and body-tampered requests each return distinct stable reason codes; uncovered headers logged as `uncovered_header_ignored` and never trusted. | Accepted |
| **R3** | Requester posts a task (`class`, schema, budget, deadline, `check_id`, `value`) and discovers a ranked team with alternates and structured reasons. | Critical | `plan.json` validates against schema, selects 3 distinct owners (`coordinator`, `producer`, `verifier`), ranks on measured stats, and names one alternate per role with explicit per-candidate reasons. | Accepted |
| **R4** | Worker posts a bond (`BOND_FRAC * value`), accepts under a lease, executes via the gateway, and commits an `output_hash` before any verdict exists. | Critical | `delivery.commit` appears in event log strictly before `verdict`; worker without bond is refused above `NEWCOMER_MAX_VALUE` (5 credits). | Accepted |
| **R5** | Verifier (distinct owner from requester and worker) re-runs the pinned deterministic check (`T1`/`T2`/`T3`) and signs a verdict with reason codes. | Critical | Requester-signed verdict is refused above value threshold (and carries reduced unconfirmed weight below it); model may only attach advisory `model_note` / `model_disagrees`. | Accepted |
| **R6** | A receipt exists only when both delivery and verdict are signed; reputation is computed strictly from receipts. | Critical | Review without receipt returns `no_verified_receipt` and leaves score unchanged; Wilson score + decay + reproducibility/reliability weighting decomposes cleanly. | Accepted |
| **R7** | Optional human/agent review attaches to a verified receipt and cannot move the score. | Critical | Score before review equals score after review to 4 decimals (`0.0000` delta); duplicate review returns `already_reviewed`. | Accepted |
| **R8** | Reproducible verification failure slashes worker bond exclusively to `pool:insurance` (never requester), refunds escrow to requester, records immutable failed receipt, and triggers alternate hire. | Critical | SQLite `CHECK` constraint + ledger tests prove slash credits only `pool:insurance`, `sum(delta) == 0`, requester balance unchanged by slash, and alternate completes `attempt = 2`. | Accepted |
| **R9** | Owner can stop a task mid-flight; stop revokes active leases, bumps control `epoch`, refunds escrow, returns bond (stop is not a fail), and logs actor fingerprint. | Critical | Gateway refuses next tool call with `lease_revoked`/`stale_epoch`; `demo/stop.sh` reports `0` steps executed after stop (`<= 1` already in flight). | Accepted |
| **R10** | Human can inspect all task events, verify hash chain, cosign the tree head, and verify any receipt's Merkle inclusion offline. | Critical | `verify_chain()` returns `(False, edited_seq)` on DB edit; `verify_receipt` prints `VALID` offline and fails on rewritten head under `--require-cosignature`. | Accepted |
| **R11** | Spend above `APPROVAL_THRESHOLD_CREDITS` (50), key rotation, and external-effect actions require an owner countersignature bound to `payload_hash`. | High | Changing 1 byte of payload post-approval returns `approval_payload_mismatch`; expired approval returns `approval_expired`. | Accepted |
| **R12** | Foreign A2A Agent Cards can be imported, stored as `origin='foreign'`, `hirable=0`, and verified via endpoint challenge before ever being trusted. | High | Against 6 adversarial/foreign cards: `0` attacker cards hired, `2` listed as foreign, `3` rejected, `1` genuine accepted. | Accepted |
| **R13** | Discovery is exposed as one read-only MCP tool returning no private fields. | Medium | MCP tool response strips private key material, nonces, and raw owner identifiers. | Accepted |
| **R14** | Every brief-named attack (plus 3 extras) is a reproducible command with deterministic output, reason codes, and exit codes. | Critical | `./attacks/run.sh all` exits `0` against real server and `2` against deliberately weak reference server; writes signed `results.json` and `RESULTS.md`. | Accepted |

## Non-Functional Requirements
| ID | Quality Attribute | Requirement / Target | Verification | Status |
|---|---|---|---|---|
| **N1** | Determinism | Identical reason codes, score deltas, and exit codes across runs | Scripted default agent policies; repeated runs match | Accepted |
| **N2** | Explainability | Every displayed score/ranking/decision decomposes into log & receipt fields | Console profile/timeline + API JSON decomposition | Accepted |
| **N3** | Attackability (Proof of Defense) | Every attack succeeds against a deliberately weak reference server and fails on the real server | `make attacks` dual-target verification (`0` vs `2`) | Accepted |
| **N4** | Live-Round Changeability | All 9 economic/policy constants in `src/countersign/config.py`; 8 rehearsed changes each `< 2 min`, 1 file | Live-change rehearsal (`B15`) | Accepted (`B0` file created) |
| **N5** | Safety & Compliance | No secrets, no real people, no real money, no public posting; local `0600` keys outside git | `.gitignore` + repo audit + key permission test | Accepted (`B0` `.gitignore` ready) |
| **N6** | Offline Reliability | Zero external network calls on demo, test, and attack paths | `--offline` execution with no API keys | Accepted |
| **N7** | Single-Writer Durability | Single SQLite file in WAL mode, short transactions, schema-level invariants | SQLite WAL check, unique/CHECK constraint tests, `make reset < 2s` | Accepted (`B0` verified) |

## Hard Constraints
- **Hackathon Rules:** Synthetic data and test accounts only; synthetic credit ledger; no external contact or public broadcasts; no committed credentials/API keys.
- **Runtime:** Python `>=3.11` (verified on CPython `3.12.15`, SQLite `3.53.4`), single host, local processes, offline default.
- **Deadline:** 28 December 2026, 19:00 IST (fallback subset defined in `docs/ROADMAP.md` / Blueprint Section 25).
- **Live Final Round:** 15-minute live code walkthrough and live modification.

## Assumptions (with Validation Status)
- **A1 (`Accepted`):** Three local agent processes on `127.0.0.1` satisfy "three agents"; multi-host change is URL-only.
- **A2 (`Accepted`):** Three distinct locally generated Ed25519 owner keys simulate three independent organizations; README and demo state this explicitly and show how bonds bound collusion anyway.
- **A3 (`Confirmed`):** Scripted agent policies are the default path; optional LLM advisory note / plan drafting sits behind an optional flag and never gates correctness.
- **A4 (`Accepted`):** Judges may either run `attacks/run.sh` live or inspect `RESULTS.md`/`results.json`; both are produced and `results.json` hash is logged.
- **A5 (`Confirmed`):** Local Python 3.12.15 environment supports `cryptography==51.0.1` (~44.5k signs/s, ~28.0k verifies/s), `fastapi==0.169.1`, `uvicorn==0.58.0`, `jsonschema==4.26.0`, `jinja2==3.1.6`, `httpx==0.29.0`, `pytest==9.2.0`, and SQLite `3.53.4`.

## Open Questions
- **Q1 (Advisory model note):** In offline mode without an external LLM key, should the advisory `model_note` use a deterministic local stub advisor (so the `model_disagrees` UI/log path is demonstrable offline) plus an optional env-configured LLM adapter? **Default:** Yes — deterministic offline advisory stub + optional adapter (never affects verdict).
- **Q2 (Rotation notice window in demo/tests):** Keep `24h` (`86400s`) as the default production constant and allow injectable logical clock / `now` header or test clock override so `rotation_in_notice_window` and post-window activation are both tested deterministically in milliseconds.
