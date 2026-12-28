# Testing & Verification Strategy — Countersign v2

## Commands
- `make setup` — Create `.venv` (Python 3.12) and install pinned package + `pytest`.
- `make reset` — Rebuild fresh SQLite WAL DB and clean `.runtime/` (`< 2s`).
- `make test` — Run full `pytest` suite.
- `make test-hostile` — Run the 34 hostile security tests (asserting reason codes and numeric invariants, never prose).
- `make attacks` — Run `./attacks/run.sh all` against real server (expect exit `0`) and deliberately weak reference server (expect exit `2`).
- `make economics` — Compute break-even catch rate `p*` from `config.py` and run live T1–T4 mutant batteries to print measured catch rates and attacker EVs.
- `make demo` — Run offline end-to-end demo across T1–T4.
- `verify_receipt <receipt.json> --head <head.txt> [--require-cosignature]` — Offline receipt inclusion & cosignature verifier.

## Test Layers (Aligned with Blueprint Section 21.1)
| Layer | Target Count | Scope |
|---|---|---|
| **Unit** | ~26 | JCS edge cases (`-0.0`, `1.0`, NaN reject, key order), Ed25519, `did:key`, strict base64url, Wilson/decay/reliability, double-entry ledger, bond, pool, Merkle tree |
| **Contract** | ~12 | RFC 9421 signature base + `Content-Digest`, card, lease, owner credential, approval, rotation statement, receipt wire format, Section 14.5 event hash vectors |
| **Property / Invariant** | ~8 | Score monotonicity, ledger conservation (`sum(delta) == 0`), bond conservation, Merkle proof exhaustive round-trip (`n = 1..64`), rotation chain monotonicity |
| **Mutation (Verifiers)** | 49 + 5 controls | T1 (`11/12` caught + 1 named residual), T2 (`12/12`), T3 (`11/13` + 2 named residuals), T4 (`11/12` + 1 named residual), 5 valid controls (`0` false positives) |
| **Hostile Security** | 34 | Identity & rotation (8), Transport (6), Discovery (5), Reputation/Bond/Settlement (11), Human Control (4) |
| **Attack Harness** | 18 variants | 15 brief-aligned (`I1–I6`, `R1–R4`, `W1–W5`) + 3 extras (`G1–G3`) + `--fuzz`; verified against both real (`0`) and weak (`2`) servers |
| **Economics** | 1 | Live computation of `p*`, catch rates, and attacker EV |
| **End-to-End & Scripts** | 4 + 3 scripts | Full 3-agent offline task per class (`T1–T4`) + `demo/tamper.sh`, `demo/stop.sh`, `demo/witness.sh` |

## The 34 Hostile Cases (Checklist for B13)
- **Identity & Rotation (8):** stale card; revoked mid-task; capability escalation; prompt injection in payload (assert gateway blocks outbound host); owner impersonation without credential; rotation without owner countersignature; rotation inside notice window; rotation that forks key history.
- **Transport (6):** algorithm confusion (`alg: none`); body tampered with digest checked; digest unchecked guard (meta-test proving removing digest check fails tamper test); signature re-pointed to another route; uncovered `x-admin: true` header ignored; stale `created` timestamp.
- **Discovery (5):** capability inflation (declared vs measured); card content poisoning; Sybil listings (per-owner diversity); dead endpoint; foreign card claiming local handle.
- **Reputation, Bond & Settlement (11):** mutual praise pair; review bombing; decay sanity; double settlement; post-verdict substitution; clock skew (`-110s`, `-130s`, `+10m`); requester griefing with escalation; unconfirmed failure weighting; self-dealt receipts; slash destination (`pool:insurance` only).
- **Control (4):** stop mid-task (`0` steps after stop); approval with 1-byte changed payload (`approval_payload_mismatch`); approval expired (`approval_expired`); effect attempted outside gateway.

## Verification Discipline
- Every security test asserts exact `ReasonCode` values and numeric deltas—never substring matches on prose.
- Never claim a test passed or metric was measured without running the command and reporting exact pass/fail counts.
- All demo and test runs must succeed strictly offline (`--offline`, zero external API keys).
