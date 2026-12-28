# AGENTS.md — Countersign v2 Repository Instructions

## Purpose
**Countersign v2** is a signed-receipt trust network for AI agents built for Dumroo Hackathon 2026 (Problem 2). Three agents with distinct owner keys discover each other, execute checkable tasks under gateway-enforced leases and bonds, settle through countersigned receipts, record all events in a hash-chained RFC 9162 Merkle log with witness cosignatures, and defend against 14+ runnable attack variants.

See `docs/PROJECT.md`, `docs/REQUIREMENTS.md`, `docs/ARCHITECTURE.md`, `docs/TECHNICAL_DECISIONS.md`, `docs/ROADMAP.md`, `docs/TASKS.md`, `docs/TESTING.md`, and `docs/STATE.md` for full living documentation.

## Environment & Commands
- Python: `>=3.11` (verified on CPython `3.12.15` in `.venv/` via `uv`).
- Setup: `make setup` (creates `.venv` and installs editable package + dev deps).
- Reset local runtime DB/keys/artifacts: `make reset`.
- Run tests: `make test` (all), `make test-hostile` (34 hostile security tests once B13 is complete).
- Demo & verification: `make demo`, `make attacks`, `make economics`.

## Key Directories
- `src/countersign/` — Core library, Network API server, gateway, ledger, log, deterministic checks, console, agents.
- `src/countersign/config.py` — Single source of truth for the **9 tunable constants** (final-round live edit surface).
- `src/countersign/reason_codes.py` — Single source of truth for all **65 stable reason codes** (all 59 Section-14.7 codes + 6 Section-14.6 API codes).
- `src/countersign/schema.sql` — SQLite WAL schema and database-level safety constraints.
- `attacks/` — Runnable judge-facing attack harness (`attacks/run.sh`) and attack modules.
- `demo/` — Runnable scripts (`tamper.sh`, `stop.sh`, `witness.sh`) and demo script.
- `fixtures/` — Synthetic corpora and 49 mutation fixtures for task classes T1, T2, T3, T4.
- `tests/` — Unit, contract, property, mutation, hostile (34), economics, and end-to-end tests.
- `docs/` — Living engineering documentation and ADRs.

## Non-Negotiable Security Invariants
1. **Single verification path:** Every state-changing route calls `verify_request(req, endpoint, now)` in `transport.py`. Order: payload size cap (2 MB) -> `Content-Digest` (RFC 9530) -> RFC 9421 `Signature-Input` & required covered components & `tag` -> timestamp window -> registry current key & revocation -> Ed25519 verify -> `epoch` check -> atomic `(kid, nonce)` insert LAST. Never verify a second inner signature; never read uncovered headers for decisions (log `uncovered_header_ignored`).
2. **No `alg` confusion:** Algorithm is pinned to Ed25519 by `keyid` lookup. Never trust an `alg` header/field.
3. **Strict encoding:** JCS (RFC 8785) for canonical JSON; reject `NaN`/`Infinity`; strict base64/base64url decoding with exact byte-length validation (64B signatures, 32B keys).
4. **Handle-bound history & thief-proof rotation:** Handles pin to key history (`key_history`). Receipts attach to the handle, not just a key. Rotation requires old-key signature + owner-key countersignature + notice window; old key is rejected immediately after rotation takes effect.
5. **Three-owner receipts & deterministic verdicts:** A model NEVER decides pass/fail; it may only attach an advisory `model_note` / `model_disagrees`. Reviews attach to receipts with weight `0.0`. Full failure weight (`3x`) applies only when `reproducible == True` and verified by an independent third owner.
6. **Bond slash destination:** Slashed bonds credit ONLY `pool:insurance`, NEVER the requester. Enforced structurally in SQLite `CHECK` constraints and ledger code.
7. **Gateway-enforced stop:** Stop revokes leases and bumps control `epoch`; gateway checks lease + epoch + scope + task state + payload-bound approval on EVERY tool call.
8. **Offline & secret-free:** Zero external network calls on demo/test paths. Never commit private keys, API keys, or runtime DB files (stored under `.runtime/`, gitignored, keys `0600`).
9. **Stable contracts:** Do not silently alter the event hash preimage (Section 14.5 test vector), RFC 9421 signature base, receipt wire format, or the 65 reason codes without updating tests and ADRs in the same commit.

## Workflow Rules
- Follow block dependency order (`B0` -> `B16`) in `docs/ROADMAP.md`; never start a block before its predecessor's verification gate passes.
- Update `RESULTS.md`, `docs/TASKS.md`, `docs/STATE.md`, and `docs/HANDOFF.md` as blocks complete.
- Never claim a test passed or a metric was measured unless actually executed in this workspace.
