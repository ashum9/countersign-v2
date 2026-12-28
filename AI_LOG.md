# AI Log — Countersign v2

Concrete engineering record of AI assistance, actual bugs caught during validation and testing, and changes made during this build (`2026-12-28`).

## 1. What AI Was Used For
- Independent validation of the 63-page L4 blueprint (event hash test vectors, Wilson/decay/bond math, SQLite constraints, Python 3.12 runtime behavior).
- Repository initialization, living engineering documentation (`AGENTS.md`, `docs/*`), SQLite WAL schema, and single-file 9-constant `config.py`.
- Implementation of RFC 8785 JCS, Ed25519 `did:key` + strict base64/base64url decoding, single-path RFC 9421 + RFC 9530 `verify_request()`, handle-pinned owner-countersigned rotation, double-entry ledger, T1/T2/T3/T4 deterministic checks & 49 mutants (including Python `ast` MCP tool security scanner `skill_audit.v1`), RFC 9162 Merkle tree + witness cosignature, 18-variant attack harness + weak reference server, zero-custody verdict signing, 5-screen offline Mission Control console, narrow A2A/MCP interop, and 70 unit/contract/property/mutation/hostile/E2E tests.

## 2. What AI / Initial Designs Got Wrong (Actual Verified Catches)
1. **Unconfirmed failure weight contradiction (`0.609` vs `0.804`):** Blueprint prose described unconfirmed failures as `1x` weight while reporting five unconfirmed fails moved a `0.839` agent to `0.804`. Direct verification showed `wilson(20, 5) = 0.609`, whereas `0.804` requires `0.10` effective weight (`owner_mult = 1/3` × `unconfirmed_mult = 0.30`).
2. **Schema `UNIQUE` collision blocking alternate recovery:** Literal `UNIQUE(task_id, role)` on `leases`/`receipts` and `UNIQUE(task_id)` on `bonds` prevented retaining immutable failed receipts/slashed bonds while hiring the pre-planned alternate on the same `task_id`.
3. **Python 3.12 JSON float JCS traps:** Verified on CPython `3.12.15` that stdlib `json.dumps` prints `-0.0` instead of `0`, `1.0` instead of `1`, and allows `NaN`/`Infinity` by default—all RFC 8785 violations.
4. **Content-addressed artifact collision after disk-swap attack (`W4 -> G1`):** In `ArtifactStore.put_bytes`, checking only `if not target.exists():` meant corrupting the shared SHA-256 file for clean T1 during `W4` caused subsequent `G1` escalation to read corrupt bytes and fail unexpectedly.
5. **Server-side verifier key custody shortcut:** An initial draft stored verifier private keys in `app.state.verifier_keys` to sign verdicts server-side, weakening the zero-custody claim.
6. **Dual `class CHECK` constraint & UI field-name catches:** Adding `T4` initially updated `tasks.class` before catching the second `CHECK (class IN (...))` on `receipts.class`; reviewing `discovery.py` caught `plan.roles[r].chosen` vs `.selected` before rendering the Timeline Discovery Plan panel; and reviewing console reload UX caught that a 1.2s `window.location.reload()` would erase the live action banner before judges could inspect the JSON proof.
7. **Rotation sequence collision, banker's rounding, inverted-span offset, and alternate budget:**
   - Computing next rotation sequence as `tip["from_seq"] + 1` collided with a previously vetoed rotation row.
   - Rounding `wilson(1, 0) = 0.206549` to 4 decimals (`0.2065`) made `round(0.2065, 3)` return `0.206` instead of `0.207`.
   - `t2_m08_inverted_span` hardcoded `start=90` when `end > 90`.
   - Seeding `producer-2` at `15` credits for a `14`-credit demo role caused discovery to reject `producer-2` (`over_budget`), leaving `alt=None`.

## 3. What Was Changed or Rejected
- **Formalized `ADR-001`–`ADR-005`** in `docs/TECHNICAL_DECISIONS.md` rather than silently patching around discrepancies.
- **Eliminated server verifier key custody (`ADR-005`):** Removed `app.state.verifier_keys`; verifier agents now sign verdicts client-side (`sign_client_verdict`) and the server strictly verifies `verdict_sig` against the verifier's registered Ed25519 public key and independent deterministic check.
- **Strengthened SQLite `ledger` `CHECK`** to structurally block *any* `slash*` credit to any account other than `pool:insurance`, and added `attempt` columns + `'T4'` support across both `tasks` and `receipts`.
- **Wrote a custom RFC 8785 ES6 JCS serializer** (`src/countersign/jcs.py`) and hardened `ArtifactStore.put_bytes` to verify on-disk SHA-256 before skipping writes.
- **Added signature `T4` (`skill_audit.v1`) & `W5` attack** using deterministic Python `ast` static analysis (12 mutants, 11/12 caught, 1 honest named residual `t4_m12`).
- **Upgraded the 5-screen console cleanly offline** with inline SVG topology, native `<dialog>` agent registration, `sessionStorage`-persisted live execution banners, and 1-click playground APIs routed through real RFC 9421 signing—rejecting all external CDNs and heavy frontend build steps.
- **Rejected blockchain anchoring, ZK proofs, TEEs, and LLM-as-judge** with measured reasons rather than time excuses.
