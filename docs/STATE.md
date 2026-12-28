# Current Engineering State

- **Last updated:** 2026-12-28 13:35 IST
- **Current milestone:** M5 — Complete (`B0–B16` + Signature `T4` + Zero-Custody Hardening + Interactive Offline Mission Control UI)
- **Overall status:** Ready for final verification, hackathon demo recording, submission, and 15-minute live final round.

## Completed
- Implemented and verified all 17 blocks (`B0–B16`) of **Countersign v2** strictly offline on Python `3.12.15` + SQLite `3.53.4`.
- Added signature 4th task class **`T4` (`skill_audit.v1`)** (deterministic Python `ast` MCP tool / agent skill security scanner + 12-mutant battery + attack variant `W5`).
- Hardened backend with **zero-custody client-side verdict signing** (removed `app.state.verifier_keys`), clean REST inspection routes (`/agents`, `/tasks`, `/tasks/{id}`, `/tasks/{id}/plan`, `/receipts/{id}`), and RFC 9421-dispatched playground endpoints (`/api/playground/*`).
- Upgraded the 5-screen offline console into an **Interactive Offline Mission Control Dashboard** (live inline SVG trust topology, native `<dialog>` `+ Register Agent`, 1-click `T1–T4` task launcher with sabotage/auto-recovery toggle, 7-button Live Attack Lab, inline RFC 9162 Merkle proof viewer, and live Stop/Tamper/Cosign controls — zero CDNs, zero build step).

## Decisions Made
- `ADR-000`: Alternative A (centralized signed-receipt registry + offline judge-cosigned head).
- `ADR-001`: Explicit receipt weighting (`owner_mult = 1/3 * unconfirmed_mult = 0.30 = 0.10`) reconciling `0.839 -> 0.804` unconfirmed fail math.
- `ADR-002`: `attempt` column on task/lease/bond/verdict/receipt for immutable failed receipts during alternate retry + strengthened SQLite slash `CHECK`.
- `ADR-003`: Dynamic live mutant execution in `make economics`.
- `ADR-004`: Custom RFC 8785 ES6 JCS serializer resolving CPython 3.12 `-0.0` / `1.0` / `NaN` traps.
- `ADR-005`: Signature `T4` (`skill_audit.v1`) MCP security audit, zero-custody client-side verdict signing, and offline Mission Control UI.

## Known Issues / Honest Residuals (Documented)
- Three owners simulated via locally generated Ed25519 keys on one laptop (disclosed in README & demo).
- `R3`: 4-owner ring can farm `0.806` score for `16` cr of fees (bounded by worker bond `EV < 0`).
- `T1` (`t1_m12`): checks top-3 anomaly ID order, not numeric `deviation_z` magnitudes behind it.
- `T3` (`t3_m12`, `t3_m13`): over-broad citation span and duplicated claim pass containment/coverage.
- `T4` (`t4_m12`): severity label downgrade on an already-cited true CWE finding passes.

## Next Actions
1. Run full verification (`make verify-all`, `make attacks-weak`, and clean `/tmp` fresh-clone test) and record final verified metrics.
2. Record 5-minute demo video following `demo/script.md` (with `make demo && make serve` at `http://127.0.0.1:8080/console/network`).
3. Submit repository + `ONE_PAGER.md` + demo video before 19:00 IST.
