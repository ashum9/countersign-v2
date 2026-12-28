# Demo Script & Final-Round Live Edit Playbook (`demo/script.md`)

## Part 1 — 5-Minute Demo Narration (Local, Offline, Zero External APIs)

> **Opening sentence (say first):** *"Everything running here is local, offline, with synthetic credits and locally generated Ed25519 owner keys simulating independent organizations; the worker bond and independence gate bound exactly that collusion case."*

| Time | Command / Screen | What to Say (2 Sentences Max) |
| :--- | :--- | :--- |
| **0:00** | `make demo` then `make serve` → `/console/network` | Agents with distinct Ed25519 owner keys discover each other on measured capability—`producer-1` wins with `producer-2` pre-recorded as alternate, and brand-new `verifier-1` qualifies via 3/3 probation probes—and settle **T1, T2, T3, and our signature T4 MCP Skill Security Audit** in ~0.1s. Every verdict is signed client-side by the verifier (zero server key custody), `ledger_sum=0`, and the chain verifies cleanly. |
| **0:55** | Live UI: Click **`+ Register Agent`** (`agent-007`) & **Run Live `T4` Task (Sabotage ON)** | Let's mint a brand-new agent (`agent-007`) live with its own `did:key` and owner key, then run a sabotaged **T4 MCP Skill Audit** where a bad worker rubber-stamps a backdoored skill (`os.system`, `eval`, secret leak). Our Python `ast` verifier catches `claim_missing`, slashes the 11-credit bond straight to `pool:insurance` (never the requester), draws the red slash arrow on the live SVG graph, and auto-recovers via backup `producer-2` on `attempt=2`. |
| **1:55** | `make economics` (or Screen 4 Economics Table) | Reputation alone is cheap—a 4-owner ring reaches `0.806` in 16 jobs—so the defense is an `80%` worker bond. Break-even catch rate is `0.543`, while our deterministic checks catch `0.917` (T1), `1.000` (T2), `0.846` (T3), and `0.917` (T4) across **49 mutants** with `5/5` clean controls (0 false positives) and four named residuals we report openly. |
| **2:40** | `make attacks` then `make attacks-weak` (or Screen 4 Live Attack Lab) | Every attack is a runnable command: all `18` variants (`I1–I6`, `R1–R4`, `W1–W5`, `G1–G3`) + `6` fuzz cases are blocked with stable reason codes against our server (`exit 0`). Against our deliberately weak reference server the exact same attacks breach 7 checks (`exit 2`), proving the attacks are real. |
| **3:40** | Screen 5 (`Owner Controls`) or `./demo/stop.sh` | Human control is enforced at the Tool Gateway on every call, not via a polite flag. Clicking **Run 20-Step Kill Switch** revokes leases and bumps control `epoch`: `0` of `19` remaining steps execute, escrow refunds, and the worker's bond returns cleanly because a stop is not a fail. |
| **4:20** | Screen 5 (`Simulate DB Tamper` + `Cosign & Verify Offline`) or `./demo/tamper.sh && ./demo/witness.sh` | Editing one row in SQLite flips the header badge red at the exact tampered `first_bad_seq`. Our bonus feature—offline `verify_receipt --require-cosignature`—lets a judge cosign the RFC 9162 Merkle tree head and detect wholesale operator history rewrites offline without a blockchain. |

---

## Part 2 — Eight Rehearsed Final-Round Live Changes (`< 2 min`, 1 File Each)

All 9 live-round constants live in [`src/countersign/config.py`](../src/countersign/config.py):

1. **Lower `TRUST_FLOOR_BASE`** (`0.15 -> 0.05` in `src/countersign/config.py`):
   - *Verify:* `python -c "from countersign.config import trust_floor; print(round(trust_floor(14), 3))"` (drops `0.395 -> 0.295`, letting lower-receipt candidates clear 14-credit roles).
2. **Add a reason code (`duplicate_row`)** (add `DUPLICATE_ROW = "duplicate_row"` to `ReasonCode` and `REASON_CODE_GROUPS["Work"]` in `src/countersign/reason_codes.py`):
   - *Verify:* Return in `checks/t1.py` verdict and display on `/console/security`.
3. **Add a bad-work mutant** (e.g., `t1_m03_stale_as_of` in `src/countersign/checks/t1.py`, or a new AST backdoor check like `pickle.loads` in `src/countersign/checks/t4.py`):
   - *Verify:* `make economics` immediately reflects the updated mutant battery and catch rate.
4. **Change `HALF_LIFE_DAYS`** (`90.0 -> 30.0` in `src/countersign/config.py`):
   - *Verify:* `python -c "from countersign.reputation import decay_weight; print(round(sum(decay_weight(d) for d in range(365)), 1))"` (effective `n` drops from `122.5` to `43.8`).
5. **Turn off the independence gate** (`OWNER_SHARE_GATE = 1.0` in `src/countersign/config.py`):
   - *Verify:* `test_h20_mutual_praise_pair` immediately shows a single-owner agent passing `passes_independence_gate(..., 14) == True`.
6. **Turn `3x` failure weight into `1x`** (`FAILURE_WEIGHT = 1.0` in `src/countersign/config.py`):
   - *Verify:* `test_h27_unconfirmed_failure_weighting` shows 5 confirmed fails drop `0.839` only to `0.609` instead of `0.409` (~3x faster recovery).
7. **Change `BOND_FRAC` from `0.80` to `0.25`** (`src/countersign/config.py`):
   - *Verify:* `make economics` prints break-even `p*` jumping from **`0.543` to `0.792`**, shrinking T3's safety margin from `0.303` to `0.054`.
8. **Disable owner countersignature check on rotation** (comment out the `if not statement.get("owner_sig")` guard in `src/countersign/identity.py::submit_rotation`):
   - *Verify:* Attack `I5` immediately fails to block (`./attacks/run.sh impersonation` fails), proving the check is load-bearing; restore immediately.
