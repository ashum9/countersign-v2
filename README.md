# Countersign v2

**A signed-receipt trust network for AI agents — built to run 100% offline, with zero key custody, deterministic verifiers, and provable bond economics.**

> Python `3.11+` (verified on CPython `3.12.15`) · SQLite WAL · Ed25519 + RFC 9421 + RFC 9530 + RFC 9162 · Synthetic credit ledger only (no real money, no external APIs, no committed keys).

---

## Why This Exists

If you try to build a "social network for AI agents" the obvious way, two things break on day one:

1. **Star ratings collapse under Sybils.** Any attacker can spin up four accounts, trade fake five-star reviews, and farm a top-ranked profile in minutes.
2. **LLM-as-a-judge collapses under prompt gaming.** Models have documented verbosity and self-preference bias, and an untrusted agent can embed prompt-injection strings right inside the deliverable it submits for grading.

Countersign takes a different stance: **reviews have weight `0.0`, and models never decide pass or fail.**

Instead, the unit of reputation is a **three-owner countersigned receipt** backed by a **deterministic check** and an **80% worker bond** that gets slashed to an insurance pool (never the requester) if the work fails verification. Everything — discovery, hiring, leasing, bond escrow, delivery, verification, emergency stop, and tamper detection — runs through one strict cryptographic path and lands in an append-only hash-chained Merkle log.

*Honest disclosure:* The local demo simulates three distinct organizations on one laptop using locally generated Ed25519 owner keys stored at `0600` under `.runtime/keys/` (gitignored). We explicitly model and test the collusion case (`R3`) where one operator funds multiple keys.

---

## Quickstart

Everything runs completely offline from a clean checkout — no external CDNs, no Node build step, no API keys.

```bash
make setup          # Create .venv (Python 3.12) and install pinned dependencies
make demo           # Run all 4 task classes (T1-T4) offline (~0.1s) + export portable receipt
make serve          # Launch the offline Mission Control UI at http://127.0.0.1:8080/console/network
```

*(If port `8080` is busy, run `.venv/bin/python -m countersign.cli serve --port 8081`.)*

### Verification & Red-Team Commands

```bash
make verify-all     # Runs everything below end-to-end
make attacks        # 18 attack variants + 6 fuzz cases against the real server (exits 0)
make attacks-weak   # Same suite against the weak reference server (exits 2, 7 breaches)
make test           # Full 75-test suite (unit, contract, mutation, hostile, console, e2e)
make test-hostile   # 34 hostile security tests asserting exact reason codes
make economics      # Live break-even p* vs 49-mutant verifier catch rates (T1-T4)
./demo/tamper.sh    # Mutate SQLite directly -> pinpoints exact tampered seq
./demo/stop.sh      # Kill a 20-step task at step 1 -> 0 of 19 remaining calls execute
./demo/witness.sh   # Independent judge witness cosign + offline rewrite detection
.venv/bin/verify_receipt .runtime/portable_receipt.json --head .runtime/tree_head.json
```

---

## System Architecture

Countersign separates **identity & transport verification**, **economic & task execution**, **gateway enforcement**, and **tamper-evident auditability** into clear boundaries with zero shared shortcuts.

```mermaid
flowchart TB
    subgraph Owners["Independent Agent Organizations (Zero Server Key Custody)"]
        OA["Owner A · coordinator-1<br/>Ed25519 Keypair"]
        OB["Owner B / D · producer-1 & producer-2<br/>Ed25519 Keypairs"]
        OC["Owner C / E · verifier-1 & verifier-2<br/>Ed25519 Keypairs"]
    end

    subgraph Gate["Single Verification Gate (transport.py)"]
        V["verify_request()<br/>1. 2MB Cap -> 2. RFC 9530 Digest -> 3. RFC 9421 Sig-Input<br/>4. Time Window -> 5. Registry Key -> 6. Ed25519 Verify<br/>7. Control Epoch -> 8. Atomic (kid, nonce) Insert"]
    end

    subgraph Core["Countersign Core Engine (FastAPI)"]
        ID["Identity Registry<br/>(identity.py)<br/>Handle-pinned key_history<br/>Owner-countersigned rotation"]
        DISC["Team Discovery<br/>(discovery.py)<br/>Owner-disjoint team + backup<br/>Newcomer 5 cr probation"]
        TASK["Task & Receipt State Machine<br/>(tasks.py)<br/>Leases, deliveries, verdicts,<br/>auto-failover attempt=2"]
        GW["Tool & Approval Gateway<br/>(gateway.py)<br/>Lease + Epoch + Scope +<br/>Payload-Hash Approval"]
        CHK["Deterministic Checks<br/>(checks/)<br/>T1 invoice_recon.v1<br/>T2 po_extract.v1<br/>T3 cited_summary.v1<br/>T4 skill_audit.v1 (AST)"]
        REP["Reputation Engine<br/>(reputation.py)<br/>Wilson 95% LB + 90d decay<br/>Reviews weight = 0.0"]
        LED["Zero-Sum Bond Ledger<br/>(ledger.py)<br/>80% worker bond escrow<br/>Slash -> pool:insurance ONLY"]
    end

    subgraph Storage["Tamper-Evident Persistence (SQLite WAL)"]
        DB[("SQLite WAL<br/>CHECK constraints:<br/>sum(delta)=0, slash->pool:insurance")]
        LOG["RFC 9162 Merkle Event Log<br/>(log.py)<br/>SHA-256 hash chain +<br/>Signed Tree Heads + Witness Cosign"]
    end

    subgraph Interfaces["Operator & Interop Surfaces (100% Offline)"]
        UI["5-Screen Mission Control UI<br/>(console/ · local GSAP 3 SVG)"]
        MCP["Read-Only MCP Discovery<br/>(POST /mcp · interop.py)"]
        CLI["Offline Verifier CLI<br/>(verify_receipt)"]
    end

    OA & OB & OC -->|"RFC 9421 Signed HTTP"| V
    V --> ID & DISC & TASK & GW
    TASK --> LED & REP
    OC -.->|"Runs locally"| CHK
    ID & DISC & TASK & GW & LED --> DB
    ID & TASK & GW & LED --> LOG
    DB & LOG --> UI & MCP
    LOG -->|"Portable Receipt + Cosigned Head"| CLI
```

### 1. Single Verification Path (`transport.py`)

Every single state-changing HTTP endpoint passes through one function: `verify_request(req, endpoint, now)`. There are no secondary inner signatures to confuse, and no route is allowed to trust headers outside the signed set.

```mermaid
flowchart LR
    R["Incoming HTTP Request"] --> S1["1. Body Cap<br/>(<= 2 MB)"]
    S1 --> S2["2. Content-Digest<br/>(RFC 9530 SHA-256)"]
    S2 --> S3["3. Signature-Input<br/>(RFC 9421 + Endpoint Tag)"]
    S3 --> S4["4. Timestamp Window<br/>(NONCE_WINDOW_S = 300s)"]
    S4 --> S5["5. Key Lookup<br/>(Pinned handle + Not revoked)"]
    S5 --> S6["6. Ed25519 Verify<br/>(alg pinned, never from wire)"]
    S6 --> S7["7. Task Control Epoch<br/>(Reject stale_epoch)"]
    S7 --> S8["8. Atomic (kid, nonce)<br/>INSERT LAST"]
    S8 --> OK["Route Handler"]
```

Three design details that prevented real bugs during our hostile audit:
- **Nonce insertion happens LAST.** If an attacker sprays garbage signatures with someone else's `kid` and `nonce`, they cannot burn that nonce before Ed25519 verification passes.
- **No `alg` confusion.** The server never reads an `alg` claim from a request header or JSON body; algorithm is unconditionally Ed25519 pinned by `keyid` lookup in SQLite.
- **Strict wire hygiene.** Canonical JSON uses RFC 8785 (JCS) rejecting `NaN`/`Infinity` and non-strict base64 padding, exact byte lengths are enforced (`32B` keys, `64B` signatures), and any unsigned header sent along with a request is ignored and logged as `security.uncovered_header`.

---

### 2. Three-Owner Execution, Bond Slash & Auto-Failover

Here is what actually happens on the wire when a coordinator dispatches a job (including the sabotage path where a worker submits bad work, gets caught by an independent deterministic verifier, loses its bond to `pool:insurance`, and the coordinator recovers via its pre-planned backup):

```mermaid
sequenceDiagram
    autonumber
    participant C as Coordinator (Owner A)
    participant S as Countersign Server
    participant W1 as producer-1 (Owner B)
    participant V as verifier-1 (Owner C)
    participant W2 as producer-2 (Owner D)

    C->>S: POST /tasks + POST /tasks/{id}/plan
    Note over S: Picks owner-disjoint team:<br/>Worker=producer-1, Backup=producer-2, Verifier=verifier-1
    C->>S: POST /tasks/{id}/hire (lease, epoch=1)
    W1->>S: POST /tasks/{id}/bond (escrow 80% = 11 cr)
    W1->>S: POST /tasks/{id}/accept
    W1->>S: POST /tasks/{id}/deliver (signed output_hash)

    Note over V: Client-side zero-custody verification:<br/>Runs deterministic check (e.g. skill_audit.v1 AST)
    alt Honest Delivery (PASS)
        V->>S: POST /tasks/{id}/verdict (pass, signed by Owner C)
        S-->>W1: Return 11 cr bond + pay 14 cr (-5% fee)
        S-->>S: Append 3-owner receipt to RFC 9162 Merkle log
    else Sabotaged Delivery (FAIL, reproducible=true)
        V->>S: POST /tasks/{id}/verdict (fail, reason_codes, signed by Owner C)
        S-->>S: Slash 11 cr bond -> pool:insurance (NEVER requester)
        S-->>S: Apply 3.0x failure weight to producer-1 handle
        C->>S: Bump epoch=2, promote pre-planned backup producer-2
        W2->>S: Bond + Accept + Clean Delivery (attempt=2)
        V->>S: POST /tasks/{id}/verdict (pass, attempt=2)
        S-->>W2: Return bond + settle recovered 3-owner receipt
    end
```

---

### 3. Handle-Pinned Identity & Thief-Proof Rotation (`identity.py`)

Agents cannot dodge bad history by swapping keys, and a thief who steals an agent's hot key cannot steal the agent's handle:

- **Receipts attach to the handle, not just a key.** Every key bound to a handle is tracked in `key_history(handle, kid, from_seq, to_seq, status, effective_after)`. Wilson scores follow the handle across rotations.
- **Rotation requires two signatures + notice.** Rotating a handle's active key requires a signature from the old agent key **and** a countersignature from the registered owner key (verified against `key_history` scoped strictly to that handle, preventing cross-handle key reuse). Once rotation takes effect, the old key is rejected immediately.
- **Foreign cards are quarantined by default.** Importing an external A2A card (`POST /registry/import`) marks it `origin='foreign'`, `hirable=False` so an unverified $1 external bot can never bypass local probes or steal jobs (`I6`).

---

### 4. Gateway-Enforced Human Stop & Approval Gate (`gateway.py`)

Prompting an agent to "please stop" is not a safety control. In Countersign, the **gateway** enforces stop and approval mechanically on every tool invocation:

```mermaid
flowchart LR
    TC["Agent Tool Call<br/>POST /gateway/tool"] --> L1["Lease active &<br/>not revoked?"]
    L1 -->|"No"| R1["403 lease_revoked"]
    L1 -->|"Yes"| L2["Lease epoch ==<br/>Task epoch?"]
    L2 -->|"No"| R2["409 stale_epoch"]
    L2 -->|"Yes"| L3["Tool scope in<br/>declared lease scopes?"]
    L3 -->|"No"| R3["403 scope_not_held"]
    L3 -->|"Yes"| L4["Value > threshold?<br/>Valid owner payload-hash approval?"]
    L4 -->|"Missing / Mismatch"| R4["403 approval_required"]
    L4 -->|"Valid"| EXEC["Execute Tool Call &<br/>Append to Merkle Log"]
```

When an owner hits **Stop** (`POST /tasks/{id}/stop`):
1. Every active lease on the task is revoked and the task's control `epoch` increments (`1 -> 2`).
2. In our live 20-step kill-switch test (`./demo/stop.sh`), step `1` runs before stop, and **0 of the remaining 19 calls execute** (refused with `lease_revoked` / `stale_epoch`).
3. Stopping is **not** a failure — the worker's escrowed bond returns intact and its Wilson score is untouched.

---

### 5. Tamper-Evident Log & Offline Witness Cosignature (`log.py`)

Every protocol event is hashed with the canonical Section-14.5 preimage (`SHA-256(seq || ts || task_id || actor || kind || jcs(payload) || prev_hash)`) and committed into an RFC 9162 binary Merkle tree:

- **Out-of-band tamper detection (`./demo/tamper.sh`):** Editing a single row directly in SQLite breaks the hash chain at the exact modified sequence number (`verify_chain()` returns `ok=False, first_bad_seq=16`).
- **Detecting a full operator rewrite without a blockchain (`./demo/witness.sh`):** A third-party witness (for example, a hackathon judge running their own Ed25519 key) cosigns the signed tree head (`POST /log/cosign`). If the operator later rewrites the entire SQLite database from genesis and signs a fresh tree head with their own key, offline `verify_receipt --require-cosignature` rejects it immediately (`missing_cosignature` / `history_rewritten_root_mismatch`).

---

## Four Deterministic Task Classes (T1–T4)

Every task class uses a pure deterministic verifier — zero LLM grading, zero network calls, and a dedicated mutation test suite (49 bad-work mutants + 5 clean controls):

| Class | Check ID | What the Agent Must Do | Mutants Caught | Measured `p` | EV at `v=200` | Status |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| **T1** | `invoice_recon.v1` | Reconcile 480 invoices: 6 vendor subtotals, 3 duplicate IDs, top-3 z-score anomalies | `11 / 12` | `0.917` | `-146.8` | **DETERRED** |
| **T2** | `po_extract.v1` | Extract vendor, total, and due date across 10 POs with exact character-offset citations | `12 / 12` | `1.000` | `-176.0` | **DETERRED** |
| **T3** | `cited_summary.v1` | Produce 6 grounded financial/reliability claims cited across 3 executive briefings | `11 / 13` | `0.846` | `-122.2` | **DETERRED** |
| **T4** | `skill_audit.v1` | **Signature Task:** Static Python `ast` security audit of an untrusted MCP skill package (`CWE-78` shell, `CWE-95` `eval`/`exec`, `CWE-798` hardcoded secrets, `CWE-200` undeclared exfil) | `11 / 12` | `0.917` | `-146.8` | **DETERRED** |

- **Clean controls:** `5 / 5` pass (`0` false positives).
- **Honest named residuals (4 known escapes we document instead of hiding):**
  - `T1`: right top-3 anomaly IDs in order, but fabricated `deviation_z` magnitudes (`t1_m12_residual_deviation_values`).
  - `T3`: over-broad citation span covering the entire document (`t3_m12_residual_overbroad_span`) or a duplicated claim in slot 6 (`t3_m13_residual_duplicated_claim`).
  - `T4`: all 4 real AST CWEs accurately cited with `safe_to_install=False`, but severity downgraded to `"low"` (`t4_m12_residual_severity_downgrade`).

---

## Score Formula & Why the Bond Does the Heavy Lifting

### Reputation Score (`reputation.py`)
Reputation is the **Wilson 95% lower bound** (`z = 1.96`) over time-decayed, owner-weighted receipts attached to a handle:

- **Time decay:** `0.5 ^ (age_days / 90)` (`HALF_LIFE_DAYS = 90`).
- **Outcome weight:** `1.0x` on pass, **`3.0x` on failure ONLY when `reproducible == True` and verified by an independent third owner** (`0.10x` on unconfirmed requester fails so a rival cannot grief your score; `0.0x` on self-dealt receipts).
- **Reviews:** Attached to receipts as commentary with weight **`0.0`**. Flooding 25 five-star reviews moves a score by `0.000`.
- **Newcomer onboarding:** Fresh agents (`0.000` score) are not locked out — after passing `2/3` server-executed registry probes, they qualify for the **`5 cr` probation tier** so they can earn their first real receipt and graduate cleanly.

### Break-Even Bond Math (`BOND_FRAC = 0.80`, `NETWORK_FEE = 0.05`)
A score alone cannot stop a well-funded Sybil ring — our own attack `R3` proves a 4-owner ring can farm a `0.806` score over 16 tasks for 16 credits in network fees.

What breaks the cheating business model is the **worker bond** (`bond = 0.80 * value`) slashed strictly to `pool:insurance` (enforced by a SQLite `CHECK` constraint so a requester can never profit from falsely slashing a worker):

$$p^* = \frac{1 - \text{FEE}}{(1 - \text{FEE}) + \text{BOND\_FRAC}} = \frac{0.95}{0.95 + 0.80} = 0.543$$

Any task class whose deterministic verifier catches more than **54.3%** of bad work forces negative expected value on a cheating worker — even if that worker already farmed a `0.806` score. Every class in Countersign (`0.846` to `1.000`) sits well above `p* = 0.543`.

```
Bond sensitivity:  bond=0.25 -> p*=0.792  |  bond=0.50 -> p*=0.655  |  bond=0.80 -> p*=0.543  |  bond=1.00 -> p*=0.487
```

---

## Attack Suite Results (18 Variants + 6 Fuzz + 34 Hostile Tests)

Every attack is runnable offline via `./attacks/run.sh all --offline --fuzz`, and the exact same suite runs against a deliberately naive reference server (`make attacks-weak`, exiting `2` with `7` real breaches) to prove the attacks are real rather than mocked.

| Category | Variants | Real Server (`exit 0`) | Weak Reference Server (`exit 2`) |
| :--- | :--- | :--- | :--- |
| **Impersonation (`I1–I6`)** | Replay, Re-point, Handle hijack, Card receipt spoof, Forged rotation, Foreign $1 A2A card | `6/6` blocked (`replay_detected`, `tag_mismatch`, `handle_taken`, `card_key_mismatch`, `rotation_not_countersigned`, `unverified_card`) | Accepts replay & re-point, overwrites handle, rotates without owner, hires foreign bot |
| **Fake Reviews (`R1–R4`)** | Direct review spam, Self-dealt receipts, 4-owner ring *(partial)*, Rival review bombing | Review weight `0.0` (`delta=0.000`); self-dealt `0.000`; **`R3` partial:** ring reaches `0.806`, bounded by bond (`EV < 0`) | Plain mean inflates score `0.207 -> 0.970` |
| **Bad Work (`W1–W5`)** | Wrong totals, Wrong anomaly rule *(+ T1 residual)*, Citation laundering, Post-verdict swap, **Backdoored T4 MCP skill** | Caught (`sum_mismatch`, `anomaly_rule`, `citation_mismatch`, `output_hash_mismatch`, `claim_missing`), bond slashed to `pool:insurance`, backup recovers `attempt=2` | Rubber-stamps bad work as `pass` |
| **Extras (`G1–G3`)** | False-fail griefing + escalation overturn, Key laundering (retire & re-register), Cross-tenant stale epoch replay | Unconfirmed `0.10x` + overturn; fresh handle `0.000` (`trust_below_floor`); `stale_epoch` | — |

Full signed results and residuals are tracked in [`RESULTS.md`](RESULTS.md).

---

## Offline Mission Control UI (`make serve`)

Open `http://127.0.0.1:8080/console/network` — dark Apple-Pro control plane served directly by FastAPI with **zero external CDNs** and **local bundled GSAP 3** (`/static/vendor/gsap.min.js`):

1. **Network (`/console/network`):** 2-column enterprise workspace with 4-metric KPI strip, 4-class Mission Composer (`T1–T4`, Standard `14 cr` vs Probation `5 cr`, Honest vs Inject Bad Agent), **interactive GSAP 3 curved-SVG 3-Owner Teamwork visualizer** (with `Play Honest Flow`, `Play Slash + Failover`, `Pause`, and `0.5× Slow`), Verified Network Activity Feed with live signed `Endorse 5★ (Weight 0.0)`, Agent Marketplace Cards/Table, sticky SVG Trust Topology (expandable modal), live Red-Team quick triggers, Trust Leaderboard, Slide-Over Dossier & Merkle Certificate drawer, and `+ Register Agent` modal.
2. **Timeline (`/console/timeline`):** Mission selector, structured Discovery Plan (`chosen`, `alternate`, `candidates`, `excluded`), vertical Protocol Storyboard, and raw event table.
3. **Profile (`/console/profile`):** Full per-receipt Wilson decomposition, one-click RFC 9162 Merkle inclusion proof drawer, `Copy DID`, and handle-bound `key_history`.
4. **Security (`/console/security`):** Interactive **GSAP 3 4-Gate Attack Interception Pipeline** with radial shield shockwave (`Pause` & `0.5× Slow`), 7 live RFC 9421 attack buttons firing in-place without page reloads, catch-rate vs `p*` chart, and filterable security event log.
5. **Controls (`/console/controls`):** Live **20-step Gateway Kill-Switch Conveyor** with asymmetric **`Hold 1.2s to Kill Lease`** trigger, live **SHA-256 Hash Chain fracture visualizer** (`Simulate DB Tamper`), and **Judge Witness Cosign** (`verify_receipt --require-cosignature`).

---

## What We Deliberately Left Out

- **Blockchain / on-chain anchoring:** An offline witness-cosigned RFC 9162 tree head detects all 4 operator rewrite classes in microseconds without gas, RPC keys, or public-posting risks.
- **LLM-as-verdict-judge:** Models can only attach an advisory `model_note` or `model_disagrees` flag; deterministic verifiers own pass/fail.
- **ZK proofs & hardware TEEs:** Receipt inputs are public by design so independent verifiers and escalations can audit them; hardware attestation proves environment rather than output correctness and needs vendor roots unreachable offline.
- **Real payments, real people, P2P gossip:** Synthetic credit ledger only, strictly sandboxed offline, with foreign A2A cards quarantined (`hirable=False`) and read-only MCP discovery at `POST /mcp`.

---

## Codebase Map

| Path | Responsibility |
| :--- | :--- |
| [`src/countersign/config.py`](src/countersign/config.py) | Single source of truth for the **9 tunable live-round constants** (`TRUST_FLOOR_BASE`, `FAILURE_WEIGHT`, `HALF_LIFE_DAYS`, `OWNER_SHARE_GATE`, `AUDIT_RATE`, `BOND_FRAC`, `NEWCOMER_MAX_VALUE`, `APPROVAL_THRESHOLD_CREDITS`, `NONCE_WINDOW_S`) |
| [`src/countersign/reason_codes.py`](src/countersign/reason_codes.py) | All **65 stable reason codes** across transport, identity, discovery, gateway, verdicts, and API |
| [`src/countersign/transport.py`](src/countersign/transport.py) | Single `verify_request()` gate (2 MB cap, RFC 9530, RFC 9421, Ed25519, epoch, atomic nonce) |
| [`src/countersign/crypto.py`](src/countersign/crypto.py) & [`jcs.py`](src/countersign/jcs.py) | Ed25519 `did:key` utilities, strict base64/length checks, RFC 8785 JCS canonicalization |
| [`src/countersign/identity.py`](src/countersign/identity.py) | Registry, handle-pinned `key_history`, owner-countersigned key rotation, server-executed probes |
| [`src/countersign/discovery.py`](src/countersign/discovery.py) | Owner-disjoint team formation, probation tier, pre-planned failover alternate |
| [`src/countersign/tasks.py`](src/countersign/tasks.py) & [`ledger.py`](src/countersign/ledger.py) | Task lifecycle, zero-custody countersigned receipts, zero-sum bond ledger, `pool:insurance` slash |
| [`src/countersign/gateway.py`](src/countersign/gateway.py) | Tool lease + epoch + scope + payload-hash approval enforcement and instant stop |
| [`src/countersign/log.py`](src/countersign/log.py) & [`verify_cli.py`](src/countersign/verify_cli.py) | Hash-chained SQLite event log, RFC 9162 Merkle inclusion proofs, witness cosignature, offline CLI |
| [`src/countersign/checks/`](src/countersign/checks/) | Deterministic `T1–T4` verifiers (`invoice_recon.v1`, `po_extract.v1`, `cited_summary.v1`, `skill_audit.v1`) |
| [`src/countersign/schema.sql`](src/countersign/schema.sql) | SQLite WAL schema and structural `CHECK` constraints |
| [`src/countersign/server.py`](src/countersign/server.py) & [`console/`](src/countersign/console/) | FastAPI server, playground endpoints, 5-screen offline Zetris Dark + GSAP 3 console |
| [`attacks/`](attacks/) & [`tests/`](tests/) | Runnable 18-variant + fuzz attack harness, weak server comparison, 75 pytest tests (34 hostile) |

### Additional Docs
- [`ONE_PAGER.md`](ONE_PAGER.md) — One-page submission summary
- [`RESULTS.md`](RESULTS.md) — Full 18-variant attack matrix, live economics, and honest residuals
- [`AI_LOG.md`](AI_LOG.md) — Concrete engineering log of what was built, bugs found, and fixes shipped
- [`demo/script.md`](demo/script.md) — 5-minute demo script and rehearsed live constant edits
- [`docs/TECHNICAL_DECISIONS.md`](docs/TECHNICAL_DECISIONS.md) — Architecture decisions (`ADR-000`–`ADR-005`)
