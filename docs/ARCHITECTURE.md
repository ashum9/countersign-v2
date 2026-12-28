# Architecture — Countersign v2

## Status
**Proposed / Validated (`2026-12-28`)** — Based on `Countersign v2: PS2 engineering blueprint` (Alternative A), updated with four independent Phase-C validation refinements (see [`TECHNICAL_DECISIONS.md`](TECHNICAL_DECISIONS.md)).  
*Implementation state:* Only Block `B0` (skeleton, constants, reason codes, SQLite WAL schema) is being implemented initially; Blocks `B1–B13` are planned.

---

## System Context
Countersign v2 runs locally on a single host with zero external network dependencies:
- **Actors:** Three simulated owners (`Owner A`, `Owner B`, `Owner C`), three agents (`coordinator`, `producer`, `verifier`) plus alternate agents, attacker scripts (`attacks/`), the registry/network server, and the judge acting as both attacker and independent log witness (`demo/witness.sh`).
- **Trust Boundaries:**
  1. `client -> Network API`: RFC 9421 signed HTTP + RFC 9530 `Content-Digest`, single `verify_request()` gate.
  2. `agent -> Tool Gateway`: Lease, revocation, control epoch, literal scope allowlist, task state, budget, and payload-bound owner approval checked on every tool call.
  3. `producer/verifier -> Artifact Store`: Content-addressed SHA-256 read/write; re-hashed on every read.
  4. `operator -> Log Reader / Judge Witness`: Hash chain + RFC 9162 Merkle tree + signed tree head + independent judge cosignature.
  5. `foreign A2A card -> Registry`: Imported as `origin='foreign', hirable=0`; endpoint challenge required before any trust.

---

## Architecture Overview

```text
                +----------------------- Console (Jinja2 + HTMX) -----------------------+
                |  Network · Task Timeline · Agent Profile · Security · Owner Controls  |
                +-----------------------------------+-----------------------------------+
                                                    | reads
coordinator --+                                     v
producer    --+-- RFC 9421 signed HTTP ---> +----------------------------------+
verifier    --+   (+ Content-Digest)        |           Network API            |
attacker    --+                             |  verify_request() [single gate]  |
                                            |  registry · discovery · tasks    |
                                            |  leases · bonds · receipts       |
                                            +----+-----------+------------+----+
                                                 |           |            |
                              +------------------+           |            +------------------+
                              v                              v                               v
                    +------------------+          +--------------------+         +-----------------------+
                    |   Tool Gateway   |          |   Artifact Store   |         |    Append-Only Log    |
                    |  lease + epoch   |          |  SHA-256 content-  |         |  Hash Chain + RFC9162 |
                    |  literal scopes  |          |  addressed files   |         |  Merkle + Signed Head |
                    |  approval hash   |          |  (2 MB cap)        |         |  + Judge Cosignature  |
                    +------------------+          +--------------------+         +-----------------------+
```

---

## Components & State Ownership

| Component | Module(s) | Responsibility | Owns State? |
|---|---|---|---|
| **Config & Reason Codes** | `config.py`, `reason_codes.py` | 9 tunable constants (`B0`); 44 stable reason codes (`B0`) | No (static config) |
| **Persistence Layer** | `schema.sql`, `db.py` | Single SQLite file (WAL mode), short transactions, schema-level invariants | Yes (`.runtime/countersign.db`) |
| **Crypto & JCS** | `jcs.py`, `crypto.py` | RFC 8785 JCS canonicalization, Ed25519 sign/verify, `did:key` (`z6Mk...`), strict base64/base64url | Local `0600` keys in `.runtime/keys/` |
| **Identity & Registry** | `identity.py` | Handle pinning, `key_history`, owner-countersigned rotation + 24h notice window, signed cards, registry probes | Tables: `agents`, `key_history`, `credentials`, `probes`, `foreign_cards` |
| **Transport Verification** | `transport.py` | Single `verify_request(req, endpoint, now)` implementing RFC 9421 + RFC 9530 + nonce table + epoch check | Table: `nonces` |
| **Discovery & Reputation** | `reputation.py`, `discovery.py` | Wilson lower bound, 90-day decay, reproducibility/reliability weighting, independence gate, bond EV economics, measured-only ranking, team + alternate selection | Reads: `receipts`, `agents`, `probes`, `escalations` |
| **Ledger (Escrow/Bond/Pool)** | `ledger.py` | Double-entry credit accounting (`sum(delta) == 0`), escrow holds/releases/refunds, worker bonds, slashes strictly to `pool:insurance`, audit bounties | Tables: `bonds`, `ledger` |
| **Task Lifecycle & Receipts** | `tasks.py` | 6-state task flow, `attempt` tracking for alternate retry on fail, commit-before-verdict, 3-owner receipts, escalation & bounty payout | Tables: `tasks`, `verdicts`, `receipts`, `escalations`, `idempotency` |
| **Deterministic Checks** | `checks/` (`t1.py`, `t2.py`, `t3.py`) | Published check batteries: `invoice_recon.v1` (T1), `po_extract.v1` (T2), `cited_summary.v1` (T3); 37 mutation fixtures + 4 controls | Read-only fixtures |
| **Tool Gateway & Control** | `gateway.py` | Only path to effects; verifies lease, revocation, expiry, control `epoch`, literal scopes, task state, budget, payload-bound approval | Table: `leases` |
| **Artifact Store** | `artifacts.py` | Content-addressed SHA-256 storage, 2 MB cap, re-hash on every read (`output_hash_mismatch` on tamper) | Directory: `.runtime/artifacts/` |
| **Tamper-Evident Log** | `log.py` | Hash chain (Section 14.5 vector), RFC 9162 Merkle tree (`0x00`/`0x01` domain separation), signed tree heads, inclusion/consistency proofs, offline judge cosignature | Tables: `events`, `merkle_leaves`, `tree_heads`, `head_cosigns` |
| **Interop (Narrow)** | `interop.py` | Foreign A2A card import (`origin='foreign', hirable=0`), endpoint signature challenge, read-only MCP discovery tool | Table: `foreign_cards` |
| **Network API & Console** | `server.py`, `console/` | FastAPI HTTP endpoints, Jinja2 + HTMX 5-screen console | Composes services |
| **Weak Reference Server** | `weak_server.py` | Deliberately vulnerable server proving every attack succeeds without defenses (`make attacks` exits `2`) | Isolated temp DB |
| **Agents & Harnesses** | `agents/`, `attacks/`, `demo/` | Scripted coordinator/producer/verifier processes, 17-variant attack runner, `tamper.sh`, `stop.sh`, `witness.sh` | Stateless clients |

---

## Core Contracts

### 1. Single Verification Path (`transport.py::verify_request`)
Executed before any state mutation on every authenticated route, in strict order:
1. **Payload cap:** Raw body `<= 2 MB` (`413` `payload_too_large` before JSON parsing).
2. **Digest first (RFC 9530):** Recompute `sha-256=:<base64(SHA256(raw_body))>:` and compare against `Content-Digest` (`content_digest_mismatch`).
3. **Header parsing (RFC 9421):** Parse `Signature-Input` (`sig1=("@method" "@target-uri" "content-digest" "content-type");created=...;keyid="...";nonce="...";tag="..."`).
   - Reject missing headers (`missing_signature`).
   - Reject any `alg` override not matching Ed25519 (`alg_not_allowed`).
   - Require exact minimum covered component set `{"@method", "@target-uri", "content-digest", "content-type"}` (rejects narrowed coverage as `bad_signature`).
   - Log any uncovered custom headers (e.g. `x-admin`) as `uncovered_header_ignored` and never pass them to handlers.
4. **Domain separation:** `si.tag == tag_for(endpoint)` (`tag_mismatch`).
5. **Freshness:** `abs(now - si.created) <= NONCE_WINDOW_S` (`stale_timestamp`).
6. **Key resolution (from registry, never message):** Look up `si.keyid` (`kid`):
   - Unknown key -> `key_not_registered`.
   - Revoked or rotated-out key -> `revoked_key`.
   - Pending rotation still in notice window -> `rotation_in_notice_window`.
   - *(Bootstrap exception: `POST /registry/agents` verifies signature against the self-presented `did:key` inside the signed card and verifies the `owner_credential` against the owner's `did:key`, then enforces handle uniqueness.)*
7. **Ed25519 verification:** Rebuild RFC 9421 Section 2.5 signature base (no trailing newline) and verify strictly decoded 64-byte signature (`bad_signature`).
8. **Control epoch check:** If request targets a task (via path or body `task_id`), verify `body["epoch"] >= current_epoch(task_id)` (`stale_epoch`).
9. **Atomic replay guard (LAST):** Insert `(kid, si.nonce, si.created + 2 * NONCE_WINDOW_S)` into `nonces` (`PRIMARY KEY(kid, nonce)`); conflict returns `replay_detected`.

### 2. Event Hash Preimage (Confirmed Test Vector)
```text
preimage = prev_hash_bytes(32) || 0x00 || seq_be64 || 0x00 || kind_utf8 || 0x00 || actor_utf8 || 0x00 || jcs(payload)
hash     = sha256(preimage).hexdigest()
```
- **Vector 1:** `seq=1, prev=00*32, kind="task.request", actor="z6MkReq", payload=b'{"budget":40}'` -> `47a32e3de843695f2a216fb7bde41df8966320bd9f26ee27e319da0727b5c045` *(Confirmed locally)*.
- **Vector 2:** `seq=2, prev=<hash 1>, kind="hire", actor="z6MkReq", payload=b'{"role":"extract"}'` -> `999310cb4f5f4f0ad2b1b6ad9264b874e3a87e7ac742a7bbcb21100fff44f02d` *(Confirmed locally)*.

### 3. RFC 9162 Merkle Tree & Cosigned Head
- Leaf hash: `SHA-256(0x00 || event_hash_bytes_or_canonical_leaf)` (consistently `0x00 || event_hash_utf8` or `0x00 || leaf_bytes` — pinned in `log.py` and verified offline by `verify_receipt`).
- Interior node hash: `SHA-256(0x01 || left_32B || right_32B)`.
- Tree head signs JCS of `(tree_size, root, prev_head)` with the operator key; witness cosigns `head_hash = SHA-256(jcs(head_body))` and refuses to sign two distinct roots for the same `tree_size`.

### 4. Task Lifecycle & Attempt Recovery
`created -> planned -> active -> settled | cancelled | blocked`
- On `verdict == "fail"` (reproducible):
  1. Failed receipt is permanently written for `(task_id, role, attempt)`.
  2. Worker bond is slashed to `pool:insurance`; held escrow returns to coordinator.
  3. Producer lease is revoked; task `attempt` increments to `attempt + 1`.
  4. Coordinator hires the pre-recorded alternate from `plan.json` under `(task_id, role, attempt=2)`.

### 5. Database Schema Refinements (Over Blueprint Section 14.1)
See **ADR-002** in [`TECHNICAL_DECISIONS.md`](TECHNICAL_DECISIONS.md):
- Added `attempt INTEGER NOT NULL DEFAULT 1` to `tasks`, `leases`, `bonds`, `verdicts`, `receipts` (`UNIQUE(task_id, role, attempt)` on `leases`/`receipts`, `UNIQUE(task_id, attempt)` on `bonds`) so failed receipts and slashed bonds stay immutable while alternates complete retries on the same task timeline.
- Added `worker_handle` / `requester_handle` / `verifier_handle` (or `key_history` join) so reputation follows handles across key rotation.
- Strengthened `ledger` `CHECK` constraint:
  `CHECK (memo IS NOT 'slash_to_requester' AND NOT (memo LIKE 'slash%' AND delta > 0 AND account != 'pool:insurance'))`.
- Added `status` (`active | pending | retired | vetoed`) and `effective_after` to `key_history` to cleanly enforce the 24-hour notice window and owner veto.

---

## Performance & Capacity (Locally Verified Primitives)
- Measured on target Apple Silicon host (`Python 3.12.15`, `cryptography 51.0.1`, `SQLite 3.53.4`):
  - Ed25519 sign: `~44,453/s`; Ed25519 verify: `~28,030/s`.
- Full 14–17 variant attack suite (~120–160 requests) has negligible crypto/SQLite overhead (<100 ms); wall time is dominated by local HTTP/process startup, easily meeting the `<90 s` target.

## Known Limitations & Production Paths (Named, Not Built)
- Three owners are simulated by three local Ed25519 keys on one laptop (disclosed in README and demo; bounded by bond economics).
- Named residuals in verification: T1 compares top-three anomaly order (not raw deviation magnitudes); T3 accepts an over-broad citation span or duplicated claim; a funded 4-owner ring can earn a `0.80` score in 16 jobs for 16 credits of fees (mitigated by worker bond, not score).
- Named production paths not built: TEE verifier attestation, Bitstring Status List revocation hosting, hardware owner keys, hierarchical owner-effect pooling, external public log anchoring.
