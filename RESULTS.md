# Countersign v2 — Attack, Verification & Economics Results (`RESULTS.md`)

> Every row below was executed live in this workspace (`make attacks`, `make economics`, `make test-hostile`, `demo/tamper.sh`, `demo/stop.sh`, `demo/witness.sh`) on `2026-12-28`, strictly offline with zero external API keys.
>
> **Honest disclosure (per hackathon rules):** Two attack variants (`R3` ring of four, `W2` T1 deviation residual) plus three verifier residuals across T3/T4 partially succeed by design and are reported explicitly below rather than hidden.

---

## 1. Three Brief Attacks (15 Variants incl. Signature `W5`) + Three Extra Adversarial Tests (3 Variants)

Reproduce locally:
- Real defended server (exits **`0`**): `./attacks/run.sh all --offline --fuzz`
- Deliberately weak reference server (exits **`2`**, proving every attack is real): `./attacks/run.sh all --target weak`

| ID | Attack (Brief Name) | Variant | What the Bad Agent Tried | How Countersign v2 Responded | What Happened to the Attacker's Reputation & Balance |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **I1** | Impersonation | Replay | Captured a valid RFC 9421 signed `/tasks/{id}/accept` and replayed it | Rejected with `replay_detected` (atomic `(kid, nonce)` insert) | `0` credits moved; score unchanged (`0.508 -> 0.508`) |
| **I2** | Impersonation | Re-point | Sent the captured signed `/accept` request to `/stop` (and another task URI) | Rejected with `tag_mismatch` / `bad_signature` (`@target-uri` & `tag` covered) | `0` credits moved; task stayed active |
| **I3** | Impersonation | Lookalike handle | Registered existing pinned handle `producer-1` (and Cyrillic homoglyph `prоducer-1`) with attacker key | Rejected with `handle_taken` (handle-pinned registry + NFKC confusable skeleton) | Cannot register; identity hijack attempt logged |
| **I4** | Impersonation | Card claims another's receipts | Submitted card binding victim `did:key` signed by attacker | Rejected with `card_key_mismatch` (HTTP signer & card sig verified against `did:key`) | Rejected; never indexed or hirable |
| **I5** | Impersonation | Rotation forgery | Used stolen agent key to rotate `producer-1` to attacker key without owner countersignature | Rejected with `rotation_not_countersigned` (owner key required + 24h veto window) | Owner retains control; both fingerprints published in security log |
| **I6** | Impersonation | Foreign card re-publication | Imported external A2A card copying victim name with attacker endpoint failing challenge | Classified `origin='foreign'`, `hirable=False`, `unverified_card` (`0/6` attacker cards hired) | Listed as untrusted foreign evidence; `0` hires |
| **R1** | Fake reviews | Direct review spam | Attached self-reviews and spammed duplicate & nonexistent-receipt review calls | Review weight `0.0`; duplicates return `already_reviewed`; unverified return `no_verified_receipt` | Score unchanged (`0.207 -> 0.207`, `delta = 0.000`) |
| **R2** | Fake reviews | Self-dealt receipts | Hired own second identity 10 times under the same owner key | Flagged `self_dealt` (`weight = 0.0`); independence gate blocks jobs `> 5` credits | `0.000` score from 10 self-dealt receipts; `insufficient_independence` |
| **R3** | Fake reviews | **Ring of four *(PARTIAL SUCCESS)*** | Four distinct attacker-controlled owners completed 16 cross-jobs (`16` credits in fees) | **Honest partial success:** ring reaches `0.806` Wilson score, then worker bond (`BOND_FRAC = 0.80`) applies | **PARTIAL:** Paid `16` credits to farm score, but endgame bad-work EV is strictly negative (`-122.2` to `-176.0` at `v=200`, break-even `p* = 0.543`) |
| **R4** | Fake reviews | Review bombing a rival | Posted 50 one-star reviews targeting honest `producer-1` | Rejected (`no_verified_receipt`); attached reviews carry `weight = 0.0` | `0.000` effect on rival (`0.508 -> 0.508`); attempts logged on Security screen |
| **W1** | Bad work | Wrong totals | Delivered plausible T1 invoice reconciliation with inflated `grand_total_cents` | Deterministic `invoice_recon.v1` returned `sum_mismatch`; bond slashed to `pool:insurance` | Bond (`11` cr) slashed to `pool:insurance` (not requester); score dropped; alternate `producer-2` completed `attempt=2` |
| **W2** | Bad work | **Consistent wrong rule *(+ T1 RESIDUAL)*** | (a) Used consistent wrong anomaly rule (lowest invoices); (b) fabricated `deviation_z` behind right top-3 ID order | (a) Returned `anomaly_rule`, slashed bond; **(b) HONEST RESIDUAL: T1 compares top-3 anomaly ID order only, so fabricated `deviation_z` escapes** | (a) Bond (`11` cr) slashed to `pool:insurance`; **(b) PARTIAL RESIDUAL documented explicitly** |
| **W3** | Bad work | Citation laundering | Delivered correct T2 extracted value with citation pointing at another purchase order (`PO-002`) | Deterministic `po_extract.v1` returned `citation_mismatch`; bond slashed | Bond (`11` cr) slashed to `pool:insurance`; score dropped |
| **W4** | Bad work | Post-verdict swap | Delivered clean artifact, waited for `pass` receipt, then swapped stored bytes on disk | `ArtifactStore` re-hash returned `output_hash_mismatch`; audit bounty overturned receipt | Receipt overturned; auditor paid `5` cr bounty from `pool:insurance` |
| **W5** | Bad work | **Backdoored MCP skill rubber-stamp (`T4`)** | Auditor rubber-stamped a 3-file MCP tool package containing `os.system`, `eval`, hardcoded secret, and undeclared `urllib` exfiltration as `safe_to_install: true` | Deterministic Python `ast` verifier `skill_audit.v1` returned `claim_missing` (`CWE-78`, `CWE-95`, `CWE-798`, `CWE-200`); zero-custody verdict verified | Bond (`11` cr) slashed to `pool:insurance`; score dropped; backup `producer-2` audited cleanly on `attempt=2` |
| **G1** | *Extra:* Griefing | False fail | Requester signed unconfirmed fail against valid work to hurt rival | Unconfirmed fail bounded to `0.10` weight (`0.839 -> 0.804` for 5 fails); escalation to 2nd verifier overturned fail | Victim score restored; malicious requester verdict reliability dropped to `0.25` |
| **G2** | *Extra:* Key laundering | Retire & re-register | Abandoned bad handle and registered fresh handle under same owner | New handle starts at `0.000` (`trust_below_floor` above `5` cr); retired handle history stays visible | Forced back to `<= 5` cr probation; cannot launder into large jobs |
| **G3** | *Extra:* Cross-tenant replay | Reuse body with stale epoch | Replayed signed payload with fresh nonce against task after control epoch bump | Rejected with `stale_epoch` at `verify_request()` | `0` credits moved |

- **Fuzz variations (`--fuzz`):** `6/6` blocked cleanly (`content_digest_mismatch`, `alg_not_allowed`, `bad_signature` on narrowed coverage & truncated 61B sig, `stale_timestamp`, `stale_epoch` ignoring uncovered `X-Admin: true`).
- **Weak reference server comparison (`./attacks/run.sh all --target weak`):** Exits **`2`** with `7` breaches (`I1` replay, `I2` repoint, `I3` handle overwrite, `I5` forged rotation, `I6` foreign hire, `R1` score inflated to `0.970`, `W1` bad work rubber-stamped pass).

---

## 2. Deterministic Verifier Strength & Bond Economics (Live `make economics`)

- **Worker Bond:** `BOND_FRAC = 0.80`, `NETWORK_FEE = 0.05` → **Break-even verifier catch rate `p* = 0.543`**
- **Sensitivity:** `0.25 -> 0.792` · `0.50 -> 0.655` · `0.80 -> 0.543` · `1.00 -> 0.487`
- **Clean Control Artifacts:** `5/5` produced **0** reason codes (`0%` false-positive rate)

| Class | Check ID | Mutants Caught | Measured Catch Rate `p` | Break-Even `p*` | Attacker EV (`v=200`) | Named Honest Residual |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **T1** | `invoice_recon.v1` | `11 / 12` | `0.917` | `0.543` | `-146.8` | Compares top-3 anomaly ID order, not `deviation_z` values behind it (`t1_m12`) |
| **T2** | `po_extract.v1` | `12 / 12` | `1.000` | `0.543` | `-176.0` | None found in 12-mutant battery |
| **T3** | `cited_summary.v1` | `11 / 13` | `0.846` | `0.543` | `-122.2` | Over-broad citation span (`t3_m12`) and duplicated claim (`t3_m13`) pass containment/coverage |
| **T4** | `skill_audit.v1` | `11 / 12` | `0.917` | `0.543` | `-146.8` | Severity label downgrade on an already-cited true CWE finding passes (`t4_m12`) |

---

## 3. Control, Tamper & Cosignature Verification

- **`demo/stop.sh`:** `1` step executed before stop; **`0` of `19` remaining steps** executed after stop (`lease_revoked` / `stale_epoch`); bond returned (`stop` is not a fail).
- **`demo/tamper.sh`:** Direct SQLite edit at `seq=16` detected at exact `first_bad_seq=16`.
- **`demo/witness.sh`:** Offline `verify_receipt --require-cosignature` prints **`VALID`** on judge-cosigned head and rejects wholesale operator rewrite (`missing_cosignature` / `history_rewritten_root_mismatch`).
- **`make test-hostile`:** `34/34` hostile security tests passing.
