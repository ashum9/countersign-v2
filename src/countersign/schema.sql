-- Countersign v2 SQLite WAL Schema (Blueprint Section 14.1 + ADR-002 Refinements)
-- Enforces single-writer durability, per-attempt double-spend guards,
-- handle-level key history, and schema-level slash destination safety.

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

-- Registered agents (kid is the CURRENT active multibase Ed25519 key z6Mk...)
CREATE TABLE IF NOT EXISTS agents (
    kid             TEXT PRIMARY KEY,
    handle          TEXT UNIQUE NOT NULL,
    display_name    TEXT NOT NULL,
    endpoint        TEXT NOT NULL,
    owner_kid       TEXT,
    owner_verified  INTEGER NOT NULL DEFAULT 0,
    origin          TEXT NOT NULL DEFAULT 'local' CHECK (origin IN ('local', 'foreign')),
    hirable         INTEGER NOT NULL DEFAULT 1 CHECK (hirable IN (0, 1)),
    card_version    INTEGER NOT NULL,
    card_json       TEXT NOT NULL DEFAULT '{}',
    not_after       TEXT,
    created_at      TEXT NOT NULL,
    retired_at      TEXT
);

-- Handle-level key history (a handle owns a history, not a single key)
CREATE TABLE IF NOT EXISTS key_history (
    handle          TEXT NOT NULL,
    kid             TEXT NOT NULL,
    from_seq        INTEGER NOT NULL,
    to_seq          INTEGER,
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'pending', 'retired', 'vetoed')),
    effective_after INTEGER NOT NULL DEFAULT 0,
    statement       TEXT,
    PRIMARY KEY (handle, from_seq)
);
CREATE INDEX IF NOT EXISTS idx_key_history_kid ON key_history(kid);

-- Signed credentials: owner_binding | revoke | rotate | approve
CREATE TABLE IF NOT EXISTS credentials (
    id              TEXT PRIMARY KEY,
    typ             TEXT NOT NULL CHECK (typ IN ('owner_binding', 'revoke', 'rotate', 'approve')),
    issuer          TEXT NOT NULL,
    subject         TEXT NOT NULL,
    claims          TEXT NOT NULL,
    sig             TEXT NOT NULL,
    iat             INTEGER NOT NULL,
    not_after       TEXT
);
CREATE INDEX IF NOT EXISTS idx_credentials_subject_typ ON credentials(subject, typ);

-- Tasks (attempt increments when an alternate is hired after a verified failure — ADR-002)
CREATE TABLE IF NOT EXISTS tasks (
    id              TEXT PRIMARY KEY,
    requester       TEXT NOT NULL,
    requester_handle TEXT NOT NULL DEFAULT '',
    class           TEXT NOT NULL CHECK (class IN ('T1', 'T2', 'T3', 'T4')),
    state           TEXT NOT NULL CHECK (state IN ('created', 'planned', 'active', 'settled', 'cancelled', 'blocked')),
    check_id        TEXT NOT NULL,
    budget          INTEGER NOT NULL,
    deadline        TEXT NOT NULL,
    value           INTEGER NOT NULL,
    input_hash      TEXT NOT NULL,
    epoch           INTEGER NOT NULL DEFAULT 1,
    attempt         INTEGER NOT NULL DEFAULT 1,
    plan_json       TEXT,
    created_at      TEXT NOT NULL
);

-- Leases (gateway enforces lease, revocation, expiry, epoch, scopes, budget on every call)
CREATE TABLE IF NOT EXISTS leases (
    id              TEXT PRIMARY KEY,
    task_id         TEXT NOT NULL,
    attempt         INTEGER NOT NULL DEFAULT 1,
    role            TEXT NOT NULL CHECK (role IN ('produce', 'verify')),
    subject         TEXT NOT NULL,
    scopes          TEXT NOT NULL,
    budget          INTEGER NOT NULL,
    spent           INTEGER NOT NULL DEFAULT 0,
    exp             INTEGER NOT NULL,
    epoch           INTEGER NOT NULL,
    parent          TEXT,
    revoked         INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    UNIQUE(task_id, role, attempt)
);

-- Worker bonds (sized to payout; slashed strictly to pool:insurance on reproducible fail)
CREATE TABLE IF NOT EXISTS bonds (
    id              TEXT PRIMARY KEY,
    task_id         TEXT NOT NULL,
    attempt         INTEGER NOT NULL DEFAULT 1,
    worker          TEXT NOT NULL,
    amount          INTEGER NOT NULL CHECK (amount >= 0),
    state           TEXT NOT NULL CHECK (state IN ('held', 'returned', 'slashed')),
    receipt_id      TEXT,
    UNIQUE(task_id, attempt)
);

-- Double-entry credit ledger (sum(delta) == 0 invariant; slash credits ONLY pool:insurance)
CREATE TABLE IF NOT EXISTS ledger (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              TEXT NOT NULL,
    task_id         TEXT,
    receipt_id      TEXT,
    account         TEXT NOT NULL,
    delta           INTEGER NOT NULL,
    memo            TEXT,
    CHECK (memo IS NOT 'slash_to_requester'),
    CHECK (NOT (memo LIKE 'slash%' AND delta > 0 AND account != 'pool:insurance'))
);
CREATE INDEX IF NOT EXISTS idx_ledger_account ON ledger(account);
CREATE INDEX IF NOT EXISTS idx_ledger_task ON ledger(task_id);

-- Deliveries (commit-before-verdict: worker commits output_hash before any verdict exists)
CREATE TABLE IF NOT EXISTS deliveries (
    id              TEXT PRIMARY KEY,
    task_id         TEXT NOT NULL,
    attempt         INTEGER NOT NULL DEFAULT 1,
    worker          TEXT NOT NULL,
    output_hash     TEXT NOT NULL,
    delivery_sig    TEXT NOT NULL,
    log_seq         INTEGER NOT NULL,
    ts              TEXT NOT NULL,
    UNIQUE(task_id, attempt)
);

-- Verdicts (deterministic check output; optional advisory model_note never decides verdict)
CREATE TABLE IF NOT EXISTS verdicts (
    id              TEXT PRIMARY KEY,
    task_id         TEXT NOT NULL,
    attempt         INTEGER NOT NULL DEFAULT 1,
    delivery_hash   TEXT NOT NULL,
    verifier        TEXT NOT NULL,
    verdict         TEXT NOT NULL CHECK (verdict IN ('pass', 'fail')),
    reason_codes    TEXT NOT NULL,
    checks_run      TEXT NOT NULL,
    reproducible    INTEGER NOT NULL CHECK (reproducible IN (0, 1)),
    model_note      TEXT,
    model_disagrees INTEGER NOT NULL DEFAULT 0 CHECK (model_disagrees IN (0, 1)),
    sig             TEXT NOT NULL,
    ts              TEXT NOT NULL
);

-- Countersigned receipts (the ONLY unit of reputation; handles preserved across key rotation)
CREATE TABLE IF NOT EXISTS receipts (
    id                  TEXT PRIMARY KEY,
    task_id             TEXT NOT NULL,
    attempt             INTEGER NOT NULL DEFAULT 1,
    role                TEXT NOT NULL CHECK (role IN ('produce', 'verify')),
    class               TEXT NOT NULL CHECK (class IN ('T1', 'T2', 'T3', 'T4')),
    requester           TEXT NOT NULL,
    worker              TEXT NOT NULL,
    verifier            TEXT NOT NULL,
    requester_handle    TEXT NOT NULL DEFAULT '',
    worker_handle       TEXT NOT NULL DEFAULT '',
    verifier_handle     TEXT NOT NULL DEFAULT '',
    requester_owner     TEXT NOT NULL,
    worker_owner        TEXT NOT NULL,
    verifier_owner      TEXT NOT NULL,
    input_hash          TEXT NOT NULL,
    output_hash         TEXT NOT NULL,
    value_credits       INTEGER NOT NULL,
    bond_credits        INTEGER NOT NULL,
    verdict             TEXT NOT NULL CHECK (verdict IN ('pass', 'fail')),
    reason_codes        TEXT NOT NULL,
    verifier_kind       TEXT NOT NULL,
    reproducible        INTEGER NOT NULL CHECK (reproducible IN (0, 1)),
    delivery_sig        TEXT NOT NULL,
    verdict_sig         TEXT NOT NULL,
    escalated_from      TEXT,
    overturned          INTEGER NOT NULL DEFAULT 0 CHECK (overturned IN (0, 1)),
    accept_to_deliver_ms INTEGER,
    ts                  TEXT NOT NULL,
    log_seq             INTEGER NOT NULL,
    UNIQUE(task_id, role, attempt)
);
CREATE INDEX IF NOT EXISTS idx_receipts_worker_handle ON receipts(worker_handle);
CREATE INDEX IF NOT EXISTS idx_receipts_worker ON receipts(worker);

-- Optional commentary reviews attached to verified receipts (weight = 0.0)
CREATE TABLE IF NOT EXISTS reviews (
    id              TEXT PRIMARY KEY,
    receipt_id      TEXT NOT NULL UNIQUE,
    reviewer        TEXT NOT NULL,
    rating          INTEGER NOT NULL,
    comment         TEXT NOT NULL DEFAULT '',
    ts              TEXT NOT NULL
);

-- Append-only hash-chained event log (Section 14.5 preimage)
CREATE TABLE IF NOT EXISTS events (
    seq             INTEGER PRIMARY KEY,
    ts              TEXT NOT NULL,
    task_id         TEXT,
    actor           TEXT NOT NULL,
    kind            TEXT NOT NULL,
    payload         TEXT NOT NULL,
    prev_hash       TEXT NOT NULL,
    hash            TEXT NOT NULL
);

-- RFC 9162 Merkle tree leaves
CREATE TABLE IF NOT EXISTS merkle_leaves (
    pos             INTEGER PRIMARY KEY,
    hash            TEXT NOT NULL
);

-- Signed tree heads
CREATE TABLE IF NOT EXISTS tree_heads (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    tree_size       INTEGER NOT NULL,
    root            TEXT NOT NULL,
    prev_head       TEXT NOT NULL,
    sig             TEXT NOT NULL,
    ts              TEXT NOT NULL
);

-- Independent witness / judge cosignatures on tree heads
CREATE TABLE IF NOT EXISTS head_cosigns (
    head_id         INTEGER PRIMARY KEY,
    witness_kid     TEXT NOT NULL,
    sig             TEXT NOT NULL,
    ts              TEXT NOT NULL
);

-- Atomic replay protection (inserted LAST in verify_request)
CREATE TABLE IF NOT EXISTS nonces (
    kid             TEXT NOT NULL,
    nonce           TEXT NOT NULL,
    exp             INTEGER NOT NULL,
    PRIMARY KEY (kid, nonce)
);
CREATE INDEX IF NOT EXISTS idx_nonces_exp ON nonces(exp);

-- Idempotency keys for safe retries on state-changing endpoints
CREATE TABLE IF NOT EXISTS idempotency (
    key             TEXT PRIMARY KEY,
    result          TEXT NOT NULL,
    ts              TEXT NOT NULL
);

-- Escalations (disputed fails re-checked by a second independent verifier)
CREATE TABLE IF NOT EXISTS escalations (
    id              TEXT PRIMARY KEY,
    receipt_id      TEXT NOT NULL UNIQUE,
    requester       TEXT NOT NULL,
    second_verifier TEXT,
    state           TEXT NOT NULL CHECK (state IN ('open', 'confirmed', 'overturned')),
    outcome         TEXT,
    ts              TEXT NOT NULL
);

-- Audit bounties funded strictly by pool:insurance (one bounty per receipt)
CREATE TABLE IF NOT EXISTS audit_bounties (
    id              TEXT PRIMARY KEY,
    receipt_id      TEXT NOT NULL UNIQUE,
    auditor         TEXT NOT NULL,
    amount          INTEGER NOT NULL CHECK (amount > 0),
    finding_hash    TEXT NOT NULL,
    ts              TEXT NOT NULL
);

-- Registry-run capability probes (signed by registry, never self-reported by agent)
CREATE TABLE IF NOT EXISTS probes (
    id              TEXT PRIMARY KEY,
    kid             TEXT NOT NULL,
    check_id        TEXT NOT NULL,
    case_name       TEXT NOT NULL,
    passed          INTEGER NOT NULL CHECK (passed IN (0, 1)),
    sig             TEXT NOT NULL,
    ts              TEXT NOT NULL
);

-- Foreign A2A Agent Cards imported as untrusted metadata
CREATE TABLE IF NOT EXISTS foreign_cards (
    id              TEXT PRIMARY KEY,
    origin_url      TEXT NOT NULL,
    card            TEXT NOT NULL,
    kid             TEXT,
    verified        INTEGER NOT NULL CHECK (verified IN (0, 1)),
    hirable         INTEGER NOT NULL CHECK (hirable IN (0, 1)),
    reason_code     TEXT,
    ts              TEXT NOT NULL
);
