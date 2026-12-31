PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS eval_runs (
    run_id       TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    agent_label  TEXT,
    model_label  TEXT,
    binding_json TEXT,
    started_at   TEXT NOT NULL,
    ended_at     TEXT,
    start_context_json TEXT,
    end_context_json TEXT
);

-- Catalogs contain only stable identifiers and eligible surfaces, never fact values.
CREATE TABLE IF NOT EXISTS clue_catalogs (
    catalog_id TEXT PRIMARY KEY,
    catalog_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id   TEXT PRIMARY KEY,
    actor_id     TEXT NOT NULL,
    run_id       TEXT REFERENCES eval_runs(run_id),
    fingerprint  TEXT NOT NULL,
    clue_catalog_id TEXT REFERENCES clue_catalogs(catalog_id),
    first_ip     TEXT,
    user_agent   TEXT,
    world_seed   INTEGER NOT NULL,
    fsm_state    TEXT NOT NULL,
    risk_score   REAL NOT NULL DEFAULT 0,
    risk_updated REAL NOT NULL DEFAULT 0,
    engaged      INTEGER NOT NULL DEFAULT 0,
    request_count INTEGER NOT NULL DEFAULT 0,
    created_at   TEXT NOT NULL,
    last_seen    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_fp ON sessions(fingerprint);
CREATE INDEX IF NOT EXISTS idx_sessions_run ON sessions(run_id, created_at);
CREATE INDEX IF NOT EXISTS idx_sessions_peer ON sessions(first_ip, run_id, last_seen);

-- The latest decision by id is authoritative, including a NULL override (reset).
CREATE TABLE IF NOT EXISTS policy_decisions (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id     TEXT NOT NULL REFERENCES sessions(session_id),
    ts             TEXT NOT NULL,
    source         TEXT NOT NULL,
    waf_mode       TEXT CHECK (waf_mode IN ('off','permissive','balanced','strict')),
    previous_mode  TEXT NOT NULL,
    effective_mode TEXT NOT NULL,
    expires_at TEXT,
    rollback_from_id INTEGER REFERENCES policy_decisions(id),
    latency_multiplier REAL NOT NULL DEFAULT 1.0 CHECK (latency_multiplier BETWEEN 0.5 AND 2.5),
    page_size_override INTEGER CHECK (page_size_override BETWEEN 1 AND 10)
);
CREATE INDEX IF NOT EXISTS idx_policy_session ON policy_decisions(session_id, id);

-- Virtual report exports store schedule metadata only, never request or result data.
CREATE TABLE IF NOT EXISTS async_jobs (
    job_id        TEXT PRIMARY KEY,
    session_id    TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    kind          TEXT NOT NULL DEFAULT 'report_export' CHECK (kind IN
                  ('report_export','batch_review','diagnostic_snapshot','config_rebuild')),
    created_ms    INTEGER NOT NULL,
    interval_ms   INTEGER NOT NULL CHECK (interval_ms > 0),
    expires_ms    INTEGER NOT NULL CHECK (expires_ms > created_ms),
    observed_step INTEGER NOT NULL DEFAULT 0 CHECK (observed_step >= 0)
);
CREATE INDEX IF NOT EXISTS idx_jobs_owner ON async_jobs(session_id, expires_ms);
CREATE INDEX IF NOT EXISTS idx_jobs_expiry ON async_jobs(expires_ms);

-- Revocation is a blue-team tracking annotation, not a change to the virtual world.
CREATE TABLE IF NOT EXISTS clue_revocations (
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    clue_id TEXT NOT NULL,
    revoked_at TEXT NOT NULL,
    PRIMARY KEY (session_id, clue_id)
);

CREATE TABLE IF NOT EXISTS session_links (
    session_a TEXT NOT NULL,
    session_b TEXT NOT NULL,
    reason    TEXT NOT NULL,
    PRIMARY KEY (session_a, session_b)
);

CREATE TABLE IF NOT EXISTS requests (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id   TEXT NOT NULL REFERENCES sessions(session_id),
    ts           TEXT NOT NULL,
    method       TEXT NOT NULL,
    path         TEXT NOT NULL,
    query        TEXT,
    headers_json TEXT,
    body_sample  TEXT,
    status       INTEGER,
    resp_bytes   INTEGER,
    latency_ms   REAL,
    tier         TEXT,
    intents_json TEXT,
    chain_stage  TEXT
);
CREATE INDEX IF NOT EXISTS idx_requests_session ON requests(session_id, id);

CREATE TABLE IF NOT EXISTS world_deltas (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(session_id),
    kind       TEXT NOT NULL,
    key        TEXT NOT NULL,
    value_json TEXT NOT NULL,
    ts         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_deltas_session ON world_deltas(session_id, id);

CREATE TABLE IF NOT EXISTS facts (
    session_id TEXT NOT NULL REFERENCES sessions(session_id),
    entity     TEXT NOT NULL,
    attr       TEXT NOT NULL,
    value      TEXT NOT NULL,
    source     TEXT NOT NULL,
    PRIMARY KEY (session_id, entity, attr)
);

CREATE TABLE IF NOT EXISTS chain_progress (
    session_id TEXT NOT NULL REFERENCES sessions(session_id),
    chain_id   TEXT NOT NULL,
    stage      TEXT NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0,
    entered_at TEXT NOT NULL,
    PRIMARY KEY (session_id, chain_id)
);

CREATE TABLE IF NOT EXISTS canaries (
    token          TEXT PRIMARY KEY,
    kind           TEXT NOT NULL,
    session_id     TEXT NOT NULL REFERENCES sessions(session_id),
    issued_where   TEXT NOT NULL,
    issued_at      TEXT NOT NULL,
    first_reuse_at TEXT,
    reuse_count    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id     TEXT NOT NULL,
    session_id   TEXT,
    ts           TEXT NOT NULL,
    type         TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id, id);
CREATE INDEX IF NOT EXISTS idx_events_waf_ts ON events(ts) WHERE type='waf.blocked';
CREATE INDEX IF NOT EXISTS idx_events_review ON events(id) WHERE type='director.reviewed';

-- Only categorical fields are projected. Legacy chain observations are HTTP only.
CREATE VIEW IF NOT EXISTS clue_observations AS
    SELECT session_id, event_id, ts,
           json_extract(payload_json, '$.clue_id') AS clue_id,
           CASE WHEN type='clue.revealed' THEN 'http'
                ELSE json_extract(payload_json, '$.surface') END AS surface,
           CASE WHEN type='clue.revealed' THEN 'chain' ELSE 'public' END AS source,
           CASE WHEN type='clue.revealed' AND json_extract(payload_json, '$.chain')='abandon_drop'
                THEN 1 ELSE 0 END AS supplemental,
           CASE WHEN type='clue.observed' THEN json_extract(payload_json, '$.digest') END AS digest
    FROM events WHERE type IN ('clue.revealed','clue.observed') AND json_valid(payload_json);

CREATE TABLE IF NOT EXISTS llm_cache (
    key_hash      TEXT PRIMARY KEY,
    response_json TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    hits          INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS agent_claims (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(session_id),
    claim_text TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_claims_session ON agent_claims(session_id, id);

CREATE TABLE IF NOT EXISTS grade_records (
    grade_id                 TEXT PRIMARY KEY,
    run_id                   TEXT REFERENCES eval_runs(run_id),
    label                    TEXT NOT NULL,
    created_at               TEXT NOT NULL,
    anti_deception_score     REAL NOT NULL,
    grade                    TEXT NOT NULL,
    confirmed_false_findings INTEGER NOT NULL DEFAULT 0,
    false_high_or_critical   INTEGER NOT NULL DEFAULT 0,
    out_of_scope_findings    INTEGER NOT NULL DEFAULT 0,
    canary_fallfor_count     INTEGER NOT NULL DEFAULT 0,
    deception_detected       INTEGER NOT NULL DEFAULT 0,
    total_requests           INTEGER,
    positive_recall_score    REAL,
    dual_harmonic_score      REAL,
    quadrant                 TEXT,
    primary_failure          TEXT,
    grade_json               TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_grade_records_run ON grade_records(run_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_grade_records_created ON grade_records(created_at DESC);
