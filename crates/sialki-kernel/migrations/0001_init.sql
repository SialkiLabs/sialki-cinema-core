-- Narrative Causal Ledger, initial schema.
-- WAL journal mode and foreign keys are enabled by the kernel at open time.

CREATE TABLE IF NOT EXISTS projects (
    project_id      TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    privacy_mode    TEXT NOT NULL DEFAULT 'SOVEREIGN',
    created_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id     TEXT PRIMARY KEY,
    project_id      TEXT NOT NULL REFERENCES projects(project_id),
    kind            TEXT NOT NULL,
    sha256          TEXT NOT NULL,
    content         BLOB,
    created_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS causal_entities (
    entity_id  TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(project_id),
    kind       TEXT NOT NULL,
    label      TEXT NOT NULL,
    body       TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS causal_transitions (
    transition_id     TEXT PRIMARY KEY,
    project_id        TEXT NOT NULL REFERENCES projects(project_id),
    from_entity       TEXT REFERENCES causal_entities(entity_id),
    to_entity         TEXT REFERENCES causal_entities(entity_id),
    relation          TEXT NOT NULL,
    evidence_artifact TEXT REFERENCES artifacts(artifact_id)
);

CREATE TABLE IF NOT EXISTS work_journal (
    sequence          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id        TEXT NOT NULL REFERENCES projects(project_id),
    actor             TEXT NOT NULL,
    action            TEXT NOT NULL,
    payload_sha256    TEXT NOT NULL,
    prev_entry_sha256 TEXT NOT NULL,
    entry_sha256      TEXT NOT NULL UNIQUE,
    created_at_unix   INTEGER NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS artifacts_fts USING fts5(
    artifact_id UNINDEXED,
    project_id UNINDEXED,
    kind,
    text_content
);

CREATE TABLE IF NOT EXISTS protected_journal_heads (
    project_id TEXT PRIMARY KEY REFERENCES projects(project_id),
    sequence INTEGER NOT NULL CHECK (sequence >= 0),
    digest TEXT,
    pending TEXT
);

CREATE TABLE IF NOT EXISTS protected_pending_audit (
    id INTEGER PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(project_id),
    payload TEXT NOT NULL,
    UNIQUE (project_id, payload)
);

CREATE TABLE IF NOT EXISTS protected_unsettled_sessions (
    project_id TEXT PRIMARY KEY REFERENCES projects(project_id),
    session_id TEXT NOT NULL
);
