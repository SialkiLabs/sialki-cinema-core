//! Embedded SQLite Narrative Causal Ledger with WAL and FTS5.

use std::path::Path;

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};

use crate::journal::hex;

// The SQLite runtime row chain predates the cinema-cas-v1 governance
// journal. Its prev column is NOT NULL, so genesis stays 64 zeros here.
const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn entry_hash(
    prev: &str,
    project_id: &str,
    actor: &str,
    action: &str,
    payload_sha256: &str,
    created_at_unix: i64,
) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for field in [prev, project_id, actor, action, payload_sha256] {
        h.update(field.as_bytes());
        h.update(b"\n");
    }
    h.update(created_at_unix.to_le_bytes());
    hex(&h.finalize())
}

pub struct NewArtifact<'a> {
    pub artifact_id: &'a str,
    pub project_id: &'a str,
    pub kind: &'a str,
    pub sha256: &'a str,
    pub content: &'a [u8],
    pub text: &'a str,
    pub created_at_unix: i64,
}

pub struct Ledger {
    conn: Connection,
}

#[derive(Default)]
pub(crate) struct JournalHead {
    pub sequence: i64,
    pub digest: Option<String>,
    pub pending: Option<String>,
}

impl Ledger {
    pub(crate) fn open_private(state: &crate::state::PrivateState) -> Result<Self, String> {
        Self::open(&state.ledger_path()?).map_err(|err| err.to_string())
    }

    fn open(path: &Path) -> rusqlite::Result<Self> {
        Self::init(Connection::open_with_flags(
            path,
            OpenFlags::default() | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?)
    }

    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> rusqlite::Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(include_str!("../migrations/0001_init.sql"))?;
        Ok(Self { conn })
    }

    pub(crate) fn journal_head(&self, project: &str) -> rusqlite::Result<JournalHead> {
        self.conn.query_row(
            "SELECT sequence, digest, pending FROM protected_journal_heads WHERE project_id = ?1",
            [project],
            |row| Ok(JournalHead { sequence: row.get(0)?, digest: row.get(1)?, pending: row.get(2)? }),
        ).optional().map(Option::unwrap_or_default)
    }

    pub(crate) fn begin_journal(&self, project: &str, pending: &str) -> rusqlite::Result<()> {
        let changed = self.conn.execute(
            "INSERT INTO protected_journal_heads (project_id, sequence, pending) VALUES (?1, 0, ?2)
             ON CONFLICT (project_id) DO UPDATE SET pending = excluded.pending WHERE pending IS NULL",
            params![project, pending],
        )?;
        if changed != 1 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Ok(())
    }

    pub(crate) fn settle_journal(&self, project: &str, pending: &str, committed: bool) -> rusqlite::Result<()> {
        let changed = self.conn.execute(
            "UPDATE protected_journal_heads SET sequence = sequence + ?3,
             digest = CASE WHEN ?3 THEN pending ELSE digest END, pending = NULL
             WHERE project_id = ?1 AND pending = ?2",
            params![project, pending, committed],
        )?;
        if changed != 1 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Ok(())
    }

    pub(crate) fn pending_audit(&self, project: &str) -> rusqlite::Result<Vec<String>> {
        self.conn.prepare(
            "SELECT payload FROM protected_pending_audit WHERE project_id = ?1 ORDER BY id",
        )?.query_map([project], |row| row.get(0))?.collect()
    }

    pub(crate) fn queue_audit(&self, project: &str, payload: &str) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO protected_pending_audit (project_id, payload) VALUES (?1, ?2)
             ON CONFLICT (project_id, payload) DO NOTHING",
            params![project, payload],
        )?;
        Ok(())
    }

    pub(crate) fn clear_audit(&self, project: &str, payload: &str) -> rusqlite::Result<()> {
        self.conn.execute(
            "DELETE FROM protected_pending_audit WHERE project_id = ?1 AND payload = ?2",
            params![project, payload],
        )?;
        Ok(())
    }

    pub(crate) fn unsettled_session(&self, project: &str) -> rusqlite::Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT session_id FROM protected_unsettled_sessions WHERE project_id = ?1",
                [project],
                |row| row.get(0),
            )
            .optional()
    }

    pub(crate) fn begin_session(&self, project: &str, session: &str) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO protected_unsettled_sessions (project_id, session_id) VALUES (?1, ?2)",
            params![project, session],
        )?;
        Ok(())
    }

    pub(crate) fn finish_session(&self, project: &str, session: &str) -> rusqlite::Result<()> {
        let removed = self.conn.execute(
            "DELETE FROM protected_unsettled_sessions
             WHERE project_id = ?1 AND session_id = ?2 AND NOT EXISTS (
                 SELECT 1 FROM protected_pending_audit WHERE project_id = ?1
             )",
            params![project, session],
        )?;
        if removed != 1 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Ok(())
    }

    pub fn journal_mode(&self) -> rusqlite::Result<String> {
        self.conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
    }

    pub fn create_project(
        &self,
        project_id: &str,
        name: &str,
        privacy_mode: &str,
        created_at_unix: i64,
    ) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO projects (project_id, name, privacy_mode, created_at_unix)
             VALUES (?1, ?2, ?3, ?4)",
            params![project_id, name, privacy_mode, created_at_unix],
        )?;
        Ok(())
    }

    pub fn insert_artifact(&self, a: &NewArtifact<'_>) -> rusqlite::Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        let inserted = tx.execute(
            "INSERT INTO artifacts (artifact_id, project_id, kind, sha256, content, created_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(artifact_id) DO NOTHING",
            params![a.artifact_id, a.project_id, a.kind, a.sha256, a.content, a.created_at_unix],
        )?;
        if inserted == 1 && a.kind != "blind_packet" {
            tx.execute(
                "INSERT INTO artifacts_fts (artifact_id, project_id, kind, text_content)
                 VALUES (?1, ?2, ?3, ?4)",
                params![a.artifact_id, a.project_id, a.kind, a.text],
            )?;
        }
        if inserted == 0 {
            let matches: bool = tx.query_row(
                "SELECT project_id = ?2 AND kind = ?3 AND sha256 = ?4 AND content = ?5
                 FROM artifacts WHERE artifact_id = ?1",
                params![a.artifact_id, a.project_id, a.kind, a.sha256, a.content],
                |row| row.get(0),
            )?;
            if !matches {
                return Err(rusqlite::Error::InvalidQuery);
            }
        }
        tx.commit()
    }

    pub(crate) fn project_mode(&self, project: &str) -> rusqlite::Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT privacy_mode FROM projects WHERE project_id = ?1",
                [project],
                |row| row.get(0),
            )
            .optional()
    }

    pub(crate) fn artifact(
        &self,
        project: &str,
        id: &str,
    ) -> rusqlite::Result<Option<(String, String, Vec<u8>)>> {
        self.conn.query_row(
            "SELECT kind, sha256, content FROM artifacts WHERE project_id = ?1 AND artifact_id = ?2",
            [project, id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).optional()
    }

    pub(crate) fn has_draft_hash(&self, project: &str, sha: &str) -> rusqlite::Result<bool> {
        self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM artifacts WHERE project_id = ?1 AND sha256 = ?2
             AND kind IN ('fountain', 'fdx'))",
            [project, sha],
            |row| row.get(0),
        )
    }

    pub fn search_artifacts(
        &self,
        project_id: &str,
        query: &str,
        limit: u32,
    ) -> rusqlite::Result<Vec<(String, String, String)>> {
        let mut stmt = self.conn.prepare(
            "SELECT artifact_id, kind, snippet(artifacts_fts, 3, '[', ']', '...', 12)
             FROM artifacts_fts
             WHERE project_id = ?1 AND artifacts_fts MATCH ?2
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![project_id, query, limit], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
        rows.collect()
    }

    pub fn append_journal(
        &self,
        project_id: &str,
        actor: &str,
        action: &str,
        payload_sha256: &str,
        created_at_unix: i64,
    ) -> rusqlite::Result<(String, u64)> {
        let prev: String = self
            .conn
            .query_row(
                "SELECT entry_sha256 FROM work_journal
                 WHERE project_id = ?1 ORDER BY sequence DESC LIMIT 1",
                params![project_id],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| GENESIS_PREV.to_string());
        let hash = entry_hash(
            &prev,
            project_id,
            actor,
            action,
            payload_sha256,
            created_at_unix,
        );
        self.conn.execute(
            "INSERT INTO work_journal
             (project_id, actor, action, payload_sha256, prev_entry_sha256, entry_sha256, created_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![project_id, actor, action, payload_sha256, prev, hash, created_at_unix],
        )?;
        Ok((hash, self.conn.last_insert_rowid() as u64))
    }

    pub fn verify_journal(&self, project_id: &str) -> rusqlite::Result<bool> {
        let mut stmt = self.conn.prepare(
            "SELECT actor, action, payload_sha256, prev_entry_sha256, entry_sha256, created_at_unix
             FROM work_journal WHERE project_id = ?1 ORDER BY sequence ASC",
        )?;
        let mut rows = stmt.query(params![project_id])?;
        let mut expected_prev = GENESIS_PREV.to_string();
        while let Some(row) = rows.next()? {
            let actor: String = row.get(0)?;
            let action: String = row.get(1)?;
            let payload: String = row.get(2)?;
            let prev: String = row.get(3)?;
            let hash: String = row.get(4)?;
            let created: i64 = row.get(5)?;
            if prev != expected_prev {
                return Ok(false);
            }
            let recomputed = entry_hash(&prev, project_id, &actor, &action, &payload, created);
            if recomputed != hash {
                return Ok(false);
            }
            expected_prev = hash;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gates::containment::ProjectRoot;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    struct TempInstallation(PathBuf);

    impl TempInstallation {
        fn new() -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "sialki-kernel-test-{}-{nanos}-{}",
                std::process::id(),
                NEXT_DIR.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        // The service opens the ledger under the resolved installation root.
        // The macOS temp directory sits behind a symlink, which the ledger refuses.
        fn resolved(&self) -> PathBuf {
            ProjectRoot::new("PRJ-TEST", &self.0)
                .unwrap()
                .real_path()
                .to_path_buf()
        }
    }

    impl Drop for TempInstallation {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn migrations_create_all_tables() {
        let ledger = Ledger::open_in_memory().unwrap();
        let mut stmt = ledger
            .conn
            .prepare("SELECT name FROM sqlite_master WHERE name = ?1")
            .unwrap();
        for table in [
            "projects",
            "artifacts",
            "causal_entities",
            "causal_transitions",
            "work_journal",
            "artifacts_fts",
        ] {
            let found: Option<String> = stmt
                .query_row(params![table], |row| row.get(0))
                .optional()
                .unwrap();
            assert_eq!(found.as_deref(), Some(table), "missing table {table}");
        }
    }

    #[test]
    fn private_wal_supports_concurrent_read_checkpoint_and_last_close() {
        let fixture = crate::state::tests::StateFixture::new();
        let state = fixture.open();
        let path = state.ledger_path().unwrap();
        let writer = Ledger::open_private(&state).unwrap();
        writer.conn.execute_batch("PRAGMA wal_autocheckpoint=0").unwrap();
        writer.create_project("PRJ-WAL1", "First", "SOVEREIGN", 1).unwrap();
        let reader = Connection::open(&path).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let count = || reader.query_row("SELECT COUNT(*) FROM projects", [], |row| row.get::<_, u32>(0));
        assert_eq!(count().unwrap(), 1);
        writer.create_project("PRJ-WAL2", "Second", "SOVEREIGN", 2).unwrap();
        assert_eq!(count().unwrap(), 1);
        reader.execute_batch("COMMIT").unwrap();
        assert_eq!(count().unwrap(), 2);
        drop(reader);
        let blocked = writer.conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get::<_, u32>(0)).unwrap();
        assert_eq!(blocked, 0);
        assert_eq!(std::fs::metadata(path.with_file_name("sialki-ledger.db-wal")).unwrap().len(), 0);
        drop(writer);
        assert!(!path.with_file_name("sialki-ledger.db-wal").exists());
        assert!(!path.with_file_name("sialki-ledger.db-shm").exists());
        let reopened = Ledger::open_private(&state).unwrap();
        assert_eq!(reopened.project_mode("PRJ-WAL2").unwrap().as_deref(), Some("SOVEREIGN"));
    }

    #[test]
    fn file_database_uses_wal() {
        let tmp = TempInstallation::new();
        let ledger = Ledger::open(&tmp.resolved().join("sialki-ledger.db")).unwrap();
        assert_eq!(ledger.journal_mode().unwrap(), "wal");
    }

    #[cfg(unix)]
    #[test]
    fn database_path_through_a_symlink_is_refused() {
        let tmp = TempInstallation::new();
        let resolved = tmp.resolved();
        std::fs::create_dir(resolved.join("real")).unwrap();
        std::os::unix::fs::symlink(resolved.join("real"), resolved.join("alias")).unwrap();
        let Err(error) = Ledger::open(&resolved.join("alias").join("sialki-ledger.db")) else {
            panic!("a ledger path through a symlink was opened");
        };
        assert_eq!(
            error
                .sqlite_error()
                .map(|failure| failure.extended_code.get()),
            Some(rusqlite::ffi::SQLITE_CANTOPEN_SYMLINK)
        );
    }

    #[test]
    fn fts5_search_finds_artifact_text() {
        let ledger = Ledger::open_in_memory().unwrap();
        ledger.create_project("p1", "Test", "SOVEREIGN", 1).unwrap();
        ledger
            .insert_artifact(&NewArtifact {
                artifact_id: "a1",
                project_id: "p1",
                kind: "screenplay",
                sha256: "ff",
                content: b"INT. CABIN - NIGHT",
                text: "INT. CABIN - NIGHT. A lantern burns low.",
                created_at_unix: 2,
            })
            .unwrap();
        let hits = ledger.search_artifacts("p1", "lantern", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, "a1");
        assert!(hits[0].2.contains("[lantern]"));
    }

    #[test]
    fn entry_hash_is_deterministic_and_field_sensitive() {
        let a = entry_hash(GENESIS_PREV, "p1", "seat-0", "draft.submit", "ab", 100);
        let b = entry_hash(GENESIS_PREV, "p1", "seat-0", "draft.submit", "ab", 100);
        let c = entry_hash(GENESIS_PREV, "p1", "seat-0", "draft.submit", "ac", 100);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn journal_chain_verifies_and_detects_tampering() {
        let ledger = Ledger::open_in_memory().unwrap();
        ledger.create_project("p1", "Test", "SOVEREIGN", 1).unwrap();
        for i in 0..3 {
            ledger
                .append_journal("p1", "seat-0", "draft.submit", "aa", 10 + i)
                .unwrap();
        }
        assert!(ledger.verify_journal("p1").unwrap());
        ledger
            .conn
            .execute(
                "UPDATE work_journal SET payload_sha256 = 'bb' WHERE sequence = 2",
                [],
            )
            .unwrap();
        assert!(!ledger.verify_journal("p1").unwrap());
    }
}
