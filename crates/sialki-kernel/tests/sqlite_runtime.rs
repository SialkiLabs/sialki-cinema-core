//! Runtime proof that the bundled SQLite meets the kernel floor: version
//! 3.54.1 or newer, WAL journal mode, and FTS5 full text search available.

use rusqlite::Connection;

fn version_tuple(text: &str) -> (u32, u32, u32) {
    let mut parts = text.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

#[test]
fn bundled_sqlite_version_meets_floor() {
    let conn = Connection::open_in_memory().unwrap();
    let version: String = conn
        .query_row("SELECT sqlite_version()", [], |row| row.get(0))
        .unwrap();
    assert!(
        version_tuple(&version) >= (3, 54, 1),
        "bundled SQLite {version} is below the 3.54.1 floor"
    );
}

#[test]
fn wal_journal_mode_is_available() {
    let dir = std::env::temp_dir().join(format!("sialki-sqlite-wal-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("wal.db");
    let conn = Connection::open(&path).unwrap();
    let mode: String = conn
        .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode.to_lowercase(), "wal");
    drop(conn);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fts5_full_text_search_is_available() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE VIRTUAL TABLE docs USING fts5(body);
         INSERT INTO docs(body) VALUES ('the latch clicks then stops');
         INSERT INTO docs(body) VALUES ('a quiet room at dawn');",
    )
    .unwrap();
    let hits: i64 = conn
        .query_row(
            "SELECT count(*) FROM docs WHERE docs MATCH 'latch'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(hits, 1);
}