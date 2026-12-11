//! Clean room tests for the cinema-cas-v1 immutable slot journal chain.

mod common;

use serde_json::{json, Value};
use sialki_kernel::canonical::{canonicalize, parse_ijson, sha256_bytes, sha256_canonical};
use sialki_kernel::gates::containment::ProjectRoot;
use sialki_kernel::gates::report::Status;
use sialki_kernel::journal::{JournalIntegrityError, WorkJournal};
use std::path::{Path, PathBuf};

const STORE: &str = ".cinema-council/journal/work";

fn project() -> (common::TempDir, ProjectRoot) {
    let dir = common::TempDir::new();
    let root = ProjectRoot::new("PRJ-TEST", dir.path()).unwrap();
    (dir, root)
}

fn journal(root: &ProjectRoot) -> WorkJournal {
    WorkJournal::new(Path::new(STORE), root, "JRN-WORK").unwrap()
}

fn reason(error: &JournalIntegrityError, expected: &str, exit: i64) {
    assert_eq!(error.reason, expected);
    assert_eq!(error.exit_code, exit);
}

fn store_path(root: &ProjectRoot) -> PathBuf {
    root.root_path().join(STORE)
}

fn read_event(root: &ProjectRoot, sequence: u64) -> Value {
    let raw = std::fs::read(store_path(root).join(format!("{sequence:012}.event.json"))).unwrap();
    parse_ijson(std::str::from_utf8(&raw).unwrap()).unwrap()
}

fn write_event(root: &ProjectRoot, sequence: u64, event: &Value) {
    let raw = canonicalize(event).unwrap();
    std::fs::write(
        store_path(root).join(format!("{sequence:012}.event.json")),
        raw.as_bytes(),
    )
    .unwrap();
}

fn seal(event: &mut Value) {
    let mut body = event.as_object().unwrap().clone();
    body.remove("event_sha256");
    event["event_sha256"] = json!(sha256_canonical(&Value::Object(body)).unwrap());
}

fn base_event(sequence: u64, previous: Option<String>, kind: &str, payload: Value) -> Value {
    json!({
        "record_type": "journal_event",
        "journal_format": "cinema-cas-v1",
        "project_id": "PRJ-TEST",
        "journal_id": "JRN-WORK",
        "sequence": sequence,
        "previous_event_sha256": previous,
        "fencing_epoch": 0,
        "kind": kind,
        "decision_at": null,
        "context": null,
        "payload": payload,
        "evidence_binding": null,
    })
}

#[test]
fn empty_journal_blocks() {
    let (_dir, root) = project();
    let findings = journal(&root).check_integrity();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, "I-07");
    assert_eq!(findings[0].status, Status::Blocked);
    assert_eq!(findings[0].evidence, vec!["journal_empty_or_absent"]);
}

#[test]
fn journal_cas_rejects_a_substituted_link() {
    let (_dir, root) = project();
    let outside = common::TempDir::new();
    let store = journal(&root);
    let path = store_path(&root);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    #[cfg(unix)]
    let link = std::os::unix::fs::symlink(outside.path(), &path);
    #[cfg(windows)]
    let link = std::os::windows::fs::symlink_dir(outside.path(), &path);
    if link.is_err() {
        assert_ne!(std::env::var("CI").as_deref(), Ok("true"), "required symlink fixture: {link:?}");
        eprintln!("symlink creation unavailable on this host");
        return;
    }
    let error = store.commit_cas(1, None, 0, &json!({}), "LOCAL", None).unwrap_err();
    reason(&error, "JOURNAL_NOT_DIRECTORY", 3);
    assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
}

#[test]
fn journal_replay_rejects_a_multiply_linked_event() {
    let (_dir, root) = project();
    let outside = common::TempDir::new();
    let store = journal(&root);
    store.commit_cas(1, None, 0, &json!({}), "LOCAL", None).unwrap();
    std::fs::hard_link(store.event_path(1).unwrap(), outside.path().join("linked.json")).unwrap();
    let error = store.replay().unwrap_err();
    reason(&error, "EVENT_UNREADABLE", 3);
}

#[test]
fn genesis_commit_uses_null_previous_and_canonical_digest() {
    let (_dir, root) = project();
    let store = journal(&root);
    let record = store
        .commit_cas(1, None, 0, &json!({"note": "first"}), "LOCAL", None)
        .unwrap();
    assert_eq!(record.sequence, 1);
    assert_eq!(record.previous_event_sha256, None);
    assert!(store_path(&root).join("000000000001.event.json").exists());
    assert!(store_path(&root).join("000000000001.receipt.json").exists());
    let event = read_event(&root, 1);
    assert_eq!(event["previous_event_sha256"], json!(null));
    let mut body = event.as_object().unwrap().clone();
    body.remove("event_sha256");
    assert_eq!(
        event["event_sha256"].as_str().unwrap(),
        sha256_canonical(&Value::Object(body)).unwrap()
    );
    assert_eq!(record.event_sha256, event["event_sha256"].as_str().unwrap());
    let raw = std::fs::read(store_path(&root).join("000000000001.event.json")).unwrap();
    assert_eq!(record.canonical_bytes, raw);
    assert_eq!(canonicalize(&event).unwrap().as_bytes(), raw);
}

#[test]
fn intact_chain_replays_and_passes_integrity() {
    let (_dir, root) = project();
    let store = journal(&root);
    let first = store
        .commit_cas(1, None, 0, &json!({"note": "a"}), "LOCAL", None)
        .unwrap();
    let second = store
        .commit_cas(2, Some(&first.event_sha256), 0, &json!({"note": "b"}), "LOCAL", None)
        .unwrap();
    assert_eq!(
        second.previous_event_sha256.as_deref(),
        Some(first.event_sha256.as_str())
    );
    let replay = store.replay().unwrap();
    assert_eq!(replay.records.len(), 2);
    assert_eq!(replay.max_epoch, 0);
    assert!(replay.unresolved.is_empty());
    let findings = store.check_integrity();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Pass);
    assert_eq!(findings[0].rule, "I-07");
    assert_eq!(
        findings[0].evidence,
        vec![
            "total_events=2".to_string(),
            format!("last_sha={}", second.event_sha256)
        ]
    );
}

#[test]
fn cas_sequence_and_digest_conflicts_reject() {
    let (_dir, root) = project();
    let store = journal(&root);
    let error = store
        .commit_cas(2, None, 0, &json!({}), "LOCAL", None)
        .unwrap_err();
    reason(&error, "CAS_SEQUENCE_CONFLICT", 2);
    let first = store
        .commit_cas(1, None, 0, &json!({}), "LOCAL", None)
        .unwrap();
    let error = store
        .commit_cas(2, Some(&"0".repeat(64)), 0, &json!({}), "LOCAL", None)
        .unwrap_err();
    reason(&error, "CAS_DIGEST_CONFLICT", 2);
    let error = store
        .commit_cas(1, None, 0, &json!({}), "LOCAL", None)
        .unwrap_err();
    reason(&error, "CAS_SEQUENCE_CONFLICT", 2);
    assert!(store
        .commit_cas(2, Some(&first.event_sha256), 0, &json!({}), "LOCAL", None)
        .is_ok());
}

#[test]
fn noncanonical_event_bytes_reject() {
    let (_dir, root) = project();
    let store = journal(&root);
    store
        .commit_cas(1, None, 0, &json!({"note": "a"}), "LOCAL", None)
        .unwrap();
    let event = read_event(&root, 1);
    let pretty = serde_json::to_string_pretty(&event).unwrap();
    std::fs::write(
        store_path(&root).join("000000000001.event.json"),
        pretty.as_bytes(),
    )
    .unwrap();
    reason(&store.replay().unwrap_err(), "NONCANONICAL_RECORD", 2);
}

#[test]
fn torn_tail_event_blocks() {
    let (_dir, root) = project();
    let store = journal(&root);
    store
        .commit_cas(1, None, 0, &json!({"note": "a"}), "LOCAL", None)
        .unwrap();
    let path = store_path(&root).join("000000000001.event.json");
    let mut raw = std::fs::read(&path).unwrap();
    raw.truncate(raw.len() / 2);
    std::fs::write(&path, raw).unwrap();
    reason(&store.replay().unwrap_err(), "TORN_OR_INFLIGHT_EVENT", 3);
}

#[test]
fn tampered_chain_link_rejects() {
    let (_dir, root) = project();
    let store = journal(&root);
    let first = store
        .commit_cas(1, None, 0, &json!({"note": "a"}), "LOCAL", None)
        .unwrap();
    store
        .commit_cas(2, Some(&first.event_sha256), 0, &json!({"note": "b"}), "LOCAL", None)
        .unwrap();
    let mut event = read_event(&root, 2);
    event["previous_event_sha256"] = json!("0".repeat(64));
    seal(&mut event);
    write_event(&root, 2, &event);
    reason(&store.replay().unwrap_err(), "CHAIN_BROKEN", 2);
}

#[test]
fn tampered_payload_digest_rejects() {
    let (_dir, root) = project();
    let store = journal(&root);
    store
        .commit_cas(1, None, 0, &json!({"note": "a"}), "LOCAL", None)
        .unwrap();
    let mut event = read_event(&root, 1);
    event["payload"]["note"] = json!("forged");
    write_event(&root, 1, &event);
    reason(&store.replay().unwrap_err(), "DIGEST_MISMATCH", 2);
}

#[test]
fn sequence_gap_rejects() {
    let (_dir, root) = project();
    let store = journal(&root);
    store
        .commit_cas(1, None, 0, &json!({}), "LOCAL", None)
        .unwrap();
    std::fs::write(store_path(&root).join("000000000003.event.json"), b"{}").unwrap();
    reason(&store.replay().unwrap_err(), "SEQUENCE_GAP", 2);
}

#[test]
fn orphan_receipt_blocks() {
    let (_dir, root) = project();
    let store = journal(&root);
    store
        .commit_cas(1, None, 0, &json!({}), "LOCAL", None)
        .unwrap();
    std::fs::write(store_path(&root).join("000000000005.receipt.json"), b"{}").unwrap();
    reason(&store.replay().unwrap_err(), "ORPHAN_OR_INFLIGHT_RECEIPT", 3);
}

#[test]
fn unexpected_store_entry_rejects() {
    let (_dir, root) = project();
    let store = journal(&root);
    store
        .commit_cas(1, None, 0, &json!({}), "LOCAL", None)
        .unwrap();
    std::fs::write(store_path(&root).join("notes.txt"), b"x").unwrap();
    reason(&store.replay().unwrap_err(), "UNEXPECTED_ENTRY", 2);
}

#[test]
fn missing_interior_receipt_rejects_and_tail_receipt_blocks() {
    let (_dir, root) = project();
    let store = journal(&root);
    let first = store
        .commit_cas(1, None, 0, &json!({}), "LOCAL", None)
        .unwrap();
    store
        .commit_cas(2, Some(&first.event_sha256), 0, &json!({}), "LOCAL", None)
        .unwrap();
    std::fs::remove_file(store_path(&root).join("000000000001.receipt.json")).unwrap();
    reason(&store.replay().unwrap_err(), "RECEIPT_MISSING", 2);
    std::fs::remove_file(store_path(&root).join("000000000002.receipt.json")).unwrap();
    reason(&store.replay().unwrap_err(), "RECEIPT_MISSING", 2);

    let (_dir2, root2) = project();
    let store2 = journal(&root2);
    store2
        .commit_cas(1, None, 0, &json!({}), "LOCAL", None)
        .unwrap();
    std::fs::remove_file(store_path(&root2).join("000000000001.receipt.json")).unwrap();
    reason(&store2.replay().unwrap_err(), "RECEIPT_PENDING", 3);
}

#[test]
fn tampered_receipt_rejects() {
    let (_dir, root) = project();
    let store = journal(&root);
    store
        .commit_cas(1, None, 0, &json!({"note": "a"}), "LOCAL", None)
        .unwrap();
    let path = store_path(&root).join("000000000001.receipt.json");
    let raw = std::fs::read(&path).unwrap();
    let mut receipt = parse_ijson(std::str::from_utf8(&raw).unwrap()).unwrap();
    receipt["payload_sha256"] = json!("0".repeat(64));
    std::fs::write(&path, canonicalize(&receipt).unwrap().as_bytes()).unwrap();
    reason(&store.replay().unwrap_err(), "RECEIPT_DIGEST_MISMATCH", 2);

    let mut body = receipt.as_object().unwrap().clone();
    body.remove("receipt_sha256");
    receipt["receipt_sha256"] = json!(sha256_canonical(&Value::Object(body)).unwrap());
    std::fs::write(&path, canonicalize(&receipt).unwrap().as_bytes()).unwrap();
    reason(&store.replay().unwrap_err(), "RECEIPT_MISMATCH", 2);
}

#[test]
fn local_event_contract_rejects_lease_shapes() {
    let (_dir, root) = project();
    let store = journal(&root);
    let error = store
        .commit_cas(1, None, 0, &json!({"work_item_id": "WRK-01"}), "LOCAL", None)
        .unwrap_err();
    reason(&error, "TRANSITION_REQUIRES_LEASE_CONTEXT", 3);
    let error = store
        .commit_cas(
            1,
            None,
            0,
            &json!({}),
            "LOCAL",
            Some("2026-11-22T00:00:00Z"),
        )
        .unwrap_err();
    reason(&error, "INVALID_LOCAL_EVENT", 2);
    let first = store
        .commit_cas(1, None, 0, &json!({}), "LOCAL", None)
        .unwrap();
    let error = store
        .commit_cas(2, Some(&first.event_sha256), 1, &json!({}), "LOCAL", None)
        .unwrap_err();
    reason(&error, "FORGED_FENCING_EPOCH", 2);
}

#[test]
fn governance_commit_blocks_without_admitted_context() {
    let (_dir, root) = project();
    let store = journal(&root);
    let error = store
        .commit_cas(
            1,
            None,
            1,
            &json!({"work_item_id": "WRK-01"}),
            "LEASE_GRANT",
            Some("2026-11-22T00:00:00Z"),
        )
        .unwrap_err();
    reason(&error, "ADMITTED_CONTEXT_MISSING", 3);
    assert!(!store_path(&root).join("000000000001.event.json").exists());
}

#[test]
fn governance_replay_blocks_at_history_boundary() {
    let (_dir, root) = project();
    let store = journal(&root);
    let mut event = base_event(1, None, "LEASE_GRANT", json!({"work_item_id": "WRK-01"}));
    event["decision_at"] = json!("2026-11-22T00:00:00Z");
    event["admission"] = json!({
        "raw_sha256": "0".repeat(64),
        "canonical_sha256": "0".repeat(64),
    });
    seal(&mut event);
    std::fs::create_dir_all(store_path(&root)).unwrap();
    write_event(&root, 1, &event);
    reason(&store.replay().unwrap_err(), "HISTORICAL_CONTEXT_MISSING", 3);
    let findings = store.check_integrity();
    assert_eq!(findings[0].status, Status::Blocked);
    assert_eq!(findings[0].evidence, vec!["HISTORICAL_CONTEXT_MISSING"]);
}

#[test]
fn governance_event_without_admission_blocks() {
    let (_dir, root) = project();
    let store = journal(&root);
    let mut event = base_event(1, None, "TRANSITION", json!({}));
    event["decision_at"] = json!("2026-11-22T00:00:00Z");
    seal(&mut event);
    std::fs::create_dir_all(store_path(&root)).unwrap();
    write_event(&root, 1, &event);
    reason(&store.replay().unwrap_err(), "ADMITTED_CONTEXT_MISSING", 3);
}

#[test]
fn invalid_decision_timestamp_rejects() {
    let (_dir, root) = project();
    let store = journal(&root);
    let mut event = base_event(1, None, "TRANSITION", json!({}));
    event["decision_at"] = json!("2026-11-22T00:00:00.1234567890Z");
    seal(&mut event);
    std::fs::create_dir_all(store_path(&root)).unwrap();
    write_event(&root, 1, &event);
    reason(&store.replay().unwrap_err(), "INVALID_TIMESTAMP", 2);
}

#[test]
fn journal_identity_mismatch_rejects() {
    let (_dir, root) = project();
    let store = journal(&root);
    store
        .commit_cas(1, None, 0, &json!({}), "LOCAL", None)
        .unwrap();
    let other = WorkJournal::new(Path::new(STORE), &root, "JRN-OTHER").unwrap();
    reason(&other.replay().unwrap_err(), "JOURNAL_IDENTITY_MISMATCH", 2);
}

#[test]
fn forged_evidence_binding_rejects() {
    let (_dir, root) = project();
    let store = journal(&root);
    let mut event = base_event(1, None, "LOCAL", json!({}));
    event["evidence_binding"] = json!({"authenticator_id": "ISS-01"});
    seal(&mut event);
    std::fs::create_dir_all(store_path(&root)).unwrap();
    write_event(&root, 1, &event);
    reason(&store.replay().unwrap_err(), "EVIDENCE_BINDING_MISMATCH", 2);
}

#[test]
fn constructor_rejects_traversal_and_root_store() {
    let (_dir, root) = project();
    let error = WorkJournal::new(Path::new("../escape"), &root, "JRN-WORK").unwrap_err();
    reason(&error, "AMBIGUOUS_PATH", 3);
    let error = WorkJournal::new(Path::new("."), &root, "JRN-WORK").unwrap_err();
    reason(&error, "INVALID_FILE_KIND", 3);
    let error = WorkJournal::new(Path::new(STORE), &root, "bad_id").unwrap_err();
    reason(&error, "INVALID_ID", 2);
}

#[test]
fn receipt_binds_event_bytes_and_payload() {
    let (_dir, root) = project();
    let store = journal(&root);
    let payload = json!({"note": "bound"});
    let record = store.commit_cas(1, None, 0, &payload, "LOCAL", None).unwrap();
    let raw = std::fs::read(store_path(&root).join("000000000001.receipt.json")).unwrap();
    let receipt = parse_ijson(std::str::from_utf8(&raw).unwrap()).unwrap();
    assert_eq!(receipt["record_type"], json!("cas_receipt"));
    assert_eq!(receipt["journal_format"], json!("cinema-cas-v1"));
    assert_eq!(receipt["mode"], json!("COMMITTED"));
    assert_eq!(
        receipt["event_bytes_sha256"].as_str().unwrap(),
        sha256_bytes(&record.canonical_bytes)
    );
    assert_eq!(
        receipt["payload_sha256"].as_str().unwrap(),
        sha256_canonical(&payload).unwrap()
    );
    assert_eq!(receipt["event_sha256"], json!(record.event_sha256));
    assert_eq!(receipt["previous_event_sha256"], json!(null));
    assert_eq!(receipt["lease_binding"], json!(null));
    assert_eq!(receipt["recovery_snapshot_sha256"], json!(null));
    let mut body = receipt.as_object().unwrap().clone();
    body.remove("receipt_sha256");
    assert_eq!(
        receipt["receipt_sha256"].as_str().unwrap(),
        sha256_canonical(&Value::Object(body)).unwrap()
    );
    assert_eq!(
        record.receipt_sha256.as_deref(),
        receipt["receipt_sha256"].as_str()
    );
}
