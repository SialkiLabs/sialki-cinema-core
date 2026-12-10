//! Clean room tests for decision context admission across the candidate
//! and installation trust boundaries.

mod common;

use common::IndexedFixture;
use serde_json::{json, Value};
use sialki_kernel::canonical::{sha256_bytes, sha256_canonical};
use sialki_kernel::gates::containment::ContainmentError;
use sialki_kernel::gates::context::{decision_time, load_decision_context};

fn human_details() -> Value {
    json!({
        "human_id": "HUM-01",
        "authority": "founder",
        "authentication_method": "session_attestation",
    })
}

fn populated(authenticated: bool) -> (IndexedFixture, Value, Value, Vec<u8>) {
    let mut fixture = IndexedFixture::new();
    let content = br#"{"note":"source"}"#;
    fixture.content("content/a.json", content);
    let env = common::envelope("ART-01", "content/a.json", content, "research");
    fixture.add("records/art-01.json", env.clone(), false);
    let evd = common::evidence(
        "EVD-01",
        "human_authentication",
        Some(common::pointer(&env)),
        human_details(),
    );
    fixture.add("records/evd-01.json", evd.clone(), true);
    let raw = fixture.write_context(authenticated, json!({}));
    (fixture, env, evd, raw)
}

fn load(fixture: &IndexedFixture) -> Result<Option<sialki_kernel::gates::context::DecisionContext>, ContainmentError> {
    load_decision_context(&fixture.root, &fixture.installation, None)
}

fn assert_context_invalid(error: &ContainmentError) {
    assert_eq!(error.reason, "CONTEXT_INVALID");
    assert_eq!(error.exit_code, 3);
    assert_eq!(error.rule, "I-01");
}

fn reseal(record: &mut Value) {
    let mut body = record.as_object().unwrap().clone();
    body.remove("content_sha256");
    record["content_sha256"] = json!(sha256_canonical(&Value::Object(body)).unwrap());
}

#[test]
fn missing_context_returns_none() {
    let fixture = IndexedFixture::new();
    assert!(load(&fixture).unwrap().is_none());
}

#[test]
fn authenticated_populated_context_is_complete() {
    let (fixture, env, evd, raw) = populated(true);
    let context = load(&fixture).unwrap().unwrap();
    assert!(context.graph_complete());
    assert_eq!(context.raw_sha256(), sha256_bytes(&raw));
    assert_eq!(context.records().len(), 2);
    assert_eq!(context.record("ART-01"), Some(env.clone()));
    assert_eq!(context.record("EVD-01"), Some(evd.clone()));
    assert_eq!(context.record("NOPE-01"), None);
    let pointer = common::pointer(&env);
    assert_eq!(context.resolve_revision(&pointer), Some(env.clone()));
    assert_eq!(
        context.content_bytes(&pointer),
        Some(br#"{"note":"source"}"#.as_slice())
    );
    assert_eq!(
        context.content_record(&pointer),
        Some(json!({"note": "source"}))
    );
    let trusted = context.evidence("EVD-01").unwrap();
    assert_eq!(trusted.record(), evd);
    assert_eq!(trusted.raw_sha256, sha256_bytes(&raw_evidence_bytes(&fixture)));
    assert!(context.evidence("EVD-404").is_none());
}

fn raw_evidence_bytes(fixture: &IndexedFixture) -> Vec<u8> {
    std::fs::read(fixture.root.root_path().join("records/evd-01.json")).unwrap()
}

#[test]
fn resolve_revision_requires_exact_five_field_match() {
    let (fixture, env, _, _) = populated(true);
    let context = load(&fixture).unwrap().unwrap();
    let mut pointer = common::pointer(&env);
    pointer["content_sha256"] = json!("0".repeat(64));
    assert_eq!(context.resolve_revision(&pointer), None);
    assert_eq!(context.content_bytes(&pointer), None);
    let mut partial = common::pointer(&env);
    partial.as_object_mut().unwrap().remove("revision_id");
    assert_eq!(context.resolve_revision(&partial), None);
}

#[test]
fn empty_records_context_invalid() {
    let (fixture, _, _, _) = populated(true);
    fixture.write_context(true, json!({"records": []}));
    assert_context_invalid(&load(&fixture).unwrap_err());
}

#[test]
fn declared_incomplete_graph_is_not_complete() {
    let (fixture, _, _, _) = populated(true);
    fixture.write_context(true, json!({"graph_complete": false}));
    let context = load(&fixture).unwrap().unwrap();
    assert!(!context.graph_complete());
}

#[test]
fn unauthenticated_pin_is_not_complete() {
    let (fixture, _, _, _) = populated(false);
    let context = load(&fixture).unwrap().unwrap();
    assert!(!context.graph_complete());
    assert!(context.evidence("EVD-01").is_some());
}

#[test]
fn indexed_hash_mismatch_context_invalid() {
    let (fixture, _, _, _) = populated(true);
    fixture.content("records/art-01.json", b"tampered");
    assert_context_invalid(&load(&fixture).unwrap_err());
}

#[test]
fn cross_project_record_context_invalid() {
    let mut fixture = IndexedFixture::new();
    let content = b"{}";
    fixture.content("content/a.json", content);
    let mut env = common::envelope("ART-01", "content/a.json", content, "research");
    env["project_id"] = json!("PRJ-OTHER");
    fixture.add("records/art-01.json", env, false);
    fixture.write_context(true, json!({}));
    assert_context_invalid(&load(&fixture).unwrap_err());
}

#[test]
fn duplicate_casefold_path_context_invalid() {
    let (fixture, _, _, _) = populated(true);
    let raw = std::fs::read(fixture.root.root_path().join("records/art-01.json")).unwrap();
    let records = json!([
        {"path": "records/art-01.json", "content_sha256": sha256_bytes(&raw)},
        {"path": "RECORDS/ART-01.JSON", "content_sha256": sha256_bytes(&raw)},
    ]);
    fixture.write_context(true, json!({"records": records}));
    assert_context_invalid(&load(&fixture).unwrap_err());
}

#[test]
fn duplicate_declared_identity_context_invalid() {
    let mut fixture = IndexedFixture::new();
    let content = b"{}";
    fixture.content("content/a.json", content);
    let env = common::envelope("ART-01", "content/a.json", content, "research");
    fixture.add("records/art-01.json", env.clone(), false);
    fixture.add("records/art-01-copy.json", env, false);
    fixture.write_context(true, json!({}));
    assert_context_invalid(&load(&fixture).unwrap_err());
}

#[test]
fn unsupported_record_type_context_invalid() {
    let mut fixture = IndexedFixture::new();
    fixture.add(
        "records/loose.json",
        json!({"project_id": "PRJ-TEST", "note": "not a kernel record"}),
        false,
    );
    fixture.write_context(true, json!({}));
    assert_context_invalid(&load(&fixture).unwrap_err());
}

#[test]
fn envelope_digest_mismatch_context_invalid() {
    let mut fixture = IndexedFixture::new();
    let content = b"{}";
    fixture.content("content/a.json", content);
    let mut env = common::envelope("ART-01", "content/a.json", content, "research");
    env["content_sha256"] = json!("0".repeat(64));
    fixture.add("records/art-01.json", env, false);
    fixture.write_context(true, json!({}));
    assert_context_invalid(&load(&fixture).unwrap_err());
}

#[test]
fn typed_payload_violation_context_invalid() {
    let mut fixture = IndexedFixture::new();
    let content = br#"{"record_type":"approval","project_id":"PRJ-TEST"}"#;
    fixture.content("content/a.json", content);
    let env = common::envelope("ART-01", "content/a.json", content, "research");
    fixture.add("records/art-01.json", env, false);
    fixture.write_context(true, json!({}));
    assert_context_invalid(&load(&fixture).unwrap_err());
}

#[test]
fn evidence_self_commitment_mismatch_context_invalid() {
    let (fixture, _, mut evd, _) = populated(true);
    evd["details"]["authentication_method"] = json!("forged");
    fixture.content(
        "records/evd-01.json",
        sialki_kernel::canonical::canonicalize(&evd).unwrap().as_bytes(),
    );
    assert_context_invalid(&load(&fixture).unwrap_err());
}

#[test]
fn evidence_checked_after_decision_context_invalid() {
    let (fixture, _, mut evd, _) = populated(true);
    evd["checked_at"] = json!(common::LATER);
    reseal(&mut evd);
    fixture.content(
        "records/evd-01.json",
        sialki_kernel::canonical::canonicalize(&evd).unwrap().as_bytes(),
    );
    assert_context_invalid(&load(&fixture).unwrap_err());
}

#[test]
fn evidence_expired_at_decision_context_invalid() {
    let (fixture, _, mut evd, _) = populated(true);
    evd["expires_at"] = json!(common::WHEN);
    reseal(&mut evd);
    fixture.content(
        "records/evd-01.json",
        sialki_kernel::canonical::canonicalize(&evd).unwrap().as_bytes(),
    );
    assert_context_invalid(&load(&fixture).unwrap_err());
}

#[test]
fn unpinned_evidence_not_admitted() {
    let mut fixture = IndexedFixture::new();
    let evd = common::evidence("EVD-01", "human_authentication", None, human_details());
    fixture.add("records/evd-01.json", evd, false);
    fixture.write_context(true, json!({}));
    let context = load(&fixture).unwrap().unwrap();
    assert!(context.graph_complete());
    assert!(context.evidence("EVD-01").is_none());
}

#[test]
fn trust_index_invalid_shape_context_invalid() {
    let (fixture, _, _, _) = populated(true);
    std::fs::write(
        fixture
            .installation
            .root_path()
            .join(".cinema-council/trusted-evidence.json"),
        br#"{"schema_version":"1.1.0","evidence":[],"contexts":[],"extra":1}"#,
    )
    .unwrap();
    assert_context_invalid(&load(&fixture).unwrap_err());
}

#[test]
fn invalid_decision_clock_context_invalid() {
    let (fixture, _, _, _) = populated(true);
    fixture.write_context(true, json!({"decision_at": "2026-13-01T00:00:00Z"}));
    assert_context_invalid(&load(&fixture).unwrap_err());
    fixture.write_context(
        true,
        json!({"decision_at": "2026-11-22T00:00:00.1234567Z"}),
    );
    assert_context_invalid(&load(&fixture).unwrap_err());
}

#[test]
fn context_project_binding_mismatch_context_invalid() {
    let (fixture, _, _, _) = populated(true);
    fixture.write_context(true, json!({"project_id": "PRJ-OTHER"}));
    assert_context_invalid(&load(&fixture).unwrap_err());
}

#[test]
fn library_check_same_root_has_empty_trust() {
    let (fixture, _, _, _) = populated(true);
    let context = load_decision_context(&fixture.root, &fixture.root, None)
        .unwrap()
        .unwrap();
    assert!(!context.graph_complete());
    assert!(context.evidence("EVD-01").is_none());
}

#[test]
fn containment_error_propagates_unchanged() {
    let (fixture, _, _, _) = populated(true);
    let records = json!([
        {"path": "records/missing.json", "content_sha256": "0".repeat(64)},
    ]);
    fixture.write_context(true, json!({"records": records}));
    let error = load(&fixture).unwrap_err();
    assert_eq!(error.reason, "SAFE_IO_FAILED");
    assert_eq!(error.exit_code, 3);
    assert_eq!(error.rule, "I-01");
}

#[test]
fn decision_time_accepts_utc_z_with_microseconds() {
    assert!(decision_time("2026-11-22T00:00:00Z").is_ok());
    assert!(decision_time("2026-11-22T00:00:00.123456Z").is_ok());
    assert!(decision_time("2028-02-29T23:59:59Z").is_ok());
}

#[test]
fn decision_time_rejects_invalid_instants() {
    for bad in [
        "2026-11-22T00:00:00.1234567Z",
        "2026-11-22T00:00:00+00:00",
        "2026-11-22T00:00:00z",
        "2026-02-30T00:00:00Z",
        "2026-02-29T00:00:00Z",
        "2026-11-22T24:00:00Z",
        "2026-11-22T00:00Z",
        "2026-11-22",
    ] {
        assert!(decision_time(bad).is_err(), "accepted {bad}");
    }
}

#[test]
fn decision_time_orders_chronologically() {
    let early = decision_time("2026-11-22T00:00:00.1Z").unwrap();
    let late = decision_time("2026-11-22T00:00:00.12Z").unwrap();
    assert!(early < late);
    let day = decision_time("2026-11-23T00:00:00Z").unwrap();
    assert!(late < day);
    assert_eq!(
        decision_time("2026-11-22T00:00:00Z").unwrap(),
        decision_time("2026-11-22T00:00:00.000000Z").unwrap()
    );
}