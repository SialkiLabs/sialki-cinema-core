//! Clean room tests for I-10 blind projection: closed build, content
//! commitments, preflight binding, leakage scans and the fail closed
//! admission boundary when independent complete context is unavailable.

mod common;

use serde_json::{json, Value};
use sialki_kernel::canonical::sha256_canonical;
use sialki_kernel::gates::blind::{build_blind_packet, check_blind_packet};
use sialki_kernel::gates::report::Status;

fn revision(artifact: &str) -> Value {
    json!({
        "project_id": "PRJ-TEST",
        "artifact_id": artifact,
        "revision_id": format!("REV-{}", &artifact[4..]),
        "content_sha256": "0".repeat(64),
        "dependency_manifest_sha256": "0".repeat(64),
    })
}

fn seal(record: &mut Value, field: &str) {
    let mut body = record.as_object().unwrap().clone();
    body.remove(field);
    record[field] = json!(sha256_canonical(&Value::Object(body)).unwrap());
}

fn rubric() -> Value {
    let mut value = json!({
        "rubric_id": "CRT-01",
        "version": "1.1.0",
        "content_sha256": "0".repeat(64),
        "format": "feature",
        "criteria": [{
            "criterion_id": "QCH-01",
            "test_question": "Does the scene hold its promise?",
            "failure_threshold": "Any broken promise",
        }],
    });
    seal(&mut value, "content_sha256");
    value
}

fn report(candidate: &Value) -> Value {
    let mut value = json!({
        "report_id": "RPT-01",
        "runner_version": "3.0.0",
        "candidate": candidate,
        "checked_at": common::WHEN,
        "status": "PASS",
        "checks": [{"rule_id": "I-01", "status": "PASS", "evidence_sha256": "0".repeat(64)}],
        "report_sha256": "0".repeat(64),
    });
    seal(&mut value, "report_sha256");
    value
}

fn parent() -> Value {
    json!({
        "revision": revision("ART-PARENT"),
        "lock_approval_id": "APR-01",
        "lock_type": "story_contract_lock",
    })
}

fn valid_packet() -> Value {
    let candidate = revision("ART-CAND");
    build_blind_packet(
        "PRJ-TEST",
        "feature",
        "PKT-01",
        &candidate,
        &parent(),
        &rubric(),
        &report(&candidate),
        None,
    )
    .unwrap()
}

fn has(findings: &[sialki_kernel::gates::report::Finding], status: Status, message: &str) -> bool {
    findings
        .iter()
        .any(|f| f.status == status && f.message == message)
}

#[test]
fn build_projects_closed_packet_with_commitment_and_policy() {
    let packet = valid_packet();
    assert_eq!(packet["record_type"], json!("blind_packet"));
    assert_eq!(packet["context_policy"]["fresh_context"], json!(true));
    assert_eq!(packet["context_policy"]["parent_history"], json!(false));
    let mut body = packet.as_object().unwrap().clone();
    body.remove("packet_sha256");
    assert_eq!(
        packet["packet_sha256"].as_str().unwrap(),
        sha256_canonical(&Value::Object(body)).unwrap()
    );
}

#[test]
fn build_rejects_non_closed_projection() {
    let candidate = revision("ART-CAND");
    let mut bad_rubric = rubric();
    bad_rubric["author_identity"] = json!("leak");
    let error = build_blind_packet(
        "PRJ-TEST",
        "feature",
        "PKT-01",
        &candidate,
        &parent(),
        &bad_rubric,
        &report(&candidate),
        None,
    )
    .unwrap_err();
    assert!(error.starts_with("Blind projection is not recursively closed:"));
}

#[test]
fn unavailable_packet_blocks() {
    let findings = check_blind_packet(None, None);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, "I-10");
    assert_eq!(findings[0].status, Status::Blocked);
    assert_eq!(findings[0].message, "Blind packet unavailable");
}

#[test]
fn valid_packet_without_complete_context_blocks_admission() {
    let packet = valid_packet();
    let findings = check_blind_packet(Some(&packet), None);
    assert!(findings.iter().all(|f| f.status != Status::Fail));
    assert!(has(
        &findings,
        Status::Blocked,
        "Independent complete context and host confinement are required"
    ));
}

#[test]
fn synthetic_packet_violates_closed_shape() {
    let findings = check_blind_packet(Some(&json!({"record_type": "blind_packet"})), None);
    assert!(has(
        &findings,
        Status::Fail,
        "Blind projection violates closed kernel shape"
    ));
}

#[test]
fn tampered_packet_commitment_fails() {
    let mut packet = valid_packet();
    packet["packet_sha256"] = json!("0".repeat(64));
    let findings = check_blind_packet(Some(&packet), None);
    let commitment = findings
        .iter()
        .find(|f| f.message == "Blind content commitment mismatch" && f.evidence == vec!["packet"])
        .expect("packet commitment failure");
    assert_eq!(commitment.status, Status::Fail);
}

#[test]
fn tampered_rubric_and_report_commitments_fail() {
    let mut packet = valid_packet();
    packet["rubric"]["content_sha256"] = json!("0".repeat(64));
    packet["deterministic_validator_report"]["report_sha256"] = json!("0".repeat(64));
    let findings = check_blind_packet(Some(&packet), None);
    for label in ["rubric", "preflight"] {
        assert!(
            findings
                .iter()
                .any(|f| f.message == "Blind content commitment mismatch" && f.evidence == vec![label]),
            "missing commitment failure for {label}"
        );
    }
}

#[test]
fn preflight_must_pass_for_exact_candidate() {
    let mut packet = valid_packet();
    let other = revision("ART-OTHER");
    packet["deterministic_validator_report"]["candidate"] = other;
    seal(&mut packet["deterministic_validator_report"], "report_sha256");
    seal(&mut packet, "packet_sha256");
    let findings = check_blind_packet(Some(&packet), None);
    assert!(has(
        &findings,
        Status::Fail,
        "Preflight must PASS for the exact candidate revision"
    ));
}

#[test]
fn cross_project_candidate_fails() {
    let mut packet = valid_packet();
    packet["candidate"]["project_id"] = json!("PRJ-OTHER");
    packet["deterministic_validator_report"]["candidate"]["project_id"] = json!("PRJ-OTHER");
    seal(&mut packet["deterministic_validator_report"], "report_sha256");
    seal(&mut packet, "packet_sha256");
    let findings = check_blind_packet(Some(&packet), None);
    assert!(has(
        &findings,
        Status::Fail,
        "Blind candidate belongs to another project"
    ));
}

#[test]
fn rubric_format_mismatch_fails() {
    let mut packet = valid_packet();
    packet["rubric"]["format"] = json!("short");
    seal(&mut packet["rubric"], "content_sha256");
    seal(&mut packet, "packet_sha256");
    let findings = check_blind_packet(Some(&packet), None);
    assert!(has(
        &findings,
        Status::Fail,
        "Rubric format does not match candidate packet"
    ));
}

#[test]
fn identity_leakage_marker_in_prose_fails() {
    let mut packet = valid_packet();
    packet["rubric"]["criteria"][0]["test_question"] = json!("Ask HUM-01 whether seat 0 approved.");
    seal(&mut packet["rubric"], "content_sha256");
    seal(&mut packet, "packet_sha256");
    let findings = check_blind_packet(Some(&packet), None);
    assert!(has(
        &findings,
        Status::Fail,
        "Identity leakage marker in blind prose"
    ));
}

#[test]
fn forbidden_metadata_channel_fails() {
    let mut packet = valid_packet();
    packet["author_identity"] = json!("leak");
    let findings = check_blind_packet(Some(&packet), None);
    assert!(has(
        &findings,
        Status::Fail,
        "Forbidden metadata leakage channel"
    ));
}

#[test]
fn complete_context_still_blocks_until_admitted_authority_wires() {
    use sialki_kernel::gates::context::load_decision_context;
    let mut fixture = common::IndexedFixture::new();
    let content = sialki_kernel::canonical::canonicalize(&json!({"note": "indexed"})).unwrap();
    fixture.add(
        "records/ART-01.json",
        common::envelope("ART-01", "content/ART-01.json", content.as_bytes(), "research"),
        false,
    );
    fixture.content("content/ART-01.json", content.as_bytes());
    fixture.write_context(true, json!({}));
    let context = load_decision_context(&fixture.root, &fixture.installation, None)
        .unwrap()
        .expect("admitted complete context");
    assert!(context.graph_complete());
    let packet = valid_packet();
    let findings = check_blind_packet(Some(&packet), Some(&context));
    assert!(findings.iter().all(|f| f.status != Status::Pass));
    assert!(has(
        &findings,
        Status::Blocked,
        "Blind authority inputs cannot be evaluated"
    ));
}