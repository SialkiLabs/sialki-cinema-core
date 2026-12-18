//! Clean room tests for the validation report contract: exit precedence,
//! decision body hashing, clock discipline and integrity verification.

use serde_json::{json, Value};
use sialki_kernel::canonical::canonicalize;
use sialki_kernel::gates::report::{
    build_report, verify_report_integrity, CandidatePin, Finding, ReportRequest, Status,
};
use sialki_kernel::journal::hex;
use sha2::{Digest, Sha256};

fn finding(rule: &str, status: Status) -> Finding {
    Finding {
        rule: rule.to_string(),
        status,
        evidence: vec!["sha256:abc".to_string()],
        message: String::new(),
    }
}

fn request(checks: Vec<Finding>) -> ReportRequest {
    ReportRequest {
        project_id: "PRJ-TEST".to_string(),
        subcommand: "script".to_string(),
        started_at: "2026-12-10T00:00:00Z".to_string(),
        finished_at: "2026-12-10T00:00:01Z".to_string(),
        candidate: None,
        checks,
        strict: false,
    }
}

fn decision_hash(report: &Value) -> String {
    let mut body = report.as_object().unwrap().clone();
    body.remove("report_sha256");
    body.remove("started_at");
    body.remove("finished_at");
    let canonical = canonicalize(&Value::Object(body)).unwrap();
    hex(&Sha256::digest(canonical.as_bytes()))
}

#[test]
fn all_pass_yields_exit_zero_and_valid_decision_hash() {
    let report = build_report(&request(vec![
        finding("I-16", Status::Pass),
        finding("LINT-EMDASH-001", Status::Pass),
    ]))
    .unwrap();
    assert_eq!(report["report_type"], "validation_report");
    assert_eq!(report["schema_version"], "1.1.0");
    assert_eq!(report["engine_version"], "3.0.0");
    assert_eq!(report["result"], "PASS");
    assert_eq!(report["exit_code"], 0);
    assert_eq!(report["failures"], 0);
    assert_eq!(report["blocked"], 0);
    assert_eq!(
        report["report_sha256"],
        "39fdb50553ceb2585781da804d1f2d18cf622b4d32418dae294e3c2560b24d7b"
    );
    assert_eq!(report["report_sha256"], decision_hash(&report));
    assert!(verify_report_integrity(&report).is_ok());
}

#[test]
fn fail_beats_warn_and_yields_exit_two() {
    let report = build_report(&request(vec![
        finding("LINT-CAMERA-001", Status::Warn),
        finding("LINT-EMDASH-001", Status::Fail),
    ]))
    .unwrap();
    assert_eq!(report["result"], "VALIDATION_FAIL");
    assert_eq!(report["exit_code"], 2);
    assert_eq!(report["failures"], 1);
    assert_eq!(report["blocked"], 0);
}

#[test]
fn blocked_dominates_fail_and_yields_exit_three() {
    let report = build_report(&request(vec![
        finding("LINT-EMDASH-001", Status::Fail),
        finding("I-01", Status::Blocked),
    ]))
    .unwrap();
    assert_eq!(report["result"], "BLOCKED");
    assert_eq!(report["exit_code"], 3);
    assert_eq!(report["failures"], 1);
    assert_eq!(report["blocked"], 1);
}

#[test]
fn warn_and_untested_alone_yield_pass() {
    let report = build_report(&ReportRequest {
        subcommand: "narrative".to_string(),
        ..request(vec![
            finding("LINT-CAMERA-001", Status::Warn),
            finding("NAR-03", Status::Untested),
        ])
    })
    .unwrap();
    assert_eq!(report["result"], "PASS");
    assert_eq!(report["exit_code"], 0);
}

#[test]
fn empty_checks_synthesize_engine_blocked() {
    let report = build_report(&request(vec![])).unwrap();
    assert_eq!(report["result"], "BLOCKED");
    assert_eq!(report["exit_code"], 3);
    let checks = report["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0]["rule"], "ENGINE");
    assert_eq!(checks[0]["status"], "BLOCKED");
    assert_eq!(checks[0]["message"], "No applicable checks were evaluated");
}

#[test]
fn strict_promotes_warn_to_fail() {
    let mut req = request(vec![finding("LINT-CAMERA-001", Status::Warn)]);
    req.strict = true;
    let report = build_report(&req).unwrap();
    assert_eq!(report["checks"][0]["status"], "FAIL");
    assert_eq!(report["result"], "VALIDATION_FAIL");
    assert_eq!(report["exit_code"], 2);
}

#[test]
fn candidate_defaults_to_none_pins() {
    let report = build_report(&request(vec![finding("I-16", Status::Pass)])).unwrap();
    assert_eq!(report["candidate"]["artifact_id"], "ART-NONE");
    assert_eq!(report["candidate"]["revision_id"], "REV-NONE");
    assert_eq!(report["candidate"]["content_sha256"], "0".repeat(64));
    assert_eq!(
        report["candidate"]["dependency_manifest_sha256"],
        "0".repeat(64)
    );
}

#[test]
fn candidate_pins_are_preserved() {
    let mut req = request(vec![finding("I-16", Status::Pass)]);
    req.candidate = Some(CandidatePin {
        artifact_id: "ART-1".to_string(),
        revision_id: "REV-1".to_string(),
        content_sha256: "a".repeat(64),
        dependency_manifest_sha256: "b".repeat(64),
    });
    let report = build_report(&req).unwrap();
    assert_eq!(report["candidate"]["artifact_id"], "ART-1");
    assert_eq!(report["candidate"]["content_sha256"], "a".repeat(64));
}

#[test]
fn clock_changes_do_not_change_decision_hash() {
    let report = build_report(&request(vec![finding("I-16", Status::Pass)])).unwrap();
    let mut mutated = report.clone();
    mutated["started_at"] = json!("2026-12-10T01:00:00Z");
    mutated["finished_at"] = json!("2026-12-10T01:00:00.500000Z");
    assert_eq!(mutated["report_sha256"], decision_hash(&mutated));
    assert!(verify_report_integrity(&mutated).is_ok());
}

#[test]
fn finish_before_start_is_rejected() {
    let mut req = request(vec![finding("I-16", Status::Pass)]);
    req.started_at = "2026-12-10T00:00:02Z".to_string();
    req.finished_at = "2026-12-10T00:00:01Z".to_string();
    assert!(build_report(&req).is_err());
}

#[test]
fn malformed_clock_is_rejected() {
    let mut req = request(vec![finding("I-16", Status::Pass)]);
    req.started_at = "2026-12-10 00:00:00".to_string();
    assert!(build_report(&req).is_err());
    let mut req2 = request(vec![finding("I-16", Status::Pass)]);
    req2.finished_at = "2026-12-10T00:00:00+02:00".to_string();
    assert!(build_report(&req2).is_err());
}

#[test]
fn integrity_rejects_tampered_decision_body() {
    let mut report = build_report(&request(vec![finding("I-16", Status::Pass)])).unwrap();
    report["project_id"] = json!("PRJ-OTHER");
    assert!(verify_report_integrity(&report).is_err());
}

#[test]
fn integrity_rejects_unknown_keys() {
    let mut report = build_report(&request(vec![finding("I-16", Status::Pass)])).unwrap();
    report["extra"] = json!(1);
    assert!(verify_report_integrity(&report).is_err());
}

#[test]
fn integrity_rejects_wrong_projections() {
    let mut report = build_report(&request(vec![finding("I-16", Status::Fail)])).unwrap();
    report["failures"] = json!(0);
    assert!(verify_report_integrity(&report).is_err());
}

#[test]
fn integrity_rejects_untested_outside_narrative_rules() {
    let report = build_report(&request(vec![finding("I-16", Status::Untested)])).unwrap();
    assert!(verify_report_integrity(&report).is_err());
}

#[test]
fn integrity_accepts_narrative_untested_rules() {
    let report = build_report(&ReportRequest {
        subcommand: "narrative".to_string(),
        ..request(vec![
            finding("VOICE-01", Status::Untested),
            finding("NAR-03", Status::Untested),
        ])
    })
    .unwrap();
    assert!(verify_report_integrity(&report).is_ok());
}
