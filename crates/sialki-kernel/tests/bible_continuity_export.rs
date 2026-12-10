//! Clean room I-17 continuity export preservation with real FAIL rows.

mod common;

use common::{bible, change_note, continuity_snapshot, indexed_bible, span};
use serde_json::json;
use sialki_kernel::gates::continuity_export::check_continuity_export;
use sialki_kernel::gates::report::{Finding, Status};

fn verdict(findings: &[Finding]) -> &'static str {
    if findings.iter().any(|f| f.status == Status::Fail) {
        "FAIL"
    } else if findings.iter().any(|f| f.status == Status::Blocked) {
        "BLOCKED"
    } else {
        "PASS"
    }
}

#[test]
fn identical_populated_endpoints_pass_with_admitted_context() {
    let mut candidate = bible("1.1.0", false);
    let (fixture, _subject) = indexed_bible(&mut candidate);
    let context = fixture.load(true);
    let findings = check_continuity_export(Some(&candidate), Some(&candidate), context.as_ref());
    assert_eq!(verdict(&findings), "PASS", "{findings:?}");
}

#[test]
fn cross_project_endpoints_fail() {
    let old = bible("1.1.0", false);
    let mut new = bible("1.1.0", false);
    new["project_id"] = json!("PRJ-OTHER");
    let findings = check_continuity_export(Some(&old), Some(&new), None);
    assert_eq!(verdict(&findings), "FAIL");
    assert_eq!(findings[0].message, "Export endpoints cross project or format");
}

#[test]
fn inherited_approval_dropped_fails() {
    let mut old = bible("1.1.0", false);
    old["approval_ids"] = json!(["APR-01"]);
    let new = bible("1.1.0", false);
    let findings = check_continuity_export(Some(&old), Some(&new), None);
    assert!(findings.iter().any(|f| f.status == Status::Fail
        && f.rule == "I-04"
        && f.message == "Inherited script lock approval dropped across export"), "{findings:?}");
}

#[test]
fn scene_assignment_changed_without_authorization_fails() {
    let old = bible("1.1.0", false);
    let mut new = bible("1.1.0", false);
    new["scenes"][0]["story_day_id"] = json!("DAY-02");
    let findings = check_continuity_export(Some(&old), Some(&new), None);
    assert!(findings.iter().any(|f| f.status == Status::Fail
        && f.rule == "I-13"
        && f.message == "Scene story-day assignment changed without an authorized Seat 4 change note"), "{findings:?}");
}

#[test]
fn change_note_dropped_across_export_fails() {
    let mut old = bible("1.1.0", false);
    old["continuity_exports"] = json!([continuity_snapshot("SNP-01", vec![change_note("NOTE-01", "SCN-01")], vec![])]);
    let mut new = bible("1.1.0", false);
    new["continuity_exports"] = json!([continuity_snapshot("SNP-01", vec![], vec![])]);
    let findings = check_continuity_export(Some(&old), Some(&new), None);
    assert!(findings.iter().any(|f| f.status == Status::Fail
        && f.rule == "I-17"
        && f.message == "Change note dropped across export"), "{findings:?}");
}

#[test]
fn preserved_span_changed_without_map_fails() {
    let crosswalk = vec![json!({
        "source_span": span("SCN-01", 1), "target_span": span("SCN-01", 2), "status": "PRESERVED",
    })];
    let mut old = bible("1.1.0", false);
    old["continuity_exports"] = json!([continuity_snapshot("SNP-01", vec![], crosswalk.clone())]);
    let mut new = bible("1.1.0", false);
    new["continuity_exports"] = json!([continuity_snapshot("SNP-01", vec![], crosswalk)]);
    let findings = check_continuity_export(Some(&old), Some(&new), None);
    assert!(findings.iter().any(|f| f.status == Status::Fail
        && f.rule == "I-11"
        && f.message == "PRESERVED span changed without a transformation map"), "{findings:?}");
}