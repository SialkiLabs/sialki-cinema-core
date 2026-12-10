//! Clean room I-14 lifecycle readiness orchestrator exit 0/2/3 behavior.

mod common;

use common::{bible, indexed_bible};
use serde_json::json;
use sialki_kernel::gates::bible::check_bible_readiness;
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
fn none_is_blocked() {
    assert_eq!(verdict(&check_bible_readiness(None, None)), "BLOCKED");
}

#[test]
fn unclosed_empty_dictionary_fails() {
    assert_eq!(verdict(&check_bible_readiness(Some(&json!({})), None)), "FAIL");
}

#[test]
fn development_populated_passes_with_admitted_context() {
    let mut candidate = bible("1.1.0", false);
    let (fixture, _subject) = indexed_bible(&mut candidate);
    let context = fixture.load(true);
    let findings = check_bible_readiness(Some(&candidate), context.as_ref());
    assert_eq!(verdict(&findings), "PASS", "{findings:?}");
}

#[test]
fn locked_bible_without_resolved_locks_blocks() {
    let mut candidate = bible("1.1.0", false);
    candidate["status"] = json!("LOCKED");
    candidate["approval_ids"] = json!(["APR-MISSING"]);
    let (fixture, _subject) = indexed_bible(&mut candidate);
    let context = fixture.load(true);
    let findings = check_bible_readiness(Some(&candidate), context.as_ref());
    assert_eq!(verdict(&findings), "BLOCKED", "{findings:?}");
    assert!(findings.iter().any(|f| f.message == "Bible approval is not uniquely resolved"));
    assert!(findings.iter().any(|f| f.message == "Exact referenced visual canon revision is missing; an approval ID is not a visual lock"));
}