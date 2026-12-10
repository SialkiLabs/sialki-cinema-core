//! Clean room I-16 exact frame/field/anchor closure and timing registers.

mod common;

use common::{bible, board, indexed_bible};
use serde_json::json;
use sialki_kernel::gates::report::{Finding, Status};
use sialki_kernel::gates::timing::check_timing_and_closure;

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
fn unclosed_empty_dictionary_fails() {
    assert_eq!(verdict(&check_timing_and_closure(Some(&json!({})), None)), "FAIL");
}

#[test]
fn none_is_blocked() {
    assert_eq!(verdict(&check_timing_and_closure(None, None)), "BLOCKED");
}

#[test]
fn development_empty_passes() {
    assert_eq!(verdict(&check_timing_and_closure(Some(&bible("1.1.0", true)), None)), "PASS");
}

#[test]
fn populated_feature_passes_with_admitted_context() {
    let mut candidate = bible("1.1.0", false);
    let (fixture, _subject) = indexed_bible(&mut candidate);
    let context = fixture.load(true);
    assert_eq!(verdict(&check_timing_and_closure(Some(&candidate), context.as_ref())), "PASS");
}

#[test]
fn duplicate_scene_shot_owner_fails() {
    let mut candidate = bible("1.1.0", false);
    candidate["scenes"][0]["shot_ids"] = json!(["SHT-01"]);
    candidate["scenes"][1]["shot_ids"] = json!(["SHT-01"]);
    let (fixture, _subject) = indexed_bible(&mut candidate);
    let context = fixture.load(true);
    let findings = check_timing_and_closure(Some(&candidate), context.as_ref());
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(findings.iter().any(|f| f.message == "Shot ID has multiple scene owners"));
}

#[test]
fn v11_storyboard_sequence_gap_fails() {
    let mut candidate = bible("1.1.0", false);
    candidate["track_policy"]["ai"] = json!("IN_SCOPE");
    candidate["scenes"][0]["shot_ids"] = json!(["SHT-01"]);
    candidate["scenes"][1]["shot_ids"] = json!(["SHT-02"]);
    let mut second = board(1, true);
    second["sequence_index"] = json!(5);
    candidate["storyboards"] = json!([board(0, true), second]);
    let (fixture, _subject) = indexed_bible(&mut candidate);
    let context = fixture.load(true);
    let findings = check_timing_and_closure(Some(&candidate), context.as_ref());
    assert!(
        findings.iter().any(|f| f.status == Status::Fail
            && f.message == "v1.1 storyboard sequence must be a contiguous ordered zero-based register"),
        "{findings:?}"
    );
}