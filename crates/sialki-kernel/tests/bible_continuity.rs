//! Clean room I-13 object-local beat/custody chains and canon ranges.

mod common;

use common::{bible, indexed_bible, prop};
use serde_json::json;
use sialki_kernel::gates::continuity::check_continuity;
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
fn unclosed_empty_dictionary_fails() {
    assert_eq!(verdict(&check_continuity(Some(&json!({})), None)), "FAIL");
}

#[test]
fn none_is_blocked() {
    assert_eq!(verdict(&check_continuity(None, None)), "BLOCKED");
}

#[test]
fn development_empty_passes() {
    assert_eq!(verdict(&check_continuity(Some(&bible("1.1.0", true)), None)), "PASS");
}

#[test]
fn populated_bible_passes_with_admitted_context() {
    let mut candidate = bible("1.1.0", false);
    let (fixture, _subject) = indexed_bible(&mut candidate);
    let context = fixture.load(true);
    assert_eq!(verdict(&check_continuity(Some(&candidate), context.as_ref())), "PASS");
}

#[test]
fn complete_prop_chain_passes() {
    let mut candidate = bible("1.1.0", false);
    candidate["props"] = json!([prop("PRP-01")]);
    let (fixture, _subject) = indexed_bible(&mut candidate);
    let context = fixture.load(true);
    let findings = check_continuity(Some(&candidate), context.as_ref());
    assert_eq!(verdict(&findings), "PASS", "{findings:?}");
}

#[test]
fn consumed_prop_reuse_fails() {
    let mut candidate = bible("1.1.0", false);
    let mut object = prop("PRP-01");
    object["custody"][0]["consumed"] = json!(true);
    candidate["props"] = json!([object]);
    let (fixture, _subject) = indexed_bible(&mut candidate);
    let context = fixture.load(true);
    let findings = check_continuity(Some(&candidate), context.as_ref());
    assert!(findings.iter().any(|f| f.status == Status::Fail
        && f.message == "A consumed physical prop cannot be reused through a reset label"));
}

#[test]
fn prop_chain_without_payoff_fails() {
    let mut candidate = bible("1.1.0", false);
    let mut object = prop("PRP-01");
    object["beats"] = json!([object["beats"][0].clone(), object["beats"][1].clone()]);
    object["custody"] = json!([object["custody"][0].clone(), object["custody"][1].clone()]);
    candidate["props"] = json!([object]);
    let (fixture, _subject) = indexed_bible(&mut candidate);
    let context = fixture.load(true);
    let findings = check_continuity(Some(&candidate), context.as_ref());
    assert!(findings.iter().any(|f| f.message == "Prop chain has no payoff or evidenced deliberate closure"));
}