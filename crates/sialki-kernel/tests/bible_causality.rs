//! Clean room I-12 scoped chronology and knowledge state closure.

mod common;

use common::{bible, indexed_bible};
use serde_json::json;
use sialki_kernel::gates::causality::check_causality;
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

fn edge(from: &str, to: &str) -> serde_json::Value {
    json!({"from_event_id": from, "to_event_id": to, "relation": "CAUSES",
           "evidence_ids": [], "explanation": "Local test"})
}

#[test]
fn unclosed_empty_dictionary_fails() {
    assert_eq!(verdict(&check_causality(Some(&json!({})), None)), "FAIL");
}

#[test]
fn none_is_blocked() {
    assert_eq!(verdict(&check_causality(None, None)), "BLOCKED");
}

#[test]
fn development_empty_passes() {
    assert_eq!(verdict(&check_causality(Some(&bible("1.1.0", true)), None)), "PASS");
}

#[test]
fn populated_bible_passes_with_admitted_context() {
    let mut candidate = bible("1.1.0", false);
    let (fixture, _subject) = indexed_bible(&mut candidate);
    let context = fixture.load(true);
    assert_eq!(verdict(&check_causality(Some(&candidate), context.as_ref())), "PASS");
}

#[test]
fn cause_after_result_fails() {
    let mut candidate = bible("1.1.0", false);
    candidate["causality_edges"] = json!([edge("EVT-02", "EVT-01")]);
    let (fixture, _subject) = indexed_bible(&mut candidate);
    let context = fixture.load(true);
    let findings = check_causality(Some(&candidate), context.as_ref());
    assert_eq!(verdict(&findings), "FAIL");
    assert!(findings.iter().any(|f| f.message == "Cause must be strictly available before its result"));
}

#[test]
fn cyclic_graph_fails() {
    let mut candidate = bible("1.1.0", false);
    candidate["causality_edges"] = json!([edge("EVT-01", "EVT-02"), edge("EVT-02", "EVT-01")]);
    let (fixture, _subject) = indexed_bible(&mut candidate);
    let context = fixture.load(true);
    let findings = check_causality(Some(&candidate), context.as_ref());
    assert!(findings.iter().any(|f| f.message == "Causal graph is cyclic"));
}

#[test]
fn undeclared_causal_event_fails() {
    let mut candidate = bible("1.1.0", false);
    candidate["causality_edges"] = json!([edge("EVT-01", "EVT-GHOST")]);
    let (fixture, _subject) = indexed_bible(&mut candidate);
    let context = fixture.load(true);
    let findings = check_causality(Some(&candidate), context.as_ref());
    assert!(findings.iter().any(|f| f.message == "Causal edge refers to undeclared event"));
}