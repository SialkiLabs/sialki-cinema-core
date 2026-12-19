//! Declaration aware identity resolution against admitted project evidence.

mod common;

use common::{envelope, pointer, IndexedFixture};
use serde_json::{json, Value};
use sialki_kernel::canonical::{canonicalize, sha256_canonical};
use sialki_kernel::gates::context::{load_decision_context, DecisionContext};
use sialki_kernel::gates::identity::check_identity;
use sialki_kernel::gates::report::Status;

fn add(fixture: &mut IndexedFixture, name: &str, payload: Value, kind: &str) -> Value {
    let raw = canonicalize(&payload).unwrap();
    let path = format!("{name}-content.json");
    fixture.content(&path, raw.as_bytes());
    let record = envelope(name, &path, raw.as_bytes(), kind);
    fixture.add(&format!("{name}.json"), record.clone(), false);
    record
}

fn load(fixture: &IndexedFixture, authenticated: bool, complete: bool) -> Option<DecisionContext> {
    fixture.write_context(authenticated, json!({"graph_complete": complete}));
    load_decision_context(&fixture.root, &fixture.installation, None).unwrap()
}

fn verdict(findings: &[sialki_kernel::gates::report::Finding]) -> &'static str {
    if findings.iter().any(|row| row.status == Status::Blocked) {
        "BLOCKED"
    } else if findings.iter().any(|row| row.status == Status::Fail) {
        "FAIL"
    } else {
        "PASS"
    }
}

#[test]
fn repeated_exact_references_are_not_duplicate_declarations() {
    let mut fixture = IndexedFixture::new();
    let source = add(&mut fixture, "ART-SOURCE", json!({}), "research");
    let candidate = add(
        &mut fixture,
        "ART-CHILD",
        json!({"input_revisions": [pointer(&source)], "subject": pointer(&source)}),
        "research",
    );
    let context = fixture.load(true).unwrap();
    assert_eq!(verdict(&check_identity(&candidate, Some(&context))), "PASS");
}

#[test]
fn independent_complete_index_is_required() {
    for (authenticated, complete) in [(false, true), (true, false)] {
        let mut fixture = IndexedFixture::new();
        let candidate = add(&mut fixture, "ART-ONE", json!({}), "research");
        let context = load(&fixture, authenticated, complete).unwrap();
        assert_eq!(
            verdict(&check_identity(&candidate, Some(&context))),
            "BLOCKED"
        );
    }
}

#[test]
fn incomplete_candidates_never_certify() {
    for candidate in [
        json!({}),
        json!({"artifact_id": "ART-ONE"}),
        json!({"model_id": "gemini"}),
    ] {
        assert_eq!(verdict(&check_identity(&candidate, None)), "BLOCKED");
    }
}

#[test]
fn exact_semantic_reference_failures_are_rejected() {
    for mutation in [
        "digest",
        "project",
        "dangling",
        "anchor",
        "prefix",
        "duplicate",
        "participant",
    ] {
        let mut fixture = IndexedFixture::new();
        let source = add(&mut fixture, "ART-SOURCE", json!({}), "research");
        let mut reference = pointer(&source);
        let mut payload = json!({"subject": reference.clone()});
        match mutation {
            "digest" => reference["dependency_manifest_sha256"] = json!("a".repeat(64)),
            "project" => reference["project_id"] = json!("PRJ-OTHER"),
            "dangling" => reference["artifact_id"] = json!("ART-MISSING"),
            _ => {}
        }
        match mutation {
            "digest" | "project" | "dangling" => payload["subject"] = reference,
            "anchor" => {
                payload = json!({"anchors": [{
                    "anchor_id": "ART-OTHER", "role": "prop", "revision": reference,
                    "rights_record_id": "RGT-01",
                }]})
            }
            "prefix" => payload = json!({"scenes": [{"scene_id": "CHR-01"}]}),
            "duplicate" => {
                payload = json!({"scenes": [{"scene_id": "SCN-01"}, {"scene_id": "SCN-01"}]})
            }
            "participant" => payload = json!({"crew_ids": ["HUM-01"]}),
            _ => unreachable!(),
        }
        let candidate = add(&mut fixture, "ART-CHILD", payload, "research");
        let context = fixture.load(true).unwrap();
        assert_eq!(
            verdict(&check_identity(&candidate, Some(&context))),
            "FAIL",
            "{mutation}"
        );
    }
}

#[test]
fn external_schema_strings_are_not_logical_identities() {
    let mut fixture = IndexedFixture::new();
    let candidate = add(
        &mut fixture,
        "ART-ONE",
        json!({
            "model_id": "gemini-3.8-flash",
            "provider_request_id": "vendor/request/42",
            "tokenizer_id": "host.v1",
        }),
        "research",
    );
    let context = fixture.load(true).unwrap();
    assert_eq!(verdict(&check_identity(&candidate, Some(&context))), "PASS");
}

#[test]
fn multiple_revisions_preserve_artifact_identity() {
    let mut fixture = IndexedFixture::new();
    let old = add(&mut fixture, "ART-ONE", json!({}), "research");
    let mut successor = old.clone();
    successor["revision_id"] = json!("REV-NEXT");
    fixture.add("next.json", successor, false);
    let context = fixture.load(true).unwrap();
    assert_eq!(verdict(&check_identity(&old, Some(&context))), "PASS");
}

#[test]
fn schema_alias_slots_retain_their_semantic_families() {
    for (slot, identity) in [
        ("story_day_id", "CHR-01"),
        ("factcheck_approval_id", "PRT-01"),
        ("participant_id", "HUM-01"),
    ] {
        let mut fixture = IndexedFixture::new();
        let candidate = add(&mut fixture, "ART-ONE", json!({slot: identity}), "research");
        let context = fixture.load(true).unwrap();
        assert_eq!(
            verdict(&check_identity(&candidate, Some(&context))),
            "FAIL",
            "{slot}"
        );
    }
}

#[test]
fn participant_references_must_resolve() {
    let mut fixture = IndexedFixture::new();
    let candidate = add(
        &mut fixture,
        "ART-ONE",
        json!({"crew_ids": ["PRT-MISSING"]}),
        "research",
    );
    let context = fixture.load(true).unwrap();
    assert_eq!(verdict(&check_identity(&candidate, Some(&context))), "FAIL");
}

#[test]
fn candidate_must_be_the_exact_unique_indexed_envelope() {
    let mut fixture = IndexedFixture::new();
    let candidate = add(&mut fixture, "ART-ONE", json!({}), "research");
    let context = fixture.load(true).unwrap();
    let mut changed = candidate;
    changed["revision_id"] = json!("REV-CHANGED");
    assert_eq!(verdict(&check_identity(&changed, Some(&context))), "FAIL");
}

#[test]
fn incomplete_or_extended_nested_revision_pointers_fail() {
    for reference in [
        json!({"project_id": "PRJ-TEST", "artifact_id": "ART-ONE", "revision_id": "REV-ONE"}),
        json!({
            "project_id": "PRJ-TEST", "artifact_id": "ART-ONE", "revision_id": "REV-ONE",
            "content_sha256": "a".repeat(64), "dependency_manifest_sha256": sha256_canonical(&json!([])).unwrap(),
            "extra": true,
        }),
    ] {
        let mut fixture = IndexedFixture::new();
        let candidate = add(
            &mut fixture,
            "ART-CHILD",
            json!({"subject": reference}),
            "research",
        );
        let context = fixture.load(true).unwrap();
        assert_eq!(verdict(&check_identity(&candidate, Some(&context))), "FAIL");
    }
}
