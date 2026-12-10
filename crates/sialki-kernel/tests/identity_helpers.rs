//! Clean room tests for the I-01 identity helpers used by admission gates.

mod common;

use serde_json::{json, Value};
use sialki_kernel::gates::context::load_decision_context;
use sialki_kernel::gates::identity::{
    check_revision_reference, revision_key, revision_pointer, validate_id_prefix, walk_nodes,
    REVISION_FIELDS,
};
use sialki_kernel::gates::report::{Finding, Status};

fn populated(authenticated: bool) -> (common::IndexedFixture, Value) {
    let mut fixture = common::IndexedFixture::new();
    let content = br#"{"note":"source"}"#;
    fixture.content("content/a.json", content);
    let env = common::envelope("ART-01", "content/a.json", content, "research");
    fixture.add("records/art-01.json", env.clone(), false);
    fixture.write_context(authenticated, json!({}));
    (fixture, env)
}

fn single(findings: &[Finding], status: Status, message: &str) {
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].status, status);
    assert_eq!(findings[0].message, message);
}

#[test]
fn revision_pointer_extracts_exact_five_fields() {
    let (_, env) = populated(true);
    let pointer = revision_pointer(&env).unwrap();
    let keys: Vec<&str> = pointer.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(keys, REVISION_FIELDS);
    assert_eq!(pointer["artifact_id"], json!("ART-01"));
    let mut partial = env.clone();
    partial.as_object_mut().unwrap().remove("revision_id");
    assert!(revision_pointer(&partial).is_none());
}

#[test]
fn revision_key_is_order_stable() {
    let (_, env) = populated(true);
    let pointer = revision_pointer(&env).unwrap();
    let key = revision_key(&pointer).unwrap();
    assert_eq!(key[0], "PRJ-TEST");
    assert_eq!(key[1], "ART-01");
    assert_eq!(key[2], "REV-01");
    let mut reordered = serde_json::Map::new();
    for field in REVISION_FIELDS.iter().rev() {
        reordered.insert((*field).to_string(), pointer[*field].clone());
    }
    assert_eq!(
        revision_key(&Value::Object(reordered)).unwrap(),
        key
    );
}

#[test]
fn id_prefix_validation() {
    assert!(validate_id_prefix("ART-01"));
    assert!(validate_id_prefix("PRJ-TEST"));
    assert!(validate_id_prefix("WRK-a_1"));
    assert!(!validate_id_prefix("art-01"));
    assert!(!validate_id_prefix("FOO-01"));
    assert!(!validate_id_prefix("ART-"));
    assert!(!validate_id_prefix("ART"));
    assert!(!validate_id_prefix(&format!("ART-{}", "a".repeat(97))));
}

#[test]
fn walk_nodes_reports_paths_and_slots() {
    let value = json!({"scenes": [{"scene_id": "SCN-01"}], "note": "x"});
    let nodes = walk_nodes(&value).unwrap();
    let paths: Vec<(&str, &str)> = nodes
        .iter()
        .map(|(_, path, slot)| (path.as_str(), slot.as_str()))
        .collect();
    assert!(paths.contains(&("", "")));
    assert!(paths.contains(&("/scenes", "scenes")));
    assert!(paths.contains(&("/scenes/0", "scenes")));
    assert!(paths.contains(&("/scenes/0/scene_id", "scene_id")));
    assert!(paths.contains(&("/note", "note")));
    assert_eq!(nodes.len(), 5);
}

#[test]
fn walk_nodes_enforces_depth_bound() {
    let mut value = json!(0);
    for _ in 0..70 {
        value = json!({"next": value});
    }
    assert!(walk_nodes(&value).is_err());
}

#[test]
fn walk_nodes_enforces_node_bound() {
    let value = Value::Array(vec![json!(0); 250_000]);
    assert!(walk_nodes(&value).is_err());
    let ok = Value::Array(vec![json!(0); 1000]);
    assert_eq!(walk_nodes(&ok).unwrap().len(), 1001);
}

#[test]
fn malformed_reference_fails_closed() {
    let (_, env) = populated(true);
    let mut pointer = revision_pointer(&env).unwrap();
    pointer.as_object_mut().unwrap().remove("revision_id");
    let findings = check_revision_reference(&pointer, None, "I-01", None, None);
    single(
        &findings,
        Status::Fail,
        "Revision reference must have the exact five closed identity fields",
    );
    let mut extended = revision_pointer(&env).unwrap();
    extended["extra"] = json!(1);
    let findings = check_revision_reference(&extended, None, "I-01", None, None);
    single(
        &findings,
        Status::Fail,
        "Revision reference must have the exact five closed identity fields",
    );
}

#[test]
fn wrong_identity_family_fails() {
    let (_, env) = populated(true);
    let mut pointer = revision_pointer(&env).unwrap();
    pointer["project_id"] = json!("ART-01");
    let findings = check_revision_reference(&pointer, None, "I-01", None, None);
    single(
        &findings,
        Status::Fail,
        "Revision reference has a wrong identity family",
    );
}

#[test]
fn missing_context_blocks() {
    let (_, env) = populated(true);
    let pointer = revision_pointer(&env).unwrap();
    let findings = check_revision_reference(&pointer, None, "I-14", None, None);
    single(
        &findings,
        Status::Blocked,
        "Independent indexed context is unavailable",
    );
    assert_eq!(findings[0].rule, "I-14");
    assert_eq!(findings[0].evidence, vec!["ART-01"]);
}

#[test]
fn cross_project_reference_fails() {
    let (fixture, env) = populated(true);
    let context = load_decision_context(&fixture.root, &fixture.installation, None)
        .unwrap()
        .unwrap();
    let mut pointer = revision_pointer(&env).unwrap();
    pointer["project_id"] = json!("PRJ-OTHER");
    let findings = check_revision_reference(&pointer, Some(&context), "I-01", None, None);
    single(
        &findings,
        Status::Fail,
        "Cross-project reference is forbidden",
    );
}

#[test]
fn dangling_reference_fails_when_complete_blocks_when_not() {
    let (fixture, env) = populated(true);
    let context = load_decision_context(&fixture.root, &fixture.installation, None)
        .unwrap()
        .unwrap();
    let mut pointer = revision_pointer(&env).unwrap();
    pointer["content_sha256"] = json!("0".repeat(64));
    let findings = check_revision_reference(&pointer, Some(&context), "I-01", None, None);
    single(
        &findings,
        Status::Fail,
        "Dangling, ambiguous or digest-mismatched exact revision reference",
    );
    assert_eq!(findings[0].evidence, vec!["ART-01", "REV-01"]);

    fixture.write_context(false, json!({}));
    let incomplete = load_decision_context(&fixture.root, &fixture.installation, None)
        .unwrap()
        .unwrap();
    let findings = check_revision_reference(&pointer, Some(&incomplete), "I-01", None, None);
    single(
        &findings,
        Status::Blocked,
        "Dangling, ambiguous or digest-mismatched exact revision reference",
    );
}

#[test]
fn valid_reference_passes_and_slot_mismatch_fails() {
    let (fixture, env) = populated(true);
    let context = load_decision_context(&fixture.root, &fixture.installation, None)
        .unwrap()
        .unwrap();
    let pointer = revision_pointer(&env).unwrap();
    assert!(check_revision_reference(&pointer, Some(&context), "I-01", None, None).is_empty());
    assert!(
        check_revision_reference(&pointer, Some(&context), "I-01", Some(&["research"]), Some("feature"))
            .is_empty()
    );
    let findings = check_revision_reference(
        &pointer,
        Some(&context),
        "I-01",
        Some(&["script"]),
        None,
    );
    single(
        &findings,
        Status::Fail,
        "Resolved revision kind or format does not match its pointer slot",
    );
    let findings = check_revision_reference(
        &pointer,
        Some(&context),
        "I-01",
        None,
        Some("documentary"),
    );
    single(
        &findings,
        Status::Fail,
        "Resolved revision kind or format does not match its pointer slot",
    );
}