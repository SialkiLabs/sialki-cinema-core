//! Clean room tests for the I-02 digest gate.

mod common;

use serde_json::json;
use sialki_kernel::canonical::{sha256_bytes, sha256_canonical};
use sialki_kernel::gates::digests::check_digests;
use sialki_kernel::gates::report::Status;

#[test]
fn valid_envelope_with_matching_bytes_passes() {
    let content = br#"{"hello":"world"}"#;
    let env = common::envelope("ART-01", "content/a.json", content, "research");
    let findings = check_digests(&env, None, Some(content));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Pass);
    assert_eq!(findings[0].rule, "I-02");
    assert_eq!(findings[0].evidence.len(), 2);
}

#[test]
fn empty_envelope_blocked() {
    let findings = check_digests(&json!({}), None, None);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Blocked);
}

#[test]
fn malformed_digest_fails() {
    let content = b"x";
    let mut env = common::envelope("ART-01", "content/a.json", content, "research");
    env["content_sha256"] = json!("XYZ");
    let findings = check_digests(&env, None, Some(content));
    assert!(findings.iter().any(|f| f.status == Status::Fail
        && f.message == "Missing or malformed SHA-256"
        && f.evidence == vec!["content_sha256".to_string()]));
}

#[test]
fn content_digest_mismatch_fails_with_actual() {
    let content = b"x";
    let env = common::envelope("ART-01", "content/a.json", content, "research");
    let findings = check_digests(&env, None, Some(b"y"));
    let expected = format!("actual={}", sha256_bytes(b"y"));
    assert!(findings.iter().any(|f| f.status == Status::Fail
        && f.message == "Content SHA-256 digest mismatch"
        && f.evidence.first().map(String::as_str) == Some(expected.as_str())));
}

#[test]
fn missing_bytes_without_root_blocked() {
    let content = b"x";
    let env = common::envelope("ART-01", "content/a.json", content, "research");
    let findings = check_digests(&env, None, None);
    assert!(findings.iter().any(|f| f.status == Status::Blocked
        && f.message == "Content bytes or contained pointer unavailable"));
}

#[test]
fn unsorted_dependencies_fail() {
    let deps = json!([{"z": 1}, {"a": 1}]);
    let content = b"x";
    let mut env = common::envelope("ART-01", "content/a.json", content, "research");
    env["dependencies"] = deps.clone();
    env["dependency_manifest_sha256"] = json!(sha256_canonical(&deps).unwrap());
    let findings = check_digests(&env, None, Some(content));
    assert!(findings.iter().any(|f| f.status == Status::Fail
        && f.message == "Dependency entries are unsorted or duplicated"));
}

#[test]
fn duplicate_dependencies_fail() {
    let deps = json!([{"a": 1}, {"a": 1}]);
    let content = b"x";
    let mut env = common::envelope("ART-01", "content/a.json", content, "research");
    env["dependencies"] = deps.clone();
    env["dependency_manifest_sha256"] = json!(sha256_canonical(&deps).unwrap());
    let findings = check_digests(&env, None, Some(content));
    assert!(findings.iter().any(|f| f.status == Status::Fail
        && f.message == "Dependency entries are unsorted or duplicated"));
}

#[test]
fn dependency_manifest_mismatch_fails() {
    let deps = json!([{"a": 1}]);
    let content = b"x";
    let mut env = common::envelope("ART-01", "content/a.json", content, "research");
    env["dependencies"] = deps;
    env["dependency_manifest_sha256"] = json!("0".repeat(64));
    let findings = check_digests(&env, None, Some(content));
    assert!(findings.iter().any(|f| f.status == Status::Fail
        && f.message == "Dependency manifest canonical SHA-256 mismatch"));
}

#[test]
fn non_array_dependencies_fail() {
    let content = b"x";
    let mut env = common::envelope("ART-01", "content/a.json", content, "research");
    env["dependencies"] = json!({"not": "an array"});
    let findings = check_digests(&env, None, Some(content));
    assert!(findings.iter().any(|f| f.status == Status::Fail
        && f.message == "Dependency manifest must be an explicit array"));
}

#[test]
fn contained_read_passes_and_escape_blocks() {
    let content = br#"{"hello":"world"}"#;
    let env = common::envelope("ART-01", "content/a.json", content, "research");
    let fixture = common::IndexedFixture::new();
    fixture.content("content/a.json", content);
    let findings = check_digests(&env, Some(&fixture.root), None);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Pass);

    let mut escaping = env.clone();
    escaping["content_path"] = json!("../outside.json");
    let findings = check_digests(&escaping, Some(&fixture.root), None);
    assert!(findings.iter().any(|f| f.status == Status::Blocked
        && f.message == "Content pointer rejected or unreadable"));
}