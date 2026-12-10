//! Clean room I-15 discriminated format truth.

mod common;

use common::{bible, indexed_bible};
use serde_json::json;
use sialki_kernel::canonical::{sha256_bytes, sha256_canonical};
use sialki_kernel::gates::formats::check_format_truth;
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
    assert_eq!(verdict(&check_format_truth(Some(&json!({})), None)), "FAIL");
}

#[test]
fn none_is_blocked() {
    assert_eq!(verdict(&check_format_truth(None, None)), "BLOCKED");
}

#[test]
fn development_empty_passes() {
    assert_eq!(verdict(&check_format_truth(Some(&bible("1.1.0", true)), None)), "PASS");
}

#[test]
fn populated_feature_passes_with_admitted_context() {
    let mut candidate = bible("1.1.0", false);
    let (fixture, _subject) = indexed_bible(&mut candidate);
    let context = fixture.load(true);
    assert_eq!(verdict(&check_format_truth(Some(&candidate), context.as_ref())), "PASS");
}

#[test]
fn commercial_hybrid_without_brand_or_variant_approval_blocks() {
    let mut candidate = bible("1.1.0", false);
    candidate["format"] = json!("commercial_hybrid");
    candidate["commercial"] = json!({
        "brief_revision": {
            "project_id": "PRJ-TEST", "artifact_id": "ART-BRIEF", "revision_id": "REV-BRIEF",
            "content_sha256": sha256_bytes(b"brief"),
            "dependency_manifest_sha256": sha256_canonical(&json!([])).unwrap(),
        },
        "claims": [],
        "variants": [{
            "variant_id": "VAR-01",
            "duration": {"frames": 24, "frame_rate": {"numerator": 24, "denominator": 1}},
            "aspect_ratio": "16:9", "territories": ["WORLDWIDE"], "language": "en",
            "approval_ids": [],
        }],
        "brand_approval_ids": [],
    });
    let (fixture, _subject) = indexed_bible(&mut candidate);
    let context = fixture.load(true);
    let findings = check_format_truth(Some(&candidate), context.as_ref());
    assert_eq!(verdict(&findings), "BLOCKED", "{findings:?}");
    assert!(findings.iter().any(|f| f.message == "Commercial variants require exact brand approval"));
    assert!(findings.iter().any(|f| f.message == "Commercial variant lacks exact legal/brand approval"));
    assert!(findings.iter().any(|f| f.message == "Commercial brief exact content is unresolved"));
}