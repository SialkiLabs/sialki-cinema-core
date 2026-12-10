//! Clean room tests for I-18 routing: handoff token budget, bounded DAG
//! traversal and the routing manifest contract admission boundary.

mod common;

use serde_json::{json, Value};
use sialki_kernel::canonical::parse_ijson;
use sialki_kernel::gates::report::Status;
use sialki_kernel::gates::routing::{
    check_dag, check_handoff_token_budget, check_routing_manifest, APPROVED_FILE_SET_SHA256,
    APPROVED_ROUTING_SHA256,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn manifest_fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/golden-083c784/02_CORE_KERNEL/contracts/SKILL_ROUTING_MANIFEST.json");
    let text = std::fs::read_to_string(path).unwrap();
    parse_ijson(&text).unwrap()
}

fn manifest_raw() -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/golden-083c784/02_CORE_KERNEL/contracts/SKILL_ROUTING_MANIFEST.json");
    std::fs::read(path).unwrap()
}

fn dag(edges: &[(&str, &[&str])]) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (source, targets) in edges {
        let entry = out.entry(source.to_string()).or_default();
        for target in *targets {
            entry.insert(target.to_string());
        }
    }
    out
}

#[test]
fn installation_owned_pins_are_the_approved_phase_2e_constants() {
    assert_eq!(
        APPROVED_ROUTING_SHA256,
        "377b0a270eb6bbe4259bb17a93599189c9394ba5cd82f53007795dd9320cdc1c"
    );
    assert_eq!(
        APPROVED_FILE_SET_SHA256,
        "146c88a61859e03b078b27d7eabc7c36bb001b8a1731c6137cc260ca49690337"
    );
}

#[test]
fn handoff_without_tokenizer_blocks() {
    let findings = check_handoff_token_budget("Dispatch the locked contract.", None);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, "I-18");
    assert_eq!(findings[0].status, Status::Blocked);
    assert_eq!(findings[0].evidence, vec!["tokenizer=unavailable"]);
}

#[test]
fn handoff_ascii_and_length_bounds_fail() {
    for bad in ["", "line\n", "caf\u{00e9}", &"x".repeat(150)] {
        let findings = check_handoff_token_budget(bad, None);
        assert_eq!(findings[0].status, Status::Fail, "input {bad:?}");
        assert_eq!(
            findings[0].message,
            "Handoff must contain exactly 1..149 printable ASCII bytes with no trailing newline"
        );
    }
}

#[test]
fn handoff_tokenizer_failure_blocks_with_error_name() {
    let tokenizer = |_text: &str| -> Result<usize, String> { Err("TokenizerError".to_string()) };
    let findings = check_handoff_token_budget("Dispatch now.", Some(&tokenizer));
    assert_eq!(findings[0].status, Status::Blocked);
    assert_eq!(findings[0].evidence, vec!["TokenizerError"]);
    assert_eq!(
        findings[0].message,
        "Actual host tokenizer failed; no estimated fallback is admitted"
    );
}

#[test]
fn handoff_measured_count_bounds_fail() {
    for count in [0usize, 150] {
        let tokenizer = move |_text: &str| -> Result<usize, String> { Ok(count) };
        let findings = check_handoff_token_budget("Dispatch now.", Some(&tokenizer));
        assert_eq!(findings[0].status, Status::Fail);
        assert_eq!(findings[0].evidence, vec![format!("token_count={count}")]);
    }
}

#[test]
fn handoff_valid_measurement_passes_both_bounds() {
    let tokenizer = |_text: &str| -> Result<usize, String> { Ok(7) };
    let handoff = "Dispatch the locked contract.";
    let findings = check_handoff_token_budget(handoff, Some(&tokenizer));
    assert_eq!(findings[0].status, Status::Pass);
    assert_eq!(
        findings[0].evidence,
        vec!["token_count=7".to_string(), format!("ascii_bytes={}", handoff.len())]
    );
}

#[test]
fn dag_empty_and_linear_pass() {
    assert!(check_dag(&dag(&[]), 64, "I-03").is_empty());
    assert!(check_dag(&dag(&[("a", &["b"]), ("b", &["c"]), ("c", &[])]), 64, "I-03").is_empty());
}

#[test]
fn dag_depth_bound_rejects() {
    let findings = check_dag(&dag(&[("a", &["b"]), ("b", &[])]), 1, "I-03");
    assert!(findings.is_empty());
    let findings = check_dag(&dag(&[("a", &["b"]), ("b", &["c"]), ("c", &[])]), 1, "I-03");
    assert_eq!(findings[0].status, Status::Fail);
    assert_eq!(
        findings[0].message,
        "Measured dependency depth exceeds configured maximum"
    );
}

#[test]
fn dag_invalid_depth_fails() {
    let findings = check_dag(&dag(&[]), 0, "I-03");
    assert_eq!(findings[0].status, Status::Fail);
    assert_eq!(findings[0].message, "Configured graph depth must be between 1 and 64");
    let findings = check_dag(&dag(&[]), 65, "I-03");
    assert_eq!(findings[0].status, Status::Fail);
}

#[test]
fn dag_self_edge_and_unresolved_edge_fail() {
    let findings = check_dag(&dag(&[("a", &["a"])]), 64, "I-03");
    assert_eq!(findings[0].status, Status::Fail);
    assert_eq!(findings[0].evidence, vec!["a"]);
    assert_eq!(findings[0].message, "Graph self-edge forms a cycle");
    let findings = check_dag(&dag(&[("a", &["ghost"])]), 64, "I-03");
    assert_eq!(findings[0].status, Status::Fail);
    assert_eq!(findings[0].evidence, vec!["ghost"]);
    assert_eq!(findings[0].message, "Graph edge is unresolved");
}

#[test]
fn dag_cycle_fails() {
    let findings = check_dag(&dag(&[("a", &["b"]), ("b", &["a"])]), 64, "I-03");
    assert_eq!(findings[0].status, Status::Fail);
    assert_eq!(findings[0].message, "Whole graph contains a cycle");
}

#[test]
fn routing_manifest_unavailable_blocks() {
    let dir = common::TempDir::new();
    let project = sialki_kernel::gates::containment::ProjectRoot::new("PRJ-TEST", dir.path()).unwrap();
    let findings = check_routing_manifest(None, &project, None);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Blocked);
    assert_eq!(findings[0].message, "Routing manifest is unavailable");
}

#[test]
fn routing_manifest_schema_violation_fails() {
    let dir = common::TempDir::new();
    let project = sialki_kernel::gates::containment::ProjectRoot::new("PRJ-TEST", dir.path()).unwrap();
    let findings = check_routing_manifest(Some(&json!({})), &project, None);
    assert_eq!(findings[0].status, Status::Fail);
    assert_eq!(
        findings[0].message,
        "Routing manifest violates the closed roster/correlation/budget contract"
    );
    assert!(!findings[0].evidence.is_empty());
    assert!(findings[0].evidence.len() <= 8);
}

#[test]
fn routing_manifest_missing_contract_bytes_block() {
    let dir = common::TempDir::new();
    let project = sialki_kernel::gates::containment::ProjectRoot::new("PRJ-TEST", dir.path()).unwrap();
    let manifest = manifest_fixture();
    let findings = check_routing_manifest(Some(&manifest), &project, None);
    assert_eq!(findings[0].status, Status::Blocked);
    assert_eq!(
        findings[0].message,
        "Actual authored routing input is unreadable or not contained"
    );
}

#[test]
fn routing_manifest_tampered_raw_bytes_fail_pin() {
    let dir = common::TempDir::new();
    let project = sialki_kernel::gates::containment::ProjectRoot::new("PRJ-TEST", dir.path()).unwrap();
    let manifest = manifest_fixture();
    for row in manifest["skills"].as_array().unwrap() {
        let slug = row["slug"].as_str().unwrap();
        let path = dir.path().join(format!("02_CUSTOM_SKILLS_DRAFT/{slug}/SKILL.md"));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"---\nname: x\n---\n# x\n").unwrap();
    }
    let mut raw = manifest_raw();
    raw.push(b'\n');
    let findings = check_routing_manifest(Some(&manifest), &project, Some(&raw));
    let pin = findings
        .iter()
        .find(|f| f.message == "Actual routing bytes differ from the approved exact roster/contract pin")
        .expect("pin failure");
    assert_eq!(pin.status, Status::Fail);
}

#[test]
fn routing_manifest_approved_bytes_block_on_absent_authored_tree() {
    let dir = common::TempDir::new();
    let project = sialki_kernel::gates::containment::ProjectRoot::new("PRJ-TEST", dir.path()).unwrap();
    let manifest = manifest_fixture();
    let raw = manifest_raw();
    let findings = check_routing_manifest(Some(&manifest), &project, Some(&raw));
    assert!(findings.iter().all(|f| f.status != Status::Fail));
    let blocked = findings
        .iter()
        .find(|f| f.message == "Actual authored routing input is unreadable or not contained")
        .expect("authored tree boundary");
    assert_eq!(blocked.status, Status::Blocked);
}