//! Golden oracle fixture coverage: byte integrity against MANIFEST.sha256,
//! I-JSON parseability of every JSON fixture, and gate behavior on the two
//! frozen Fountain preflight fixtures.

use sialki_kernel::canonical::parse_ijson;
use sialki_kernel::gates::report::{build_report, CandidatePin, Finding, ReportRequest};
use sialki_kernel::gates::runner::run_script_bytes;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn golden_root() -> PathBuf {
    repo_root().join("testdata/golden-083c784")
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn manifest_entries() -> Vec<(String, PathBuf)> {
    let manifest = std::fs::read_to_string(golden_root().join("MANIFEST.sha256")).unwrap();
    let mut entries = Vec::new();
    for line in manifest.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(fields.len(), 3, "manifest line: {line}");
        entries.push((fields[0].to_string(), repo_root().join(fields[2])));
    }
    entries
}

fn report(checks: Vec<Finding>, candidate: CandidatePin) -> serde_json::Value {
    build_report(&ReportRequest {
        project_id: "PRJ-GOLDEN".to_string(),
        subcommand: "script".to_string(),
        started_at: "2026-01-01T00:00:00Z".to_string(),
        finished_at: "2026-01-01T00:00:01Z".to_string(),
        candidate: Some(candidate),
        checks,
        strict: false,
    })
    .unwrap()
}

#[test]
fn manifest_lists_eighteen_frozen_fixtures() {
    assert_eq!(manifest_entries().len(), 18);
}

#[test]
fn every_golden_fixture_matches_manifest_digest() {
    for (expected, path) in manifest_entries() {
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path:?}: {e}"));
        assert_eq!(sha256_hex(&bytes), expected, "digest mismatch for {path:?}");
    }
}

#[test]
fn every_json_fixture_is_valid_ijson() {
    for (_, path) in manifest_entries() {
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        parse_ijson(&text).unwrap_or_else(|e| panic!("I-JSON parse {path:?}: {e}"));
    }
}

#[test]
fn clean_fountain_fixture_passes_preflight() {
    let raw = std::fs::read(
        golden_root()
            .join("03_DETERMINISTIC_HOOKS/tests/fixtures/fountain/preflight_clean.fountain"),
    )
    .unwrap();
    let out = run_script_bytes(&raw, "fountain").unwrap();
    let value = report(out.checks, out.candidate);
    assert_eq!(value["exit_code"], 0);
    let emdash = value["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["rule"] == "LINT-EMDASH-001")
        .unwrap();
    assert_eq!(emdash["status"], "PASS");
}

#[test]
fn emdash_fountain_fixture_fails_preflight() {
    let raw = std::fs::read(
        golden_root()
            .join("03_DETERMINISTIC_HOOKS/tests/fixtures/fountain/preflight_emdash.fountain"),
    )
    .unwrap();
    let out = run_script_bytes(&raw, "fountain").unwrap();
    let value = report(out.checks, out.candidate);
    assert_eq!(value["exit_code"], 2);
    let emdash = value["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["rule"] == "LINT-EMDASH-001")
        .unwrap();
    assert_eq!(emdash["status"], "FAIL");
}