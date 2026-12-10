//! Clean room tests for the script preflight and interchange runners.
//!
//! These bind the exact source bytes into the candidate pin, assemble the
//! oracle check sequence, and exercise exit precedence through build_report.

use sialki_kernel::canonical::canonicalize;
use sialki_kernel::gates::containment::{ContainmentError, ProjectRoot};
use sialki_kernel::gates::fountain::fountain_lint_profile;
use sialki_kernel::gates::paginator::pagination_profile;
use sialki_kernel::gates::report::{build_report, verify_report_integrity, ReportRequest, Status};
use sialki_kernel::gates::runner::{
    format_for_path, run_interchange, run_interchange_bytes, run_script, run_script_bytes,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MATCHED_FOUNTAIN: &[u8] = b"INT. ROOM - DAY\n\nA enters.\n\n> CUT TO:\n";
const MINIMAL_FDX: &[u8] = concat!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
    "<FinalDraft Type=\"Screenplay\" Version=\"5\">\n<Content>\n",
    "<Paragraph Type=\"Scene Heading\"><Text>INT. ROOM - DAY</Text></Paragraph>\n",
    "<Paragraph Type=\"Action\"><Text>A enters.</Text></Paragraph>\n",
    "<Paragraph Type=\"Transition\"><Text>CUT TO:</Text></Paragraph>\n",
    "</Content>\n</FinalDraft>\n",
)
.as_bytes();
const EVIL_FDX: &[u8] = concat!(
    "<?xml version=\"1.0\"?>\n",
    "<!DOCTYPE FinalDraft [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>\n",
    "<FinalDraft Type=\"Screenplay\" Version=\"5\"><Content>\n",
    "<Paragraph Type=\"Action\"><Text>&x;</Text></Paragraph>\n",
    "</Content></FinalDraft>\n",
)
.as_bytes();

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn canonical_sha256(value: &Value) -> String {
    sha256_hex(canonicalize(value).unwrap().as_bytes())
}

fn report(candidate: sialki_kernel::gates::report::CandidatePin, checks: Vec<sialki_kernel::gates::report::Finding>) -> Value {
    build_report(&ReportRequest {
        project_id: "PRJ-TEST".to_string(),
        subcommand: "script".to_string(),
        started_at: "2026-01-01T00:00:00Z".to_string(),
        finished_at: "2026-01-01T00:00:01Z".to_string(),
        candidate: Some(candidate),
        checks,
        strict: false,
    })
    .unwrap()
}

static COUNTER: AtomicU64 = AtomicU64::new(0);
struct TempDir(PathBuf);
impl TempDir {
    fn new() -> TempDir {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("sialki-runner-{}-{nanos}-{seq}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn script_runner_pass_binds_exact_bytes() {
    let out = run_script_bytes(MATCHED_FOUNTAIN, "fountain").unwrap();
    assert_eq!(out.candidate.artifact_id, "ART-SCRIPT-PREFLIGHT");
    assert_eq!(out.candidate.revision_id, "REV-SOURCE");
    assert_eq!(out.candidate.content_sha256, sha256_hex(MATCHED_FOUNTAIN));
    let manifest = canonical_sha256(&json!([fountain_lint_profile(), pagination_profile()]));
    assert_eq!(out.candidate.dependency_manifest_sha256, manifest);
    let value = report(out.candidate, out.checks);
    assert_eq!(value["exit_code"], 0);
    assert_eq!(value["result"], "PASS");
    let rules: Vec<&str> = value["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["rule"].as_str().unwrap())
        .collect();
    for rule in ["I-16", "LINT-CAMERA-001", "LINT-CAMERA-002", "LINT-EMDASH-001"] {
        assert!(rules.contains(&rule), "missing {rule}");
    }
    verify_report_integrity(&value).unwrap();
}

#[test]
fn script_runner_security_probe_is_definitive_fail() {
    let out = run_script_bytes(EVIL_FDX, "fdx").unwrap();
    let content_hash = out.candidate.content_sha256.clone();
    let value = report(out.candidate, out.checks);
    assert_eq!(value["exit_code"], 2);
    assert_eq!(value["result"], "VALIDATION_FAIL");
    let i16 = value["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["rule"] == "I-16")
        .unwrap();
    assert_eq!(i16["status"], "FAIL");
    let evidence: Vec<&str> = i16["evidence"].as_array().unwrap().iter().map(|e| e.as_str().unwrap()).collect();
    assert!(evidence.contains(&"FDX_SECURITY"));
    assert!(evidence.contains(&content_hash.as_str()));
}

#[test]
fn script_runner_unsupported_format_is_exit_two() {
    let err = run_script_bytes(MATCHED_FOUNTAIN, "sonnet").unwrap_err();
    assert_eq!(err.exit_code, 2);
    assert_eq!(err.reason, "UNSUPPORTED_FORMAT");
}

#[test]
fn interchange_matched_pair_passes_and_binds_source() {
    let out = run_interchange_bytes(MATCHED_FOUNTAIN, "fountain", MINIMAL_FDX, "fdx").unwrap();
    assert_eq!(out.candidate.artifact_id, "ART-INTERCHANGE");
    assert_eq!(out.candidate.revision_id, "REV-ROUNDTRIP");
    assert_eq!(out.candidate.content_sha256, sha256_hex(MATCHED_FOUNTAIN));
    let manifest = canonical_sha256(&json!([{"content_sha256": sha256_hex(MINIMAL_FDX)}]));
    assert_eq!(out.candidate.dependency_manifest_sha256, manifest);
    let value = report(out.candidate, out.checks);
    assert_eq!(value["exit_code"], 0);
    verify_report_integrity(&value).unwrap();
}

#[test]
fn interchange_loss_fails() {
    let longer = [MATCHED_FOUNTAIN, b"\nExtra action line.\n"].concat();
    let out = run_interchange_bytes(MATCHED_FOUNTAIN, "fountain", &longer, "fountain").unwrap();
    let value = report(out.candidate, out.checks);
    assert_eq!(value["exit_code"], 2);
    assert!(value["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["rule"] == "I-16" && c["status"] == "FAIL"));
}

#[test]
fn interchange_parse_error_binds_both_hashes() {
    let out = run_interchange_bytes(MATCHED_FOUNTAIN, "fountain", EVIL_FDX, "fdx").unwrap();
    let value = report(out.candidate, out.checks);
    assert_eq!(value["exit_code"], 2);
    let i16 = value["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["rule"] == "I-16")
        .unwrap();
    assert_eq!(i16["status"], "FAIL");
    let evidence: Vec<&str> = i16["evidence"].as_array().unwrap().iter().map(|e| e.as_str().unwrap()).collect();
    assert!(evidence.contains(&sha256_hex(MATCHED_FOUNTAIN).as_str()));
    assert!(evidence.contains(&sha256_hex(EVIL_FDX).as_str()));
    assert!(evidence.contains(&"FDX_SECURITY"));
}

#[test]
fn format_for_path_lowercase_suffix() {
    assert_eq!(format_for_path(Path::new("a.fountain")).unwrap(), "fountain");
    assert_eq!(format_for_path(Path::new("a.FDX")).unwrap(), "fdx");
    let err = format_for_path(Path::new("a.txt")).unwrap_err();
    assert_eq!(err.exit_code, 2);
    assert_eq!(err.reason, "UNSUPPORTED_FORMAT");
}

#[test]
fn record_appends_content_hash_once_preserving_order() {
    let out = run_script_bytes(MATCHED_FOUNTAIN, "fountain").unwrap();
    let hash = out.candidate.content_sha256.clone();
    for check in &out.checks {
        let occurrences = check.evidence.iter().filter(|e| **e == hash).count();
        assert_eq!(occurrences, 1, "rule {} hash not deduped", check.rule);
        assert_eq!(check.evidence.last().unwrap(), &hash);
    }
}

#[test]
fn path_level_runners_read_contained_bytes() {
    let dir = TempDir::new();
    let root = ProjectRoot::new("PRJ-TEST", dir.path()).unwrap();
    let script = dir.path().join("scene.fountain");
    std::fs::write(&script, MATCHED_FOUNTAIN).unwrap();
    let out = run_script(&script, "fountain", &root).unwrap();
    assert_eq!(out.candidate.content_sha256, sha256_hex(MATCHED_FOUNTAIN));

    let dst = dir.path().join("scene.fdx");
    std::fs::write(&dst, MINIMAL_FDX).unwrap();
    let out = run_interchange(&script, &dst, &root).unwrap();
    assert_eq!(out.candidate.content_sha256, sha256_hex(MATCHED_FOUNTAIN));
    let value = report(out.candidate, out.checks);
    assert_eq!(value["exit_code"], 0);

    let outside = TempDir::new();
    let escape = outside.path().join("escape.fountain");
    std::fs::write(&escape, MATCHED_FOUNTAIN).unwrap();
    let err = run_script(&escape, "fountain", &root).unwrap_err();
    assert_eq!(err.reason, "PATH_ESCAPE");
}

#[test]
fn script_runner_warn_alone_is_pass_strict_is_fail() {
    let interior = b"INT. ROOM - DAY\n\nJohn thinks about the war.\n";
    let out = run_script_bytes(interior, "fountain").unwrap();
    let lax = report(out.candidate.clone(), out.checks.clone());
    assert_eq!(lax["exit_code"], 0);
    let strict = build_report(&ReportRequest {
        project_id: "PRJ-TEST".to_string(),
        subcommand: "script".to_string(),
        started_at: "2026-01-01T00:00:00Z".to_string(),
        finished_at: "2026-01-01T00:00:01Z".to_string(),
        candidate: Some(out.candidate),
        checks: out.checks,
        strict: true,
    })
    .unwrap();
    assert_eq!(strict["exit_code"], 2);
    assert!(strict["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["rule"] == "LINT-CAMERA-001" && c["status"] == "FAIL"));
}

#[test]
fn containment_error_is_exit_three_by_default() {
    let err = ContainmentError::new("x", "PATH_ESCAPE");
    assert_eq!(err.exit_code, 3);
    let _ = Status::Pass;
}