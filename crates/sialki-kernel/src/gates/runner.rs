//! CLI runners for clean room script preflight and round trip interchange.
//!
//! `script` parses and lints one Fountain/FDX source with source spans;
//! `interchange` classifies every element across two sources in both
//! directions. Any LOST element is FAIL under I-16; pagination is emitted
//! only as a declared ESTIMATE profile, never as measured runtime proof.

use crate::canonical::canonicalize;
use crate::gates::containment::{
    read_contained_bytes, verify_path_containment, ContainmentError, ProjectRoot,
    MAX_CONTAINED_BYTES,
};
use crate::gates::fdx::ingest_fdx;
use crate::gates::fountain::{
    fountain_lint_profile, lint_parsed, parse_fountain, ParseError, ParsedScript,
};
use crate::gates::paginator::{check_pagination, pagination_profile};
use crate::gates::report::{CandidatePin, Finding, Status};
use crate::gates::roundtrip::check_roundtrip;
use crate::journal::hex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct RunnerOutput {
    pub candidate: CandidatePin,
    pub checks: Vec<Finding>,
}

fn sha256_bytes(raw: &[u8]) -> String {
    hex(&Sha256::digest(raw))
}

fn sha256_canonical(value: &Value) -> String {
    let canonical = canonicalize(value).expect("dependency manifest is canonicalizable");
    hex(&Sha256::digest(canonical.as_bytes()))
}

fn validate_format(source_format: &str) -> Result<(), ContainmentError> {
    if source_format == "fountain" || source_format == "fdx" {
        Ok(())
    } else {
        Err(ContainmentError::with_exit(
            &format!("Unsupported screenplay format: {source_format}"),
            2,
            "UNSUPPORTED_FORMAT",
        ))
    }
}

fn parse_known(raw: &[u8], source_format: &str) -> Result<ParsedScript, ParseError> {
    if source_format == "fountain" {
        parse_fountain(raw)
    } else {
        ingest_fdx(raw)
    }
}

pub fn format_for_path(path: &Path) -> Result<&'static str, ContainmentError> {
    let suffix = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_lowercase());
    match suffix.as_deref() {
        Some("fountain") => Ok("fountain"),
        Some("fdx") => Ok("fdx"),
        _ => Err(ContainmentError::with_exit(
            "Screenplay path needs a .fountain or .fdx suffix",
            2,
            "UNSUPPORTED_FORMAT",
        )),
    }
}

fn record(checks: &mut Vec<Finding>, findings: Vec<Finding>, content_hash: &str) {
    for item in findings {
        let mut evidence = item.evidence;
        evidence.push(content_hash.to_string());
        let mut seen = HashSet::new();
        let mut deduped = Vec::new();
        for entry in evidence {
            if seen.insert(entry.clone()) {
                deduped.push(entry);
            }
        }
        checks.push(Finding {
            rule: item.rule,
            status: item.status,
            evidence: deduped,
            message: item.message,
        });
    }
}

pub fn run_script_bytes(raw: &[u8], source_format: &str) -> Result<RunnerOutput, ContainmentError> {
    validate_format(source_format)?;
    let content_hash = sha256_bytes(raw);
    let candidate = CandidatePin {
        artifact_id: "ART-SCRIPT-PREFLIGHT".to_string(),
        revision_id: "REV-SOURCE".to_string(),
        content_sha256: content_hash.clone(),
        dependency_manifest_sha256: sha256_canonical(&json!([
            fountain_lint_profile(),
            pagination_profile()
        ])),
    };
    let parsed = match parse_known(raw, source_format) {
        Ok(parsed) => parsed,
        Err(exc) => {
            return Ok(RunnerOutput {
                candidate,
                checks: vec![Finding {
                    rule: "I-16".to_string(),
                    status: Status::Fail,
                    evidence: vec![content_hash, exc.reason],
                    message: exc.message,
                }],
            });
        }
    };
    let mut checks = vec![Finding {
        rule: "I-16".to_string(),
        status: Status::Pass,
        evidence: vec![content_hash.clone()],
        message: format!(
            "Clean-room {source_format} parse produced {} spanned elements",
            parsed.elements.len()
        ),
    }];
    record(&mut checks, lint_parsed(&parsed), &content_hash);
    record(&mut checks, check_pagination(&parsed), &content_hash);
    Ok(RunnerOutput { candidate, checks })
}

fn interchange_parse_fail(
    candidate: CandidatePin,
    src_hash: String,
    dst_hash: String,
    exc: ParseError,
) -> RunnerOutput {
    RunnerOutput {
        candidate,
        checks: vec![Finding {
            rule: "I-16".to_string(),
            status: Status::Fail,
            evidence: vec![src_hash, dst_hash, exc.reason],
            message: exc.message,
        }],
    }
}

pub fn run_interchange_bytes(
    source: &[u8],
    source_format: &str,
    target: &[u8],
    target_format: &str,
) -> Result<RunnerOutput, ContainmentError> {
    validate_format(source_format)?;
    validate_format(target_format)?;
    let src_hash = sha256_bytes(source);
    let dst_hash = sha256_bytes(target);
    let candidate = CandidatePin {
        artifact_id: "ART-INTERCHANGE".to_string(),
        revision_id: "REV-ROUNDTRIP".to_string(),
        content_sha256: src_hash.clone(),
        dependency_manifest_sha256: sha256_canonical(&json!([{"content_sha256": dst_hash}])),
    };
    let src_parsed = match parse_known(source, source_format) {
        Ok(parsed) => parsed,
        Err(exc) => {
            return Ok(interchange_parse_fail(candidate, src_hash, dst_hash, exc));
        }
    };
    let dst_parsed = match parse_known(target, target_format) {
        Ok(parsed) => parsed,
        Err(exc) => {
            return Ok(interchange_parse_fail(candidate, src_hash, dst_hash, exc));
        }
    };
    let mut checks = Vec::new();
    record(&mut checks, check_roundtrip(&src_parsed, &dst_parsed), &src_hash);
    record(&mut checks, check_roundtrip(&dst_parsed, &src_parsed), &dst_hash);
    record(&mut checks, check_pagination(&src_parsed), &src_hash);
    record(&mut checks, check_pagination(&dst_parsed), &dst_hash);
    Ok(RunnerOutput { candidate, checks })
}

pub fn run_script(
    file_path: &Path,
    source_format: &str,
    root: &ProjectRoot,
) -> Result<RunnerOutput, ContainmentError> {
    let raw = read_contained_bytes(file_path, root, MAX_CONTAINED_BYTES)?;
    run_script_bytes(&raw, source_format)
}

pub fn run_interchange(
    src_path: &Path,
    dst_path: &Path,
    root: &ProjectRoot,
) -> Result<RunnerOutput, ContainmentError> {
    let src_raw = read_contained_bytes(src_path, root, MAX_CONTAINED_BYTES)?;
    let dst_resolved = verify_path_containment(dst_path, root)?;
    let dst_raw = read_contained_bytes(&dst_resolved, root, MAX_CONTAINED_BYTES)?;
    let src_format = format_for_path(src_path)?;
    let dst_format = format_for_path(&dst_resolved)?;
    run_interchange_bytes(&src_raw, src_format, &dst_raw, dst_format)
}