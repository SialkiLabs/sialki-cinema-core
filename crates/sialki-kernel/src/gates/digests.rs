//! I-02: exact content bytes and sorted, duplicate free canonical
//! dependencies. Clean room port of the frozen oracle digest contract.

use crate::canonical::{canonicalize, sha256_bytes, sha256_canonical};
use crate::gates::containment::{
    read_contained_bytes, ProjectRoot, MAX_CONTAINED_BYTES,
};
use crate::gates::report::{Finding, Status};
use serde_json::Value;
use std::borrow::Cow;

fn finding(status: Status, evidence: Vec<String>, message: &str) -> Finding {
    Finding {
        rule: "I-02".to_string(),
        status,
        evidence,
        message: message.to_string(),
    }
}

fn is_hex64(value: Option<&Value>) -> bool {
    match value.and_then(Value::as_str) {
        Some(s) => {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        None => false,
    }
}

pub fn check_digests(
    envelope: &Value,
    project_root: Option<&ProjectRoot>,
    raw_content_bytes: Option<&[u8]>,
) -> Vec<Finding> {
    let object = match envelope.as_object() {
        Some(object) if !object.is_empty() => object,
        _ => return vec![finding(Status::Blocked, Vec::new(), "Candidate envelope missing")],
    };
    let mut findings = Vec::new();
    let content_digest = object.get("content_sha256");
    let dependency_digest = object.get("dependency_manifest_sha256");
    for (name, claimed) in [
        ("content_sha256", content_digest),
        ("dependency_manifest_sha256", dependency_digest),
    ] {
        if !is_hex64(claimed) {
            findings.push(finding(
                Status::Fail,
                vec![name.to_string()],
                "Missing or malformed SHA-256",
            ));
        }
    }

    let mut actual: Option<Cow<'_, [u8]>> = raw_content_bytes.map(Cow::Borrowed);
    if actual.is_none() {
        let content_path = object
            .get("content_path")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        match (project_root, content_path) {
            (Some(root), Some(path)) => {
                match read_contained_bytes(std::path::Path::new(path), root, MAX_CONTAINED_BYTES) {
                    Ok(bytes) => actual = Some(Cow::Owned(bytes)),
                    Err(error) => findings.push(finding(
                        Status::Blocked,
                        vec![error.reason],
                        "Content pointer rejected or unreadable",
                    )),
                }
            }
            _ => findings.push(finding(
                Status::Blocked,
                Vec::new(),
                "Content bytes or contained pointer unavailable",
            )),
        }
    }
    if let Some(bytes) = &actual {
        let digest = sha256_bytes(bytes);
        if content_digest.and_then(Value::as_str) != Some(digest.as_str()) {
            findings.push(finding(
                Status::Fail,
                vec![format!("actual={digest}")],
                "Content SHA-256 digest mismatch",
            ));
        }
    }

    match object.get("dependencies").and_then(Value::as_array) {
        None => findings.push(finding(
            Status::Fail,
            Vec::new(),
            "Dependency manifest must be an explicit array",
        )),
        Some(dependencies) => {
            let encoded: Result<Vec<String>, _> =
                dependencies.iter().map(canonicalize).collect();
            match encoded {
                Err(_) => findings.push(finding(
                    Status::Fail,
                    Vec::new(),
                    "Dependency manifest is not strict I-JSON",
                )),
                Ok(encoded) => {
                    let mut sorted = encoded.clone();
                    sorted.sort();
                    let unsorted = encoded != sorted;
                    sorted.dedup();
                    if unsorted || sorted.len() != encoded.len() {
                        findings.push(finding(
                            Status::Fail,
                            Vec::new(),
                            "Dependency entries are unsorted or duplicated",
                        ));
                    }
                    if let Ok(manifest) =
                        sha256_canonical(&Value::Array(dependencies.clone()))
                    {
                        if dependency_digest.and_then(Value::as_str)
                            != Some(manifest.as_str())
                        {
                            findings.push(finding(
                                Status::Fail,
                                vec![format!("actual={manifest}")],
                                "Dependency manifest canonical SHA-256 mismatch",
                            ));
                        }
                    }
                }
            }
        }
    }

    if findings.is_empty() {
        findings.push(finding(
            Status::Pass,
            vec![
                content_digest.and_then(Value::as_str).unwrap_or("").to_string(),
                dependency_digest.and_then(Value::as_str).unwrap_or("").to_string(),
            ],
            "Both immutable digest layers verified",
        ));
    }
    findings
}