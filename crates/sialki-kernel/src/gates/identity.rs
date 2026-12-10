//! I-01 identity helpers: exact revision pointers, bounded structural
//! traversal and declaration aware revision reference resolution.
//!
//! The full check_identity gate lands with the Layer 4 wiring; these
//! helpers are the shared foundation the admission gates build on.

use crate::gates::context::DecisionContext;
use crate::gates::report::{Finding, Status};
use crate::gates::schemas::KernelSchemas;
use serde_json::{Map, Value};

pub const REVISION_FIELDS: [&str; 5] = [
    "project_id",
    "artifact_id",
    "revision_id",
    "content_sha256",
    "dependency_manifest_sha256",
];

const VALID_PREFIXES: &[&str] = &[
    "ART", "REV", "APR", "RGT", "EVD", "SCN", "CHR", "SHT", "BT", "DAY", "CUE", "QCH",
    "SHF", "BLK", "CRT", "FND", "SFT", "EVT", "CLM", "FCT", "RUL", "ARC", "TL", "VAR",
    "PNL", "PRP", "WRD", "SRC", "LOC", "LGT", "HUM", "PRT", "PRJ", "MNF", "CHG", "TMB",
    "RUN", "POL", "LSE", "RBR", "RPT", "RSV", "IMP", "TRN", "WRK", "DAG", "BIB", "JRN",
    "PKT", "ISS", "RPL", "SAF", "REQ", "AUD", "GEN",
];

fn id_pattern() -> &'static regex::Regex {
    static PATTERN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    PATTERN.get_or_init(|| {
        regex::Regex::new(r"^([A-Z][A-Z0-9]*)-[A-Za-z0-9][A-Za-z0-9_-]{0,95}$")
            .expect("static identity pattern")
    })
}

pub fn validate_id_prefix(logical_id: &str) -> bool {
    id_pattern().is_match(logical_id)
        && logical_id
            .split_once('-')
            .is_some_and(|(prefix, _)| VALID_PREFIXES.contains(&prefix))
}

pub fn revision_pointer(record: &Value) -> Option<Value> {
    let mut out = Map::new();
    for key in REVISION_FIELDS {
        out.insert(key.to_string(), record.get(key)?.clone());
    }
    Some(Value::Object(out))
}

pub fn revision_key(pointer: &Value) -> Option<Vec<String>> {
    REVISION_FIELDS
        .iter()
        .map(|key| pointer.get(*key)?.as_str().map(str::to_string))
        .collect()
}

/// Bounded iterative traversal mirroring the oracle depth and node caps.
/// serde_json values are trees, so object cycles cannot occur here.
pub fn walk_nodes(value: &Value) -> Result<Vec<(&Value, String, String)>, String> {
    let mut stack: Vec<(&Value, String, String, usize)> =
        vec![(value, String::new(), String::new(), 0)];
    let mut out = Vec::new();
    let mut count = 0usize;
    while let Some((node, path, slot, depth)) = stack.pop() {
        count += 1;
        if depth > 64 || count > 250_000 {
            return Err("Identity traversal exceeds its depth/node bound".to_string());
        }
        out.push((node, path.clone(), slot.clone()));
        match node {
            Value::Object(map) => {
                for (key, child) in map {
                    stack.push((child, format!("{path}/{key}"), key.clone(), depth + 1));
                }
            }
            Value::Array(items) => {
                for (index, child) in items.iter().enumerate() {
                    stack.push((
                        child,
                        format!("{path}/{index}"),
                        slot.clone(),
                        depth + 1,
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

pub fn check_revision_reference(
    reference: &Value,
    context: Option<&DecisionContext>,
    rule: &str,
    expected_kinds: Option<&[&str]>,
    expected_format: Option<&str>,
) -> Vec<Finding> {
    let finding = |status: Status, evidence: Vec<String>, message: &str| Finding {
        rule: rule.to_string(),
        status,
        evidence,
        message: message.to_string(),
    };
    let closed = reference
        .as_object()
        .is_some_and(|object| {
            object.len() == REVISION_FIELDS.len()
                && REVISION_FIELDS.iter().all(|key| object.contains_key(*key))
        });
    if !closed
        || !KernelSchemas::shared()
            .validate(reference, "artifact-envelope", Some("revision_ref"))
            .is_empty()
    {
        return vec![finding(
            Status::Fail,
            Vec::new(),
            "Revision reference must have the exact five closed identity fields",
        )];
    }
    for (key, prefix) in [
        ("project_id", "PRJ"),
        ("artifact_id", "ART"),
        ("revision_id", "REV"),
    ] {
        if !reference[key]
            .as_str()
            .unwrap_or("")
            .starts_with(&format!("{prefix}-"))
        {
            return vec![finding(
                Status::Fail,
                Vec::new(),
                "Revision reference has a wrong identity family",
            )];
        }
    }
    let artifact_id = reference["artifact_id"].as_str().unwrap_or("").to_string();
    let Some(context) = context else {
        return vec![finding(
            Status::Blocked,
            vec![artifact_id],
            "Independent indexed context is unavailable",
        )];
    };
    if reference["project_id"].as_str() != context.data()["project_id"].as_str() {
        return vec![finding(
            Status::Fail,
            vec![artifact_id],
            "Cross-project reference is forbidden",
        )];
    }
    let Some(actual) = context.resolve_revision(reference) else {
        let status = if context.graph_complete() {
            Status::Fail
        } else {
            Status::Blocked
        };
        return vec![finding(
            status,
            vec![
                artifact_id,
                reference["revision_id"].as_str().unwrap_or("").to_string(),
            ],
            "Dangling, ambiguous or digest-mismatched exact revision reference",
        )];
    };
    let kind_mismatch = expected_kinds.is_some_and(|kinds| {
        !kinds.contains(&actual["kind"].as_str().unwrap_or(""))
    });
    let format_mismatch =
        expected_format.is_some_and(|format| actual["format"].as_str() != Some(format));
    if kind_mismatch || format_mismatch {
        return vec![finding(
            Status::Fail,
            vec![artifact_id],
            "Resolved revision kind or format does not match its pointer slot",
        )];
    }
    if context.content_bytes(reference).is_none() {
        return vec![finding(
            Status::Blocked,
            vec![artifact_id],
            "Actual contained revision content is unavailable",
        )];
    }
    Vec::new()
}