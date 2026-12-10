//! I-18 routing: measured handoff token budget, bounded exact DAG
//! traversal and the routing manifest contract admission boundary.
//!
//! Approved roster and hash pins are installation owned, never candidate
//! supplied. There is no host token estimate fallback: an unavailable or
//! failing tokenizer blocks, it never certifies a count by estimation.
//!
//! The authored 286 file byte measurement (frontmatter substance, named
//! reference budgets, file set lineage) and the per dispatch exact pass
//! report verification require the admitted authored fixture tree and the
//! Layer 4 graph evaluators. Until those are admitted the gate fails
//! closed at the contained authored input boundary, never PASS.

use crate::canonical::{canonicalize, parse_ijson, sha256_bytes};
use crate::gates::containment::{
    read_contained_bytes, ContainmentError, ProjectRoot, MAX_CONTAINED_BYTES,
};
use crate::gates::report::{Finding, Status};
use crate::gates::schemas::KernelSchemas;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

pub const APPROVED_FILE_SET_SHA256: &str =
    "146c88a61859e03b078b27d7eabc7c36bb001b8a1731c6137cc260ca49690337";
pub const APPROVED_ROUTING_SHA256: &str =
    "377b0a270eb6bbe4259bb17a93599189c9394ba5cd82f53007795dd9320cdc1c";

pub fn caps(level: &str) -> Option<usize> {
    match level {
        "L0" => Some(2048),
        "L1" => Some(4096),
        "L2" => Some(8192),
        _ => None,
    }
}

fn finding(rule: &str, status: Status, evidence: Vec<String>, message: &str) -> Finding {
    Finding {
        rule: rule.to_string(),
        status,
        evidence,
        message: message.to_string(),
    }
}

/// Actual host tokenizer measurement. The error string carries the failure
/// identity used as evidence; no estimated fallback is ever admitted.
pub type Tokenizer<'a> = &'a dyn Fn(&str) -> Result<usize, String>;

pub fn check_handoff_token_budget(handoff: &str, tokenizer: Option<Tokenizer>) -> Vec<Finding> {
    let printable = !handoff.is_empty()
        && handoff.bytes().all(|b| (0x20..=0x7E).contains(&b))
        && (1..=149).contains(&handoff.len());
    if !printable {
        return vec![finding(
            "I-18",
            Status::Fail,
            Vec::new(),
            "Handoff must contain exactly 1..149 printable ASCII bytes with no trailing newline",
        )];
    }
    let Some(tokenizer) = tokenizer else {
        return vec![finding(
            "I-18",
            Status::Blocked,
            vec!["tokenizer=unavailable".to_string()],
            "Actual host tokenizer unavailable; no estimate can certify token count",
        )];
    };
    let count = match tokenizer(handoff) {
        Ok(count) => count,
        Err(name) => {
            return vec![finding(
                "I-18",
                Status::Blocked,
                vec![name],
                "Actual host tokenizer failed; no estimated fallback is admitted",
            )];
        }
    };
    if !(1..150).contains(&count) {
        return vec![finding(
            "I-18",
            Status::Fail,
            vec![format!("token_count={count}")],
            "Measured handoff count must be between 1 and 149 tokens",
        )];
    }
    vec![finding(
        "I-18",
        Status::Pass,
        vec![
            format!("token_count={count}"),
            format!("ascii_bytes={}", handoff.len()),
        ],
        "Printable ASCII handoff and actual tokenizer measurement satisfy both independent bounds",
    )]
}

/// Kahn traversal with longest path depth measured in dependency edges.
pub fn check_dag(
    adjacency: &BTreeMap<String, BTreeSet<String>>,
    max_depth: usize,
    rule: &str,
) -> Vec<Finding> {
    if !(1..=64).contains(&max_depth) {
        return vec![finding(
            rule,
            Status::Fail,
            Vec::new(),
            "Configured graph depth must be between 1 and 64",
        )];
    }
    let edges: usize = adjacency.values().map(BTreeSet::len).sum();
    if adjacency.len() > 100_000 || edges > 250_000 {
        return vec![finding(
            rule,
            Status::Blocked,
            Vec::new(),
            "Graph exceeds bounded traversal capacity",
        )];
    }
    let mut degree: BTreeMap<&String, usize> = adjacency.keys().map(|key| (key, 0)).collect();
    for (source, targets) in adjacency {
        for target in targets {
            if source == target {
                return vec![finding(
                    rule,
                    Status::Fail,
                    vec![source.clone()],
                    "Graph self-edge forms a cycle",
                )];
            }
            match degree.get_mut(target) {
                Some(count) => *count += 1,
                None => {
                    return vec![finding(
                        rule,
                        Status::Fail,
                        vec![target.clone()],
                        "Graph edge is unresolved",
                    )];
                }
            }
        }
    }
    let mut queue: VecDeque<&String> = degree
        .iter()
        .filter(|(_, count)| **count == 0)
        .map(|(key, _)| *key)
        .collect();
    let mut depths: BTreeMap<&String, usize> = adjacency.keys().map(|key| (key, 0)).collect();
    let mut visited = 0usize;
    while let Some(source) = queue.pop_front() {
        visited += 1;
        for target in &adjacency[source] {
            let depth = depths[source] + 1;
            let entry = depths.get_mut(target).unwrap();
            if depth > *entry {
                *entry = depth;
            }
            if *entry > max_depth {
                return vec![finding(
                    rule,
                    Status::Fail,
                    vec![format!("depth={entry}"), format!("max_depth={max_depth}")],
                    "Measured dependency depth exceeds configured maximum",
                )];
            }
            let count = degree.get_mut(target).unwrap();
            *count -= 1;
            if *count == 0 {
                queue.push_back(target);
            }
        }
    }
    if visited != adjacency.len() {
        return vec![finding(
            rule,
            Status::Fail,
            vec![format!("visited={visited}"), format!("nodes={}", adjacency.len())],
            "Whole graph contains a cycle",
        )];
    }
    Vec::new()
}

pub fn check_routing_manifest(
    manifest: Option<&Value>,
    root: &ProjectRoot,
    manifest_raw: Option<&[u8]>,
) -> Vec<Finding> {
    let Some(manifest) = manifest else {
        return vec![finding(
            "I-18",
            Status::Blocked,
            Vec::new(),
            "Routing manifest is unavailable",
        )];
    };
    match routing_contract(manifest, root, manifest_raw) {
        Ok(findings) => findings,
        Err(_) => vec![finding(
            "I-18",
            Status::Blocked,
            vec!["ContainmentError".to_string()],
            "Actual authored routing input is unreadable or not contained",
        )],
    }
}

fn routing_contract(
    manifest: &Value,
    root: &ProjectRoot,
    manifest_raw: Option<&[u8]>,
) -> Result<Vec<Finding>, ContainmentError> {
    let errors = KernelSchemas::shared().validate(manifest, "work-journal", Some("routing_manifest"));
    if !errors.is_empty() {
        return Ok(vec![finding(
            "I-18",
            Status::Fail,
            errors.into_iter().take(8).collect(),
            "Routing manifest violates the closed roster/correlation/budget contract",
        )]);
    }
    let mut findings = Vec::new();
    let skills = manifest["skills"].as_array().cloned().unwrap_or_default();
    let mut rows: BTreeMap<String, &Value> = BTreeMap::new();
    for row in &skills {
        if let Some(slug) = row["slug"].as_str() {
            rows.insert(slug.to_string(), row);
        }
    }
    if rows.len() != skills.len() {
        findings.push(finding(
            "I-18",
            Status::Fail,
            Vec::new(),
            "Duplicate slug declarations are forbidden",
        ));
    }
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (slug, row) in &rows {
        let deps = row["depends_on"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        graph.insert(slug.clone(), deps);
    }
    findings.extend(check_dag(&graph, 64, "I-18"));
    for (slug, dependencies) in &graph {
        let phase = rows[slug]["phase"].as_str().unwrap_or("");
        if dependencies.iter().any(|dep| {
            rows.get(dep)
                .is_some_and(|row| row["phase"].as_str().unwrap_or("") > phase)
        }) {
            findings.push(finding(
                "I-18",
                Status::Fail,
                vec![slug.clone()],
                "Later-phase slug dependency is forbidden",
            ));
        }
    }
    let raw: Vec<u8> = match manifest_raw {
        Some(bytes) => bytes.to_vec(),
        None => read_contained_bytes(
            Path::new("02_CORE_KERNEL/contracts/SKILL_ROUTING_MANIFEST.json"),
            root,
            MAX_CONTAINED_BYTES,
        )?,
    };
    let raw_value: Value = serde_json::from_slice(&raw).map_err(|_| {
        ContainmentError::new("Routing bytes are not JSON", "SAFE_IO_FAILED")
    })?;
    let canonical = canonicalize(&raw_value)
        .map_err(|_| ContainmentError::new("Routing bytes are not canonical", "SAFE_IO_FAILED"))?;
    let canonical_value = parse_ijson(&canonical)
        .map_err(|_| ContainmentError::new("Routing bytes are not canonical", "SAFE_IO_FAILED"))?;
    if canonical_value != *manifest {
        findings.push(finding(
            "I-18",
            Status::Fail,
            Vec::new(),
            "Candidate routing object differs from the actual supplied raw manifest bytes",
        ));
    }
    let actual_pin = sha256_bytes(&raw);
    if actual_pin != APPROVED_ROUTING_SHA256 {
        findings.push(finding(
            "I-18",
            Status::Fail,
            vec![actual_pin],
            "Actual routing bytes differ from the approved exact roster/contract pin",
        ));
    }
    for row in &skills {
        let slug = row["slug"].as_str().unwrap_or("");
        read_contained_bytes(
            Path::new(&format!("02_CUSTOM_SKILLS_DRAFT/{slug}/SKILL.md")),
            root,
            MAX_CONTAINED_BYTES,
        )?;
    }
    findings.push(finding(
        "I-18",
        Status::Blocked,
        vec![
            "tokenizer=unavailable".to_string(),
            "dispatch=missing".to_string(),
        ],
        "Actual host dispatch/tokenizer and final-result pointers are unavailable; static routing cannot certify a handoff",
    ));
    Ok(findings)
}