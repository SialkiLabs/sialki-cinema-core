//! I-03 whole project exact revision and current work graph validation.

use crate::canonical::{sha256_bytes, sha256_canonical};
use crate::gates::approvals::check_human_approval;
use crate::gates::context::{decision_time, DecisionContext};
use crate::gates::identity::{check_revision_reference, revision_key, revision_pointer};
use crate::gates::report::{verify_report_integrity, Finding, Status};
use crate::gates::rights::{check_rights_clearance, RightsRequest};
use crate::gates::routing::check_dag;
use crate::gates::schemas::KernelSchemas;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

type Key = Vec<String>;
type RevisionMap = BTreeMap<Key, Value>;

const RULE: &str = "I-03";
const BAD_STATES: [&str; 4] = ["STALE", "SUPERSEDED", "REVOKED", "TOMBSTONED"];

fn finding(status: Status, evidence: Vec<String>, message: &str) -> Finding {
    Finding {
        rule: RULE.to_string(),
        status,
        evidence,
        message: message.to_string(),
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

fn graph_name(key: &Key) -> String {
    key.join("\u{1f}")
}

fn remap(result: Finding) -> Option<Finding> {
    (result.status != Status::Pass)
        .then(|| finding(result.status, result.evidence, &result.message))
}

fn indexed_revisions(context: &DecisionContext, max_depth: usize) -> (RevisionMap, Vec<Finding>) {
    let mut findings = Vec::new();
    if !context.graph_complete() {
        findings.push(finding(
            Status::Blocked,
            Vec::new(),
            "Whole graph is not independently pinned complete",
        ));
    }
    let mut records = RevisionMap::new();
    for (_, record) in context.records() {
        if record.get("artifact_id").is_none() || record.get("kind").is_none() {
            continue;
        }
        let errors = KernelSchemas::shared().validate(&record, "artifact-envelope", None);
        if !errors.is_empty() {
            findings.push(finding(
                Status::Fail,
                errors.into_iter().take(5).collect(),
                "Indexed envelope violates the closed graph contract",
            ));
            continue;
        }
        let Some(key) = revision_key(&record) else {
            findings.push(finding(
                Status::Fail,
                Vec::new(),
                "Indexed envelope lacks an exact revision identity",
            ));
            continue;
        };
        if records.contains_key(&key) {
            findings.push(finding(
                Status::Fail,
                vec![graph_name(&key)],
                "Duplicate exact revision declaration",
            ));
        }
        records.insert(key, record);
    }

    let mut adjacency: BTreeMap<String, BTreeSet<String>> = records
        .keys()
        .map(|key| (graph_name(key), BTreeSet::new()))
        .collect();
    for (source, record) in &records {
        let mut seen = BTreeSet::new();
        for dependency in record["dependencies"].as_array().into_iter().flatten() {
            let reference = &dependency["target"];
            findings.extend(check_revision_reference(
                reference,
                Some(context),
                RULE,
                None,
                None,
            ));
            let Some(target) = revision_key(reference) else {
                findings.push(finding(
                    Status::Fail,
                    vec![graph_name(source)],
                    "Dependency target lacks an exact revision identity",
                ));
                continue;
            };
            if !seen.insert((text(&dependency["edge"]).to_string(), target.clone())) {
                findings.push(finding(
                    Status::Fail,
                    vec![graph_name(source)],
                    "Duplicate or conflicting graph dependency",
                ));
            }
            let edge = text(&dependency["edge"]);
            let resolved = records.get(&target);
            if matches!(edge, "DERIVES_FROM" | "CONTAINS") && resolved.is_some() {
                adjacency
                    .entry(graph_name(source))
                    .or_default()
                    .insert(graph_name(&target));
            }
            if edge == "SUPERSEDES"
                && resolved.is_some_and(|prior| {
                    source == &target
                        || record["artifact_id"] != prior["artifact_id"]
                        || record["kind"] != prior["kind"]
                        || record["format"] != prior["format"]
                })
            {
                findings.push(finding(
                    Status::Fail,
                    vec![text(&record["artifact_id"]).to_string()],
                    "Successor history has self, kind, format or artifact mismatch",
                ));
            }
            if record["kind"] == json!("script")
                && edge == "DERIVES_FROM"
                && resolved.is_some_and(|parent| parent["kind"] != json!("story_contract"))
            {
                findings.push(finding(
                    Status::Fail,
                    vec![text(&record["artifact_id"]).to_string()],
                    "Script parent must resolve to an exact story contract",
                ));
            }
            if matches!(edge, "DERIVES_FROM" | "CONTAINS")
                && resolved.is_some_and(|parent| record["format"] != parent["format"])
            {
                findings.push(finding(
                    Status::Fail,
                    vec![text(&record["artifact_id"]).to_string()],
                    "Derivation dependency format differs from its declared source",
                ));
            }
        }
    }
    findings.extend(check_dag(&adjacency, max_depth, RULE));
    (records, findings)
}

fn stale_revisions(context: &DecisionContext) -> Result<BTreeSet<Key>, String> {
    let records = context.records();
    let envelopes: Vec<&Value> = records
        .iter()
        .map(|(_, record)| record)
        .filter(|record| record.get("kind").is_some() && record.get("artifact_id").is_some())
        .collect();
    let mut stale = BTreeSet::new();
    let mut reverse: BTreeMap<Key, BTreeSet<Key>> = BTreeMap::new();
    for record in &envelopes {
        let key = revision_key(record).ok_or("Invalid envelope revision key")?;
        if BAD_STATES.contains(&text(&record["lifecycle_state"])) {
            stale.insert(key.clone());
        }
        for dependency in record["dependencies"].as_array().into_iter().flatten() {
            let target =
                revision_key(&dependency["target"]).ok_or("Invalid dependency revision key")?;
            if dependency["edge"] == json!("SUPERSEDES") {
                stale.insert(target.clone());
            }
            if dependency["invalidation_policy"] == json!("TRANSITIVE_STALE") {
                reverse.entry(target).or_default().insert(key.clone());
            }
        }
    }
    let at = decision_time(text(&context.data()["decision_at"]))?;
    for (_, record) in &records {
        if record["record_type"] == json!("tombstone")
            && decision_time(text(&record["issued_at"]))? <= at
        {
            stale.insert(revision_key(&record["subject"]).ok_or("Invalid tombstone subject")?);
        }
        for report in record["invalidation_reports"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if decision_time(text(&report["at"]))? <= at {
                stale.insert(
                    revision_key(&report["changed_revision"]).ok_or("Invalid changed revision")?,
                );
            }
        }
    }
    let mut queue: VecDeque<Key> = stale.iter().cloned().collect();
    while let Some(key) = queue.pop_front() {
        for child in reverse.get(&key).into_iter().flatten() {
            if stale.insert(child.clone()) {
                queue.push_back(child.clone());
            }
        }
    }
    Ok(stale)
}

fn sidecar_rules(kind: &str) -> BTreeSet<&'static str> {
    match kind {
        "continuity" => ["NAR-01", "NAR-02", "NAR-03", "BEAT-01"]
            .into_iter()
            .collect(),
        "breakdown" | "schedule" | "budget" => {
            ["PROD-01", "PROD-02", "PROD-03", "PROD-04", "COST-01"]
                .into_iter()
                .collect()
        }
        _ => BTreeSet::new(),
    }
}

fn exact_output_report(body: &Value, subject: &Value, context: &DecisionContext) -> bool {
    if !context.graph_complete() || verify_report_integrity(body).is_err() {
        return false;
    }
    let Some(actual) = context.resolve_revision(subject) else {
        return false;
    };
    let expected = json!({
        "artifact_id": actual["artifact_id"],
        "revision_id": actual["revision_id"],
        "content_sha256": actual["content_sha256"],
        "dependency_manifest_sha256": actual["dependency_manifest_sha256"],
    });
    if body["result"] != json!("PASS")
        || body["project_id"] != context.data()["project_id"]
        || body["candidate"] != expected
    {
        return false;
    }

    let mut required: BTreeSet<String> = ["SCHEMA", "I-01", "I-02", "I-03", "I-06"]
        .into_iter()
        .map(str::to_string)
        .collect();
    if actual["approval_refs"]
        .as_array()
        .is_some_and(|refs| !refs.is_empty())
    {
        required.insert("I-04".to_string());
    }
    if actual["rights_refs"]
        .as_array()
        .is_some_and(|refs| !refs.is_empty())
    {
        required.insert("I-05".to_string());
    }
    if actual["kind"] == json!("production_bible") {
        required.extend((11..=16).map(|number| format!("I-{number:02}")));
    }
    let sidecar = sidecar_rules(text(&actual["kind"]));
    required.extend(sidecar.iter().map(|rule| (*rule).to_string()));
    if let Some(rule) = match text(&actual["kind"]) {
        "approval" => Some("I-04"),
        "rights_record" => Some("I-05"),
        "review_packet" => Some("I-10"),
        "generation_manifest" => Some("I-16"),
        _ => None,
    } {
        required.insert(rule.to_string());
    }
    if actual["media_type"] == json!("application/json") {
        let payload_rule = context.content_record(subject).and_then(|payload| {
            match text(&payload["record_type"]) {
                "approval" => Some("I-04"),
                "right" => Some("I-05"),
                "blind_packet" => Some("I-10"),
                "drift_audit" | "audio_certification" | "generation_request" => Some("I-16"),
                _ => None,
            }
            .map(str::to_string)
        });
        required.extend(payload_rule);
    }
    let Some(checks) = body["checks"].as_array() else {
        return false;
    };
    let reported: BTreeSet<&str> = checks
        .iter()
        .filter_map(|check| check["rule"].as_str())
        .collect();
    if !required.iter().all(|rule| reported.contains(rule.as_str())) {
        return false;
    }

    let data = context.data();
    let mut captured: BTreeSet<String> = data["records"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| entry["content_sha256"].as_str().map(str::to_string))
        .collect();
    for (_, record) in context.records() {
        if let Some(digest) = record["content_sha256"].as_str() {
            captured.insert(digest.to_string());
        }
        if let Some(reference) = revision_pointer(&record) {
            if let Some(raw) = context.content_bytes(&reference) {
                captured.insert(sha256_bytes(raw));
            }
        }
    }
    if checks.iter().any(|check| {
        check["status"] != json!("PASS")
            || !check["evidence"].as_array().is_some_and(|evidence| {
                evidence
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|item| captured.contains(item))
            })
    }) {
        return false;
    }
    if checks.iter().any(|check| {
        check["rule"]
            .as_str()
            .is_some_and(|rule| sidecar.contains(rule))
            && !check["evidence"]
                .as_array()
                .is_some_and(|evidence| evidence.contains(&actual["content_sha256"]))
    }) {
        return false;
    }
    match (
        decision_time(text(&body["started_at"])),
        decision_time(text(&body["finished_at"])),
        decision_time(text(&data["decision_at"])),
    ) {
        (Ok(started), Ok(finished), Ok(at)) => started <= finished && finished <= at,
        _ => false,
    }
}

fn check_exact_pass_report(
    reference: &Value,
    subject: &Value,
    context: &DecisionContext,
) -> Vec<Finding> {
    let checks = check_revision_reference(
        reference,
        Some(context),
        RULE,
        Some(&["validation_report"]),
        None,
    );
    if !checks.is_empty() {
        return checks;
    }
    let Some(body) = context.content_record(reference) else {
        return vec![finding(
            Status::Blocked,
            Vec::new(),
            "Actual validation report bytes are unavailable",
        )];
    };
    if !exact_output_report(&body, subject, context) {
        return vec![finding(
            Status::Fail,
            Vec::new(),
            "Actual validation report lacks intact exact subject PASS, applicable coverage, captured evidence or valid clock",
        )];
    }
    Vec::new()
}

fn rights_request(context: &DecisionContext) -> RightsRequest {
    let data = context.data();
    let mut request = RightsRequest::new(text(&data["project_id"]));
    request.requested_purpose = text(&data["requested_purpose"]).to_string();
    request.requested_medium = text(&data["requested_medium"]).to_string();
    request.requested_provider = text(&data["requested_provider"]).to_string();
    request.requested_territory = data["requested_territory"].as_str().map(str::to_string);
    request.retention_until = data["retention_until"].as_str().map(str::to_string);
    request
}

fn fresh_revision(
    record: &Value,
    context: &DecisionContext,
    stale: &BTreeSet<Key>,
    required: bool,
) -> Vec<Finding> {
    let Some(reference) = revision_pointer(record) else {
        return vec![finding(
            Status::Fail,
            Vec::new(),
            "Fresh revision lacks an exact pointer",
        )];
    };
    if revision_key(&reference).is_some_and(|key| stale.contains(&key)) {
        return vec![finding(
            Status::Fail,
            vec![text(&record["artifact_id"]).to_string()],
            "Required or referenced revision is currently stale, superseded or revoked",
        )];
    }
    let mut findings = Vec::new();
    if required {
        if !matches!(text(&record["lifecycle_state"]), "APPROVED" | "LOCKED") {
            return vec![finding(
                Status::Fail,
                vec![text(&record["artifact_id"]).to_string()],
                "Required artifact parent is not currently approved or locked",
            )];
        }
        if record["validation_report_ref"].is_null() {
            return vec![finding(
                Status::Blocked,
                Vec::new(),
                "Required parent has no actual exact validation report",
            )];
        }
        findings.extend(check_exact_pass_report(
            &record["validation_report_ref"],
            &reference,
            context,
        ));
    } else if record["media_type"] == json!("application/json") {
        if let Some(content) = context.content_record(&reference) {
            match text(&content["record_type"]) {
                "approval" => findings.extend(
                    check_human_approval(Some(&content), None, None, Some(context), None)
                        .into_iter()
                        .filter_map(remap),
                ),
                "right" => findings.extend(
                    check_rights_clearance(Some(&content), &rights_request(context), Some(context))
                        .into_iter()
                        .filter_map(remap),
                ),
                _ => {}
            }
        }
    }
    let approvals = record["approval_refs"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if !approvals.is_empty() || required {
        if approvals.is_empty() {
            findings.push(finding(
                Status::Blocked,
                Vec::new(),
                "Required parent lacks independently authenticated approval",
            ));
        }
        for identity in approvals.iter().filter_map(Value::as_str) {
            let approval = context.record(identity);
            let Some(approval) = approval else {
                findings.push(finding(
                    if context.graph_complete() {
                        Status::Fail
                    } else {
                        Status::Blocked
                    },
                    vec![identity.to_string()],
                    "Parent approval does not resolve uniquely",
                ));
                continue;
            };
            let operation = approval["scope"]["operations"]
                .as_array()
                .and_then(|operations| operations.first())
                .and_then(Value::as_str);
            findings.extend(
                check_human_approval(
                    Some(&approval),
                    Some(&reference),
                    None,
                    Some(context),
                    operation,
                )
                .into_iter()
                .filter_map(remap),
            );
        }
    }
    findings
}

fn work_graph(context: &DecisionContext, stale: &BTreeSet<Key>, max_depth: usize) -> Vec<Finding> {
    let records = context.records();
    let journals: Vec<Value> = records
        .into_iter()
        .map(|(_, record)| record)
        .filter(|record| record.get("journal_id").is_some())
        .collect();
    if journals.is_empty() {
        return Vec::new();
    }
    let maximum = journals
        .iter()
        .filter_map(|journal| journal["sequence"].as_u64())
        .max()
        .unwrap_or(0);
    let heads: Vec<&Value> = journals
        .iter()
        .filter(|journal| journal["sequence"].as_u64() == Some(maximum))
        .collect();
    if heads.len() != 1 {
        return vec![finding(
            Status::Blocked,
            Vec::new(),
            "Current work journal head is ambiguous",
        )];
    }
    let head = heads[0];
    let mut findings = Vec::new();
    let mut items = BTreeMap::new();
    for item in head["work_items"].as_array().into_iter().flatten() {
        let identity = text(&item["work_item_id"]).to_string();
        if items.insert(identity.clone(), item).is_some() {
            findings.push(finding(
                Status::Fail,
                vec![identity],
                "Duplicate work item declaration at the current journal head",
            ));
        }
    }
    let adjacency: BTreeMap<String, BTreeSet<String>> = items
        .iter()
        .map(|(identity, item)| {
            let dependencies = item["depends_on_work_items"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
            (identity.clone(), dependencies)
        })
        .collect();
    findings.extend(check_dag(&adjacency, max_depth, RULE));

    for (identity, item) in &items {
        if sha256_canonical(&item["input_revisions"]).ok().as_deref()
            != item["input_manifest_sha256"].as_str()
        {
            findings.push(finding(
                Status::Fail,
                vec![identity.clone()],
                "Work input commitment differs from its exact revision list",
            ));
        }
        for reference in item["input_revisions"].as_array().into_iter().flatten() {
            findings.extend(check_revision_reference(
                reference,
                Some(context),
                RULE,
                None,
                None,
            ));
            if revision_key(reference).is_some_and(|key| stale.contains(&key))
                && matches!(text(&item["state"]), "READY" | "RUNNING" | "SUCCEEDED")
            {
                findings.push(finding(
                    Status::Fail,
                    vec![identity.clone()],
                    "Current work uses a stale input revision",
                ));
            }
        }
        for predecessor_id in item["depends_on_work_items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let Some(predecessor) = items.get(predecessor_id) else {
                continue;
            };
            if predecessor["state"] != json!("SUCCEEDED") || predecessor["completion"].is_null() {
                findings.push(finding(
                    Status::Fail,
                    vec![identity.clone(), predecessor_id.to_string()],
                    "Required work predecessor is not fresh completed SUCCEEDED work",
                ));
                continue;
            }
            let completion = &predecessor["completion"];
            let final_reference = &completion["final_manifest"];
            findings.extend(check_revision_reference(
                final_reference,
                Some(context),
                RULE,
                Some(&["handoff_manifest"]),
                None,
            ));
            findings.extend(check_exact_pass_report(
                &completion["validator_report"],
                final_reference,
                context,
            ));
            if let Some(manifest) = context.resolve_revision(final_reference) {
                let targets: Vec<&Value> = manifest["dependencies"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|dependency| {
                        matches!(text(&dependency["edge"]), "DERIVES_FROM" | "CONTAINS")
                    })
                    .map(|dependency| &dependency["target"])
                    .collect();
                if predecessor["input_revisions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|reference| {
                        !targets.contains(&reference)
                            || revision_key(reference).is_some_and(|key| stale.contains(&key))
                    })
                {
                    findings.push(finding(
                        Status::Fail,
                        vec![predecessor_id.to_string()],
                        "Predecessor completion has stale or unbound causal inputs",
                    ));
                }
            }
            let events: Vec<&Value> = head["transitions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|event| event["work_item_id"] == json!(predecessor_id))
                .collect();
            match events.last() {
                None => findings.push(finding(
                    Status::Blocked,
                    vec![predecessor_id.to_string()],
                    "Predecessor has no committed final success event",
                )),
                Some(event)
                    if event["to"] != json!("SUCCEEDED")
                        || event["evidence_ref"] != completion["validator_report"] =>
                {
                    findings.push(finding(
                        Status::Fail,
                        vec![predecessor_id.to_string()],
                        "Predecessor completion contradicts its committed final event",
                    ));
                }
                Some(_) => {}
            }
        }
    }
    findings
}

/// Evaluate every admitted revision and the current work graph for one candidate.
pub fn check_graph_dependencies(
    node: &Value,
    edges: &[Value],
    context: Option<&DecisionContext>,
) -> Vec<Finding> {
    check_graph_dependencies_at_depth(node, edges, context, 64)
}

fn check_graph_dependencies_at_depth(
    node: &Value,
    edges: &[Value],
    context: Option<&DecisionContext>,
    max_depth: usize,
) -> Vec<Finding> {
    for dependency in edges {
        let errors =
            KernelSchemas::shared().validate(dependency, "artifact-envelope", Some("dependency"));
        if !errors.is_empty() {
            return vec![finding(
                Status::Fail,
                errors.into_iter().take(5).collect(),
                "Dependency violates its closed edge, policy and reference shape",
            )];
        }
    }
    let mut unique = BTreeSet::new();
    for dependency in edges {
        let Ok(digest) = sha256_canonical(dependency) else {
            return vec![finding(
                Status::Fail,
                Vec::new(),
                "Candidate graph edge is not canonicalizable",
            )];
        };
        if !unique.insert(digest) {
            return vec![finding(
                Status::Fail,
                Vec::new(),
                "Duplicate or conflicting candidate graph edges",
            )];
        }
    }
    let Some(context) = context else {
        return vec![finding(
            Status::Blocked,
            Vec::new(),
            "Independent complete graph context is required; a supplied store is not authority",
        )];
    };

    let (records, mut findings) = indexed_revisions(context, max_depth);
    let candidate = if node.is_object() {
        findings.extend(check_revision_reference(
            node,
            Some(context),
            RULE,
            None,
            None,
        ));
        context.resolve_revision(node)
    } else if let Some(identity) = node.as_str() {
        let matches: Vec<Value> = records
            .values()
            .filter(|record| {
                record["artifact_id"] == json!(identity) || record["revision_id"] == json!(identity)
            })
            .cloned()
            .collect();
        (matches.len() == 1).then(|| matches[0].clone())
    } else {
        None
    };
    match &candidate {
        None => findings.push(finding(
            if context.graph_complete() {
                Status::Fail
            } else {
                Status::Blocked
            },
            vec![node
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| node.to_string())],
            "Candidate exact graph node is missing or ambiguous",
        )),
        Some(record) if record["dependencies"].as_array().map(Vec::as_slice) != Some(edges) => {
            findings.push(finding(
                Status::Fail,
                vec![text(&record["artifact_id"]).to_string()],
                "Supplied edges differ from the exact indexed revision",
            ));
        }
        Some(_) => {}
    }

    let stale = match stale_revisions(context) {
        Ok(stale) => stale,
        Err(error) => {
            findings.push(finding(
                Status::Fail,
                vec![error],
                "Malformed or excessive exact graph input",
            ));
            return findings;
        }
    };
    if let Some(candidate) = &candidate {
        if revision_key(candidate).is_some_and(|key| stale.contains(&key)) {
            findings.push(finding(
                Status::Fail,
                vec![text(&candidate["artifact_id"]).to_string()],
                "Candidate is not a current fresh revision",
            ));
        }
    }
    for (key, record) in &records {
        if stale.contains(key) {
            continue;
        }
        for dependency in record["dependencies"].as_array().into_iter().flatten() {
            if dependency["invalidation_policy"] == json!("AUDIT_ONLY") {
                continue;
            }
            if let Some(target) =
                revision_key(&dependency["target"]).and_then(|key| records.get(&key))
            {
                findings.extend(fresh_revision(
                    target,
                    context,
                    &stale,
                    matches!(text(&dependency["edge"]), "DERIVES_FROM" | "CONTAINS"),
                ));
            }
        }
    }
    findings.extend(work_graph(context, &stale, max_depth));
    if findings.is_empty() {
        findings.push(finding(
            Status::Pass,
            vec![
                context.raw_sha256().to_string(),
                format!("revision_nodes={}", records.len()),
                format!("max_depth={max_depth}"),
            ],
            "Whole exact graph is acyclic, measured bounded, and all current prerequisites are evidenced fresh",
        ));
    }
    findings
}
