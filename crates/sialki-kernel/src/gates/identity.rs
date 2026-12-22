//! I-01 identity helpers: exact revision pointers, bounded structural
//! traversal and declaration aware revision reference resolution.
//!
//! The standalone gate uses the same exact helpers as every admission gate.

use crate::gates::approvals::check_authenticated_human;
use crate::gates::context::DecisionContext;
use crate::gates::report::{verify_report_integrity, Finding, Status};
use crate::gates::schemas::{KernelSchemas, SCHEMA_NAMES};
use serde_json::{json, Map, Value};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

pub const REVISION_FIELDS: [&str; 5] = [
    "project_id",
    "artifact_id",
    "revision_id",
    "content_sha256",
    "dependency_manifest_sha256",
];

const VALID_PREFIXES: &[&str] = &[
    "ART", "REV", "APR", "RGT", "EVD", "SCN", "CHR", "SHT", "BT", "DAY", "CUE", "QCH", "SHF",
    "BLK", "CRT", "FND", "SFT", "EVT", "CLM", "FCT", "RUL", "ARC", "TL", "VAR", "PNL", "PRP",
    "WRD", "SRC", "LOC", "LGT", "HUM", "PRT", "PRJ", "MNF", "CHG", "TMB", "RUN", "POL", "LSE",
    "RBR", "RPT", "RSV", "IMP", "TRN", "WRK", "DAG", "BIB", "JRN", "PKT", "ISS", "RPL", "SAF",
    "REQ", "AUD", "GEN",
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
/// Depth and aggregate budget are enforced before each child push.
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
                    if depth + 1 > 64 || count + stack.len() >= 250_000 {
                        return Err(
                            "Identity traversal exceeds its depth/node bound".to_string()
                        );
                    }
                    stack.push((child, format!("{path}/{key}"), key.clone(), depth + 1));
                }
            }
            Value::Array(items) => {
                for (index, child) in items.iter().enumerate() {
                    if depth + 1 > 64 || count + stack.len() >= 250_000 {
                        return Err(
                            "Identity traversal exceeds its depth/node bound".to_string()
                        );
                    }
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

/// Streaming bounded visitor that retains no output vector and clones
/// no Value bodies. One shared aggregate node budget is enforced across
/// all traversed bodies via the caller supplied counter.
fn visit_nodes_bounded<F>(
    value: &Value,
    depth_offset: usize,
    count: &mut usize,
    mut visitor: F,
) -> Result<Vec<Finding>, String>
where
    F: FnMut(&Value, &str, &str) -> Vec<Finding>,
{
    let mut stack: Vec<(&Value, String, String, usize)> =
        vec![(value, String::new(), String::new(), depth_offset)];
    let mut findings = Vec::new();
    while let Some((node, path, slot, depth)) = stack.pop() {
        *count += 1;
        if depth > 64 || *count > 250_000 {
            return Err("Identity traversal exceeds its depth/node bound".to_string());
        }
        findings.extend(visitor(node, &path, &slot));
        match node {
            Value::Object(map) => {
                for (key, child) in map {
                    if depth + 1 > 64 || *count + stack.len() >= 250_000 {
                        return Err(
                            "Identity traversal exceeds its depth/node bound".to_string()
                        );
                    }
                    stack.push((child, format!("{path}/{key}"), key.clone(), depth + 1));
                }
            }
            Value::Array(items) => {
                for (index, child) in items.iter().enumerate() {
                    if depth + 1 > 64 || *count + stack.len() >= 250_000 {
                        return Err(
                            "Identity traversal exceeds its depth/node bound".to_string()
                        );
                    }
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
    Ok(findings)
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
    let closed = reference.as_object().is_some_and(|object| {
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
    let kind_mismatch =
        expected_kinds.is_some_and(|kinds| !kinds.contains(&actual["kind"].as_str().unwrap_or("")));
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

fn finding(status: Status, evidence: Vec<String>, message: &str) -> Finding {
    Finding {
        rule: "I-01".to_string(),
        status,
        evidence,
        message: message.to_string(),
    }
}

fn schema_for(record: &Value) -> Option<(&'static str, Option<&'static str>)> {
    let object = record.as_object()?;
    if object.contains_key("kind") && object.contains_key("artifact_id") {
        return Some(("artifact-envelope", None));
    }
    if object.contains_key("bible_id") {
        return Some(("production-bible", None));
    }
    if object.contains_key("journal_id") {
        return Some(("work-journal", None));
    }
    if object.contains_key("v")
        && object.contains_key("scenes")
        && object.contains_key("events")
        && object.contains_key("edges")
    {
        return Some(("narrative-ledger", None));
    }
    match object.get("record_type")?.as_str()? {
        "approval" => Some(("approval-and-rights", Some("approval"))),
        "right" => Some(("approval-and-rights", Some("right"))),
        "tombstone" => Some(("approval-and-rights", Some("tombstone"))),
        "runtime_evidence" => Some(("work-journal", Some("runtime_evidence"))),
        "blind_packet" => Some(("blind-critic-packet", Some("packet"))),
        "blind_review" => Some(("blind-critic-packet", Some("review"))),
        _ => None,
    }
}

fn contains_id(shape: &Value) -> bool {
    let Some(object) = shape.as_object() else {
        return false;
    };
    if object
        .get("$ref")
        .and_then(Value::as_str)
        .is_some_and(|reference| {
            ["#/$defs/id", "#/$defs/id_list", "#/$defs/ids"]
                .iter()
                .any(|suffix| reference.ends_with(suffix))
        })
    {
        return true;
    }
    ["oneOf", "anyOf", "allOf"].iter().any(|key| {
        object
            .get(*key)
            .and_then(Value::as_array)
            .is_some_and(|items| items.iter().any(contains_id))
    }) || object.get("items").is_some_and(contains_id)
}

fn is_kernel_schema(name: &str) -> bool {
    matches!(
        name,
        "artifact-envelope"
            | "approval-and-rights"
            | "blind-critic-packet"
            | "production-bible"
            | "work-journal"
            | "read-receipt"
            | "dispatch-manifest"
            | "production-plan"
    )
}

fn is_revision_like_def(definition: &Value) -> bool {
    let Some(object) = definition.as_object() else {
        return false;
    };
    if object.get("type").and_then(Value::as_str) != Some("object") {
        return false;
    }
    let Some(required) = object.get("required").and_then(Value::as_array) else {
        return false;
    };
    let required_names: BTreeSet<&str> = required
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if required_names.len() != REVISION_FIELDS.len()
        || !REVISION_FIELDS.iter().all(|field| required_names.contains(field))
    {
        return false;
    }
    object
        .get("properties")
        .and_then(Value::as_object)
        .is_some_and(|properties| {
            properties.len() == REVISION_FIELDS.len()
                && REVISION_FIELDS.iter().all(|field| properties.contains_key(*field))
        })
}

struct PointerSlotIndex {
    by_schema: BTreeMap<&'static str, BTreeSet<String>>,
    all: BTreeSet<String>,
}

fn pointer_slot_index() -> &'static PointerSlotIndex {
    static INDEX: std::sync::OnceLock<PointerSlotIndex> = std::sync::OnceLock::new();
    INDEX.get_or_init(|| {
        let schemas = KernelSchemas::shared();
        let mut ref_targets: BTreeMap<String, &'static str> = BTreeMap::new();
        for name in SCHEMA_NAMES {
            let schema = schemas.schema(name).expect("registered schema");
            if let Some(id) = schema.get("$id").and_then(Value::as_str) {
                ref_targets.insert(id.to_string(), name);
                ref_targets.insert(id.replace("/1.1.0/", "/1.0.0/"), name);
                if let Some(file_name) = id.rsplit('/').next() {
                    ref_targets.insert(file_name.to_string(), name);
                }
            }
            ref_targets.insert(format!("{name}.schema.json"), name);
        }

        let mut revision_like: BTreeSet<(&'static str, String)> = BTreeSet::new();
        let mut all_defs: Vec<(&'static str, String, &Value)> = Vec::new();
        for name in SCHEMA_NAMES {
            let schema = schemas.schema(name).expect("registered schema");
            if let Some(defs) = schema.get("$defs").and_then(Value::as_object) {
                for (def_name, definition) in defs {
                    if is_revision_like_def(definition) {
                        revision_like.insert((name, def_name.clone()));
                    }
                    all_defs.push((name, def_name.clone(), definition));
                }
            }
        }

        let mut changed = true;
        while changed {
            changed = false;
            for &(schema_name, ref def_name, definition) in &all_defs {
                if revision_like.contains(&(schema_name, def_name.clone())) {
                    continue;
                }
                if shape_refs_revision_like(schema_name, definition, &revision_like, &ref_targets)
                {
                    revision_like.insert((schema_name, def_name.clone()));
                    changed = true;
                }
            }
        }

        let mut by_schema: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
        let mut all = BTreeSet::new();
        for name in SCHEMA_NAMES {
            let schema = schemas.schema(name).expect("registered schema");
            let entry = by_schema.entry(name).or_default();
            for (node, _, _) in walk_nodes(schema).expect("bounded frozen schema") {
                let Some(properties) = node.get("properties").and_then(Value::as_object) else {
                    continue;
                };
                for (property_name, shape) in properties {
                    if shape_refs_revision_like(name, shape, &revision_like, &ref_targets) {
                        entry.insert(property_name.clone());
                        all.insert(property_name.clone());
                    }
                }
            }
        }
        PointerSlotIndex { by_schema, all }
    })
}

fn revision_pointer_slots(schema_name: &str) -> &'static BTreeSet<String> {
    let index = pointer_slot_index();
    index.by_schema.get(schema_name).unwrap_or(&index.all)
}

fn all_revision_pointer_slots() -> &'static BTreeSet<String> {
    &pointer_slot_index().all
}

fn resolve_def_ref(
    current_schema: &'static str,
    reference: &str,
    ref_targets: &BTreeMap<String, &'static str>,
) -> Option<(&'static str, String)> {
    let (base, fragment) = reference.split_once('#')?;
    let def_name = fragment
        .strip_prefix("/$defs/")
        .filter(|tail| !tail.contains('/'))?;
    let target_schema = if base.is_empty() {
        current_schema
    } else {
        *ref_targets.get(base)?
    };
    Some((target_schema, def_name.to_string()))
}

fn shape_refs_revision_like(
    current_schema: &'static str,
    shape: &Value,
    revision_like: &BTreeSet<(&'static str, String)>,
    ref_targets: &BTreeMap<String, &'static str>,
) -> bool {
    if is_revision_like_def(shape) {
        return true;
    }
    if let Some(reference) = shape.get("$ref").and_then(Value::as_str) {
        if let Some(target) = resolve_def_ref(current_schema, reference, ref_targets) {
            if revision_like.contains(&target) {
                return true;
            }
        }
    }
    for key in ["oneOf", "anyOf", "allOf"] {
        if let Some(items) = shape.get(key).and_then(Value::as_array) {
            if items.iter().any(|item| {
                shape_refs_revision_like(current_schema, item, revision_like, ref_targets)
            }) {
                return true;
            }
        }
    }
    if let Some(inner) = shape.get("items") {
        return shape_refs_revision_like(current_schema, inner, revision_like, ref_targets);
    }
    false
}

fn logical_fields() -> &'static BTreeSet<String> {
    static FIELDS: std::sync::OnceLock<BTreeSet<String>> = std::sync::OnceLock::new();
    FIELDS.get_or_init(|| {
        let mut fields = BTreeSet::new();
        for name in SCHEMA_NAMES {
            let schema = KernelSchemas::shared()
                .schema(name)
                .expect("registered schema");
            for (node, _, _) in walk_nodes(schema).expect("bounded frozen schema") {
                if let Some(properties) = node.get("properties").and_then(Value::as_object) {
                    fields.extend(
                        properties
                            .iter()
                            .filter(|(_, shape)| contains_id(shape))
                            .map(|(key, _)| key.clone()),
                    );
                }
            }
        }
        fields
    })
}

fn collection_declaration(slot: &str) -> Option<&'static str> {
    Some(match slot {
        "scenes" => "scene_id",
        "characters" => "character_id",
        "storyboards" => "shot_id",
        "props" => "prop_id",
        "wardrobe" => "wardrobe_id",
        "locations" => "location_id",
        "timelines" => "timeline_id",
        "world_rules" => "rule_id",
        "work_items" => "work_item_id",
        "invalidation_reports" => "impact_id",
        "transitions" | "workflow_transitions" => "transition_id",
        "provenance" => "source_id",
        "participants" => "participant_id",
        "story_days" => "day_id",
        "events" => "event_id",
        "claims" => "claim_id",
        "archives" => "archive_id",
        "cues" => "cue_id",
        "variants" => "variant_id",
        "quick_changes" => "quick_change_id",
        "blocking" => "blocking_id",
        _ => return None,
    })
}

fn root_declaration(field: &str) -> bool {
    matches!(
        field,
        "approval_id"
            | "rights_record_id"
            | "tombstone_id"
            | "evidence_id"
            | "journal_id"
            | "bible_id"
            | "safety_review_id"
            | "manifest_id"
            | "certification_id"
            | "request_id"
            | "packet_id"
            | "review_id"
            | "claim_id"
    )
}

fn direct_prefix(field: &str) -> Option<&'static str> {
    Some(match field {
        "project_id" => "PRJ",
        "artifact_id" | "anchor_id" => "ART",
        "revision_id" => "REV",
        "approval_id" => "APR",
        "rights_record_id" => "RGT",
        "evidence_id" => "EVD",
        "scene_id" => "SCN",
        "character_id" => "CHR",
        "shot_id" => "SHT",
        "beat_id" => "BT",
        "day_id" | "story_day_id" => "DAY",
        "cue_id" => "CUE",
        "prop_id" => "PRP",
        "wardrobe_id" => "WRD",
        "location_id" => "LOC",
        "human_id" => "HUM",
        "participant_id" | "custodian_id" | "holder_id" => "PRT",
        "tombstone_id" => "TMB",
        "work_item_id" => "WRK",
        "dag_node_id" => "DAG",
        "impact_id" => "IMP",
        "run_id" => "RUN",
        "fact_id" => "FCT",
        "rule_id" => "RUL",
        "timeline_id" => "TL",
        "claim_id" => "CLM",
        "variant_id" => "VAR",
        "archive_id" => "ARC",
        "event_id" => "EVT",
        "quick_change_id" => "QCH",
        "shift_id" => "SHF",
        "blocking_id" => "BLK",
        "panel_id" => "PNL",
        _ => return None,
    })
}

fn semantic_prefix(field: &str, participant: bool) -> Option<&'static str> {
    if participant {
        return Some("PRT");
    }
    if let Some(prefix) = direct_prefix(field) {
        return Some(prefix);
    }
    let singular = field.strip_suffix('s').unwrap_or(field);
    const NAMES: &[&str] = &[
        "project_id",
        "artifact_id",
        "anchor_id",
        "revision_id",
        "approval_id",
        "rights_record_id",
        "evidence_id",
        "scene_id",
        "character_id",
        "shot_id",
        "beat_id",
        "day_id",
        "cue_id",
        "prop_id",
        "wardrobe_id",
        "location_id",
        "human_id",
        "participant_id",
        "custodian_id",
        "holder_id",
        "tombstone_id",
        "work_item_id",
        "dag_node_id",
        "impact_id",
        "run_id",
        "fact_id",
        "rule_id",
        "timeline_id",
        "story_day_id",
        "claim_id",
        "variant_id",
        "archive_id",
        "event_id",
        "quick_change_id",
        "shift_id",
        "blocking_id",
        "panel_id",
    ];
    NAMES
        .iter()
        .filter(|name| singular == **name || singular.ends_with(&format!("_{name}")))
        .max_by_key(|name| name.len())
        .and_then(|name| direct_prefix(name))
}

fn expected_kinds(slot: &str) -> Option<&'static [&'static str]> {
    Some(match slot {
        "script_revision" => &["script"],
        "validation_report_ref" | "validator_report" => &["validation_report"],
        "final_manifest" => &["handoff_manifest"],
        "locked_parent_contract" => &["story_contract"],
        _ => return None,
    })
}

fn authority_slot(field: &str) -> bool {
    matches!(
        field,
        "verified_by"
            | "calling_authority_id"
            | "revoked_by"
            | "signed_by"
            | "evaluator"
            | "issued_by"
            | "approver"
    )
}

fn participant_slot(field: &str) -> bool {
    matches!(
        field,
        "participant_id" | "custodian_id" | "dresser_ids" | "crew_ids" | "holder_id"
    )
}

fn referenced_prefix(prefix: &str) -> bool {
    matches!(
        prefix,
        "ART"
            | "APR"
            | "RGT"
            | "EVD"
            | "SCN"
            | "CHR"
            | "SHT"
            | "BT"
            | "DAY"
            | "CUE"
            | "PRP"
            | "WRD"
            | "LOC"
            | "WRK"
            | "DAG"
            | "TMB"
            | "PRT"
            | "TL"
            | "RUL"
            | "FCT"
            | "CLM"
            | "EVT"
            | "VAR"
            | "ARC"
    )
}

/// Validate declared identities and exact references against one admitted index.
pub fn check_identity(artifact: &Value, context: Option<&DecisionContext>) -> Vec<Finding> {
    let Some((schema, definition)) = artifact
        .as_object()
        .filter(|_| artifact.is_object())
        .and_then(|_| schema_for(artifact))
    else {
        return vec![finding(
            Status::Blocked,
            Vec::new(),
            "A complete supported candidate record is required",
        )];
    };
    if artifact.as_object().is_none_or(Map::is_empty) {
        return vec![finding(
            Status::Blocked,
            Vec::new(),
            "A complete supported candidate record is required",
        )];
    }
    let errors = KernelSchemas::shared().validate(artifact, schema, definition);
    if !errors.is_empty() {
        return vec![finding(
            Status::Fail,
            errors.into_iter().take(8).collect(),
            "Candidate violates its closed kernel identity contract",
        )];
    }
    let Some(context) = context else {
        return vec![finding(
            Status::Blocked,
            Vec::new(),
            "Independent complete project index is required",
        )];
    };
    if artifact["project_id"] != context.data()["project_id"] {
        return vec![finding(
            Status::Fail,
            Vec::new(),
            "Candidate project differs from the admitted index",
        )];
    }
    match check_identity_admitted(artifact, context) {
        Ok(findings) => findings,
        Err(_) => vec![finding(
            Status::Fail,
            vec!["IdentityTraversal".to_string()],
            "Malformed, cyclic or excessive structured identity input",
        )],
    }
}

fn check_identity_admitted(
    artifact: &Value,
    context: &DecisionContext,
) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    if !context.graph_complete() {
        findings.push(finding(
            Status::Blocked,
            Vec::new(),
            "Missing independently pinned complete project index",
        ));
    }
    let records = context.records();
    if artifact.get("artifact_id").is_some() {
        let reference = revision_pointer(artifact).ok_or("Missing revision pointer")?;
        if context.resolve_revision(&reference).as_ref() != Some(artifact) {
            return Ok(vec![finding(
                if context.graph_complete() {
                    Status::Fail
                } else {
                    Status::Blocked
                },
                Vec::new(),
                "Candidate is not the exact unique indexed envelope",
            )]);
        }
    } else if !records.iter().any(|(_, record)| record == artifact) {
        return Ok(vec![finding(
            Status::Blocked,
            Vec::new(),
            "Candidate record is not independently indexed",
        )]);
    }

    let mut revisions: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut owners: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut logical: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    struct IdentityBody<'a> {
        record: Cow<'a, Value>,
        owner: String,
        scope: String,
        schema_name: Option<&'static str>,
        scoped_narrative: bool,
    }
    let mut bodies: Vec<IdentityBody<'_>> = Vec::new();
    for (path, record) in &records {
        let owner = record
            .get("artifact_id")
            .or_else(|| record.get("bible_id"))
            .and_then(Value::as_str)
            .unwrap_or(path)
            .to_string();
        let scope = record
            .get("revision_id")
            .and_then(Value::as_str)
            .unwrap_or(path)
            .to_string();
        if record.get("artifact_id").is_some() {
            let key = revision_key(record).ok_or("Invalid revision key")?;
            let revision_id = record["revision_id"]
                .as_str()
                .ok_or("Missing revision ID")?
                .to_string();
            if revisions
                .get(&revision_id)
                .is_some_and(|prior| *prior != key)
            {
                findings.push(finding(
                    Status::Fail,
                    vec![revision_id.clone()],
                    "Revision identity is declared for conflicting exact records",
                ));
            }
            revisions.insert(revision_id, key);
            let binding = (
                record["kind"].as_str().unwrap_or("").to_string(),
                record["format"].as_str().unwrap_or("").to_string(),
            );
            if owners.get(&owner).is_some_and(|prior| *prior != binding) {
                findings.push(finding(
                    Status::Fail,
                    vec![owner.clone()],
                    "Artifact history changes its declared kind or format",
                ));
            }
            owners.insert(owner.clone(), binding);
            logical
                .entry(owner.clone())
                .or_default()
                .insert(owner.clone());
            if record["media_type"] == "application/json" {
                if let Some(body) =
                    context.content_record(&revision_pointer(record).ok_or("Missing revision")?)
                {
                    let body_schema = schema_for(&body).map(|(name, _)| name);
                    let scoped_narrative = record["kind"] == json!("story_contract")
                        && body.get("narrative").is_some_and(|narrative| {
                            KernelSchemas::shared()
                                .validate(narrative, "narrative-ledger", Some("LockedNarrative"))
                                .is_empty()
                        });
                    bodies.push(IdentityBody {
                        record: Cow::Owned(body),
                        owner: owner.clone(),
                        scope: scope.clone(),
                        schema_name: body_schema,
                        scoped_narrative,
                    });
                }
            }
        }
        for (field, value) in record
            .as_object()
            .into_iter()
            .flat_map(|object| object.iter())
        {
            if root_declaration(field) {
                if let Some(identity) = value.as_str() {
                    logical
                        .entry(identity.to_string())
                        .or_default()
                        .insert(path.clone());
                }
            }
        }
        let record_schema = schema_for(record).map(|(name, _)| name);
        bodies.push(IdentityBody {
            record: Cow::Borrowed(record),
            owner,
            scope,
            schema_name: record_schema,
            scoped_narrative: false,
        });
    }

    let mut declarations = BTreeSet::new();
    let mut references = Vec::new();
    let mut total_count = 0usize;
    for IdentityBody {
        record,
        owner,
        scope,
        schema_name,
        scoped_narrative,
    } in bodies
    {
        let pointer_slots = match schema_name {
            Some(name) => revision_pointer_slots(name),
            None => all_revision_pointer_slots(),
        };
        let kernel_enforced = schema_name.is_none_or(is_kernel_schema);
        let record_ref = record.as_ref();
        let node_findings = visit_nodes_bounded(record_ref, 0, &mut total_count, |node, path, slot| {
            let mut node_findings = Vec::new();
            let Some(object) = node.as_object() else {
                return node_findings;
            };
            if object.len() == REVISION_FIELDS.len()
                && REVISION_FIELDS.iter().all(|key| object.contains_key(*key))
            {
                node_findings.extend(check_revision_reference(
                    node,
                    Some(context),
                    "I-01",
                    expected_kinds(slot),
                    None,
                ));
                return node_findings;
            }
            let report_candidate = slot == "candidate"
                && record_ref["report_type"] == "validation_report"
                && verify_report_integrity(record_ref).is_ok();
            let has_foreign_project = object
                .get("project_id")
                .is_some_and(|project| *project != context.data()["project_id"]);
            let looks_like_malformed_pointer = !path.is_empty()
                && !report_candidate
                && (object.contains_key("artifact_id") || object.contains_key("revision_id"))
                && REVISION_FIELDS
                    .iter()
                    .filter(|key| object.contains_key(**key))
                    .count()
                    >= 2;
            if (pointer_slots.contains(slot) && !report_candidate) || looks_like_malformed_pointer
            {
                node_findings.push(finding(
                    Status::Fail,
                    vec![path.to_string()],
                    "Incomplete or extended revision pointer",
                ));
                if has_foreign_project {
                    node_findings.push(finding(
                        Status::Fail,
                        vec![path.to_string()],
                        "Nested record declares an identity belonging to another project",
                    ));
                }
                return node_findings;
            }
            if has_foreign_project {
                node_findings.push(finding(
                    Status::Fail,
                    vec![path.to_string()],
                    "Nested record declares an identity belonging to another project",
                ));
            }
            if object.get("anchor_id").is_some_and(|anchor| {
                Some(anchor)
                    != object
                        .get("revision")
                        .and_then(|revision| revision.get("artifact_id"))
            }) {
                node_findings.push(finding(
                    Status::Fail,
                    vec![path.to_string()],
                    "Anchor identity differs from its exact revision artifact",
                ));
            }
            let declaration = collection_declaration(slot);
            if let Some(field) = declaration.filter(|field| object.contains_key(*field)) {
                let identity = node[field].as_str().unwrap_or("").to_string();
                if !declarations.insert((owner.clone(), scope.clone(), identity.clone())) {
                    node_findings.push(finding(
                        Status::Fail,
                        vec![path.to_string(), identity.clone()],
                        "Duplicate logical declaration in the same revision scope",
                    ));
                }
                logical.entry(identity).or_default().insert(owner.clone());
                if field == "work_item_id" {
                    if let Some(identity) = node["dag_node_id"].as_str() {
                        logical
                            .entry(identity.to_string())
                            .or_default()
                            .insert(owner.clone());
                    }
                }
            }
            for (field, value) in object {
                if authority_slot(field) {
                    let human_id = value
                        .as_object()
                        .and_then(|human| human.get("human_id"))
                        .or(Some(value));
                    if let Some(human_id) = human_id.filter(|value| !value.is_null()) {
                        let valid = human_id
                            .as_str()
                            .is_some_and(|identity| identity.starts_with("HUM-"));
                        if !valid {
                            node_findings.push(finding(
                                Status::Fail,
                                vec![format!("{path}/{field}")],
                                "Authority slot requires a HUM identity",
                            ));
                        } else {
                            let human_id = human_id.as_str().unwrap().to_string();
                            let mut subject = record_ref
                                .get("subject")
                                .filter(|subject| !subject.is_null())
                                .cloned();
                            if subject.is_none() {
                                let bound: Vec<_> = records
                                    .iter()
                                    .filter(|(_, record)| {
                                        record["artifact_id"] == json!(owner)
                                            && record["revision_id"] == json!(scope)
                                    })
                                    .collect();
                                if bound.len() == 1 {
                                    subject = revision_pointer(&bound[0].1);
                                }
                            }
                            let Some(subject) = subject else {
                                node_findings.push(finding(
                                    Status::Blocked,
                                    vec![human_id],
                                    "Authority lacks an exact indexed subject binding",
                                ));
                                continue;
                            };
                            let proof_ids: Vec<String> = record_ref["evidence_refs"]
                                .as_array()
                                .map(|refs| {
                                    refs.iter()
                                        .filter_map(Value::as_str)
                                        .map(str::to_string)
                                        .collect()
                                })
                                .unwrap_or_else(|| {
                                    context
                                        .trusted_evidence()
                                        .into_iter()
                                        .map(|(identity, _)| identity)
                                        .collect()
                                });
                            let human = if value.is_object() {
                                Some(value.clone())
                            } else {
                                context
                                    .trusted_evidence()
                                    .into_iter()
                                    .find_map(|(_, proof)| {
                                        (proof["kind"] == "human_authentication"
                                            && proof["subject"] == subject
                                            && proof["details"]["human_id"] == json!(human_id))
                                        .then(|| {
                                            json!({
                                                "approver_type": "human", "human_id": human_id,
                                                "authority": proof["details"]["authority"],
                                            })
                                        })
                                    })
                            };
                            let Some(human) = human else {
                                node_findings.push(finding(Status::Blocked, vec![human_id], "Authority identity has no independently authenticated subject proof"));
                                continue;
                            };
                            node_findings.extend(
                                check_authenticated_human(
                                    Some(&human),
                                    &proof_ids,
                                    &subject,
                                    Some(context),
                                    "I-01",
                                    None,
                                )
                                .into_iter()
                                .filter(|check| check.status != Status::Pass),
                            );
                        }
                    }
                }
                let participant = participant_slot(field);
                if !logical_fields().contains(field) && !participant {
                    continue;
                }
                let in_scoped_narrative = scoped_narrative
                    && (path == "/narrative" || path.starts_with("/narrative/"));
                if (!kernel_enforced || in_scoped_narrative) && !participant {
                    continue;
                }
                let values: Vec<&Value> = value
                    .as_array()
                    .map(|items| items.iter().collect())
                    .unwrap_or_else(|| vec![value]);
                let prefix = semantic_prefix(field, participant);
                for identity in values.into_iter().filter(|value| !value.is_null()) {
                    let valid = identity.as_str().is_some_and(|identity| {
                        id_pattern().is_match(identity)
                            && prefix
                                .is_none_or(|prefix| identity.starts_with(&format!("{prefix}-")))
                    });
                    if !valid {
                        node_findings.push(finding(
                            Status::Fail,
                            vec![
                                format!("{path}/{field}"),
                                identity.as_str().unwrap_or("").to_string(),
                            ],
                            "Logical identity has invalid syntax or the wrong semantic family",
                        ));
                        continue;
                    }
                    let identity = identity.as_str().unwrap();
                    if declaration != Some(field.as_str())
                        && !["artifact_id", "revision_id", "project_id"].contains(&field.as_str())
                        && identity
                            .split_once('-')
                            .is_some_and(|(prefix, _)| referenced_prefix(prefix))
                    {
                        references.push((identity.to_string(), path.to_string()));
                    }
                }
            }
            node_findings
        })?;
        findings.extend(node_findings);
    }
    for (identity, owners) in &logical {
        if owners.len() != 1 {
            findings.push(finding(
                Status::Fail,
                vec![identity.clone()],
                "Logical identity is ambiguously declared across project owners",
            ));
        }
    }
    for (identity, path) in references {
        if logical.get(&identity).is_none_or(BTreeSet::is_empty) {
            findings.push(finding(
                if context.graph_complete() {
                    Status::Fail
                } else {
                    Status::Blocked
                },
                vec![identity, path],
                "Dangling logical reference in the admitted project scope",
            ));
        }
    }
    if findings.is_empty() {
        findings.push(finding(
            Status::Pass,
            vec![
                format!("records={}", records.len()),
                format!("declarations={}", logical.len()),
                context.raw_sha256().to_string(),
            ],
            "Exact revision references and distinct scoped declarations resolve uniquely",
        ));
    }
    Ok(findings)
}
