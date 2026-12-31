//! I-01 identity helpers: exact revision pointers, bounded structural
//! traversal and declaration aware revision reference resolution.
//!
//! The standalone gate uses the same exact helpers as every admission gate.

use crate::gates::approvals::check_human_authentication_borrowed;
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

fn escape_json_pointer(segment: &str) -> Cow<'_, str> {
    if segment.contains('~') || segment.contains('/') {
        Cow::Owned(segment.replace('~', "~0").replace('/', "~1"))
    } else {
        Cow::Borrowed(segment)
    }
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
                        return Err("Identity traversal exceeds its depth/node bound".to_string());
                    }
                    let escaped = escape_json_pointer(key);
                    stack.push((child, format!("{path}/{escaped}"), key.clone(), depth + 1));
                }
            }
            Value::Array(items) => {
                for (index, child) in items.iter().enumerate() {
                    if depth + 1 > 64 || count + stack.len() >= 250_000 {
                        return Err("Identity traversal exceeds its depth/node bound".to_string());
                    }
                    stack.push((child, format!("{path}/{index}"), slot.clone(), depth + 1));
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

struct VisitFrame<'a> {
    node: &'a Value,
    path: String,
    slot: String,
    depth: usize,
    in_pointer_array: bool,
    in_scoped_narrative: bool,
}

struct NodeVisit<'a> {
    path: &'a str,
    slot: &'a str,
    in_pointer_array: bool,
    in_scoped_narrative: bool,
    stack_len: usize,
}

#[derive(Debug)]
enum IdentityScanError {
    Invalid,
    AuthorityBudget,
}

/// Streaming bounded visitor that retains no output vector and clones
/// no Value bodies. One shared aggregate node budget is enforced across
/// all traversed bodies via the caller supplied counter.
fn visit_nodes_bounded<F>(
    value: &Value,
    depth_offset: usize,
    count: &mut usize,
    pointer_slots: &BTreeMap<String, PointerSlotSpec>,
    scoped_narrative: bool,
    mut visitor: F,
) -> Result<Vec<Finding>, IdentityScanError>
where
    F: FnMut(&Value, &NodeVisit<'_>, &mut usize) -> Result<Vec<Finding>, IdentityScanError>,
{
    let mut stack: Vec<VisitFrame<'_>> = vec![VisitFrame {
        node: value,
        path: String::new(),
        slot: String::new(),
        depth: depth_offset,
        in_pointer_array: false,
        in_scoped_narrative: false,
    }];
    let mut findings = Vec::new();
    while let Some(VisitFrame {
        node,
        path,
        slot,
        depth,
        in_pointer_array,
        in_scoped_narrative,
    }) = stack.pop()
    {
        *count += 1;
        if depth > 64 || *count > 250_000 {
            return Err(IdentityScanError::Invalid);
        }
        let visit = NodeVisit {
            path: &path,
            slot: &slot,
            in_pointer_array,
            in_scoped_narrative,
            stack_len: stack.len(),
        };
        findings.extend(visitor(node, &visit, count)?);
        match node {
            Value::Object(map) => {
                for (key, child) in map {
                    if depth + 1 > 64 || *count + stack.len() >= 250_000 {
                        return Err(IdentityScanError::Invalid);
                    }
                    let escaped = escape_json_pointer(key);
                    stack.push(VisitFrame {
                        node: child,
                        path: format!("{path}/{escaped}"),
                        slot: key.clone(),
                        depth: depth + 1,
                        in_pointer_array: false,
                        in_scoped_narrative: in_scoped_narrative
                            || (scoped_narrative && depth == 0 && key == "narrative"),
                    });
                }
            }
            Value::Array(items) => {
                let child_in_pointer_array = in_pointer_array || pointer_slots.contains_key(&slot);
                for (index, child) in items.iter().enumerate() {
                    if depth + 1 > 64 || *count + stack.len() >= 250_000 {
                        return Err(IdentityScanError::Invalid);
                    }
                    stack.push(VisitFrame {
                        node: child,
                        path: format!("{path}/{index}"),
                        slot: slot.clone(),
                        depth: depth + 1,
                        in_pointer_array: child_in_pointer_array,
                        in_scoped_narrative,
                    });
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
            && REVISION_FIELDS
                .iter()
                .all(|key| object.get(*key).is_some_and(Value::is_string))
    });
    if !closed
        || !KernelSchemas::shared().is_valid(reference, "artifact-envelope", Some("revision_ref"))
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
    if reference["project_id"].as_str() != context.data_ref()["project_id"].as_str() {
        return vec![finding(
            Status::Fail,
            vec![artifact_id],
            "Cross-project reference is forbidden",
        )];
    }
    let Some(actual) = context.revision(reference) else {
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
    if object.contains_key("requirements") && object.contains_key("epoch_utc") {
        return Some((
            "production-plan",
            Some(if object.contains_key("rates") {
                "RateCard"
            } else {
                "ProductionPlan"
            }),
        ));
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PointerSlotSpec {
    allows_object: bool,
    allows_array: bool,
    allows_null: bool,
}

impl PointerSlotSpec {
    fn is_pointer_slot(self) -> bool {
        self.allows_object || self.allows_array
    }

    fn merge(&mut self, other: Self) {
        self.allows_object |= other.allows_object;
        self.allows_array |= other.allows_array;
        self.allows_null |= other.allows_null;
    }
}

fn shape_allows_null(shape: &Value) -> bool {
    let Some(object) = shape.as_object() else {
        return false;
    };
    if object.get("type").is_some_and(|kind| {
        kind.as_str() == Some("null")
            || kind
                .as_array()
                .is_some_and(|types| types.iter().any(|item| item.as_str() == Some("null")))
    }) {
        return true;
    }
    if object.get("const").is_some_and(Value::is_null)
        || object
            .get("enum")
            .and_then(Value::as_array)
            .is_some_and(|items| items.iter().any(Value::is_null))
    {
        return true;
    }
    ["oneOf", "anyOf"].iter().any(|key| {
        object
            .get(*key)
            .and_then(Value::as_array)
            .is_some_and(|items| items.iter().any(shape_allows_null))
    }) || object
        .get("allOf")
        .and_then(Value::as_array)
        .is_some_and(|items| !items.is_empty() && items.iter().all(shape_allows_null))
}

fn is_revision_like_def(definition: &Value) -> Option<PointerSlotSpec> {
    let object = definition.as_object()?;
    let (allows_object, allows_null) = match object.get("type")? {
        Value::String(kind) if kind == "object" => (true, false),
        Value::Array(types) => (
            types.iter().any(|item| item.as_str() == Some("object")),
            types.iter().any(|item| item.as_str() == Some("null")),
        ),
        _ => return None,
    };
    if !allows_object {
        return None;
    }
    let required = object.get("required")?.as_array()?;
    let required_names: BTreeSet<&str> =
        required.iter().map(Value::as_str).collect::<Option<_>>()?;
    if required_names.len() != REVISION_FIELDS.len()
        || !REVISION_FIELDS
            .iter()
            .all(|field| required_names.contains(field))
    {
        return None;
    }
    let matches_props = object
        .get("properties")
        .and_then(Value::as_object)
        .is_some_and(|properties| {
            properties.len() == REVISION_FIELDS.len()
                && REVISION_FIELDS
                    .iter()
                    .all(|field| properties.contains_key(*field))
        });
    matches_props.then_some(PointerSlotSpec {
        allows_object: true,
        allows_array: false,
        allows_null,
    })
}

struct PointerSlotIndex {
    by_schema: BTreeMap<&'static str, BTreeMap<String, PointerSlotSpec>>,
    all: BTreeMap<String, PointerSlotSpec>,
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

        let mut revision_like: BTreeMap<(&'static str, String), PointerSlotSpec> = BTreeMap::new();
        let mut all_defs: Vec<(&'static str, String, &Value)> = Vec::new();
        for name in SCHEMA_NAMES {
            let schema = schemas.schema(name).expect("registered schema");
            if let Some(defs) = schema.get("$defs").and_then(Value::as_object) {
                for (def_name, definition) in defs {
                    if let Some(spec) = is_revision_like_def(definition) {
                        revision_like.insert((name, def_name.clone()), spec);
                    }
                    all_defs.push((name, def_name.clone(), definition));
                }
            }
        }

        let mut changed = true;
        while changed {
            changed = false;
            for &(schema_name, ref def_name, definition) in &all_defs {
                let next =
                    shape_pointer_spec(schema_name, definition, &revision_like, &ref_targets);
                if !next.is_pointer_slot() {
                    continue;
                }
                let entry = revision_like
                    .entry((schema_name, def_name.clone()))
                    .or_default();
                let before = *entry;
                entry.merge(next);
                if *entry != before {
                    changed = true;
                }
            }
        }

        let mut by_schema: BTreeMap<&'static str, BTreeMap<String, PointerSlotSpec>> =
            BTreeMap::new();
        let mut all: BTreeMap<String, PointerSlotSpec> = BTreeMap::new();
        for name in SCHEMA_NAMES {
            let schema = schemas.schema(name).expect("registered schema");
            let entry = by_schema.entry(name).or_default();
            for (node, _, _) in walk_nodes(schema).expect("bounded frozen schema") {
                let Some(properties) = node.get("properties").and_then(Value::as_object) else {
                    continue;
                };
                for (property_name, shape) in properties {
                    let spec = shape_pointer_spec(name, shape, &revision_like, &ref_targets);
                    if spec.is_pointer_slot() {
                        entry.entry(property_name.clone()).or_default().merge(spec);
                        all.entry(property_name.clone()).or_default().merge(spec);
                    }
                }
            }
        }
        PointerSlotIndex { by_schema, all }
    })
}

fn revision_pointer_slots(schema_name: &str) -> &'static BTreeMap<String, PointerSlotSpec> {
    let index = pointer_slot_index();
    index.by_schema.get(schema_name).unwrap_or(&index.all)
}

fn all_revision_pointer_slots() -> &'static BTreeMap<String, PointerSlotSpec> {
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

fn shape_pointer_spec(
    current_schema: &'static str,
    shape: &Value,
    revision_like: &BTreeMap<(&'static str, String), PointerSlotSpec>,
    ref_targets: &BTreeMap<String, &'static str>,
) -> PointerSlotSpec {
    if let Some(spec) = is_revision_like_def(shape) {
        return spec;
    }
    let mut spec = PointerSlotSpec::default();
    if let Some(reference) = shape.get("$ref").and_then(Value::as_str) {
        if let Some(target) = resolve_def_ref(current_schema, reference, ref_targets) {
            if let Some(target_spec) = revision_like.get(&target) {
                spec.merge(*target_spec);
            }
        }
    }
    for key in ["oneOf", "anyOf"] {
        if let Some(items) = shape.get(key).and_then(Value::as_array) {
            let mut branch_spec = PointerSlotSpec::default();
            for item in items {
                branch_spec.merge(shape_pointer_spec(
                    current_schema,
                    item,
                    revision_like,
                    ref_targets,
                ));
            }
            if branch_spec.is_pointer_slot() {
                if items.iter().any(shape_allows_null) {
                    branch_spec.allows_null = true;
                }
                spec.merge(branch_spec);
            }
        }
    }
    if let Some(items) = shape.get("allOf").and_then(Value::as_array) {
        let mut branch_spec = PointerSlotSpec::default();
        for item in items {
            branch_spec.merge(shape_pointer_spec(
                current_schema,
                item,
                revision_like,
                ref_targets,
            ));
        }
        if branch_spec.is_pointer_slot() {
            branch_spec.allows_null = !items.is_empty() && items.iter().all(shape_allows_null);
            spec.merge(branch_spec);
        }
    }
    if let Some(inner) = shape.get("items") {
        let inner_spec = shape_pointer_spec(current_schema, inner, revision_like, ref_targets);
        if inner_spec.is_pointer_slot() {
            spec.allows_array = true;
            if shape_allows_null(shape) {
                spec.allows_null = true;
            }
        }
    }
    spec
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
    identity_bounded(artifact, context, &mut super::evaluation::Evaluation::new())
}

pub(crate) fn identity_bounded(
    artifact: &Value,
    context: Option<&DecisionContext>,
    work: &mut super::evaluation::Evaluation,
) -> Vec<Finding> {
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
    if !work.meter(artifact) {
        return vec![finding(
            Status::Blocked,
            vec![],
            "Identity schema input exceeds the work limit",
        )];
    }
    let errors = KernelSchemas::shared().validate_bounded(artifact, schema, definition, 8);
    if !errors.is_empty() {
        return vec![finding(
            Status::Fail,
            errors,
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
    if artifact["project_id"] != context.data_ref()["project_id"] {
        return vec![finding(
            Status::Fail,
            Vec::new(),
            "Candidate project differs from the admitted index",
        )];
    }
    match check_identity_admitted(artifact, context, work) {
        Ok(findings) => findings,
        Err(IdentityScanError::AuthorityBudget) => vec![finding(
            Status::Blocked,
            vec!["IdentityTraversal".to_string()],
            "Authority authentication exceeded the identity traversal budget",
        )],
        Err(IdentityScanError::Invalid) => vec![finding(
            Status::Fail,
            vec!["IdentityTraversal".to_string()],
            "Malformed, cyclic or excessive structured identity input",
        )],
    }
}

struct IdentityScanState<'a> {
    context: &'a DecisionContext,
    records: &'a [(String, Value)],
    project_id: &'a Value,
    trusted_evidence: &'a [(String, crate::gates::context::TrustedEvidence)],
    declarations: BTreeSet<(String, String, String)>,
    logical: BTreeMap<String, BTreeSet<String>>,
    references: Vec<(String, String)>,
    findings: Vec<Finding>,
    total_count: usize,
}

struct BodyScanTarget<'a> {
    record_ref: &'a Value,
    owner: &'a str,
    scope: &'a str,
    schema_name: Option<&'static str>,
    kernel_enforced: bool,
    scoped_narrative: bool,
    is_envelope_root: bool,
    valid_body_root: bool,
}

fn validated_schema(value: &Value, is_envelope_root: bool) -> (Option<&'static str>, bool, bool) {
    match schema_for(value) {
        Some((name, def)) if KernelSchemas::shared().is_valid(value, name, def) => (
            Some(name),
            is_kernel_schema(name),
            !is_envelope_root && name == "production-bible",
        ),
        _ => (None, true, false),
    }
}

fn scan_identity_body(
    state: &mut IdentityScanState<'_>,
    target: BodyScanTarget<'_>,
) -> Result<(), IdentityScanError> {
    let BodyScanTarget {
        record_ref,
        owner,
        scope,
        schema_name,
        kernel_enforced,
        scoped_narrative,
        is_envelope_root,
        valid_body_root,
    } = target;
    let pointer_slots = match schema_name {
        Some(name) => revision_pointer_slots(name),
        None => all_revision_pointer_slots(),
    };
    let context = state.context;
    let records = state.records;
    let project_id = state.project_id;
    let trusted_evidence = state.trusted_evidence;
    let node_findings = visit_nodes_bounded(
        record_ref,
        0,
        &mut state.total_count,
        pointer_slots,
        scoped_narrative,
        |node, visit, count| {
            let mut node_findings = Vec::new();
            let path = visit.path;
            let slot = visit.slot;
            let report_candidate = path == "/candidate"
                && slot == "candidate"
                && record_ref["report_type"] == "validation_report"
                && verify_report_integrity(record_ref).is_ok();
            let slot_spec = pointer_slots.get(slot).copied();
            let exact_pointer = node.as_object().is_some_and(|object| {
                object.len() == REVISION_FIELDS.len()
                    && REVISION_FIELDS.iter().all(|key| object.contains_key(*key))
            });
            if exact_pointer {
                let allowed_shape =
                    visit.in_pointer_array || slot_spec.is_none_or(|spec| spec.allows_object);
                if !allowed_shape {
                    node_findings.push(finding(
                        Status::Fail,
                        vec![path.to_string()],
                        "Incomplete or extended revision pointer",
                    ));
                    return Ok(node_findings);
                }
                node_findings.extend(check_revision_reference(
                    node,
                    Some(context),
                    "I-01",
                    expected_kinds(slot),
                    None,
                ));
                return Ok(node_findings);
            }
            if visit.in_pointer_array {
                node_findings.push(finding(
                    Status::Fail,
                    vec![path.to_string()],
                    "Incomplete or extended revision pointer",
                ));
                if node
                    .as_object()
                    .and_then(|object| object.get("project_id"))
                    .is_some_and(|project| project != project_id)
                {
                    node_findings.push(finding(
                        Status::Fail,
                        vec![path.to_string()],
                        "Nested record declares an identity belonging to another project",
                    ));
                }
                return Ok(node_findings);
            }
            if let Some(spec) = slot_spec {
                if !report_candidate {
                    let valid_non_pointer = match node {
                        Value::Null => spec.allows_null,
                        Value::Array(_) => spec.allows_array,
                        _ => false,
                    };
                    if valid_non_pointer {
                        return Ok(node_findings);
                    }
                    node_findings.push(finding(
                        Status::Fail,
                        vec![path.to_string()],
                        "Incomplete or extended revision pointer",
                    ));
                    if node
                        .as_object()
                        .and_then(|object| object.get("project_id"))
                        .is_some_and(|project| project != project_id)
                    {
                        node_findings.push(finding(
                            Status::Fail,
                            vec![path.to_string()],
                            "Nested record declares an identity belonging to another project",
                        ));
                    }
                    return Ok(node_findings);
                }
            }
            let Some(object) = node.as_object() else {
                return Ok(node_findings);
            };
            let has_foreign_project = object
                .get("project_id")
                .is_some_and(|project| project != project_id);
            let exempt_root = path.is_empty() && (is_envelope_root || valid_body_root);
            let looks_like_malformed_pointer = !exempt_root
                && !report_candidate
                && (object.contains_key("artifact_id") || object.contains_key("revision_id"))
                && REVISION_FIELDS
                    .iter()
                    .filter(|key| object.contains_key(**key))
                    .count()
                    >= 2;
            if looks_like_malformed_pointer {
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
                return Ok(node_findings);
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
                if !state.declarations.insert((
                    owner.to_string(),
                    scope.to_string(),
                    identity.clone(),
                )) {
                    node_findings.push(finding(
                        Status::Fail,
                        vec![path.to_string(), identity.clone()],
                        "Duplicate logical declaration in the same revision scope",
                    ));
                }
                state
                    .logical
                    .entry(identity)
                    .or_default()
                    .insert(owner.to_string());
                if field == "work_item_id" {
                    if let Some(identity) = node["dag_node_id"].as_str() {
                        state
                            .logical
                            .entry(identity.to_string())
                            .or_default()
                            .insert(owner.to_string());
                    }
                }
            }
            for (field, value) in object {
                let escaped_field = escape_json_pointer(field);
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
                                vec![format!("{path}/{escaped_field}")],
                                "Authority slot requires a HUM identity",
                            ));
                        } else {
                            let human_id = human_id.as_str().unwrap();
                            let mut subject: Option<Cow<'_, Value>> = record_ref
                                .get("subject")
                                .filter(|subject| !subject.is_null())
                                .map(Cow::Borrowed);
                            if subject.is_none() {
                                let mut unique_bound: Option<&Value> = None;
                                let mut ambiguous = false;
                                for (_, record) in records {
                                    *count = count.saturating_add(1);
                                    if count.saturating_add(visit.stack_len) > 250_000 {
                                        return Err(IdentityScanError::AuthorityBudget);
                                    }
                                    if record.get("artifact_id").and_then(Value::as_str)
                                        == Some(owner)
                                        && record.get("revision_id").and_then(Value::as_str)
                                            == Some(scope)
                                    {
                                        if unique_bound.is_some() {
                                            ambiguous = true;
                                            break;
                                        }
                                        unique_bound = Some(record);
                                    }
                                }
                                if !ambiguous {
                                    subject =
                                        unique_bound.and_then(revision_pointer).map(Cow::Owned);
                                }
                            }
                            let Some(subject) = subject else {
                                node_findings.push(finding(
                                    Status::Blocked,
                                    vec![human_id.to_string()],
                                    "Authority lacks an exact indexed subject binding",
                                ));
                                continue;
                            };
                            let human: Option<Cow<'_, Value>> = if value.is_object() {
                                Some(Cow::Borrowed(value))
                            } else {
                                let mut found = None;
                                for (_, proof) in trusted_evidence {
                                    *count = count.saturating_add(1);
                                    if count.saturating_add(visit.stack_len) > 250_000 {
                                        return Err(IdentityScanError::AuthorityBudget);
                                    }
                                    let proof_record = proof.record_ref();
                                    if proof_record["kind"] == "human_authentication"
                                        && proof_record["subject"] == *subject
                                        && proof_record["details"]["human_id"].as_str()
                                            == Some(human_id)
                                    {
                                        found = Some(Cow::Owned(json!({
                                            "approver_type": "human",
                                            "human_id": human_id,
                                            "authority": proof_record["details"]["authority"],
                                        })));
                                        break;
                                    }
                                }
                                found
                            };
                            let Some(human) = human else {
                                node_findings.push(finding(
                                    Status::Blocked,
                                    vec![human_id.to_string()],
                                    "Authority identity has no independently authenticated subject proof",
                                ));
                                continue;
                            };
                            let evidence_array = record_ref
                                .get("evidence_refs")
                                .and_then(Value::as_array)
                                .or_else(|| object.get("evidence_refs").and_then(Value::as_array));
                            let mut charge = || -> Result<(), ()> {
                                *count = count.saturating_add(1);
                                if count.saturating_add(visit.stack_len) > 250_000 {
                                    Err(())
                                } else {
                                    Ok(())
                                }
                            };
                            let checks = match evidence_array {
                                Some(refs) => check_human_authentication_borrowed(
                                    human.as_ref(),
                                    subject.as_ref(),
                                    refs,
                                    Some(context),
                                    "I-01",
                                    &mut charge,
                                ),
                                None => check_human_authentication_borrowed(
                                    human.as_ref(),
                                    subject.as_ref(),
                                    trusted_evidence.iter().map(|(id, _)| id.as_str()),
                                    Some(context),
                                    "I-01",
                                    &mut charge,
                                ),
                            }
                            .map_err(|()| IdentityScanError::AuthorityBudget)?;
                            node_findings.extend(
                                checks
                                    .into_iter()
                                    .filter(|check| check.status != Status::Pass),
                            );
                        }
                    }
                }
                // Only a complete plan schema establishes these local names.
                if schema_name == Some("production-plan")
                    && matches!(
                        field.as_str(),
                        "id" | "requirement_ids"
                            | "resource_ids"
                            | "resource_id"
                            | "slot_ids"
                            | "shot_ids"
                            | "rate_id"
                            | "day_id"
                            | "element_id"
                    )
                {
                    continue;
                }
                let participant = participant_slot(field);
                if !logical_fields().contains(field) && !participant {
                    continue;
                }
                if (!kernel_enforced || visit.in_scoped_narrative) && !participant {
                    continue;
                }
                let is_array = value.is_array();
                let items = value
                    .as_array()
                    .map_or(std::slice::from_ref(value), Vec::as_slice);
                let prefix = semantic_prefix(field, participant);
                for identity in items {
                    if is_array {
                        *count = count.saturating_add(1);
                        if count.saturating_add(visit.stack_len) > 250_000 {
                            return Err(IdentityScanError::Invalid);
                        }
                    }
                    if identity.is_null() {
                        continue;
                    }
                    let valid = identity.as_str().is_some_and(|identity| {
                        id_pattern().is_match(identity)
                            && prefix
                                .is_none_or(|prefix| identity.starts_with(&format!("{prefix}-")))
                    });
                    if !valid {
                        node_findings.push(finding(
                            Status::Fail,
                            vec![
                                format!("{path}/{escaped_field}"),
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
                        state
                            .references
                            .push((identity.to_string(), path.to_string()));
                    }
                }
            }
            Ok(node_findings)
        },
    )?;
    state.findings.extend(node_findings);
    Ok(())
}

fn check_identity_admitted(
    artifact: &Value,
    context: &DecisionContext,
    work: &mut super::evaluation::Evaluation,
) -> Result<Vec<Finding>, IdentityScanError> {
    let mut initial_findings = Vec::new();
    if !context.graph_complete() {
        initial_findings.push(finding(
            Status::Blocked,
            Vec::new(),
            "Missing independently pinned complete project index",
        ));
    }
    let records = context.indexed_records_slice();
    if artifact.get("artifact_id").is_some() {
        let reference = revision_pointer(artifact).ok_or(IdentityScanError::Invalid)?;
        if context.revision(&reference) != Some(artifact) {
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
    let mut state = IdentityScanState {
        context,
        records,
        project_id: &context.data_ref()["project_id"],
        trusted_evidence: context.trusted_evidence_slice(),
        declarations: BTreeSet::new(),
        logical: BTreeMap::new(),
        references: Vec::new(),
        findings: initial_findings,
        total_count: 0,
    };

    for (path, record) in records {
        let owner = record
            .get("artifact_id")
            .or_else(|| record.get("bible_id"))
            .and_then(Value::as_str)
            .unwrap_or(path);
        let scope = record
            .get("revision_id")
            .and_then(Value::as_str)
            .unwrap_or(path);
        let mut contained_body = None;
        if record.get("artifact_id").is_some() {
            let key = revision_key(record).ok_or(IdentityScanError::Invalid)?;
            let revision_id = record["revision_id"]
                .as_str()
                .ok_or(IdentityScanError::Invalid)?
                .to_string();
            if revisions
                .get(&revision_id)
                .is_some_and(|prior| *prior != key)
            {
                state.findings.push(finding(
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
            if owners.get(owner).is_some_and(|prior| *prior != binding) {
                state.findings.push(finding(
                    Status::Fail,
                    vec![owner.to_string()],
                    "Artifact history changes its declared kind or format",
                ));
            }
            owners.insert(owner.to_string(), binding);
            state
                .logical
                .entry(owner.to_string())
                .or_default()
                .insert(owner.to_string());
            if record["media_type"] == "application/json" {
                contained_body = context.content_record_shared(record);
            }
        }
        for (field, value) in record
            .as_object()
            .into_iter()
            .flat_map(|object| object.iter())
        {
            if root_declaration(field) {
                if let Some(identity) = value.as_str() {
                    state
                        .logical
                        .entry(identity.to_string())
                        .or_default()
                        .insert(path.clone());
                }
            }
        }
        if let Some(body) = contained_body {
            let body_ref = body.as_ref();
            if (schema_for(body_ref).is_some()
                || record["kind"] == "story_contract" && body_ref.get("narrative").is_some())
                && !work.meter(body_ref)
            {
                return Ok(vec![finding(
                    Status::Blocked,
                    vec![],
                    "Identity schema input exceeds the work limit",
                )]);
            }
            let (body_schema, body_kernel_enforced, body_root_exempt) =
                validated_schema(body_ref, false);
            let scoped_narrative = record["kind"] == json!("story_contract")
                && body_ref.get("narrative").is_some_and(|narrative| {
                    KernelSchemas::shared().is_valid(
                        narrative,
                        "narrative-ledger",
                        Some("LockedNarrative"),
                    )
                });
            scan_identity_body(
                &mut state,
                BodyScanTarget {
                    record_ref: body_ref,
                    owner,
                    scope,
                    schema_name: body_schema,
                    kernel_enforced: body_kernel_enforced,
                    scoped_narrative,
                    is_envelope_root: false,
                    valid_body_root: body_root_exempt,
                },
            )?;
        }
        if !work.meter(record) {
            return Ok(work.limit("I-01"));
        }
        let (record_schema, record_kernel_enforced, record_root_exempt) =
            validated_schema(record, true);
        scan_identity_body(
            &mut state,
            BodyScanTarget {
                record_ref: record,
                owner,
                scope,
                schema_name: record_schema,
                kernel_enforced: record_kernel_enforced,
                scoped_narrative: false,
                is_envelope_root: true,
                valid_body_root: record_root_exempt,
            },
        )?;
    }

    let IdentityScanState {
        logical,
        references,
        mut findings,
        ..
    } = state;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_inferred_approval_uses_all_revision_pointer_slots() {
        let obj = json!({"record_type": "approval", "validation_report_ref": 42});
        assert_eq!(
            schema_for(&obj),
            Some(("approval-and-rights", Some("approval")))
        );
        assert_eq!(validated_schema(&obj, false), (None, true, false));
        assert!(all_revision_pointer_slots().contains_key("validation_report_ref"));
        assert!(
            !revision_pointer_slots("approval-and-rights").contains_key("validation_report_ref")
        );

        // Admission rejects malformed tagged records, so inject the body at the scan boundary.
        let envelope = json!({
            "project_id": "PRJ-TEST", "artifact_id": "ART-TEST", "revision_id": "REV-TEST",
            "kind": "research", "format": "feature", "media_type": "application/json",
            "content_path": "body.json", "content_sha256": "a".repeat(64),
            "dependency_manifest_sha256": "b".repeat(64),
        });
        let context = DecisionContext::from_test_parts(
            json!({"project_id": "PRJ-TEST", "graph_complete": true}),
            "c".repeat(64),
            vec![("env.json".into(), envelope.clone())],
            Vec::new(),
            true,
            BTreeMap::from([("body.json".into(), serde_json::to_vec(&obj).unwrap())]),
        );
        let findings = check_identity_admitted(
            &envelope,
            &context,
            &mut crate::gates::evaluation::Evaluation::new(),
        )
        .unwrap();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "I-01");
        assert_eq!(findings[0].status, Status::Fail);
        assert_eq!(
            findings[0].message,
            "Incomplete or extended revision pointer"
        );
        assert_eq!(findings[0].evidence, ["/validation_report_ref"]);
    }
}
