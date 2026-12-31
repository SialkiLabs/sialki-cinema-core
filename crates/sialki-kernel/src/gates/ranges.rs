//! I-11 closed ranges and exact source bounds, without pagination guesses.
//!
//! Also hosts the shared governance finding helpers the bible cluster
//! reuses: closed shape admission, fail closed finish, rule relabeling
//! and exact captured Bible subject resolution.

use super::evaluation::Evaluation;
use crate::canonical::canonicalize;
use crate::gates::context::{exact_i64, DecisionContext};
use crate::gates::identity::revision_pointer;
use crate::gates::rational::Rational;
use crate::gates::report::{Finding, Status};
use crate::gates::schemas::KernelSchemas;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub fn finding(rule: &str, status: Status, message: &str, evidence: Vec<String>) -> Finding {
    Finding {
        rule: rule.to_string(),
        status,
        evidence,
        message: message.to_string(),
    }
}

pub fn ev(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

/// Non PASS findings dominate; an empty failure set yields one PASS row.
pub fn finish(rule: &str, findings: Vec<Finding>, message: &str) -> Vec<Finding> {
    let failures: Vec<Finding> = findings
        .into_iter()
        .filter(|item| item.status != Status::Pass)
        .collect();
    if failures.is_empty() {
        vec![finding(rule, Status::Pass, message, Vec::new())]
    } else {
        failures
    }
}

pub fn as_rule(rule: &str, findings: Vec<Finding>) -> Vec<Finding> {
    findings
        .into_iter()
        .map(|item| Finding {
            rule: rule.to_string(),
            status: item.status,
            evidence: item.evidence,
            message: item.message,
        })
        .collect()
}

pub fn closed_bible(candidate: Option<&Value>, rule: &str) -> Vec<Finding> {
    let Some(candidate) = candidate else {
        return vec![finding(
            rule,
            Status::Blocked,
            "Production Bible is unavailable",
            Vec::new(),
        )];
    };
    if canonicalize(candidate).is_err() {
        return vec![finding(
            rule,
            Status::Fail,
            "Production Bible cannot be evaluated against the closed offline kernel",
            Vec::new(),
        )];
    }
    let errors = KernelSchemas::shared().validate_bounded(candidate, "production-bible", None, 12);
    if errors.is_empty() {
        Vec::new()
    } else {
        vec![finding(
            rule,
            Status::Fail,
            "Production Bible violates the closed kernel shape",
            errors,
        )]
    }
}

/// Bind captured JSON content, never fabricate ART IDs from BIB IDs.
pub fn resolve_bible_subject(
    candidate: &Value,
    context: Option<&DecisionContext>,
) -> Option<Value> {
    resolve_bible_bounded(candidate, context, &mut Evaluation::new())
}
pub(super) fn resolve_bible_bounded(
    candidate: &Value,
    context: Option<&DecisionContext>,
    work: &mut Evaluation,
) -> Option<Value> {
    let context = context?;
    if !context.graph_complete() || candidate["project_id"] != context.data_ref()["project_id"] {
        return None;
    }
    let mut matches = Vec::new();
    for (_, record) in context.indexed_records_slice() {
        work.charge().ok()?;
        if record.get("kind").and_then(Value::as_str) == Some("production_bible")
            && record.get("format") == candidate.get("format")
        {
            if let Some(pointer) = revision_pointer(record) {
                if let Some(body) = context.content_record_shared(&pointer) {
                    if !work.meter(&body) {
                        return None;
                    }
                    if body.as_ref() != candidate {
                        continue;
                    }
                    matches.push(record);
                }
            }
        }
    }
    if matches.len() == 1 {
        matches.pop().cloned()
    } else {
        None
    }
}

/// Iterative traversal yielding every object node with a dotted path.
pub fn walk_objects(value: &Value) -> Vec<(String, &Value)> {
    let mut pending: Vec<(String, &Value)> = vec![("bible".to_string(), value)];
    let mut out = Vec::new();
    while let Some((path, node)) = pending.pop() {
        match node {
            Value::Object(map) => {
                out.push((path.clone(), node));
                for (key, item) in map {
                    if item.is_object() || item.is_array() {
                        pending.push((format!("{path}.{key}"), item));
                    }
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    if item.is_object() || item.is_array() {
                        pending.push((format!("{path}[{index}]"), item));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

pub fn rational_duration(duration: &Value) -> Result<Rational, String> {
    let frames = exact_i64(&duration["frames"]);
    let numerator = exact_i64(&duration["frame_rate"]["numerator"]);
    let denominator = exact_i64(&duration["frame_rate"]["denominator"]);
    let positive = |value: Option<i64>| value.is_some_and(|v| v > 0);
    if !positive(frames) || !positive(numerator) || !positive(denominator) {
        return Err("Frames and rational rate must be positive non-boolean integers".to_string());
    }
    let frames = frames.unwrap() as i128;
    let numerator = numerator.unwrap() as i128;
    let denominator = denominator.unwrap() as i128;
    Rational::new(frames * denominator, numerator)
}

fn str_of(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

/// Only declared event order defines chronology; no ID suffix heuristic.
pub fn scene_positions(candidate: &Value) -> (BTreeMap<String, (String, i64)>, Vec<Finding>) {
    let rule = "I-11";
    let empty = Vec::new();
    let scenes_arr = candidate["scenes"].as_array().unwrap_or(&empty);
    let scenes: BTreeMap<&str, &Value> = scenes_arr
        .iter()
        .map(|scene| (str_of(&scene["scene_id"]), scene))
        .collect();
    let mut positions: BTreeMap<String, (String, i64)> = BTreeMap::new();
    let mut findings = Vec::new();
    let mut timeline_ids: BTreeSet<&str> = BTreeSet::new();
    let mut event_ids: BTreeSet<&str> = BTreeSet::new();
    for timeline in candidate["timelines"].as_array().unwrap_or(&empty) {
        let tid = str_of(&timeline["timeline_id"]);
        if !timeline_ids.insert(tid) {
            findings.push(finding(
                rule,
                Status::Fail,
                "Duplicate timeline declaration",
                ev(&[tid]),
            ));
        }
        let story_days = timeline["story_days"].as_array().unwrap_or(&empty);
        let mut days: BTreeMap<&str, i64> = BTreeMap::new();
        let mut day_ordinals: BTreeSet<i64> = BTreeSet::new();
        let mut day_dup = false;
        for day in story_days {
            let day_id = str_of(&day["day_id"]);
            let Some(ordinal) = exact_i64(&day["ordinal"]) else {
                day_dup = true;
                continue;
            };
            if days.contains_key(day_id) || !day_ordinals.insert(ordinal) {
                day_dup = true;
            }
            days.insert(day_id, ordinal);
        }
        if days.len() != story_days.len() || day_dup {
            findings.push(finding(
                rule,
                Status::Fail,
                "Duplicate scoped story day or day ordinal",
                ev(&[tid]),
            ));
        }
        let mut events: Vec<&Value> = timeline["events"]
            .as_array()
            .unwrap_or(&empty)
            .iter()
            .collect();
        events.sort_by_key(|event| exact_i64(&event["chronological_order"]));
        let mut ordinals: BTreeSet<i64> = BTreeSet::new();
        let mut last_day: Option<i64> = None;
        for event in events {
            let identity = str_of(&event["event_id"]);
            let Some(order) = exact_i64(&event["chronological_order"]) else {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Invalid chronology",
                    ev(&[identity]),
                ));
                continue;
            };
            let scene = scenes.get(str_of(&event["scene_id"])).copied();
            if !event_ids.insert(identity) || !ordinals.insert(order) {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Duplicate event identity or scoped chronological ordinal",
                    ev(&[identity, tid]),
                ));
            }
            let event_day = str_of(&event["story_day_id"]);
            let binding_ok = scene.is_some_and(|scene| {
                str_of(&scene["timeline_id"]) == tid
                    && str_of(&scene["story_day_id"]) == event_day
                    && days.contains_key(event_day)
            });
            if !binding_ok {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Event, scene and timeline story-day binding disagree",
                    ev(&[identity]),
                ));
                continue;
            }
            let day = days[event_day];
            if last_day.is_some_and(|last| day < last) {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Chronological event order crosses story days backwards",
                    ev(&[identity]),
                ));
            }
            last_day = Some(day);
            let sid = str_of(&scene.unwrap()["scene_id"]).to_string();
            let candidate_pos = (tid.to_string(), order);
            let entry = positions.entry(sid).or_insert(candidate_pos.clone());
            if candidate_pos < *entry {
                *entry = candidate_pos;
            }
        }
        for scene in scenes_arr {
            if str_of(&scene["timeline_id"]) == tid
                && !days.contains_key(str_of(&scene["story_day_id"]))
            {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Scene refers to undeclared scoped story day",
                    ev(&[str_of(&scene["scene_id"])]),
                ));
            }
        }
    }
    for scene in scenes_arr {
        let sid = str_of(&scene["scene_id"]);
        if !timeline_ids.contains(str_of(&scene["timeline_id"])) {
            findings.push(finding(
                rule,
                Status::Fail,
                "Scene refers to undeclared timeline",
                ev(&[sid]),
            ));
        }
        if !positions.contains_key(sid) {
            findings.push(finding(
                rule,
                Status::Blocked,
                "Scene chronology needs an actual declared timeline event",
                ev(&[sid]),
            ));
        }
    }
    (positions, findings)
}

pub fn check_span_source(
    span: &Value,
    candidate: &Value,
    context: Option<&DecisionContext>,
    rule: &str,
) -> Vec<Finding> {
    span_bounded(span, candidate, context, rule, &mut Evaluation::new())
}
pub(super) fn span_bounded(
    span: &Value,
    candidate: &Value,
    context: Option<&DecisionContext>,
    rule: &str,
    work: &mut Evaluation,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let path = str_of(&span["path"]);
    let (Some(start_line), Some(end_line)) =
        (exact_i64(&span["start_line"]), exact_i64(&span["end_line"]))
    else {
        return vec![finding(
            rule,
            Status::Fail,
            "Invalid line numbers",
            ev(&[path]),
        )];
    };
    if start_line > end_line {
        findings.push(finding(
            rule,
            Status::Fail,
            "Reversed source line span",
            ev(&[path]),
        ));
    }
    let start_page = exact_i64(&span["start_page"]);
    let end_page = exact_i64(&span["end_page"]);
    let unmatched = start_page.is_some() != end_page.is_some();
    let reversed = start_page.zip(end_page).is_some_and(|(s, e)| s > e);
    if unmatched || reversed {
        findings.push(finding(
            rule,
            Status::Fail,
            "Page bounds must be matched and ordered",
            ev(&[path]),
        ));
    }
    let scene_id = span["scene_id"].as_str();
    let empty = Vec::new();
    let declared_scenes: BTreeSet<&str> = candidate["scenes"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .map(|scene| str_of(&scene["scene_id"]))
        .collect();
    if let Some(scene_id) = scene_id {
        if !declared_scenes.contains(scene_id) {
            findings.push(finding(
                rule,
                Status::Fail,
                "Source span scene is undeclared",
                ev(&[scene_id]),
            ));
        }
    }
    let Some(context) = context.filter(|c| c.graph_complete()) else {
        findings.push(finding(
            rule,
            Status::Blocked,
            "Source bounds need independently admitted actual content",
            ev(&[path]),
        ));
        return findings;
    };
    if !work.reserve(context.indexed_records_slice().len()) {
        return work.limit(rule);
    }
    let records: Vec<&Value> = context
        .indexed_records_slice()
        .iter()
        .map(|(_, record)| record)
        .filter(|record| record.get("content_path").and_then(Value::as_str) == Some(path))
        .collect();
    if records.len() != 1 {
        findings.push(finding(
            rule,
            Status::Blocked,
            "Exact source path has no unique revision",
            ev(&[path]),
        ));
        return findings;
    }
    let source = records[0];
    if source["project_id"] != candidate["project_id"] {
        findings.push(finding(
            rule,
            Status::Fail,
            "Source span crosses project",
            ev(&[path]),
        ));
        return findings;
    }
    let script_pointer = if candidate["script_revision"].is_null() {
        Value::Null
    } else {
        candidate["script_revision"].clone()
    };
    let script = context.revision(&script_pointer);
    if let Some(script) = &script {
        if str_of(&script["content_path"]) == path
            && revision_pointer(source).as_ref() != Some(&candidate["script_revision"])
        {
            findings.push(finding(
                rule,
                Status::Fail,
                "Span does not bind exact script revision",
                ev(&[path]),
            ));
        }
    }
    let Some(pointer) = revision_pointer(source) else {
        findings.push(finding(
            rule,
            Status::Blocked,
            "Actual source bytes are missing",
            ev(&[path]),
        ));
        return findings;
    };
    let Some(raw) = context.content_bytes(&pointer) else {
        findings.push(finding(
            rule,
            Status::Blocked,
            "Actual source bytes are missing",
            ev(&[path]),
        ));
        return findings;
    };
    if !str_of(&source["media_type"]).starts_with("text/") {
        findings.push(finding(
            rule,
            Status::Blocked,
            "Binary source pagination needs a typed measured crosswalk",
            ev(&[path]),
        ));
        return findings;
    }
    let Ok(text) = std::str::from_utf8(raw) else {
        findings.push(finding(
            rule,
            Status::Fail,
            "Source text is not valid UTF-8",
            ev(&[path]),
        ));
        return findings;
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let line_count = text
        .split('\n')
        .count()
        .saturating_sub(if text.ends_with('\n') { 1 } else { 0 });
    let line_count = if text.is_empty() { 0 } else { line_count };
    if end_line > line_count as i64 {
        findings.push(finding(
            rule,
            Status::Fail,
            "Span exceeds actual source line count",
            ev(&[path]),
        ));
    }
    if let Some(end) = end_page {
        if !text.contains('\u{c}') {
            findings.push(finding(
                rule,
                Status::Blocked,
                "Source has no measured pagination; page bounds cannot be inferred",
                ev(&[path]),
            ));
        } else if end > text.matches('\u{c}').count() as i64 + 1 {
            findings.push(finding(
                rule,
                Status::Fail,
                "Span exceeds explicit source page breaks",
                ev(&[path]),
            ));
        }
    }
    findings
}

pub fn check_ranges(candidate: Option<&Value>, context: Option<&DecisionContext>) -> Vec<Finding> {
    let mut work = Evaluation::new();
    let rows = ranges_bounded(candidate, context, &mut work);
    if work.budget_exceeded {
        work.limit("I-11")
    } else {
        rows
    }
}

pub(super) fn ranges_bounded(
    candidate: Option<&Value>,
    context: Option<&DecisionContext>,
    work: &mut Evaluation,
) -> Vec<Finding> {
    if candidate.is_some_and(|value| !work.meter(value)) {
        return work.limit("I-11");
    }

    let rule = "I-11";
    if let Some(candidate) = candidate {
        if candidate.get("artifact_id").is_some() {
            let errors = KernelSchemas::shared().validate(candidate, "artifact-envelope", None);
            return if errors.is_empty() {
                vec![finding(
                    rule,
                    Status::Pass,
                    "Closed envelope has no optional ranges",
                    Vec::new(),
                )]
            } else {
                vec![finding(
                    rule,
                    Status::Fail,
                    "Envelope is not closed",
                    errors,
                )]
            };
        }
    }
    let errors = closed_bible(candidate, rule);
    if !errors.is_empty() {
        return errors;
    }
    let candidate = candidate.unwrap();
    let empty = Vec::new();
    let (_, mut findings) = scene_positions(candidate);
    let scenes_arr = candidate["scenes"].as_array().unwrap_or(&empty);
    let scenes: BTreeMap<&str, &Value> = scenes_arr
        .iter()
        .map(|scene| (str_of(&scene["scene_id"]), scene))
        .collect();
    let presentation: BTreeSet<i64> = scenes_arr
        .iter()
        .filter_map(|scene| exact_i64(&scene["presentation_order"]))
        .collect();
    if scenes.len() != scenes_arr.len() || presentation.len() != scenes.len() {
        findings.push(finding(
            rule,
            Status::Fail,
            "Scene identities and narrative presentation ordinals must be unique",
            Vec::new(),
        ));
    }
    let script_revision = &candidate["script_revision"];
    if !scenes_arr.is_empty() && script_revision.is_null() {
        findings.push(finding(
            rule,
            Status::Blocked,
            "Scene source requires exact script revision",
            Vec::new(),
        ));
    } else if !script_revision.is_null() {
        let resolved = context
            .filter(|c| c.graph_complete())
            .and_then(|c| c.revision(script_revision));
        match resolved {
            None => findings.push(finding(
                rule,
                Status::Blocked,
                "Exact referenced script is unresolved",
                Vec::new(),
            )),
            Some(script) => {
                if str_of(&script["kind"]) != "script" || script["format"] != candidate["format"] {
                    findings.push(finding(
                        rule,
                        Status::Fail,
                        "Script reference has wrong kind or format",
                        Vec::new(),
                    ));
                }
            }
        }
    }
    for (path, node) in walk_objects(candidate) {
        let map = node.as_object().unwrap();
        if map.contains_key("start_line") && map.contains_key("end_line") {
            findings.extend(span_bounded(node, candidate, context, rule, work));
        }
        if [
            "story_day_ids",
            "scene_ids",
            "shot_ids",
            "start_page",
            "end_page",
        ]
        .iter()
        .all(|key| map.contains_key(*key))
        {
            let start = exact_i64(&node["start_page"]);
            let end = exact_i64(&node["end_page"]);
            if start.is_some() != end.is_some() || start.zip(end).is_some_and(|(s, e)| s > e) {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Phase page bounds are unmatched or reversed",
                    ev(&[&path]),
                ));
            }
            let scene_ids: Vec<&str> = work.strings(&node["scene_ids"]).collect();
            let actual: Vec<Option<&Value>> =
                scene_ids.iter().map(|id| scenes.get(id).copied()).collect();
            if actual.iter().any(|item| item.is_none()) {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Phase range has an undeclared scene",
                    ev(&[&path]),
                ));
            } else {
                let rows: Vec<&Value> = actual.into_iter().flatten().collect();
                let row_days: BTreeSet<&str> = rows
                    .iter()
                    .map(|row| str_of(&row["story_day_id"]))
                    .collect();
                let declared_days: BTreeSet<&str> = work.strings(&node["story_day_ids"]).collect();
                if declared_days != row_days {
                    findings.push(finding(
                        rule,
                        Status::Fail,
                        "Phase range story days do not exactly cover its scenes",
                        ev(&[&path]),
                    ));
                }
                let row_shots: BTreeSet<&str> = rows
                    .iter()
                    .flat_map(|row| work.strings(&row["shot_ids"]))
                    .collect();
                let phase_shots: BTreeSet<&str> = work.strings(&node["shot_ids"]).collect();
                if !phase_shots.is_subset(&row_shots) {
                    findings.push(finding(
                        rule,
                        Status::Fail,
                        "Phase range shots cross scene scope",
                        ev(&[&path]),
                    ));
                }
            }
        }
        if map.contains_key("age_range") {
            let age = &node["age_range"];
            if exact_i64(&age["minimum"])
                .zip(exact_i64(&age["maximum"]))
                .is_none_or(|(a, b)| a > b)
            {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Casting age range is reversed",
                    ev(&[&path]),
                ));
            }
        }
        if map.contains_key("frames")
            && map.contains_key("frame_rate")
            && rational_duration(node).is_err()
        {
            findings.push(finding(
                rule,
                Status::Fail,
                "Invalid exact frame duration",
                ev(&[&path]),
            ));
        }
        if node["drop_frame"].as_bool() == Some(true) {
            let rate = &node["duration"]["frame_rate"];
            let parsed = exact_i64(&rate["numerator"])
                .zip(exact_i64(&rate["denominator"]))
                .and_then(|(n, d)| Rational::new(n.into(), d.into()).ok());
            let supported = parsed.is_some_and(|value| {
                value == Rational::new(30000, 1001).unwrap()
                    || value == Rational::new(60000, 1001).unwrap()
            });
            if !supported {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Unsupported drop-frame rate",
                    ev(&[&path]),
                ));
            }
        }
    }
    let script = context.and_then(|c| {
        if script_revision.is_null() {
            None
        } else {
            c.revision(script_revision)
        }
    });
    for scene in scenes_arr {
        let sid = str_of(&scene["scene_id"]);
        let span = &scene["script_span"];
        if str_of(&span["scene_id"]) != sid {
            findings.push(finding(
                rule,
                Status::Fail,
                "Scene span must bind its exact scene",
                ev(&[sid]),
            ));
        }
        if let Some(script) = &script {
            if str_of(&span["path"]) != str_of(&script["content_path"]) {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Scene span cannot substitute another source for the exact contracted script",
                    ev(&[sid]),
                ));
            }
        }
    }
    finish(
        rule,
        findings,
        "Closed ranges, scoped chronology and applicable actual source bounds verified",
    )
}
