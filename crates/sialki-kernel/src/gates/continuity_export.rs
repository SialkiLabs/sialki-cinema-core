//! Clean room I-17 continuity export preservation across two closed revisions.
//!
//! Change note identity/content sets survive (I-17), every old crosswalk span
//! maps to exactly one target or an explicit scene bound deletion (I-11),
//! story day key sets and scene assignments are equal or carry authorized
//! Seat 4 change notes (I-13), and inherited script locks plus pending
//! upstream change requests stay attached (I-04). Page bounds compare as text
//! revision page labels, never assumed stable across exports.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::canonical::canonicalize;
use crate::gates::context::DecisionContext;
use crate::gates::identity::revision_pointer;
use crate::gates::ranges::{closed_bible, finding, resolve_bible_subject};
use crate::gates::report::{Finding, Status};

const PENDING_STATES: &[&str] = &["DRAFT", "IN_REVIEW"];

fn str_of(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or("").to_string()
}

fn array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map(|a| a.as_slice()).unwrap_or(&[])
}

fn page_label(page: &Value) -> Option<String> {
    page.as_i64().map(|page| format!("A{page}"))
}

fn span_key(span: &Value) -> String {
    canonicalize(span).unwrap_or_default()
}

fn notes(bible: &Value) -> (BTreeMap<String, Value>, Vec<Finding>) {
    let mut notes: BTreeMap<String, Value> = BTreeMap::new();
    let mut findings: Vec<Finding> = Vec::new();
    for snapshot in array(bible, "continuity_exports") {
        for note in array(snapshot, "change_notes") {
            let identity = str_of(note, "note_id");
            if let Some(existing) = notes.get(&identity) {
                if canonicalize(existing).unwrap_or_default() != canonicalize(note).unwrap_or_default() {
                    findings.push(finding("I-17", Status::Fail, "Change note identity reused with altered content", vec![identity.clone()]));
                }
            }
            notes.insert(identity, note.clone());
        }
    }
    (notes, findings)
}

fn scene_note(snapshot: &Value, scene_id: Option<&str>) -> bool {
    match scene_id {
        Some(scene_id) => array(snapshot, "change_notes").iter().any(|note| note["scene_id"].as_str() == Some(scene_id)),
        None => false,
    }
}

fn crosswalk_snapshot(snapshot: &Value) -> Vec<Finding> {
    let rule = "I-11";
    let mut findings: Vec<Finding> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let snapshot_id = str_of(snapshot, "snapshot_id");
    for row in array(snapshot, "span_crosswalk") {
        let source = &row["source_span"];
        let target = &row["target_span"];
        let status = row["status"].as_str().unwrap_or("");
        let key = span_key(source);
        if seen.contains(&key) {
            findings.push(finding(rule, Status::Fail, "Source span maps more than once inside one export snapshot", vec![snapshot_id.clone()]));
        }
        seen.insert(key);
        if status == "PRESERVED" {
            if target != source {
                findings.push(finding(rule, Status::Fail, "PRESERVED span changed without a transformation map", vec![snapshot_id.clone()]));
            }
        } else if status == "TRANSFORMED_WITH_MAP" {
            if target.is_null() {
                findings.push(finding(rule, Status::Fail, "Transformed span lost its target without a deletion record", vec![snapshot_id.clone()]));
            } else if target == source {
                findings.push(finding(rule, Status::Fail, "Identical span mislabeled as transformed", vec![snapshot_id.clone()]));
            } else if source["scene_id"].as_str().is_some()
                && target["scene_id"].as_str().is_some()
                && source["scene_id"] != target["scene_id"]
                && !scene_note(snapshot, source["scene_id"].as_str())
            {
                findings.push(finding(rule, Status::Fail, "Span scene reassignment lacks an authorized Seat 4 change note", vec![snapshot_id.clone()]));
            }
            if !target.is_null() {
                let labels = [
                    page_label(&source["start_page"]), page_label(&source["end_page"]),
                    page_label(&target["start_page"]), page_label(&target["end_page"]),
                ];
                if labels[0] != labels[2] || labels[1] != labels[3] {
                    let joined = labels.iter().map(|l| l.clone().unwrap_or_else(|| "None".to_string())).collect::<Vec<_>>().join("->");
                    findings.push(finding(rule, Status::Pass, "Page A-label shift recorded as text transformation", vec![snapshot_id.clone(), joined]));
                }
            }
        } else {
            if !target.is_null() {
                findings.push(finding(rule, Status::Fail, "Deletion record still carries a target span", vec![snapshot_id.clone()]));
            }
            if !scene_note(snapshot, source["scene_id"].as_str()) {
                findings.push(finding(rule, Status::Fail, "Span deletion lacks a same-snapshot scene-bound change note", vec![snapshot_id.clone()]));
            }
        }
    }
    findings
}

fn day_keys(bible: &Value) -> BTreeSet<(String, String)> {
    let mut keys = BTreeSet::new();
    for timeline in array(bible, "timelines") {
        for day in array(timeline, "story_days") {
            keys.insert((str_of(timeline, "timeline_id"), str_of(day, "day_id")));
        }
    }
    keys
}

fn assignments(bible: &Value) -> BTreeMap<String, (String, String)> {
    array(bible, "scenes")
        .iter()
        .map(|scene| (str_of(scene, "scene_id"), (str_of(scene, "timeline_id"), str_of(scene, "story_day_id"))))
        .collect()
}

fn authorized(new_notes: &BTreeMap<String, Value>, scene_id: &str) -> bool {
    new_notes.values().any(|note| {
        note["scene_id"].as_str() == Some(scene_id) && note["seat_loop"].as_str() == Some("seat_4_change_loop")
    })
}

pub fn check_continuity_export(old: Option<&Value>, new: Option<&Value>, context: Option<&DecisionContext>) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    for (label, candidate) in [("old", old), ("new", new)] {
        let errors = closed_bible(candidate, "I-17");
        if !errors.is_empty() {
            return errors
                .into_iter()
                .map(|item| finding(&item.rule, item.status, &format!("{label} export endpoint: {}", item.message), item.evidence))
                .collect();
        }
    }
    let old = old.unwrap();
    let new = new.unwrap();
    if old["project_id"] != new["project_id"] || old["format"] != new["format"] {
        return vec![finding("I-17", Status::Fail, "Export endpoints cross project or format", vec![])];
    }

    let (old_notes, note_findings) = notes(old);
    let (new_notes, new_note_findings) = notes(new);
    findings.extend(note_findings);
    findings.extend(new_note_findings);
    for (identity, note) in &old_notes {
        match new_notes.get(identity) {
            None => findings.push(finding("I-17", Status::Fail, "Change note dropped across export", vec![identity.clone()])),
            Some(carried) => {
                if canonicalize(carried).unwrap_or_default() != canonicalize(note).unwrap_or_default() {
                    findings.push(finding("I-17", Status::Fail, "Change note content altered across export", vec![identity.clone()]));
                }
            }
        }
    }

    let old_snapshots: BTreeMap<String, &Value> = array(old, "continuity_exports").iter().map(|s| (str_of(s, "snapshot_id"), s)).collect();
    let new_snapshots: BTreeMap<String, &Value> = array(new, "continuity_exports").iter().map(|s| (str_of(s, "snapshot_id"), s)).collect();
    if old_snapshots.len() != array(old, "continuity_exports").len() || new_snapshots.len() != array(new, "continuity_exports").len() {
        findings.push(finding("I-11", Status::Fail, "Export snapshot identities must be unique", vec![]));
    }
    for snapshot in old_snapshots.values().chain(new_snapshots.values()) {
        findings.extend(crosswalk_snapshot(snapshot));
    }
    for (identity, snapshot) in &old_snapshots {
        let successor = match new_snapshots.get(identity) {
            Some(successor) => *successor,
            None => {
                findings.push(finding("I-11", Status::Fail, "Export snapshot dropped across revisions", vec![identity.clone()]));
                continue;
            }
        };
        let inherited: BTreeSet<String> = array(snapshot, "inherited_script_days").iter().map(|v| v.as_str().unwrap_or("").to_string()).collect();
        let successor_inherited: BTreeSet<String> = array(successor, "inherited_script_days").iter().map(|v| v.as_str().unwrap_or("").to_string()).collect();
        if !inherited.is_subset(&successor_inherited) {
            findings.push(finding("I-13", Status::Fail, "Inherited script day dropped from export snapshot", vec![identity.clone()]));
        }
        let successor_rows: BTreeMap<String, &Value> = array(successor, "span_crosswalk").iter().map(|row| (span_key(&row["source_span"]), row)).collect();
        for row in array(snapshot, "span_crosswalk") {
            let key = span_key(&row["source_span"]);
            match successor_rows.get(&key) {
                None => findings.push(finding("I-11", Status::Fail, "Crosswalk row dropped across export", vec![identity.clone()])),
                Some(carried) => {
                    if *carried == row {
                        continue;
                    }
                    let scene = row["source_span"]["scene_id"].as_str();
                    if carried["status"].as_str() == Some("DELETED_WITH_CHANGE_NOTE") && scene_note(successor, scene) {
                        continue;
                    }
                    if carried["status"].as_str() == Some("TRANSFORMED_WITH_MAP") && scene_note(successor, scene) {
                        continue;
                    }
                    findings.push(finding("I-11", Status::Fail, "Crosswalk row remapped without an authorized change note", vec![identity.clone()]));
                }
            }
        }
    }
    let new_day_ids: BTreeSet<String> = day_keys(new).into_iter().map(|(_, day)| day).collect();
    for snapshot in new_snapshots.values() {
        for day in array(snapshot, "inherited_script_days") {
            let day = day.as_str().unwrap_or("");
            if !new_day_ids.contains(day) {
                findings.push(finding("I-13", Status::Fail, "Inherited script day no longer resolves in the new timeline", vec![day.to_string(), str_of(snapshot, "snapshot_id")]));
            }
        }
    }

    let old_days = day_keys(old);
    let new_days = day_keys(new);
    let old_assignments = assignments(old);
    let new_assignments = assignments(new);
    for key in old_days.difference(&new_days) {
        for (scene, assignment) in &old_assignments {
            if assignment == key && !authorized(&new_notes, scene) {
                findings.push(finding("I-13", Status::Fail, "Story day removed without an authorized Seat 4 change note", vec![key.1.clone(), scene.clone()]));
            }
        }
    }
    for key in new_days.difference(&old_days) {
        for (scene, assignment) in &new_assignments {
            if assignment == key && !authorized(&new_notes, scene) {
                findings.push(finding("I-13", Status::Fail, "Story day added without an authorized Seat 4 change note", vec![key.1.clone(), scene.clone()]));
            }
        }
    }
    for (scene, assignment) in &old_assignments {
        match new_assignments.get(scene) {
            None => {
                if !authorized(&new_notes, scene) {
                    findings.push(finding("I-13", Status::Fail, "Scene removed without an authorized Seat 4 change note", vec![scene.clone()]));
                }
            }
            Some(new_assignment) => {
                if new_assignment != assignment && !authorized(&new_notes, scene) {
                    findings.push(finding("I-13", Status::Fail, "Scene story-day assignment changed without an authorized Seat 4 change note", vec![scene.clone()]));
                }
            }
        }
    }
    for scene in new_assignments.keys() {
        if !old_assignments.contains_key(scene) && !authorized(&new_notes, scene) {
            findings.push(finding("I-13", Status::Fail, "Scene added without an authorized Seat 4 change note", vec![scene.clone()]));
        }
    }

    let old_approvals: BTreeSet<String> = array(old, "approval_ids").iter().map(|v| v.as_str().unwrap_or("").to_string()).collect();
    let new_approvals: BTreeSet<String> = array(new, "approval_ids").iter().map(|v| v.as_str().unwrap_or("").to_string()).collect();
    if !old_approvals.is_subset(&new_approvals) {
        findings.push(finding("I-04", Status::Fail, "Inherited script lock approval dropped across export", vec![]));
    }
    match context {
        Some(context) if context.graph_complete() => {
            let old_subject = resolve_bible_subject(old, Some(context));
            let new_subject = resolve_bible_subject(new, Some(context));
            match (old_subject, new_subject) {
                (Some(old_subject), Some(new_subject)) => {
                    let old_pointer = revision_pointer(&old_subject).unwrap_or(Value::Null);
                    let new_pointer = revision_pointer(&new_subject).unwrap_or(Value::Null);
                    if old_pointer != new_pointer {
                        for (_, record) in context.records() {
                            if record["kind"].as_str() != Some("change_request")
                                || !PENDING_STATES.contains(&record["lifecycle_state"].as_str().unwrap_or(""))
                            {
                                continue;
                            }
                            let targets: Vec<Value> = array(&record, "dependencies").iter().map(|d| d["target"].clone()).collect();
                            if targets.contains(&old_pointer) && !targets.contains(&new_pointer) {
                                findings.push(finding("I-04", Status::Fail, "Pending upstream change request dropped across export", vec![str_of(&record, "artifact_id")]));
                            }
                        }
                    }
                }
                _ => findings.push(finding("I-04", Status::Blocked, "Export endpoints must bind unique admitted Bible revisions", vec![])),
            }
        }
        _ => findings.push(finding("I-04", Status::Blocked, "Pending upstream change requests need independently admitted context", vec![])),
    }

    let mut groups: BTreeMap<String, Vec<Finding>> = BTreeMap::new();
    for item in findings {
        groups.entry(item.rule.clone()).or_default().push(item);
    }
    let mut result: Vec<Finding> = Vec::new();
    let messages = [
        ("I-17", "Change-note identity and content sets preserved across export"),
        ("I-11", "Span crosswalk complete with text A-label comparison and explicit deletions"),
        ("I-13", "Story-day keys, assignments and inherited script days preserved or authorized"),
        ("I-04", "Inherited script locks and pending upstream change requests preserved"),
    ];
    for (rule, message) in messages {
        let group = groups.get(rule).cloned().unwrap_or_default();
        let failures: Vec<Finding> = group.iter().filter(|item| item.status != Status::Pass).cloned().collect();
        if !failures.is_empty() {
            result.extend(failures);
            continue;
        }
        let mut evidence: Vec<String> = Vec::new();
        if rule == "I-11" {
            for item in &group {
                if item.message.contains("Page A-label shift") {
                    evidence.extend(item.evidence.clone());
                }
            }
        }
        if !evidence.is_empty() {
            evidence.truncate(12);
            result.push(finding(rule, Status::Pass, &format!("{message}; page A-label shifts recorded as text"), evidence));
        } else {
            result.push(finding(rule, Status::Pass, message, vec![]));
        }
    }
    result
}