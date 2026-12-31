//! I-12 scoped chronology, prior state closure and noninvented source claims.

use super::evaluation::Evaluation;
use super::ranges::SpanScope;
use crate::gates::context::DecisionContext;
use crate::gates::identity::revision_pointer;
use crate::gates::ranges::{
    as_rule, closed_bible, ev, finding, finish, scene_positions, span_bounded,
};
use crate::gates::report::{Finding, Status};
use crate::gates::rights::RightsRequest;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const MAX_CAUSAL_DEPTH: i64 = 128;

fn str_of(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

use super::context::exact_i64;

pub fn check_source_evidence(
    identity: &str,
    bible: &Value,
    context: Option<&DecisionContext>,
    rule: &str,
) -> Vec<Finding> {
    source_bounded(
        &mut Evaluation::new(),
        identity,
        &mut SpanScope::new(bible),
        context,
        rule,
    )
}

pub(super) fn source_bounded(
    work: &mut Evaluation,
    identity: &str,
    spans: &mut SpanScope<'_>,
    context: Option<&DecisionContext>,
    rule: &str,
) -> Vec<Finding> {
    let bible = spans.bible;
    let empty = Vec::new();
    let documentary = &bible["documentary"];
    if !work.reserve(documentary["evidence"].as_array().map_or(0, Vec::len)) {
        return work.limit(rule);
    }
    let rows: Vec<&Value> = documentary["evidence"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .filter(|row| str_of(&row["evidence_id"]) == identity)
        .collect();
    if rows.len() != 1 {
        let source = context
            .filter(|c| c.graph_complete())
            .and_then(|c| c.record_ref(identity));
        let Some(source) = source.filter(|s| s.get("artifact_id").is_some()) else {
            return vec![finding(
                rule,
                Status::Blocked,
                "No unique typed source evidence with actual content",
                ev(&[identity]),
            )];
        };
        if !matches!(str_of(&source["kind"]), "documentary_evidence" | "research")
            || source["project_id"] != bible["project_id"]
            || source["format"] != bible["format"]
        {
            return vec![finding(
                rule,
                Status::Fail,
                "Evidence ID resolves to wrong source kind/project/format",
                ev(&[identity]),
            )];
        }
        let has_bytes = context
            .and_then(|c| revision_pointer(source).and_then(|p| c.content_bytes(&p).map(|_| ())))
            .is_some();
        let has_rights = source["rights_refs"]
            .as_array()
            .is_some_and(|r| !r.is_empty());
        if !has_bytes || !has_rights {
            return vec![finding(
                rule,
                Status::Blocked,
                "Actual evidence revision bytes or rights are missing",
                ev(&[identity]),
            )];
        }
        let context = context.unwrap();
        let request = borrowing_request(bible, context);
        let mut findings = Vec::new();
        for reference in source["rights_refs"].as_array().unwrap_or(&empty) {
            if work.charge().is_err() {
                return work.limit(rule);
            }
            let record = context.record_ref(str_of(reference));
            findings.extend(as_rule(rule, work.rights(record, &request, context)));
        }
        return findings;
    }
    let row = rows[0];
    let Some(context) = context.filter(|c| c.graph_complete()) else {
        return vec![finding(
            rule,
            Status::Blocked,
            "Source evidence needs independent complete context",
            ev(&[identity]),
        )];
    };
    let source_revision = &row["source_revision"];
    let actual = context.revision(source_revision);
    let has_bytes = context.content_bytes(source_revision).is_some();
    let Some(actual) = actual.filter(|_| has_bytes) else {
        return vec![finding(
            rule,
            Status::Blocked,
            "Exact evidence source and captured bytes are unresolved",
            ev(&[identity]),
        )];
    };
    if actual["project_id"] != bible["project_id"] || actual["content_path"] != row["span"]["path"]
    {
        return vec![finding(
            rule,
            Status::Fail,
            "Evidence source project/path disagrees with exact span",
            ev(&[identity]),
        )];
    }
    let mut findings = span_bounded(&row["span"], spans, Some(context), rule, work);
    let right = context.record_ref(str_of(&row["rights_record_id"]));
    if let Some(right) = &right {
        if right.get("subject") != Some(source_revision) {
            findings.push(finding(
                rule,
                Status::Fail,
                "Evidence right covers a different exact source",
                ev(&[identity]),
            ));
        }
    }
    let request = borrowing_request(bible, context);
    findings.extend(as_rule(rule, work.rights(right, &request, context)));
    findings
}

fn borrowing_request(bible: &Value, context: &DecisionContext) -> RightsRequest {
    let data = context.data_ref();
    let mut request = RightsRequest::new(str_of(&bible["project_id"]));
    request.requested_purpose = str_of(&data["requested_purpose"]).to_string();
    request.requested_medium = str_of(&data["requested_medium"]).to_string();
    request.requested_provider = str_of(&data["requested_provider"]).to_string();
    request
}

pub fn check_causality(bible: Option<&Value>, context: Option<&DecisionContext>) -> Vec<Finding> {
    let mut work = Evaluation::new();
    let rows = causality_bounded(bible, context, &mut work);
    if work.budget_exceeded {
        work.limit("I-12")
    } else {
        rows
    }
}

pub(super) fn causality_bounded(
    bible: Option<&Value>,
    context: Option<&DecisionContext>,
    work: &mut Evaluation,
) -> Vec<Finding> {
    causality_scoped(bible, context, work, None)
}

pub(super) fn causality_scoped(
    bible: Option<&Value>,
    context: Option<&DecisionContext>,
    work: &mut Evaluation,
    bible_key: Option<&[String]>,
) -> Vec<Finding> {
    if bible.is_some_and(|value| !work.meter(value)) {
        return work.limit("I-12");
    }

    let rule = "I-12";
    let errors = closed_bible(bible, rule);
    if !errors.is_empty() {
        return errors;
    }
    let bible = bible.unwrap();
    let mut spans = SpanScope::with_revision(bible, bible_key);
    let empty = Vec::new();
    let (positions, position_findings) = scene_positions(bible);
    let mut findings = as_rule(rule, position_findings);
    let scenes_arr = bible["scenes"].as_array().unwrap_or(&empty);
    let characters_arr = bible["characters"].as_array().unwrap_or(&empty);
    let scenes: BTreeMap<&str, &Value> = scenes_arr
        .iter()
        .map(|row| (str_of(&row["scene_id"]), row))
        .collect();
    let characters: BTreeMap<&str, &Value> = characters_arr
        .iter()
        .map(|row| (str_of(&row["character_id"]), row))
        .collect();
    if scenes.len() != scenes_arr.len() || characters.len() != characters_arr.len() {
        findings.push(finding(
            rule,
            Status::Fail,
            "Scene and character declarations must be unique",
            Vec::new(),
        ));
    }
    let mut events: BTreeMap<String, (String, Value)> = BTreeMap::new();
    for timeline in bible["timelines"].as_array().unwrap_or(&empty) {
        for event in timeline["events"].as_array().unwrap_or(&empty) {
            events.insert(
                str_of(&event["event_id"]).to_string(),
                (str_of(&timeline["timeline_id"]).to_string(), event.clone()),
            );
        }
    }
    let mut adjacency: BTreeMap<String, Vec<String>> =
        events.keys().map(|k| (k.clone(), Vec::new())).collect();
    let mut degree: BTreeMap<String, i64> = events.keys().map(|k| (k.clone(), 0)).collect();
    let mut depth: BTreeMap<String, i64> = events.keys().map(|k| (k.clone(), 0)).collect();
    let mut seen_edges: BTreeSet<(String, String, String)> = BTreeSet::new();
    for edge in bible["causality_edges"].as_array().unwrap_or(&empty) {
        let source = str_of(&edge["from_event_id"]).to_string();
        let target = str_of(&edge["to_event_id"]).to_string();
        let relation = str_of(&edge["relation"]).to_string();
        let key = (source.clone(), target.clone(), relation);
        if !seen_edges.insert(key) {
            findings.push(finding(
                rule,
                Status::Fail,
                "Duplicate causal relationship",
                ev(&[&source, &target]),
            ));
        }
        if !events.contains_key(&source) || !events.contains_key(&target) {
            findings.push(finding(
                rule,
                Status::Fail,
                "Causal edge refers to undeclared event",
                ev(&[&source, &target]),
            ));
            continue;
        }
        let (source_timeline, source_event) = &events[&source];
        let (target_timeline, target_event) = &events[&target];
        if source_timeline != target_timeline {
            findings.push(finding(
                rule,
                Status::Blocked,
                "Cross-timeline causality needs a typed synchronization map",
                ev(&[&source, &target]),
            ));
        } else if exact_i64(&source_event["chronological_order"])
            .zip(exact_i64(&target_event["chronological_order"]))
            .is_none_or(|(a, b)| a >= b)
        {
            findings.push(finding(
                rule,
                Status::Fail,
                "Cause must be strictly available before its result",
                ev(&[&source, &target]),
            ));
        }
        adjacency.get_mut(&source).unwrap().push(target.clone());
        *degree.get_mut(&target).unwrap() += 1;
        for identity in edge["evidence_ids"].as_array().unwrap_or(&empty) {
            findings.extend(source_bounded(
                work,
                str_of(identity),
                &mut spans,
                context,
                rule,
            ));
        }
    }
    let mut ready: VecDeque<String> = degree
        .iter()
        .filter(|(_, count)| **count == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let mut visited = 0usize;
    while let Some(identity) = ready.pop_front() {
        visited += 1;
        let identity_depth = depth[&identity];
        for target in adjacency[&identity].clone() {
            let entry = depth.get_mut(&target).unwrap();
            *entry = (*entry).max(identity_depth + 1);
            let count = degree.get_mut(&target).unwrap();
            *count -= 1;
            if *count == 0 {
                ready.push_back(target);
            }
        }
    }
    if visited != events.len() {
        findings.push(finding(
            rule,
            Status::Fail,
            "Causal graph is cyclic",
            Vec::new(),
        ));
    }
    if depth.values().any(|value| *value > MAX_CAUSAL_DEPTH) {
        findings.push(finding(
            rule,
            Status::Fail,
            "Causal graph exceeds bounded depth",
            ev(&[&MAX_CAUSAL_DEPTH.to_string()]),
        ));
    }
    let mut facts: BTreeMap<String, Value> = BTreeMap::new();
    let declared_characters = characters.keys().copied().collect();
    for scene in scenes_arr {
        let scene_characters: BTreeSet<&str> = work.strings(&scene["character_ids"]).collect();
        if !scene_characters.is_subset(&declared_characters) {
            findings.push(finding(
                rule,
                Status::Fail,
                "Scene uses undeclared character",
                ev(&[str_of(&scene["scene_id"])]),
            ));
        }
        for fact in scene["facts"].as_array().unwrap_or(&empty) {
            let fact_id = str_of(&fact["fact_id"]).to_string();
            if let Some(existing) = facts.get(&fact_id) {
                if existing != fact {
                    findings.push(finding(
                        rule,
                        Status::Fail,
                        "Fact identity has conflicting canon declarations",
                        ev(&[&fact_id]),
                    ));
                }
            }
            facts.insert(fact_id.clone(), fact.clone());
            if str_of(&fact["truth_basis"]) != "FICTION_CANON" {
                let evidence_ids = fact["evidence_ids"].as_array().unwrap_or(&empty);
                if evidence_ids.is_empty() {
                    findings.push(finding(
                        rule,
                        Status::Blocked,
                        "Nonfiction fact lacks actual source evidence",
                        ev(&[&fact_id]),
                    ));
                }
                for identity in evidence_ids {
                    findings.extend(source_bounded(
                        work,
                        str_of(identity),
                        &mut spans,
                        context,
                        rule,
                    ));
                }
            }
            if str_of(&bible["format"]).starts_with("documentary_")
                && str_of(&fact["truth_basis"]) == "FICTION_CANON"
            {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Documentary assertion cannot be fiction canon",
                    ev(&[&fact_id]),
                ));
            }
        }
    }
    let mut state: BTreeMap<(String, String, String), String> = BTreeMap::new();
    let mut ordered: Vec<&Value> = scenes_arr.iter().collect();
    ordered.sort_by_key(|row| {
        positions
            .get(str_of(&row["scene_id"]))
            .cloned()
            .unwrap_or_else(|| (String::new(), -1))
    });
    for scene in ordered {
        let sid = str_of(&scene["scene_id"]);
        let position = positions.get(sid);
        let mut local: BTreeSet<(String, String)> = BTreeSet::new();
        for transition in scene["information_states"].as_array().unwrap_or(&empty) {
            let character = str_of(&transition["character_id"]).to_string();
            let fact_id = str_of(&transition["fact_id"]).to_string();
            let scene_characters: BTreeSet<&str> = work.strings(&scene["character_ids"]).collect();
            if !characters.contains_key(character.as_str())
                || !scene_characters.contains(character.as_str())
                || !facts.contains_key(&fact_id)
            {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Knowledge state has unresolved character, scene membership or fact",
                    ev(&[sid, &character, &fact_id]),
                ));
            }
            if !local.insert((character.clone(), fact_id.clone())) {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "A scene cannot contain unordered duplicate fact transitions",
                    ev(&[sid, &character, &fact_id]),
                ));
            }
            let Some(position) = position else { continue };
            let key = (position.0.clone(), character.clone(), fact_id.clone());
            let previous = state.get(&key).cloned();
            let before = str_of(&transition["state_before"]);
            let after = str_of(&transition["state_after"]);
            if let Some(previous) = &previous {
                if before != previous {
                    findings.push(finding(
                        rule,
                        Status::Fail,
                        "State-before differs from prior chronological state",
                        ev(&[sid, &character, &fact_id]),
                    ));
                }
            } else if before != "UNKNOWN" {
                findings.push(finding(
                    rule,
                    Status::Blocked,
                    "Initial non-UNKNOWN state needs an explicit evidenced prior state",
                    ev(&[sid, &character, &fact_id]),
                ));
            }
            let source_id = transition["knowledge_source_event_id"].as_str();
            if let Some(source_id) = source_id {
                match events.get(source_id) {
                    None => findings.push(finding(
                        rule,
                        Status::Fail,
                        "Knowledge source event is undeclared",
                        ev(&[source_id]),
                    )),
                    Some(source) => {
                        if source.0 != position.0 {
                            findings.push(finding(
                                rule,
                                Status::Blocked,
                                "Knowledge source needs cross-timeline synchronization proof",
                                ev(&[source_id]),
                            ));
                        } else if exact_i64(&source.1["chronological_order"])
                            .is_none_or(|n| n >= position.1)
                        {
                            findings.push(finding(
                                rule,
                                Status::Fail,
                                "Knowledge source is not strictly available before this chronological scene",
                                ev(&[sid, source_id]),
                            ));
                        }
                    }
                }
            }
            if after == "KNOWS" && before != "KNOWS" && source_id.is_none() {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Learning requires a prior source event",
                    ev(&[sid, &fact_id]),
                ));
            }
            for identity in transition["evidence_ids"].as_array().unwrap_or(&empty) {
                findings.extend(source_bounded(
                    work,
                    str_of(identity),
                    &mut spans,
                    context,
                    rule,
                ));
            }
            state.insert(key, after.to_string());
        }
    }
    for character in characters_arr {
        if character["psychology"]["invented_diagnosis"].as_bool() != Some(false) {
            findings.push(finding(
                rule,
                Status::Fail,
                "Invented diagnosis is forbidden",
                ev(&[str_of(&character["character_id"])]),
            ));
        }
        if str_of(&character["subject_type"]) != "FICTIONAL" {
            let evidence_ids = character["psychology"]["evidence_ids"]
                .as_array()
                .unwrap_or(&empty);
            if evidence_ids.is_empty() {
                findings.push(finding(
                    rule,
                    Status::Blocked,
                    "Real/historical psychology and dialogue require actual source evidence",
                    ev(&[str_of(&character["character_id"])]),
                ));
            }
            for identity in evidence_ids {
                findings.extend(source_bounded(
                    work,
                    str_of(identity),
                    &mut spans,
                    context,
                    rule,
                ));
            }
        }
    }
    finish(
        rule,
        findings,
        "Chronological causal and knowledge state closure verified; no evidence inferred from presentation order",
    )
}
