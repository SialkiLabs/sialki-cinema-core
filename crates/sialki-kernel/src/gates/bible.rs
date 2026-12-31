//! Clean room I-14 exact lifecycle readiness, independent locks and department review.

use super::evaluation::Evaluation;
use std::collections::BTreeSet;

use serde_json::Value;

use crate::gates::causality::causality_scoped;
use crate::gates::context::DecisionContext;
use crate::gates::continuity::continuity_bounded;
use crate::gates::formats::format_truth_scoped;
use crate::gates::identity::{revision_key, revision_pointer};
use crate::gates::ranges::{
    as_rule, closed_bible, finding, finish, ranges_scoped, resolve_bible_bounded,
};
use crate::gates::report::{Finding, Status};
use crate::gates::rights::RightsRequest;
use crate::gates::timing::timing_bounded;

const PHYSICAL_DEPARTMENTS: &[&str] = &[
    "production",
    "script",
    "camera",
    "lighting",
    "sound",
    "art",
    "costume",
    "safety",
    "legal",
];
const AI_DEPARTMENTS: &[&str] = &[
    "production",
    "script",
    "visual_canon",
    "generation",
    "sound",
    "rights",
    "delivery",
];

fn str_of(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or("").to_string()
}

fn array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map(|a| a.as_slice()).unwrap_or(&[])
}

fn scope_request(project_id: &str, context: Option<&DecisionContext>) -> RightsRequest {
    let mut request = RightsRequest::new(project_id);
    if let Some(context) = context {
        let data = context.data_ref();
        request.requested_purpose = str_of(data, "requested_purpose");
        request.requested_medium = str_of(data, "requested_medium");
        request.requested_provider = str_of(data, "requested_provider");
        request.requested_territory = data["requested_territory"].as_str().map(String::from);
    }
    request
}

pub fn check_bible_readiness(
    bible: Option<&Value>,
    context: Option<&DecisionContext>,
) -> Vec<Finding> {
    let mut work = Evaluation::new();
    let rows = bible_readiness_bounded(bible, context, &mut work);
    if work.budget_exceeded {
        work.limit("I-14")
    } else {
        rows
    }
}

pub(super) fn bible_readiness_bounded(
    bible: Option<&Value>,
    context: Option<&DecisionContext>,
    work: &mut Evaluation,
) -> Vec<Finding> {
    if bible.is_some_and(|value| !work.meter(value)) {
        return work.limit("I-14");
    }

    let rule = "I-14";
    let errors = closed_bible(bible, rule);
    if !errors.is_empty() {
        return errors;
    }
    let bible = bible.unwrap();
    if bible["status"].as_str() != Some("LOCKED") {
        return vec![finding(
            rule,
            Status::Pass,
            "Closed developmental/review Bible is not a certificate of locked production readiness",
            vec![str_of(bible, "status")],
        )];
    }
    let actual = resolve_bible_bounded(bible, context, work);
    let bible_key = actual.as_ref().and_then(revision_key);
    let key = bible_key.as_deref();
    let mut findings: Vec<Finding> = Vec::new();
    findings.extend(as_rule(
        rule,
        ranges_scoped(Some(bible), context, work, key),
    ));
    if work.budget_exceeded {
        return work.limit(rule);
    }
    findings.extend(as_rule(
        rule,
        causality_scoped(Some(bible), context, work, key),
    ));
    if work.budget_exceeded {
        return work.limit(rule);
    }
    findings.extend(as_rule(
        rule,
        continuity_bounded(Some(bible), context, work),
    ));
    if work.budget_exceeded {
        return work.limit(rule);
    }
    findings.extend(as_rule(
        rule,
        format_truth_scoped(Some(bible), context, work, key),
    ));
    if work.budget_exceeded {
        return work.limit(rule);
    }
    findings.extend(as_rule(
        rule,
        timing_bounded(Some(bible), context, work, None),
    ));
    let (actual, context) = match (actual, context) {
        (Some(actual), Some(context)) => (actual, context),
        _ => {
            findings.push(finding(rule, Status::Blocked, "Locked Bible requires unique captured production_bible content and an independent complete context", vec![]));
            return finish(rule, findings, "");
        }
    };
    let subject = revision_pointer(&actual);
    if actual["project_id"] != bible["project_id"] {
        findings.push(finding(
            rule,
            Status::Fail,
            "Bible envelope tenant mismatch",
            vec![],
        ));
    }
    let mut approvals: Vec<&Value> = Vec::new();
    for identity in array(bible, "approval_ids") {
        if work.charge().is_err() {
            return work.limit(rule);
        }
        let identity = identity.as_str().unwrap_or("");
        match context.record_ref(identity) {
            None => findings.push(finding(
                rule,
                Status::Blocked,
                "Bible approval is not uniquely resolved",
                vec![identity.to_string()],
            )),
            Some(approval) => {
                if approval["record_type"].as_str() != Some("approval") {
                    findings.push(finding(
                        rule,
                        Status::Fail,
                        "Bible approval ID resolves to a wrong record kind",
                        vec![identity.to_string()],
                    ));
                } else {
                    findings.extend(as_rule(rule, work.approval_checks(context, approval, None)));
                    approvals.push(approval);
                }
            }
        }
    }
    let script = context.revision(&bible["script_revision"]);
    match script {
        None => findings.push(finding(
            rule,
            Status::Blocked,
            "Locked Bible script content is unresolved",
            vec![],
        )),
        Some(script) => {
            if script["kind"].as_str() != Some("script") || script["format"] != bible["format"] {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Locked script kind or format is wrong",
                    vec![],
                ));
            }
        }
    }
    let mut required: Vec<(&str, Vec<Value>)> =
        vec![("script_lock", vec![bible["script_revision"].clone()])];
    if !work.reserve(array(&actual, "dependencies").len()) {
        return work.limit(rule);
    }
    let mut visuals: Vec<Value> = array(&actual, "dependencies")
        .iter()
        .filter(|edge| {
            matches!(
                edge["edge"].as_str(),
                Some("CONTAINS") | Some("DERIVES_FROM") | Some("REFERENCES")
            ) && context
                .revision(&edge["target"])
                .map(|r| r["kind"].as_str() == Some("canon_asset"))
                .unwrap_or(false)
        })
        .map(|edge| edge["target"].clone())
        .collect();
    for ledger in [
        array(bible, "characters"),
        array(bible, "props"),
        array(bible, "locations"),
    ] {
        for row in ledger {
            let mut anchors: Vec<Value> = if row.get("ai_turnaround_anchors").is_some() {
                array(row, "ai_turnaround_anchors").to_vec()
            } else {
                array(row, "anchors").to_vec()
            };
            anchors.extend(array(&row["ai"], "environment_anchors").to_vec());
            anchors.extend(array(&row["ai"], "lighting_anchors").to_vec());
            for anchor in anchors {
                let revision = anchor["revision"].clone();
                if !work.reserve(visuals.len()) {
                    return work.limit(rule);
                }
                if !visuals.contains(&revision) {
                    visuals.push(revision);
                }
            }
        }
    }
    if visuals.is_empty() {
        findings.push(finding(rule, Status::Blocked, "Exact referenced visual canon revision is missing; an approval ID is not a visual lock", vec![]));
    } else {
        required.push(("visual_canon_lock", visuals));
    }
    let physical = bible["track_policy"]["physical"].as_str() == Some("IN_SCOPE");
    let ai = bible["track_policy"]["ai"].as_str() == Some("IN_SCOPE");
    if physical {
        if let Some(subject) = &subject {
            required.push(("physical_safety_legal_clearance", vec![subject.clone()]));
        }
    }
    let mut rights_ids = work.ids(&bible["rights_record_ids"]);
    for character in array(bible, "characters") {
        rights_ids.extend(work.ids(&(character)["rights_record_ids"]));
        rights_ids.extend(work.ids(&(&character["voice"])["voice_rights_ids"]));
    }
    for location in array(bible, "locations") {
        rights_ids.extend(work.ids(&(&location["physical"])["permits_rights_ids"]));
    }
    rights_ids.remove("");
    if !rights_ids.is_empty() {
        for identity in &rights_ids {
            if work.charge().is_err() {
                return work.limit(rule);
            }
            let record = context.record_ref(identity);
            findings.extend(as_rule(
                rule,
                work.rights(
                    record,
                    &scope_request(&str_of(bible, "project_id"), Some(context)),
                    context,
                ),
            ));
        }
    }
    for (kind, subjects) in &required {
        for exact in subjects {
            if !work.reserve(approvals.len().saturating_mul(2)) {
                return work.limit(rule);
            }
            let matches: Vec<&Value> = approvals
                .iter()
                .copied()
                .filter(|record| {
                    record["approval_type"].as_str() == Some(kind) && &record["subject"] == exact
                })
                .collect();
            if matches.is_empty() {
                let wrong = approvals
                    .iter()
                    .any(|record| record["approval_type"].as_str() == Some(kind));
                let status = if wrong { Status::Fail } else { Status::Blocked };
                findings.push(finding(
                    rule,
                    status,
                    "Required lock is absent or covers a different exact revision",
                    vec![kind.to_string(), str_of(exact, "artifact_id")],
                ));
            } else {
                for record in matches {
                    if work.charge().is_err() {
                        return work.limit(rule);
                    }
                    findings.extend(as_rule(
                        rule,
                        work.approval_checks(context, record, Some(exact)),
                    ));
                }
            }
        }
    }
    let mut departments: BTreeSet<String> = BTreeSet::new();
    if physical {
        departments.extend(PHYSICAL_DEPARTMENTS.iter().map(|s| s.to_string()));
    }
    if ai {
        departments.extend(AI_DEPARTMENTS.iter().map(|s| s.to_string()));
    }
    if str_of(bible, "format").starts_with("documentary_") {
        departments.insert("fact_check".to_string());
        departments.insert("participant_safety".to_string());
    }
    if bible["format"].as_str() == Some("stage_play") {
        departments.insert("stage_management".to_string());
    }
    let mut admitted: BTreeSet<String> = BTreeSet::new();
    for (_, record) in context.trusted_evidence_slice() {
        if work.charge().is_err() {
            return work.limit(rule);
        }
        let record = record.record_ref();
        if record["kind"].as_str() == Some("department_review")
            && subject.as_ref() == Some(&record["subject"])
            && record["details"]["status"].as_str() == Some("APPROVED")
        {
            admitted.insert(str_of(&record["details"], "department"));
        }
    }
    for missing in departments.difference(&admitted) {
        findings.push(finding(
            rule,
            Status::Blocked,
            "Applicable department lacks independent exact-revision review",
            vec![missing.clone()],
        ));
    }
    if ai {
        for character in array(bible, "characters") {
            let roles: BTreeSet<String> = array(character, "ai_turnaround_anchors")
                .iter()
                .map(|a| str_of(a, "role"))
                .collect();
            let needed = ["turnaround_front", "turnaround_profile", "turnaround_back"];
            if !needed.iter().all(|role| roles.contains(*role)) {
                findings.push(finding(
                    rule,
                    Status::Blocked,
                    "AI identity turnaround canon is incomplete",
                    vec![str_of(character, "character_id")],
                ));
            }
        }
        for location in array(bible, "locations") {
            if array(&location["ai"], "environment_anchors").is_empty()
                || array(&location["ai"], "lighting_anchors").is_empty()
                || array(&location["ai"], "lighting_states").is_empty()
            {
                findings.push(finding(
                    rule,
                    Status::Blocked,
                    "AI environment/lighting dependencies are incomplete",
                    vec![str_of(location, "location_id")],
                ));
            }
        }
        for prop in array(bible, "props") {
            if array(prop, "anchors").is_empty() {
                findings.push(finding(
                    rule,
                    Status::Blocked,
                    "AI prop lacks actual canon anchor",
                    vec![str_of(prop, "prop_id")],
                ));
            }
        }
        for garment in array(bible, "wardrobe") {
            if array(garment, "phases")
                .iter()
                .any(|phase| array(phase, "anchors").is_empty())
            {
                findings.push(finding(
                    rule,
                    Status::Blocked,
                    "AI wardrobe lacks actual phase anchors",
                    vec![str_of(garment, "wardrobe_id")],
                ));
            }
        }
        if array(bible, "generation_requests").is_empty() {
            findings.push(finding(rule, Status::Blocked, "AI readiness needs actual generation provenance planning, not authorization to generate", vec![]));
        }
    }
    finish(rule, findings, "Exact script/visual and applicable rights/safety locks plus independent selected-track department reviews verified")
}
