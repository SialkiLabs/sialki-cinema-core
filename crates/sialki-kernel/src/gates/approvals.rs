//! I-04 exact human gates consuming independently admitted offline evidence.

use crate::gates::context::{decision_time, DecisionContext};
use crate::gates::identity::REVISION_FIELDS;
use crate::gates::ranges::{ev, finding};
use crate::gates::report::{Finding, Status};
use crate::gates::revocation::check_revision_revocation;
use crate::gates::schemas::KernelSchemas;
use serde_json::Value;

pub fn lock_operations(approval_type: &str) -> Option<&'static [&'static str]> {
    match approval_type {
        "story_contract_lock" | "script_lock" | "visual_canon_lock" => Some(&["lock"]),
        "rights_consent_clearance" => Some(&["rights_use"]),
        "physical_safety_legal_clearance" => Some(&["physical_production"]),
        "cost_admission" => Some(&["reserve_cost"]),
        "generation_release" => Some(&["generate"]),
        "final_export_release" => Some(&["export", "publish", "archive"]),
        _ => None,
    }
}

pub const AUTHORITIES: [&str; 5] = [
    "founder",
    "production_authority",
    "rights_authority",
    "safety_authority",
    "approving_body_delegate",
];

pub fn validate_governance_record(
    instance: &Value,
    schema_name: &str,
    definition: Option<&str>,
) -> Vec<String> {
    KernelSchemas::shared().validate(instance, schema_name, definition)
}

fn str_of(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

pub fn check_authenticated_human(
    human: Option<&Value>,
    evidence_ids: &[String],
    subject: &Value,
    context: Option<&DecisionContext>,
    rule: &str,
    current_time: Option<&str>,
) -> Vec<Finding> {
    let valid_human = human.is_some_and(|h| {
        h.get("approver_type").and_then(Value::as_str) == Some("human")
            && str_of(&h["human_id"]).starts_with("HUM-")
            && h.get("human_id").is_some()
            && AUTHORITIES.contains(&str_of(&h["authority"]))
    });
    if !valid_human {
        return vec![finding(
            rule,
            Status::Fail,
            "A HUM human with recognized authority is required",
            Vec::new(),
        )];
    }
    let human = human.unwrap();
    let Some(context) = context.filter(|c| c.graph_complete()) else {
        return vec![finding(
            rule,
            Status::Blocked,
            "Independent complete decision context is required",
            Vec::new(),
        )];
    };
    let pinned = match decision_time(str_of(&context.data()["decision_at"])) {
        Ok(at) => at,
        Err(_) => {
            return vec![finding(
                rule,
                Status::Fail,
                "Malformed authentication subject or recorded UTC instant",
                Vec::new(),
            )]
        }
    };
    let at = match decision_time(current_time.unwrap_or(str_of(&context.data()["decision_at"]))) {
        Ok(at) => at,
        Err(_) => {
            return vec![finding(
                rule,
                Status::Fail,
                "Malformed authentication subject or recorded UTC instant",
                Vec::new(),
            )]
        }
    };
    if at != pinned {
        return vec![finding(
            rule,
            Status::Fail,
            "Clock must match the independently pinned decision instant",
            Vec::new(),
        )];
    }
    for identity in evidence_ids {
        let Some(admitted) = context.evidence(identity) else {
            continue;
        };
        let proof = admitted.record();
        let details = &proof["details"];
        let checked = decision_time(str_of(&proof["checked_at"]));
        let expires = proof["expires_at"].as_str().map(decision_time);
        let window_ok = match checked {
            Ok(checked) if checked <= at => match expires {
                None => true,
                Some(Ok(expiry)) => at < expiry,
                Some(Err(_)) => false,
            },
            _ => false,
        };
        if str_of(&proof["kind"]) == "human_authentication"
            && proof["project_id"] == subject["project_id"]
            && proof["subject"] == *subject
            && details["human_id"] == human["human_id"]
            && details["authority"] == human["authority"]
            && window_ok
        {
            return vec![finding(
                rule,
                Status::Pass,
                "Exact human authority independently admitted",
                ev(&[identity, &admitted.raw_sha256]),
            )];
        }
    }
    vec![finding(
        rule,
        Status::Blocked,
        "No independently admitted current authentication for this exact human and subject",
        evidence_ids.to_vec(),
    )]
}

pub fn check_human_approval(
    approval_record: Option<&Value>,
    candidate_subject: Option<&Value>,
    current_time: Option<&str>,
    context: Option<&DecisionContext>,
    operation: Option<&str>,
) -> Vec<Finding> {
    let rule = "I-04";
    let Some(record) = approval_record else {
        return vec![finding(rule, Status::Blocked, "Approval record is missing", Vec::new())];
    };
    let errors = validate_governance_record(record, "approval-and-rights", Some("approval"));
    if !errors.is_empty() {
        return vec![finding(
            rule,
            Status::Fail,
            "Approval violates the closed kernel contract",
            errors.into_iter().take(12).collect(),
        )];
    }
    let subject = &record["subject"];
    let identity = str_of(&record["approval_id"]);
    if let Some(candidate) = candidate_subject {
        if REVISION_FIELDS
            .iter()
            .any(|key| candidate.get(*key) != subject.get(*key))
        {
            return vec![finding(
                rule,
                Status::Fail,
                "Approval is suspended for a different exact revision, including its dependency digest",
                ev(&[identity]),
            )];
        }
    }
    if str_of(&record["status"]) != "ACTIVE" || !record["revocation"].is_null() {
        return vec![finding(rule, Status::Fail, "Approval is not active or is revoked", ev(&[identity]))];
    }
    let issued = match decision_time(str_of(&record["issued_at"])) {
        Ok(issued) => issued,
        Err(_) => {
            return vec![finding(
                rule,
                Status::Fail,
                "Approval timestamps must be valid exact UTC instants",
                ev(&[identity]),
            )]
        }
    };
    let expiry = match record["expires_at"].as_str() {
        None => None,
        Some(text) => match decision_time(text) {
            Ok(expiry) => Some(expiry),
            Err(_) => {
                return vec![finding(
                    rule,
                    Status::Fail,
                    "Approval timestamps must be valid exact UTC instants",
                    ev(&[identity]),
                )]
            }
        },
    };
    if expiry.is_some_and(|expiry| expiry <= issued) {
        return vec![finding(rule, Status::Fail, "Approval issue/expiry window is empty", ev(&[identity]))];
    }
    let Some(context) = context.filter(|c| c.graph_complete()) else {
        return vec![finding(
            rule,
            Status::Blocked,
            "Independent complete context is required for gate effectiveness",
            ev(&[identity]),
        )];
    };
    if context.record(identity).as_ref() != Some(record) {
        return vec![finding(
            rule,
            Status::Blocked,
            "Exact approval is not uniquely indexed in this decision",
            ev(&[identity]),
        )];
    }
    let actual = context.resolve_revision(subject);
    let content = context.content_bytes(subject);
    let Some(actual) = actual.filter(|_| content.is_some()) else {
        return vec![finding(
            rule,
            Status::Blocked,
            "Approval subject or its actual contained content is unresolved",
            ev(&[identity]),
        )];
    };
    let scope = &record["scope"];
    let approval_type = str_of(&record["approval_type"]);
    let expected_kind = match approval_type {
        "story_contract_lock" => Some("story_contract"),
        "script_lock" => Some("script"),
        "visual_canon_lock" => Some("canon_asset"),
        "cost_admission" => Some("budget"),
        "generation_release" => Some("generation_manifest"),
        "final_export_release" => Some("export_manifest"),
        _ => None,
    };
    let artifact_scope = json_array_eq(&scope["artifact_ids"], &[subject["artifact_id"].clone()]);
    let attached = actual["approval_refs"]
        .as_array()
        .is_some_and(|refs| refs.iter().any(|r| r.as_str() == Some(identity)));
    let kind_ok = expected_kind.is_none_or(|kind| str_of(&actual["kind"]) == kind);
    if record["project_id"] != context.data()["project_id"]
        || subject["project_id"] != record["project_id"]
        || scope["format"] != actual["format"]
        || !artifact_scope
        || !attached
        || !kind_ok
    {
        return vec![finding(
            rule,
            Status::Fail,
            "Approval subject kind, format, attachment, artifact scope or tenant does not match",
            ev(&[identity]),
        )];
    }
    let ops = lock_operations(approval_type).unwrap_or(&[]);
    let mut requested = operation
        .map(str::to_string)
        .unwrap_or_else(|| str_of(&context.data()["operation"]).to_string());
    if requested == "validate" {
        requested = if approval_type == "final_export_release" {
            "export".to_string()
        } else {
            ops.first().copied().unwrap_or("").to_string()
        };
    }
    let granted = scope["operations"]
        .as_array()
        .is_some_and(|list| list.iter().any(|op| op.as_str() == Some(requested.as_str())));
    if !granted || !ops.contains(&requested.as_str()) {
        return vec![finding(
            rule,
            Status::Fail,
            "Requested operation is not explicitly granted by this lock",
            ev(&[identity, &requested]),
        )];
    }
    let pinned = decision_time(str_of(&context.data()["decision_at"]));
    let at = decision_time(current_time.unwrap_or(str_of(&context.data()["decision_at"])));
    let effective = match (at, pinned) {
        (Ok(at), Ok(pinned)) => {
            at == pinned && at >= issued && !expiry.is_some_and(|expiry| at >= expiry)
        }
        _ => false,
    };
    if !effective {
        return vec![finding(
            rule,
            Status::Fail,
            "Approval is not effective at the pinned decision time",
            ev(&[identity]),
        )];
    }
    let evidence_ids: Vec<String> = record["evidence_refs"]
        .as_array()
        .map(|list| list.iter().map(|r| str_of(r).to_string()).collect())
        .unwrap_or_default();
    let mut findings = check_authenticated_human(
        Some(&record["approver"]),
        &evidence_ids,
        subject,
        Some(context),
        rule,
        current_time,
    );
    findings.extend(check_revision_revocation(subject, Some(context), rule));
    findings
}

fn json_array_eq(value: &Value, expected: &[Value]) -> bool {
    value.as_array().is_some_and(|list| {
        list.len() == expected.len() && list.iter().zip(expected).all(|(a, b)| a == b)
    })
}