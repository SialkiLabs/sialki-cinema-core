//! I-05 independently authenticated consent with non-bypassable tenant scope.

use crate::gates::approvals::{check_authenticated_human, check_human_approval, validate_governance_record};
use crate::gates::context::{decision_time, DecisionContext};
use crate::gates::ranges::{ev, finding};
use crate::gates::report::{Finding, Status};
use crate::gates::revocation::check_revision_revocation;
use serde_json::Value;

pub const CONSENT_REQUIRED_KINDS: [&str; 4] =
    ["participant", "likeness", "voice", "cultural_training_rag"];

pub struct RightsRequest {
    pub requester_project_id: String,
    pub requested_purpose: String,
    pub requested_medium: String,
    pub requested_provider: String,
    pub privileged_caller: bool,
    pub requested_territory: Option<String>,
    pub retention_until: Option<String>,
    pub current_time: Option<String>,
}

impl RightsRequest {
    pub fn new(requester_project_id: &str) -> RightsRequest {
        RightsRequest {
            requester_project_id: requester_project_id.to_string(),
            requested_purpose: "production".to_string(),
            requested_medium: "video".to_string(),
            requested_provider: "vertex_ai".to_string(),
            privileged_caller: false,
            requested_territory: None,
            retention_until: None,
            current_time: None,
        }
    }
}

fn str_of(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

fn contains(value: &Value, item: &str) -> bool {
    value
        .as_array()
        .is_some_and(|list| list.iter().any(|entry| entry.as_str() == Some(item)))
}

pub fn check_rights_clearance(
    rights_record: Option<&Value>,
    request: &RightsRequest,
    context: Option<&DecisionContext>,
) -> Vec<Finding> {
    let rule = "I-05";
    let Some(record) = rights_record else {
        return vec![finding(rule, Status::Blocked, "Rights record is missing", Vec::new())];
    };
    let errors = validate_governance_record(record, "approval-and-rights", Some("right"));
    if !errors.is_empty() {
        return vec![finding(
            rule,
            Status::Fail,
            "Rights violate the closed kernel contract",
            errors.into_iter().take(12).collect(),
        )];
    }
    let identity = str_of(&record["rights_record_id"]);
    let subject = &record["subject"];
    if str_of(&record["project_id"]) != request.requester_project_id.as_str()
        || str_of(&subject["project_id"]) != request.requester_project_id.as_str()
    {
        return vec![finding(
            rule,
            Status::Fail,
            "Cross-tenant rights use denied, including privileged service paths",
            ev(&[identity, &request.privileged_caller.to_string()]),
        )];
    }
    let consent = str_of(&record["consent_status"]);
    let right_kind = str_of(&record["right_kind"]);
    if str_of(&record["rights_status"]) != "CLEARED"
        || !record["revocation"].is_null()
        || matches!(consent, "REVOKED" | "EXPIRED" | "PENDING")
        || (CONSENT_REQUIRED_KINDS.contains(&right_kind) && consent != "VERIFIED_ACTIVE")
    {
        return vec![finding(
            rule,
            Status::Fail,
            "Current CLEARED rights and applicable VERIFIED_ACTIVE consent are required",
            ev(&[identity]),
        )];
    }
    let Some(context) = context.filter(|c| c.graph_complete()) else {
        return vec![finding(
            rule,
            Status::Blocked,
            "Independent complete rights context is unavailable",
            ev(&[identity]),
        )];
    };
    let data = context.data();
    if str_of(&data["project_id"]) != request.requester_project_id.as_str() {
        return vec![finding(rule, Status::Fail, "Requester and admitted context tenants differ", ev(&[identity]))];
    }
    if context.record(identity).as_ref() != Some(record) {
        return vec![finding(rule, Status::Blocked, "Exact rights record is not uniquely indexed", ev(&[identity]))];
    }
    let actual = context.resolve_revision(subject);
    let content = context.content_bytes(subject);
    let Some(actual) = actual.filter(|_| content.is_some()) else {
        return vec![finding(rule, Status::Blocked, "Actual rights subject is unresolved", ev(&[identity]))];
    };
    if !contains(&actual["rights_refs"], identity) {
        return vec![finding(rule, Status::Fail, "Rights record is not attached to the exact subject", ev(&[identity]))];
    }
    let scope = &record["scope"];
    let territory = request
        .requested_territory
        .clone()
        .unwrap_or_else(|| str_of(&data["requested_territory"]).to_string());
    let until = request
        .retention_until
        .clone()
        .or_else(|| data["retention_until"].as_str().map(str::to_string));
    if !contains(&scope["purposes"], &request.requested_purpose)
        || !contains(&scope["media"], &request.requested_medium)
        || !contains(&scope["provider_routes"], &request.requested_provider)
        || (!contains(&scope["territories"], &territory) && !contains(&scope["territories"], "WORLDWIDE"))
    {
        return vec![finding(
            rule,
            Status::Fail,
            "Purpose, medium, territory or provider lies outside explicit rights scope",
            ev(&[identity]),
        )];
    }
    if str_of(&data["requested_purpose"]) != request.requested_purpose.as_str()
        || str_of(&data["requested_medium"]) != request.requested_medium.as_str()
        || str_of(&data["requested_provider"]) != request.requested_provider.as_str()
        || str_of(&data["requested_territory"]) != territory
    {
        return vec![finding(
            rule,
            Status::Fail,
            "Caller cannot widen the independently pinned requested scope",
            ev(&[identity]),
        )];
    }
    let pinned_retention = data["retention_until"].as_str();
    if let (Some(requested), Some(pinned)) = (request.retention_until.as_deref(), pinned_retention) {
        let widen = match (decision_time(requested), decision_time(pinned)) {
            (Ok(requested), Ok(pinned)) => requested > pinned,
            _ => {
                return vec![finding(rule, Status::Fail, "Invalid rights or retention timestamp", ev(&[identity]))];
            }
        };
        if widen {
            return vec![finding(
                rule,
                Status::Fail,
                "Caller cannot widen independently pinned retention horizon",
                ev(&[identity]),
            )];
        }
    }
    let at = decision_time(request.current_time.as_deref().unwrap_or(str_of(&data["decision_at"])));
    let pinned_at = decision_time(str_of(&data["decision_at"]));
    let start = decision_time(str_of(&scope["start_at"]));
    let end = scope["end_at"].as_str().map(decision_time);
    let delete_at = actual["retention"]["delete_after"].as_str().map(decision_time);
    let verified_at = record["verified_at"].as_str().map(decision_time);
    let effective = match (at.clone(), pinned_at, start) {
        (Ok(at), Ok(pinned_at), Ok(start)) => {
            let end_ok = match end {
                None => true,
                Some(Ok(end)) => end > start && at < end,
                Some(Err(_)) => false,
            };
            let delete_ok = match delete_at {
                None => true,
                Some(Ok(delete_at)) => at < delete_at,
                Some(Err(_)) => false,
            };
            let verified_ok = match verified_at {
                Some(Ok(verified_at)) => verified_at <= at,
                _ => false,
            };
            at == pinned_at && at >= start && end_ok && delete_ok && verified_ok
        }
        _ => false,
    };
    if !effective {
        return vec![finding(
            rule,
            Status::Fail,
            "Clearance, verification, scope or retention is not effective at decision time",
            ev(&[identity]),
        )];
    }
    if let Some(until) = &until {
        let horizon = decision_time(until);
        let retention_ok = match (horizon, at) {
            (Ok(horizon), Ok(at)) => {
                let end_ok = match end {
                    Some(Ok(end)) => horizon <= end,
                    None => true,
                    _ => false,
                };
                let delete_ok = match delete_at {
                    Some(Ok(delete_at)) => horizon <= delete_at,
                    None => true,
                    _ => false,
                };
                horizon >= at && end_ok && delete_ok
            }
            _ => false,
        };
        if !retention_ok {
            return vec![finding(
                rule,
                Status::Fail,
                "Requested retention exceeds active rights or deletion horizon",
                ev(&[identity]),
            )];
        }
    }
    let evidence_ids: Vec<String> = record["evidence_refs"]
        .as_array()
        .map(|list| list.iter().map(|r| str_of(r).to_string()).collect())
        .unwrap_or_default();
    let verified_by = if record["verified_by"].is_null() {
        None
    } else {
        Some(&record["verified_by"])
    };
    let mut findings = check_authenticated_human(
        verified_by,
        &evidence_ids,
        subject,
        Some(context),
        rule,
        request.current_time.as_deref(),
    );
    let gates: Vec<Value> = actual["approval_refs"]
        .as_array()
        .map(|refs| {
            refs.iter()
                .filter_map(|reference| context.record(str_of(reference)))
                .filter(|gate| {
                    gate.get("approval_type").and_then(Value::as_str) == Some("rights_consent_clearance")
                        && gate.get("subject") == Some(subject)
                })
                .collect()
        })
        .unwrap_or_default();
    if gates.is_empty() {
        findings.push(finding(
            rule,
            Status::Blocked,
            "Exact independently authenticated rights clearance approval is missing",
            ev(&[identity]),
        ));
    } else {
        for gate in &gates {
            for result in check_human_approval(
                Some(gate),
                Some(subject),
                request.current_time.as_deref(),
                Some(context),
                Some("rights_use"),
            ) {
                findings.push(finding(rule, result.status, &result.message, result.evidence));
            }
        }
    }
    findings.extend(check_revision_revocation(subject, Some(context), rule));
    if right_kind == "cultural_training_rag" {
        let gate = &record["cultural_gate"];
        findings.push(finding(
            rule,
            Status::Blocked,
            "Cultural use needs independently admitted approving-body delegation and least-privileged RLS/service enforcement proof; kernel IDs or generic department reviews do not prove these runtime policies",
            ev(&[
                str_of(&gate["approving_body_id"]),
                str_of(&gate["signoff_approval_id"]),
                str_of(&gate["rls_policy_id"]),
                str_of(&gate["service_policy_id"]),
            ]),
        ));
    }
    findings
}