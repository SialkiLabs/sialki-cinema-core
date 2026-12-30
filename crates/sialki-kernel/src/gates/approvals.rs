//! I-04 exact human gates consuming independently admitted offline evidence.

use crate::gates::context::{decision_time, DecisionContext};
use crate::gates::identity::REVISION_FIELDS;
use crate::gates::ranges::{ev, finding};
use crate::gates::report::{Finding, Status};
use crate::gates::revocation::{
    build_revocation_closure, check_revision_revocation_with_closure, RevocationClosure,
};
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
    KernelSchemas::shared().validate_bounded(instance, schema_name, definition, 12)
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
    check_human_authentication_inner(
        human,
        subject,
        evidence_ids.iter().map(String::as_str),
        context,
        rule,
        current_time,
        || Ok(()),
    )
    .expect("unbounded budget")
}

pub(crate) enum EvidenceRef<'a> {
    Raw(&'a Value),
    Id(&'a str),
}

impl<'a> From<&'a Value> for EvidenceRef<'a> {
    fn from(value: &'a Value) -> Self {
        Self::Raw(value)
    }
}

impl<'a> From<&'a str> for EvidenceRef<'a> {
    fn from(id: &'a str) -> Self {
        Self::Id(id)
    }
}

pub(crate) fn check_human_authentication_borrowed<'a, I>(
    human: &Value,
    subject: &Value,
    evidence_ids: I,
    context: Option<&DecisionContext>,
    rule: &str,
    charge: impl FnMut() -> Result<(), ()>,
) -> Result<Vec<Finding>, ()>
where
    I: IntoIterator,
    I::Item: Into<EvidenceRef<'a>>,
{
    check_human_authentication_inner(
        Some(human),
        subject,
        evidence_ids,
        context,
        rule,
        None,
        charge,
    )
}

pub(crate) fn check_human_authentication_inner<'a, I>(
    human: Option<&Value>,
    subject: &Value,
    evidence_ids: I,
    context: Option<&DecisionContext>,
    rule: &str,
    current_time: Option<&str>,
    mut charge: impl FnMut() -> Result<(), ()>,
) -> Result<Vec<Finding>, ()>
where
    I: IntoIterator,
    I::Item: Into<EvidenceRef<'a>>,
{
    charge()?;
    let valid_human = human.is_some_and(|h| {
        h.get("approver_type").and_then(Value::as_str) == Some("human")
            && str_of(&h["human_id"]).starts_with("HUM-")
            && h.get("human_id").is_some()
            && AUTHORITIES.contains(&str_of(&h["authority"]))
    });
    if !valid_human {
        return Ok(vec![finding(
            rule,
            Status::Fail,
            "A HUM human with recognized authority is required",
            Vec::new(),
        )]);
    }
    let human = human.expect("validated human");
    charge()?;
    let Some(context) = context.filter(|c| c.graph_complete()) else {
        return Ok(vec![finding(
            rule,
            Status::Blocked,
            "Independent complete decision context is required",
            Vec::new(),
        )]);
    };
    let pinned_text = str_of(&context.data_ref()["decision_at"]);
    let pinned = match decision_time(pinned_text) {
        Ok(at) => at,
        Err(_) => {
            return Ok(vec![finding(
                rule,
                Status::Fail,
                "Malformed authentication subject or recorded UTC instant",
                Vec::new(),
            )])
        }
    };
    let at = match decision_time(current_time.unwrap_or(pinned_text)) {
        Ok(at) => at,
        Err(_) => {
            return Ok(vec![finding(
                rule,
                Status::Fail,
                "Malformed authentication subject or recorded UTC instant",
                Vec::new(),
            )])
        }
    };
    if at != pinned {
        return Ok(vec![finding(
            rule,
            Status::Fail,
            "Clock must match the independently pinned decision instant",
            Vec::new(),
        )]);
    }
    let mut seen_evidence = Vec::new();
    for entry in evidence_ids {
        charge()?;
        let identity = match entry.into() {
            EvidenceRef::Id(id) => id,
            EvidenceRef::Raw(value) => {
                let Some(id) = value.as_str() else { continue };
                id
            }
        };
        seen_evidence.push(identity);
        charge()?;
        let Some(admitted) = context.trusted_evidence_ref(identity) else {
            continue;
        };
        let proof = admitted.record_ref();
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
            return Ok(vec![finding(
                rule,
                Status::Pass,
                "Exact human authority independently admitted",
                ev(&[identity, &admitted.raw_sha256]),
            )]);
        }
    }
    Ok(vec![finding(
        rule,
        Status::Blocked,
        "No independently admitted current authentication for this exact human and subject",
        seen_evidence.into_iter().map(str::to_string).collect(),
    )])
}

pub fn check_human_approval(
    approval_record: Option<&Value>,
    candidate_subject: Option<&Value>,
    current_time: Option<&str>,
    context: Option<&DecisionContext>,
    operation: Option<&str>,
) -> Vec<Finding> {
    check_human_approval_inner(
        approval_record,
        candidate_subject,
        current_time,
        context,
        operation,
        None,
        || Ok(()),
    )
    .expect("unbounded budget")
}

// Schema validation and exact record comparison inspect arrays even when the first proof passes.
pub(crate) fn charge_governance_arrays(
    record: &Value,
    charge: &mut impl FnMut() -> Result<(), ()>,
) -> Result<(), ()> {
    for array in [
        &record["evidence_refs"],
        &record["cost_terms"]["coverage_evidence_refs"],
        &record["scope"]["artifact_ids"],
        &record["scope"]["operations"],
        &record["scope"]["purposes"],
        &record["scope"]["media"],
        &record["scope"]["provider_routes"],
        &record["scope"]["territories"],
    ] {
        for _ in array.as_array().into_iter().flatten() {
            charge()?;
        }
    }
    Ok(())
}

pub(crate) fn check_human_approval_in_graph(
    record: Option<&Value>,
    subject: Option<&Value>,
    operation: Option<&str>,
    context: &DecisionContext,
    closure: &RevocationClosure,
    charge: impl FnMut() -> Result<(), ()>,
) -> Result<Vec<Finding>, ()> {
    check_human_approval_inner(
        record,
        subject,
        None,
        Some(context),
        operation,
        Some(closure),
        charge,
    )
}

fn check_human_approval_inner(
    approval_record: Option<&Value>,
    candidate_subject: Option<&Value>,
    current_time: Option<&str>,
    context: Option<&DecisionContext>,
    operation: Option<&str>,
    closure: Option<&RevocationClosure>,
    mut charge: impl FnMut() -> Result<(), ()>,
) -> Result<Vec<Finding>, ()> {
    let rule = "I-04";
    charge()?;
    let Some(record) = approval_record else {
        return Ok(vec![finding(
            rule,
            Status::Blocked,
            "Approval record is missing",
            Vec::new(),
        )]);
    };
    if closure.is_some() {
        charge_governance_arrays(record, &mut charge)?;
    }
    let errors = validate_governance_record(record, "approval-and-rights", Some("approval"));
    if !errors.is_empty() {
        return Ok(vec![finding(
            rule,
            Status::Fail,
            "Approval violates the closed kernel contract",
            errors.into_iter().take(12).collect(),
        )]);
    }
    let subject = &record["subject"];
    let identity = str_of(&record["approval_id"]);
    if let Some(candidate) = candidate_subject {
        charge()?;
        if REVISION_FIELDS
            .iter()
            .any(|key| candidate.get(*key) != subject.get(*key))
        {
            return Ok(vec![finding(
                rule,
                Status::Fail,
                "Approval is suspended for a different exact revision, including its dependency digest",
                ev(&[identity]),
            )]);
        }
    }
    if str_of(&record["status"]) != "ACTIVE" || !record["revocation"].is_null() {
        return Ok(vec![finding(
            rule,
            Status::Fail,
            "Approval is not active or is revoked",
            ev(&[identity]),
        )]);
    }
    let issued = match decision_time(str_of(&record["issued_at"])) {
        Ok(issued) => issued,
        Err(_) => {
            return Ok(vec![finding(
                rule,
                Status::Fail,
                "Approval timestamps must be valid exact UTC instants",
                ev(&[identity]),
            )])
        }
    };
    let expiry = match record["expires_at"].as_str() {
        None => None,
        Some(text) => match decision_time(text) {
            Ok(expiry) => Some(expiry),
            Err(_) => {
                return Ok(vec![finding(
                    rule,
                    Status::Fail,
                    "Approval timestamps must be valid exact UTC instants",
                    ev(&[identity]),
                )])
            }
        },
    };
    if expiry.is_some_and(|expiry| expiry <= issued) {
        return Ok(vec![finding(
            rule,
            Status::Fail,
            "Approval issue/expiry window is empty",
            ev(&[identity]),
        )]);
    }
    charge()?;
    let Some(context) = context.filter(|c| c.graph_complete()) else {
        return Ok(vec![finding(
            rule,
            Status::Blocked,
            "Independent complete context is required for gate effectiveness",
            ev(&[identity]),
        )]);
    };
    charge()?;
    if context.record_ref(identity) != Some(record) {
        return Ok(vec![finding(
            rule,
            Status::Blocked,
            "Exact approval is not uniquely indexed in this decision",
            ev(&[identity]),
        )]);
    }
    charge()?;
    let actual = context.revision(subject);
    let content = context.content_bytes(subject);
    let Some(actual) = actual.filter(|_| content.is_some()) else {
        return Ok(vec![finding(
            rule,
            Status::Blocked,
            "Approval subject or its actual contained content is unresolved",
            ev(&[identity]),
        )]);
    };
    charge()?;
    let data = context.data_ref();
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
    let artifact_scope = scope["artifact_ids"]
        .as_array()
        .is_some_and(|list| list.len() == 1 && list[0] == subject["artifact_id"]);
    let mut attached = false;
    if let Some(refs) = actual["approval_refs"].as_array() {
        for item in refs {
            charge()?;
            if item.as_str() == Some(identity) {
                attached = true;
                break;
            }
        }
    }
    let kind_ok = expected_kind.is_none_or(|kind| str_of(&actual["kind"]) == kind);
    if record["project_id"] != data["project_id"]
        || subject["project_id"] != record["project_id"]
        || scope["format"] != actual["format"]
        || !artifact_scope
        || !attached
        || !kind_ok
    {
        return Ok(vec![finding(
            rule,
            Status::Fail,
            "Approval subject kind, format, attachment, artifact scope or tenant does not match",
            ev(&[identity]),
        )]);
    }
    charge()?;
    let ops = lock_operations(approval_type).unwrap_or(&[]);
    let raw_requested = operation.unwrap_or_else(|| str_of(&data["operation"]));
    let requested = if raw_requested == "validate" {
        if approval_type == "final_export_release" {
            "export"
        } else {
            ops.first().copied().unwrap_or("")
        }
    } else {
        raw_requested
    };
    let mut granted = false;
    if let Some(list) = scope["operations"].as_array() {
        for op in list {
            charge()?;
            if op.as_str() == Some(requested) {
                granted = true;
                break;
            }
        }
    }
    if !granted || !ops.contains(&requested) {
        return Ok(vec![finding(
            rule,
            Status::Fail,
            "Requested operation is not explicitly granted by this lock",
            ev(&[identity, requested]),
        )]);
    }
    charge()?;
    let pinned_text = str_of(&data["decision_at"]);
    let pinned = decision_time(pinned_text);
    let at = decision_time(current_time.unwrap_or(pinned_text));
    let effective = match (at, pinned) {
        (Ok(at), Ok(pinned)) => {
            at == pinned && at >= issued && !expiry.is_some_and(|expiry| at >= expiry)
        }
        _ => false,
    };
    if !effective {
        return Ok(vec![finding(
            rule,
            Status::Fail,
            "Approval is not effective at the pinned decision time",
            ev(&[identity]),
        )]);
    }
    let evidence_refs = record["evidence_refs"].as_array().into_iter().flatten();
    let mut findings = check_human_authentication_inner(
        Some(&record["approver"]),
        subject,
        evidence_refs,
        Some(context),
        rule,
        current_time,
        &mut charge,
    )?;
    let owned_closure;
    let closure_ref = match closure {
        Some(existing) => existing,
        None => {
            owned_closure = build_revocation_closure(context, &mut charge)?;
            &owned_closure
        }
    };
    let mut revocation_findings =
        check_revision_revocation_with_closure(subject, context, closure_ref, &mut charge)?;
    for item in &mut revocation_findings {
        item.rule = rule.to_string();
    }
    findings.extend(revocation_findings);
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    fn sample_subject() -> Value {
        json!({
            "project_id": "PRJ-TEST",
            "artifact_id": "ART-SCRIPT",
            "revision_id": "REV-01",
            "content_sha256": "a".repeat(64),
            "dependency_manifest_sha256": "b".repeat(64),
        })
    }

    fn sample_human() -> Value {
        json!({
            "approver_type": "human",
            "human_id": "HUM-01",
            "authority": "founder",
        })
    }

    fn sample_evidence(evidence_id: &str, subject: &Value, human_id: &str) -> Value {
        json!({
            "project_id": "PRJ-TEST",
            "evidence_id": evidence_id,
            "kind": "human_authentication",
            "subject": subject,
            "checked_at": "2026-11-22T00:00:00Z",
            "expires_at": "2026-11-23T00:00:00Z",
            "details": {
                "human_id": human_id,
                "authority": "founder",
                "authentication_method": "session_attestation",
            },
        })
    }

    fn finding_tuples(findings: &[Finding]) -> Vec<(&str, Status, &str, &[String])> {
        findings
            .iter()
            .map(|item| {
                (
                    item.rule.as_str(),
                    item.status,
                    item.message.as_str(),
                    item.evidence.as_slice(),
                )
            })
            .collect()
    }

    #[test]
    fn borrowed_human_auth_matches_legacy_and_stops_on_budget_exhaustion() {
        let subject = sample_subject();
        let human = sample_human();
        let evd_miss = sample_evidence("EVD-MISS", &subject, "HUM-99");
        let evd_hit = sample_evidence("EVD-HIT", &subject, "HUM-01");
        let context = DecisionContext::from_test_parts(
            json!({
                "project_id": "PRJ-TEST",
                "graph_complete": true,
                "decision_at": "2026-11-22T00:00:00Z",
                "operation": "lock",
            }),
            "c".repeat(64),
            Vec::new(),
            vec![
                ("EVD-MISS".to_string(), evd_miss),
                ("EVD-HIT".to_string(), evd_hit),
            ],
            true,
            BTreeMap::new(),
        );

        let ids_vec = vec!["EVD-MISS".to_string(), "EVD-HIT".to_string()];
        let legacy = check_authenticated_human(
            Some(&human),
            &ids_vec,
            &subject,
            Some(&context),
            "I-01",
            None,
        );
        let mut steps = 0usize;
        let borrowed = check_human_authentication_borrowed(
            &human,
            &subject,
            ["EVD-MISS", "EVD-HIT"],
            Some(&context),
            "I-01",
            || {
                steps += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(finding_tuples(&borrowed), finding_tuples(&legacy));
        assert_eq!(borrowed[0].status, Status::Pass);
        assert!(steps > 2);

        let mut miss_visited = 0usize;
        let mut miss_steps = 0usize;
        let exhausted = check_human_authentication_borrowed(
            &human,
            &subject,
            ["EVD-MISS", "EVD-HIT", "EVD-NEVER"]
                .into_iter()
                .inspect(|_| {
                    miss_visited += 1;
                }),
            Some(&context),
            "I-01",
            || {
                miss_steps += 1;
                if miss_steps > 3 {
                    Err(())
                } else {
                    Ok(())
                }
            },
        );
        assert!(exhausted.is_err());
        assert_eq!(miss_visited, 1);

        let legacy_miss = check_authenticated_human(
            Some(&human),
            &["EVD-MISS".to_string(), "EVD-NONE".to_string()],
            &subject,
            Some(&context),
            "I-01",
            None,
        );
        let borrowed_miss = check_human_authentication_borrowed(
            &human,
            &subject,
            ["EVD-MISS", "EVD-NONE"],
            Some(&context),
            "I-01",
            || Ok(()),
        )
        .unwrap();
        assert_eq!(finding_tuples(&borrowed_miss), finding_tuples(&legacy_miss));
        assert_eq!(borrowed_miss[0].status, Status::Blocked);
    }

    #[test]
    fn graph_approval_reuses_closure_and_meters_steps() {
        let subject = sample_subject();
        let envelope = json!({
            "project_id": "PRJ-TEST",
            "artifact_id": "ART-SCRIPT",
            "revision_id": "REV-01",
            "kind": "script",
            "format": "feature",
            "content_path": "script.txt",
            "content_sha256": "a".repeat(64),
            "dependency_manifest_sha256": "b".repeat(64),
            "lifecycle_state": "ACTIVE",
            "dependencies": [],
            "approval_refs": ["APR-01"],
        });
        let approval = json!({
            "schema_version": "1.1.0",
            "record_type": "approval",
            "project_id": "PRJ-TEST",
            "approval_id": "APR-01",
            "approval_type": "script_lock",
            "subject": subject,
            "scope": {
                "format": "feature",
                "operations": ["lock"],
                "artifact_ids": ["ART-SCRIPT"],
            },
            "approver": sample_human(),
            "status": "ACTIVE",
            "issued_at": "2026-11-22T00:00:00Z",
            "expires_at": "2026-11-23T00:00:00Z",
            "policy_version": "1.1.0",
            "decision_reason": "Approved for lock",
            "evidence_refs": ["EVD-HIT"],
            "revocation": null,
            "cost_terms": null,
        });
        let evd_hit = sample_evidence("EVD-HIT", &subject, "HUM-01");
        let mut contents = BTreeMap::new();
        contents.insert("script.txt".to_string(), b"INT ROOM\n".to_vec());
        let context = DecisionContext::from_test_parts(
            json!({
                "project_id": "PRJ-TEST",
                "graph_complete": true,
                "decision_at": "2026-11-22T00:00:00Z",
                "operation": "lock",
            }),
            "c".repeat(64),
            vec![
                ("env.json".to_string(), envelope),
                ("apr.json".to_string(), approval.clone()),
            ],
            vec![("EVD-HIT".to_string(), evd_hit)],
            true,
            contents,
        );
        let closure = build_revocation_closure(&context, || Ok(())).unwrap();
        let legacy = check_human_approval(
            Some(&approval),
            Some(&subject),
            None,
            Some(&context),
            Some("lock"),
        );
        let mut total_steps = 0usize;
        let in_graph = check_human_approval_in_graph(
            Some(&approval),
            Some(&subject),
            Some("lock"),
            &context,
            &closure,
            || {
                total_steps += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(finding_tuples(&in_graph), finding_tuples(&legacy));
        assert!(in_graph.iter().all(|item| item.status == Status::Pass));
        assert!(total_steps > 5);

        for limit in [0, 1, total_steps / 2, total_steps - 1] {
            let mut steps = 0usize;
            let result = check_human_approval_in_graph(
                Some(&approval),
                Some(&subject),
                Some("lock"),
                &context,
                &closure,
                || {
                    steps += 1;
                    if steps > limit {
                        Err(())
                    } else {
                        Ok(())
                    }
                },
            );
            assert!(result.is_err(), "expected budget failure at limit {limit}");
        }
    }
}
