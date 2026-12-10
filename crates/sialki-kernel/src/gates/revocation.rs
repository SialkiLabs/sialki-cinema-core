//! I-06 deny revoked reverse descendants and require actual replica purge proof.

use crate::gates::approvals::validate_governance_record;
use crate::gates::context::{decision_time, DecisionContext};
use crate::gates::identity::revision_key;
use crate::gates::ranges::{ev, finding};
use crate::gates::report::{Finding, Status};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

type Key = Vec<String>;

fn key(value: &Value) -> Option<Key> {
    revision_key(value)
}

fn str_of(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

pub fn check_revision_revocation(
    subject: &Value,
    context: Option<&DecisionContext>,
    rule: &str,
) -> Vec<Finding> {
    let Some(context) = context.filter(|c| c.graph_complete()) else {
        return vec![finding(
            rule,
            Status::Blocked,
            "Complete independently pinned revocation graph is unavailable",
            Vec::new(),
        )];
    };
    if !validate_governance_record(subject, "artifact-envelope", Some("revision_ref")).is_empty() {
        return vec![finding(rule, Status::Fail, "Malformed exact revocation subject", Vec::new())];
    }
    let records: Vec<Value> = context.records().into_iter().map(|(_, record)| record).collect();
    if context.resolve_revision(subject).is_none() {
        return vec![finding(
            rule,
            Status::Blocked,
            "Revocation subject does not resolve uniquely",
            ev(&[str_of(&subject["artifact_id"])]),
        )];
    }
    let closure = build_closure(&records, subject, context, rule);
    match closure {
        Ok(findings) => findings,
        Err(finding) => vec![finding],
    }
}

fn build_closure(
    records: &[Value],
    subject: &Value,
    context: &DecisionContext,
    rule: &str,
) -> Result<Vec<Finding>, Finding> {
    let malformed = || {
        finding(
            rule,
            Status::Blocked,
            "Revocation closure is not fully evaluable",
            Vec::new(),
        )
    };
    let mut reverse: BTreeMap<Key, BTreeSet<Key>> = BTreeMap::new();
    let mut denied: BTreeSet<Key> = BTreeSet::new();
    let mut stale: BTreeSet<Key> = BTreeSet::new();
    let empty: Vec<Value> = Vec::new();
    for record in records {
        if record.get("artifact_id").is_some() && record.get("revision_id").is_some() {
            let target_key = key(record).ok_or_else(malformed)?;
            let state = str_of(&record["lifecycle_state"]);
            if state == "REVOKED" || state == "TOMBSTONED" {
                denied.insert(target_key.clone());
            }
            if state == "STALE" || state == "SUPERSEDED" {
                stale.insert(target_key.clone());
            }
            for dependency in record["dependencies"].as_array().unwrap_or(&empty) {
                let target = &dependency["target"];
                let referenced = context.resolve_revision(target);
                let Some(referenced) = referenced else {
                    return Ok(vec![finding(
                        rule,
                        Status::Blocked,
                        "Complete graph contains an unresolved dependency",
                        ev(&[str_of(&target["artifact_id"])]),
                    )]);
                };
                let reference_key = key(&referenced).ok_or_else(malformed)?;
                if str_of(&dependency["edge"]) == "SUPERSEDES" {
                    stale.insert(reference_key.clone());
                }
                if str_of(&dependency["invalidation_policy"]) != "AUDIT_ONLY" {
                    reverse.entry(reference_key).or_default().insert(target_key.clone());
                }
            }
        } else if record.get("record_type").and_then(Value::as_str) == Some("tombstone") {
            denied.insert(key(&record["subject"]).ok_or_else(malformed)?);
            for identity in record["revoked_record_ids"].as_array().unwrap_or(&empty) {
                let identity = str_of(identity);
                let revoked = context.record(identity);
                let Some(revoked) = revoked else {
                    return Ok(vec![finding(
                        rule,
                        Status::Blocked,
                        "Tombstone revoked identity is not uniquely indexed",
                        ev(&[identity]),
                    )]);
                };
                if revoked.get("subject").is_some_and(Value::is_object) {
                    denied.insert(key(&revoked["subject"]).ok_or_else(malformed)?);
                }
            }
        } else if matches!(
            record.get("record_type").and_then(Value::as_str),
            Some("approval") | Some("right")
        ) && !record["revocation"].is_null()
            && record.get("revocation").is_some()
        {
            denied.insert(key(&record["subject"]).ok_or_else(malformed)?);
        }
    }
    let mut frontier: Vec<Key> = denied.union(&stale).cloned().collect();
    let mut affected: BTreeSet<Key> = frontier.iter().cloned().collect();
    while let Some(node) = frontier.pop() {
        if let Some(descendants) = reverse.get(&node) {
            for descendant in descendants {
                if affected.insert(descendant.clone()) {
                    frontier.push(descendant.clone());
                }
            }
        }
    }
    let subject_key = key(subject).ok_or_else(malformed)?;
    if affected.contains(&subject_key) {
        return Ok(vec![finding(
            rule,
            Status::Fail,
            "Use is denied by revocation, tombstone or staleness in its reverse closure",
            ev(&[str_of(&subject["artifact_id"]), str_of(&subject["revision_id"])]),
        )]);
    }
    Ok(vec![finding(
        rule,
        Status::Pass,
        "Exact subject is outside the complete revoked/stale closure",
        ev(&[context.raw_sha256()]),
    )])
}

pub fn check_tombstone_compliance(
    tombstone_record: Option<&Value>,
    candidate_operation: &str,
    context: Option<&DecisionContext>,
) -> Vec<Finding> {
    let rule = "I-06";
    let Some(record) = tombstone_record else {
        return vec![finding(rule, Status::Blocked, "Tombstone is missing", Vec::new())];
    };
    let errors = validate_governance_record(record, "approval-and-rights", Some("tombstone"));
    if !errors.is_empty() {
        return vec![finding(
            rule,
            Status::Fail,
            "Tombstone violates the closed kernel contract",
            errors.into_iter().take(12).collect(),
        )];
    }
    let identity = str_of(&record["tombstone_id"]);
    let mut findings = Vec::new();
    let empty: Vec<Value> = Vec::new();
    if candidate_operation != "audit" && candidate_operation != "validate" {
        findings.push(finding(
            rule,
            Status::Fail,
            "Active tombstone denies all use/effect aliases; only minimized audit validation is allowed",
            ev(&[identity, candidate_operation]),
        ));
    }
    let replicas: BTreeSet<String> = record["replica_ids"]
        .as_array()
        .map(|list| list.iter().map(|r| str_of(r).to_string()).collect())
        .unwrap_or_default();
    let acknowledgments: BTreeSet<String> = record["acknowledged_replica_ids"]
        .as_array()
        .map(|list| list.iter().map(|r| str_of(r).to_string()).collect())
        .unwrap_or_default();
    let undeclared: BTreeSet<String> = acknowledgments.difference(&replicas).cloned().collect();
    if !undeclared.is_empty() {
        findings.push(finding(
            rule,
            Status::Fail,
            "Acknowledgments contain undeclared replicas",
            undeclared.into_iter().collect(),
        ));
        return findings;
    }
    let Some(context) = context.filter(|c| c.graph_complete()) else {
        findings.push(finding(
            rule,
            Status::Blocked,
            "Independent complete replica/descendant graph is required",
            ev(&[identity]),
        ));
        return findings;
    };
    if context.record(identity).as_ref() != Some(record)
        || context.resolve_revision(&record["subject"]).is_none()
    {
        findings.push(finding(
            rule,
            Status::Blocked,
            "Exact tombstone or subject is not uniquely indexed",
            ev(&[identity]),
        ));
        return findings;
    }
    let issued = match decision_time(str_of(&record["issued_at"])) {
        Ok(issued) => issued,
        Err(_) => {
            findings.push(finding(rule, Status::Fail, "Malformed purge evidence or timestamp", ev(&[identity])));
            return findings;
        }
    };
    let decision = match decision_time(str_of(&context.data()["decision_at"])) {
        Ok(decision) => decision,
        Err(_) => {
            findings.push(finding(rule, Status::Fail, "Malformed purge evidence or timestamp", ev(&[identity])));
            return findings;
        }
    };
    if issued > decision {
        findings.push(finding(rule, Status::Fail, "Tombstone issue time is in the future", ev(&[identity])));
        return findings;
    }
    let mut verified: BTreeSet<String> = BTreeSet::new();
    for reference in record["purge_evidence_refs"].as_array().unwrap_or(&empty) {
        let proof = context.content_record(reference);
        let Some(proof) = proof else {
            findings.push(finding(
                rule,
                Status::Blocked,
                "Actual purge content is unresolved",
                ev(&[str_of(&reference["artifact_id"])]),
            ));
            continue;
        };
        if proof.get("record_type").and_then(Value::as_str) != Some("runtime_evidence")
            || proof.get("kind").and_then(Value::as_str) != Some("replica_purge")
        {
            findings.push(finding(
                rule,
                Status::Fail,
                "Purge pointer does not contain typed replica deletion evidence",
                ev(&[str_of(&reference["artifact_id"])]),
            ));
            return findings;
        }
        let evidence_id = str_of(&proof["evidence_id"]);
        let Some(admitted) = context.evidence(evidence_id) else {
            findings.push(finding(
                rule,
                Status::Blocked,
                "Replica deletion is not independently admitted",
                ev(&[evidence_id]),
            ));
            continue;
        };
        let details = &proof["details"];
        let replica_id = str_of(&details["replica_id"]);
        let checked = decision_time(str_of(&proof["checked_at"]));
        let proof_ok = admitted.record() == proof
            && proof["subject"] == record["subject"]
            && details["tombstone_id"] == record["tombstone_id"]
            && replicas.contains(replica_id)
            && details["deleted"].as_bool() == Some(true)
            && checked.is_ok_and(|checked| checked >= issued);
        if !proof_ok {
            findings.push(finding(
                rule,
                Status::Fail,
                "Deletion proof is for another tombstone, subject, replica or instant",
                ev(&[evidence_id]),
            ));
            return findings;
        }
        if !verified.insert(replica_id.to_string()) {
            findings.push(finding(
                rule,
                Status::Fail,
                "Duplicate replica proof cannot establish complete deletion",
                ev(&[replica_id]),
            ));
            return findings;
        }
    }
    let missing: BTreeSet<String> = replicas.difference(&verified).cloned().collect();
    let unacknowledged: BTreeSet<String> = replicas.difference(&acknowledgments).cloned().collect();
    if !missing.is_empty() || !unacknowledged.is_empty() {
        let mut evidence: Vec<String> = missing.union(&unacknowledged).cloned().collect();
        evidence.sort();
        findings.push(finding(
            rule,
            Status::Blocked,
            "Declared replicas lack actual admitted purge proof",
            evidence,
        ));
    }
    if str_of(&record["deletion_state"]) != "PURGED_ALL_KNOWN_REPLICAS" {
        findings.push(finding(
            rule,
            Status::Blocked,
            "Deletion remains pending, jobs and exports must stay blocked",
            ev(&[identity]),
        ));
    }
    if findings.is_empty() {
        vec![finding(
            rule,
            Status::Pass,
            "Complete declared replica set has exact independently admitted purge evidence; use remains denied",
            ev(&[identity, context.raw_sha256()]),
        )]
    } else {
        findings
    }
}