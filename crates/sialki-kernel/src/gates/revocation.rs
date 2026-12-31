//! I-06 deny revoked reverse descendants and require actual replica purge proof.

use crate::gates::approvals::validate_governance_record;
use crate::gates::context::{decision_time, DecisionContext};
use crate::gates::identity::revision_key;
use crate::gates::ranges::{ev, finding};
use crate::gates::report::{Finding, Status};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

type Key = Vec<String>;

enum ClosureBlocked {
    IncompleteGraph,
    Malformed,
    UnresolvedDependency { artifact_id: String },
    UnindexedRevokedIdentity { identity: String },
}

/// Decision scoped revocation closure built once per admitted context.
pub(crate) struct RevocationClosure {
    affected: BTreeSet<Key>,
    early_blocked: Option<ClosureBlocked>,
}

impl RevocationClosure {
    fn blocked(reason: ClosureBlocked) -> Self {
        Self {
            affected: BTreeSet::new(),
            early_blocked: Some(reason),
        }
    }
}

fn key(value: &Value) -> Option<Key> {
    revision_key(value)
}

fn str_of(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

fn with_rule(mut findings: Vec<Finding>, rule: &str) -> Vec<Finding> {
    for item in &mut findings {
        item.rule = rule.to_string();
    }
    findings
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
        return vec![finding(
            rule,
            Status::Fail,
            "Malformed exact revocation subject",
            Vec::new(),
        )];
    }
    if context.revision(subject).is_none() {
        return vec![finding(
            rule,
            Status::Blocked,
            "Revocation subject does not resolve uniquely",
            ev(&[str_of(&subject["artifact_id"])]),
        )];
    }
    let closure = build_revocation_closure(context, || Ok(())).expect("unbounded budget");
    let findings = check_revision_revocation_with_closure(subject, context, &closure, || Ok(()))
        .expect("unbounded budget");
    with_rule(findings, rule)
}

pub(crate) fn build_revocation_closure(
    context: &DecisionContext,
    mut charge: impl FnMut() -> Result<(), ()>,
) -> Result<RevocationClosure, ()> {
    build_closure(context, false, &mut charge)
}

pub(super) fn build_closure(
    context: &DecisionContext,
    scoped: bool,
    mut charge: impl FnMut() -> Result<(), ()>,
) -> Result<RevocationClosure, ()> {
    charge()?;
    if !context.graph_complete() {
        return Ok(RevocationClosure::blocked(ClosureBlocked::IncompleteGraph));
    }
    let mut reverse: BTreeMap<Key, BTreeSet<Key>> = BTreeMap::new();
    let mut denied: BTreeSet<Key> = BTreeSet::new();
    let mut stale: BTreeSet<Key> = BTreeSet::new();
    for (_, record) in context.indexed_records_slice() {
        charge()?;
        if record.get("artifact_id").is_some() && record.get("revision_id").is_some() {
            let Some(target_key) = key(record) else {
                return Ok(RevocationClosure::blocked(ClosureBlocked::Malformed));
            };
            let state = str_of(&record["lifecycle_state"]);
            if state == "REVOKED" || state == "TOMBSTONED" {
                denied.insert(target_key.clone());
            }
            if state == "STALE" || state == "SUPERSEDED" {
                stale.insert(target_key.clone());
            }
            for dependency in record["dependencies"].as_array().into_iter().flatten() {
                charge()?;
                let target = &dependency["target"];
                let Some(referenced) = context.revision(target) else {
                    if scoped {
                        if dependency["invalidation_policy"] != "AUDIT_ONLY" {
                            stale.insert(target_key.clone());
                        }
                        continue;
                    }
                    return Ok(RevocationClosure::blocked(
                        ClosureBlocked::UnresolvedDependency {
                            artifact_id: str_of(&target["artifact_id"]).to_string(),
                        },
                    ));
                };
                let Some(reference_key) = key(referenced) else {
                    return Ok(RevocationClosure::blocked(ClosureBlocked::Malformed));
                };
                if str_of(&dependency["edge"]) == "SUPERSEDES" {
                    stale.insert(reference_key.clone());
                }
                if str_of(&dependency["invalidation_policy"]) != "AUDIT_ONLY" {
                    reverse
                        .entry(reference_key)
                        .or_default()
                        .insert(target_key.clone());
                }
            }
        } else if record.get("record_type").and_then(Value::as_str) == Some("tombstone") {
            charge()?;
            if let (Ok(issued), Ok(at)) = (
                decision_time(str_of(&record["issued_at"])),
                decision_time(str_of(&context.data_ref()["decision_at"])),
            ) {
                if issued > at {
                    continue;
                }
            }
            let Some(subject_key) = key(&record["subject"]) else {
                return Ok(RevocationClosure::blocked(ClosureBlocked::Malformed));
            };
            denied.insert(subject_key);
            for identity in record["revoked_record_ids"]
                .as_array()
                .into_iter()
                .flatten()
            {
                charge()?;
                let identity = str_of(identity);
                let Some(revoked) = context.record_ref(identity) else {
                    if scoped {
                        continue;
                    }
                    return Ok(RevocationClosure::blocked(
                        ClosureBlocked::UnindexedRevokedIdentity {
                            identity: identity.to_string(),
                        },
                    ));
                };
                if revoked.get("subject").is_some_and(Value::is_object) {
                    let Some(revoked_key) = key(&revoked["subject"]) else {
                        return Ok(RevocationClosure::blocked(ClosureBlocked::Malformed));
                    };
                    denied.insert(revoked_key);
                }
            }
        } else if matches!(
            record.get("record_type").and_then(Value::as_str),
            Some("approval") | Some("right")
        ) && !record["revocation"].is_null()
            && record.get("revocation").is_some()
        {
            charge()?;
            let Some(subject_key) = key(&record["subject"]) else {
                return Ok(RevocationClosure::blocked(ClosureBlocked::Malformed));
            };
            denied.insert(subject_key);
        }
    }
    let mut affected: BTreeSet<Key> = BTreeSet::new();
    let mut frontier: Vec<Key> = Vec::new();
    for node in denied.iter().chain(stale.iter()) {
        charge()?;
        if affected.insert(node.clone()) {
            frontier.push(node.clone());
        }
    }
    while let Some(node) = frontier.pop() {
        charge()?;
        if let Some(descendants) = reverse.get(&node) {
            for descendant in descendants {
                charge()?;
                if affected.insert(descendant.clone()) {
                    frontier.push(descendant.clone());
                }
            }
        }
    }
    Ok(RevocationClosure {
        affected,
        early_blocked: None,
    })
}

pub(crate) fn check_revision_revocation_with_closure(
    reference: &Value,
    context: &DecisionContext,
    closure: &RevocationClosure,
    mut charge: impl FnMut() -> Result<(), ()>,
) -> Result<Vec<Finding>, ()> {
    let rule = "I-06";
    charge()?;
    if !context.graph_complete() {
        return Ok(vec![finding(
            rule,
            Status::Blocked,
            "Complete independently pinned revocation graph is unavailable",
            Vec::new(),
        )]);
    }
    charge()?;
    super::evaluation::meter_json(reference, &mut charge)?;
    if !validate_governance_record(reference, "artifact-envelope", Some("revision_ref")).is_empty()
    {
        return Ok(vec![finding(
            rule,
            Status::Fail,
            "Malformed exact revocation subject",
            Vec::new(),
        )]);
    }
    charge()?;
    if context.revision(reference).is_none() {
        return Ok(vec![finding(
            rule,
            Status::Blocked,
            "Revocation subject does not resolve uniquely",
            ev(&[str_of(&reference["artifact_id"])]),
        )]);
    }
    charge()?;
    if let Some(blocked) = &closure.early_blocked {
        return Ok(vec![match blocked {
            ClosureBlocked::IncompleteGraph => finding(
                rule,
                Status::Blocked,
                "Complete independently pinned revocation graph is unavailable",
                Vec::new(),
            ),
            ClosureBlocked::Malformed => finding(
                rule,
                Status::Blocked,
                "Revocation closure is not fully evaluable",
                Vec::new(),
            ),
            ClosureBlocked::UnresolvedDependency { artifact_id } => finding(
                rule,
                Status::Blocked,
                "Complete graph contains an unresolved dependency",
                ev(&[artifact_id.as_str()]),
            ),
            ClosureBlocked::UnindexedRevokedIdentity { identity } => finding(
                rule,
                Status::Blocked,
                "Tombstone revoked identity is not uniquely indexed",
                ev(&[identity.as_str()]),
            ),
        }]);
    }
    charge()?;
    let Some(subject_key) = key(reference) else {
        return Ok(vec![finding(
            rule,
            Status::Blocked,
            "Revocation closure is not fully evaluable",
            Vec::new(),
        )]);
    };
    if closure.affected.contains(&subject_key) {
        return Ok(vec![finding(
            rule,
            Status::Fail,
            "Use is denied by revocation, tombstone or staleness in its reverse closure",
            ev(&[
                str_of(&reference["artifact_id"]),
                str_of(&reference["revision_id"]),
            ]),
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
        return vec![finding(
            rule,
            Status::Blocked,
            "Tombstone is missing",
            Vec::new(),
        )];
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
    if context.record_ref(identity) != Some(record)
        || context.revision(&record["subject"]).is_none()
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
            findings.push(finding(
                rule,
                Status::Fail,
                "Malformed purge evidence or timestamp",
                ev(&[identity]),
            ));
            return findings;
        }
    };
    let decision = match decision_time(str_of(&context.data_ref()["decision_at"])) {
        Ok(decision) => decision,
        Err(_) => {
            findings.push(finding(
                rule,
                Status::Fail,
                "Malformed purge evidence or timestamp",
                ev(&[identity]),
            ));
            return findings;
        }
    };
    if issued > decision {
        findings.push(finding(
            rule,
            Status::Fail,
            "Tombstone issue time is in the future",
            ev(&[identity]),
        ));
        return findings;
    }
    let mut verified: BTreeSet<String> = BTreeSet::new();
    for reference in record["purge_evidence_refs"].as_array().unwrap_or(&empty) {
        let proof = context.content_record_shared(reference);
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
        let Some(admitted) = context.trusted_evidence_ref(evidence_id) else {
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
        let proof_ok = admitted.record_ref() == proof.as_ref()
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rev_ptr(artifact_id: &str, revision_id: &str, tag: char) -> Value {
        json!({
            "project_id": "PRJ-TEST",
            "artifact_id": artifact_id,
            "revision_id": revision_id,
            "content_sha256": tag.to_string().repeat(64),
            "dependency_manifest_sha256": tag.to_string().repeat(64),
        })
    }

    fn env_record(
        artifact_id: &str,
        revision_id: &str,
        tag: char,
        state: &str,
        dependencies: Value,
    ) -> Value {
        json!({
            "project_id": "PRJ-TEST",
            "artifact_id": artifact_id,
            "revision_id": revision_id,
            "content_sha256": tag.to_string().repeat(64),
            "dependency_manifest_sha256": tag.to_string().repeat(64),
            "lifecycle_state": state,
            "dependencies": dependencies,
        })
    }

    fn test_context(records: Vec<Value>) -> DecisionContext {
        let indexed = records
            .into_iter()
            .enumerate()
            .map(|(index, record)| (format!("rec-{index}.json"), record))
            .collect();
        DecisionContext::from_test_parts(
            json!({"project_id": "PRJ-TEST", "graph_complete": true}),
            "f".repeat(64),
            indexed,
            Vec::new(),
            true,
            BTreeMap::new(),
        )
    }

    #[test]
    fn build_revocation_closure_fails_closed_when_budget_exhausted() {
        let parent = env_record("ART-PARENT", "REV-01", 'a', "REVOKED", json!([]));
        let parent_ref = rev_ptr("ART-PARENT", "REV-01", 'a');
        let child = env_record(
            "ART-CHILD",
            "REV-01",
            'b',
            "ACTIVE",
            json!([{"target": parent_ref, "edge": "DERIVES_FROM", "invalidation_policy": "TRANSITIVE_STALE"}]),
        );
        let target = env_record("ART-TOMB", "REV-01", 'c', "ACTIVE", json!([]));
        let target_ref = rev_ptr("ART-TOMB", "REV-01", 'c');
        let approval = json!({
            "record_type": "approval",
            "approval_id": "APR-01",
            "subject": target_ref,
            "revocation": null,
        });
        let tombstone = json!({
            "record_type": "tombstone",
            "tombstone_id": "TMB-01",
            "subject": target_ref,
            "revoked_record_ids": ["APR-01"],
        });
        let context = test_context(vec![parent, child, target, approval, tombstone]);

        let mut total_steps = 0usize;
        let unbounded = build_revocation_closure(&context, || {
            total_steps += 1;
            Ok(())
        });
        assert!(unbounded.is_ok());
        assert!(total_steps > 1);

        for limit in 0..total_steps {
            let mut steps = 0usize;
            let result = build_revocation_closure(&context, || {
                steps += 1;
                if steps > limit {
                    Err(())
                } else {
                    Ok(())
                }
            });
            assert!(result.is_err(), "expected budget failure at limit {limit}");
        }

        let mut exact_steps = 0usize;
        let exact = build_revocation_closure(&context, || {
            exact_steps += 1;
            if exact_steps > total_steps {
                Err(())
            } else {
                Ok(())
            }
        });
        assert!(exact.is_ok());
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
    fn closure_matches_check_revision_revocation_across_states() {
        let clean = env_record("ART-CLEAN", "REV-01", '1', "ACTIVE", json!([]));
        let revoked = env_record("ART-REV", "REV-01", '2', "REVOKED", json!([]));
        let rev_ref = rev_ptr("ART-REV", "REV-01", '2');
        let child = env_record(
            "ART-CHILD",
            "REV-01",
            '3',
            "ACTIVE",
            json!([{"target": rev_ref, "edge": "DERIVES_FROM", "invalidation_policy": "TRANSITIVE_STALE"}]),
        );
        let audit_only = env_record(
            "ART-AUDIT",
            "REV-01",
            '4',
            "ACTIVE",
            json!([{"target": rev_ref, "edge": "DERIVES_FROM", "invalidation_policy": "AUDIT_ONLY"}]),
        );
        let prior = env_record("ART-PRIOR", "REV-01", '5', "ACTIVE", json!([]));
        let prior_ref = rev_ptr("ART-PRIOR", "REV-01", '5');
        let successor = env_record(
            "ART-PRIOR",
            "REV-02",
            '6',
            "ACTIVE",
            json!([{"target": prior_ref, "edge": "SUPERSEDES", "invalidation_policy": "AUDIT_ONLY"}]),
        );
        let context = test_context(vec![clean, revoked, child, audit_only, prior, successor]);
        let closure = build_revocation_closure(&context, || Ok(())).unwrap();

        for (artifact, revision, tag, expected_status) in [
            ("ART-CLEAN", "REV-01", '1', Status::Pass),
            ("ART-REV", "REV-01", '2', Status::Fail),
            ("ART-CHILD", "REV-01", '3', Status::Fail),
            ("ART-AUDIT", "REV-01", '4', Status::Pass),
            ("ART-PRIOR", "REV-01", '5', Status::Fail),
            ("ART-PRIOR", "REV-02", '6', Status::Pass),
        ] {
            let subject = rev_ptr(artifact, revision, tag);
            let direct = check_revision_revocation(&subject, Some(&context), "I-06");
            let via_closure =
                check_revision_revocation_with_closure(&subject, &context, &closure, || Ok(()))
                    .unwrap();
            assert_eq!(
                finding_tuples(&via_closure),
                finding_tuples(&direct),
                "mismatch for {artifact}@{revision}"
            );
            assert_eq!(via_closure[0].status, expected_status);
        }

        let subject = rev_ptr("ART-CLEAN", "REV-01", '1');
        assert!(
            check_revision_revocation_with_closure(&subject, &context, &closure, || Err(()))
                .is_err()
        );

        let dangling_ref = rev_ptr("ART-MISSING", "REV-99", '9');
        let dangling_env = env_record(
            "ART-DANGLE",
            "REV-01",
            '7',
            "ACTIVE",
            json!([{"target": dangling_ref, "edge": "DERIVES_FROM", "invalidation_policy": "TRANSITIVE_STALE"}]),
        );
        let dangling_context = test_context(vec![dangling_env]);
        let dangling_closure = build_revocation_closure(&dangling_context, || Ok(())).unwrap();
        let dangle_subject = rev_ptr("ART-DANGLE", "REV-01", '7');
        let direct = check_revision_revocation(&dangle_subject, Some(&dangling_context), "I-06");
        let via_closure = check_revision_revocation_with_closure(
            &dangle_subject,
            &dangling_context,
            &dangling_closure,
            || Ok(()),
        )
        .unwrap();
        assert_eq!(finding_tuples(&via_closure), finding_tuples(&direct));
        assert_eq!(via_closure[0].status, Status::Blocked);
    }
}
