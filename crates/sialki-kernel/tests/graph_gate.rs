//! Whole project graph checks over exact revisions and current work.

mod common;

use common::{approval_record, envelope, evidence, pointer, IndexedFixture, LATER, WHEN};
use serde_json::{json, Value};
use sialki_kernel::canonical::{canonicalize, sha256_canonical};
use sialki_kernel::gates::context::{load_decision_context, DecisionContext};
use sialki_kernel::gates::graph::check_graph_dependencies;
use sialki_kernel::gates::report::{build_report, CandidatePin, Finding, ReportRequest, Status};
use sialki_kernel::gates::routing::check_dag;
use std::collections::{BTreeMap, BTreeSet};

fn add(
    fixture: &mut IndexedFixture,
    name: &str,
    payload: Value,
    kind: &str,
    dependencies: Vec<Value>,
) -> Value {
    let raw = canonicalize(&payload).unwrap();
    let path = format!("{name}-content.json");
    fixture.content(&path, raw.as_bytes());
    let mut record = envelope(name, &path, raw.as_bytes(), kind);
    record["dependencies"] = json!(dependencies);
    record["dependency_manifest_sha256"] =
        json!(sha256_canonical(&record["dependencies"]).unwrap());
    fixture.add(&format!("{name}.json"), record.clone(), false);
    record
}

fn replace(fixture: &mut IndexedFixture, path: &str, record: Value) {
    fixture.remove_entry(path);
    fixture.add(path, record, false);
}

fn edge(record: &Value, kind: &str) -> Value {
    let policy = match kind {
        "DERIVES_FROM" | "CONTAINS" => "TRANSITIVE_STALE",
        "REFERENCES" => "REVALIDATE_REFERENCE",
        _ => "AUDIT_ONLY",
    };
    json!({"edge": kind, "target": pointer(record), "invalidation_policy": policy})
}

fn journal(fixture: &mut IndexedFixture, items: Vec<Value>) -> Value {
    let mut record = json!({
        "schema_version": "1.1.0", "project_id": "PRJ-TEST", "journal_id": "JRN-01",
        "sequence": 1, "previous_event_sha256": null, "event_sha256": "a".repeat(64),
        "workflow_state": "INTAKE", "workflow_transitions": [], "work_items": items,
        "transitions": [], "invalidation_reports": [],
    });
    let mut body = record.as_object().unwrap().clone();
    body.remove("event_sha256");
    record["event_sha256"] = json!(sha256_canonical(&Value::Object(body)).unwrap());
    fixture.add("journal.json", record.clone(), false);
    record
}

fn work(reference: &Value, identity: &str, depends: Vec<String>) -> Value {
    let inputs = json!([pointer(reference)]);
    json!({
        "work_item_id": identity, "dag_node_id": format!("DAG-{}", &identity[4..]),
        "depends_on_work_items": depends, "input_revisions": inputs,
        "input_manifest_sha256": sha256_canonical(&inputs).unwrap(),
        "assigned_creator": reference["creator"], "state": "READY", "attempt": 0,
        "max_attempts": 3, "revision_cycle": 0, "max_revision_cycles": 3,
        "deadline": LATER, "lease": null, "completion": null, "block_reason": null,
        "external_outcome": null, "cost_reservation": null, "cancel_requested": false,
        "deduplication_key": "b".repeat(64),
    })
}

fn pass_report_body(target: &Value) -> Value {
    let checks = ["SCHEMA", "I-01", "I-02", "I-03", "I-06", "I-04"]
        .into_iter()
        .map(|rule| Finding {
            rule: rule.to_string(),
            status: Status::Pass,
            evidence: vec![target["content_sha256"].as_str().unwrap().to_string()],
            message: "Exact independently recorded check in this fixture".to_string(),
        })
        .collect();
    build_report(&ReportRequest {
        project_id: "PRJ-TEST".to_string(),
        subcommand: "envelope".to_string(),
        started_at: WHEN.to_string(),
        finished_at: WHEN.to_string(),
        candidate: Some(CandidatePin {
            artifact_id: target["artifact_id"].as_str().unwrap().to_string(),
            revision_id: target["revision_id"].as_str().unwrap().to_string(),
            content_sha256: target["content_sha256"].as_str().unwrap().to_string(),
            dependency_manifest_sha256: target["dependency_manifest_sha256"]
                .as_str()
                .unwrap()
                .to_string(),
        }),
        checks,
        strict: false,
    })
    .unwrap()
}

fn pass_report(fixture: &mut IndexedFixture, target: &Value, identity: &str) -> Value {
    add(
        fixture,
        identity,
        pass_report_body(target),
        "validation_report",
        Vec::new(),
    )
}

fn locked_parent(fixture: &mut IndexedFixture) -> Value {
    let mut parent = add(
        fixture,
        "ART-PARENT",
        json!({}),
        "story_contract",
        Vec::new(),
    );
    parent["approval_refs"] = json!(["APR-01"]);
    let report = pass_report(fixture, &parent, "ART-PREFLIGHT");
    parent["validation_report_ref"] = pointer(&report);
    parent["lifecycle_state"] = json!("LOCKED");
    replace(fixture, "ART-PARENT.json", parent.clone());
    let subject = pointer(&parent);
    fixture.add(
        "authentication.json",
        evidence(
            "EVD-AUTH",
            "human_authentication",
            Some(subject.clone()),
            json!({"human_id": "HUM-01", "authority": "founder",
                   "authentication_method": "Independent operator fixture pin"}),
        ),
        true,
    );
    fixture.add(
        "approval.json",
        approval_record("APR-01", "story_contract_lock", &subject, &["lock"]),
        false,
    );
    parent
}

fn has_finding(findings: &[Finding], message_contains: &str) -> bool {
    findings
        .iter()
        .any(|row| row.status == Status::Fail && row.message.contains(message_contains))
}

fn journal_full(
    fixture: &mut IndexedFixture,
    items: Vec<Value>,
    transitions: Vec<Value>,
    reports: Vec<Value>,
) -> Value {
    let mut record = json!({
        "schema_version": "1.1.0", "project_id": "PRJ-TEST", "journal_id": "JRN-01",
        "sequence": 1, "previous_event_sha256": null, "event_sha256": "a".repeat(64),
        "workflow_state": "INTAKE", "workflow_transitions": [], "work_items": items,
        "transitions": transitions, "invalidation_reports": reports,
    });
    let mut body = record.as_object().unwrap().clone();
    body.remove("event_sha256");
    record["event_sha256"] = json!(sha256_canonical(&Value::Object(body)).unwrap());
    fixture.add("journal.json", record.clone(), false);
    record
}

fn succeeded_work(
    fixture: &mut IndexedFixture,
    input: &Value,
    identity: &str,
) -> (Value, Value, Value, Value) {
    let manifest = add(
        fixture,
        &format!("ART-MAN-{}", &identity[4..]),
        json!({}),
        "handoff_manifest",
        vec![edge(input, "DERIVES_FROM")],
    );
    let report = pass_report(fixture, &manifest, &format!("ART-RPT-{}", &identity[4..]));
    let mut item = work(input, identity, Vec::new());
    item["state"] = json!("SUCCEEDED");
    item["attempt"] = json!(1);
    item["completion"] = json!({
        "final_manifest": pointer(&manifest),
        "validator_report": pointer(&report),
        "handoff": format!("manifest:{identity}"),
        "handoff_token_count": 4,
        "tokenizer_id": "host.v1",
    });
    let event = json!({
        "transition_id": format!("TRN-{}", &identity[4..]),
        "work_item_id": identity,
        "from": "RUNNING",
        "to": "SUCCEEDED",
        "fencing_token": 1,
        "at": WHEN,
        "reason": "Completed fixture work",
        "evidence_ref": pointer(&report),
    });
    (item, event, manifest, report)
}

fn tombstone_record(tombstone_id: &str, subject: &Value, issued_at: &str) -> Value {
    json!({
        "record_type": "tombstone",
        "schema_version": "1.1.0",
        "project_id": "PRJ-TEST",
        "tombstone_id": tombstone_id,
        "subject": subject,
        "revoked_record_ids": ["RGT-01"],
        "issued_at": issued_at,
        "issued_by": {"approver_type": "human", "human_id": "HUM-01", "authority": "rights_authority"},
        "reason": "Test rights revocation",
        "deny_operations": ["read_for_use", "generate", "export", "publish", "train", "rag"],
        "replica_ids": ["RPL-01"],
        "acknowledged_replica_ids": [],
        "deletion_state": "DENY_ACTIVE_PURGE_PENDING",
        "purge_evidence_refs": [],
    })
}

fn invalidation_entry(impact_id: &str, changed: &Value, cause: &str) -> Value {
    json!({
        "impact_id": impact_id,
        "changed_revision": pointer(changed),
        "successor_revision": null,
        "cause": cause,
        "at": WHEN,
        "stale_revisions": [],
        "suspended_approval_ids": [],
        "blocked_work_item_ids": [],
        "blocked_export_ids": [],
        "rights_tombstone_id": null,
        "revalidation_required": true,
    })
}

fn verdict(findings: &[Finding]) -> &'static str {
    if findings.iter().any(|row| row.status == Status::Blocked) {
        "BLOCKED"
    } else if findings.iter().any(|row| row.status == Status::Fail) {
        "FAIL"
    } else {
        "PASS"
    }
}

fn load(fixture: &IndexedFixture, complete: bool) -> Option<DecisionContext> {
    fixture.write_context(true, json!({"graph_complete": complete}));
    load_decision_context(&fixture.root, &fixture.installation, None).unwrap()
}

#[test]
fn leaf_and_actual_locked_parent_pass() {
    let mut fixture = IndexedFixture::new();
    let parent = locked_parent(&mut fixture);
    let child = add(
        &mut fixture,
        "ART-CHILD",
        json!({}),
        "research",
        vec![edge(&parent, "DERIVES_FROM")],
    );
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(
        &pointer(&child),
        child["dependencies"].as_array().unwrap(),
        Some(&context),
    );
    assert_eq!(verdict(&findings), "PASS", "{findings:?}");
}

#[test]
fn supplied_records_cannot_replace_independent_context() {
    assert_eq!(
        verdict(&check_graph_dependencies(&json!("ART-ONE"), &[], None)),
        "BLOCKED"
    );
}

#[test]
fn whole_graph_and_freshness_failures_are_rejected() {
    for mutation in [
        "draft",
        "stale",
        "missing",
        "digest",
        "project",
        "duplicate",
        "reference_revoked",
        "approval_suspended",
    ] {
        let mut fixture = IndexedFixture::new();
        let mut parent = locked_parent(&mut fixture);
        let mut dependency = edge(&parent, "DERIVES_FROM");
        match mutation {
            "draft" => parent["lifecycle_state"] = json!("DRAFT"),
            "stale" => parent["lifecycle_state"] = json!("STALE"),
            "missing" => dependency["target"]["artifact_id"] = json!("ART-NOT-INDEXED"),
            "digest" => dependency["target"]["content_sha256"] = json!("b".repeat(64)),
            "project" => dependency["target"]["project_id"] = json!("PRJ-OTHER"),
            "reference_revoked" => {
                parent["lifecycle_state"] = json!("REVOKED");
                dependency = edge(&parent, "REFERENCES");
            }
            "approval_suspended" => {
                let mut approval = approval_record(
                    "APR-01",
                    "story_contract_lock",
                    &pointer(&parent),
                    &["lock"],
                );
                approval["status"] = json!("SUSPENDED");
                replace(&mut fixture, "approval.json", approval);
            }
            _ => {}
        }
        replace(&mut fixture, "ART-PARENT.json", parent);
        let child = add(
            &mut fixture,
            "ART-CHILD",
            json!({}),
            "research",
            vec![dependency.clone()],
        );
        let context = fixture.load(true).unwrap();
        let supplied = if mutation == "duplicate" {
            vec![dependency.clone(), dependency]
        } else {
            child["dependencies"].as_array().unwrap().clone()
        };
        let findings = check_graph_dependencies(&pointer(&child), &supplied, Some(&context));
        assert_eq!(verdict(&findings), "FAIL", "{mutation}: {findings:?}");
        let expected_reason = match mutation {
            "draft" => "not currently approved or locked",
            "stale" => "Candidate is not a current fresh revision",
            "missing" | "digest" => "Dangling, ambiguous or digest-mismatched",
            "project" => "Cross-project reference is forbidden",
            "duplicate" => "Duplicate or conflicting candidate graph edges",
            "reference_revoked" => "currently stale, superseded or revoked",
            "approval_suspended" => "Approval is not active or is revoked",
            _ => unreachable!(),
        };
        assert!(
            has_finding(&findings, expected_reason),
            "{mutation}: expected '{expected_reason}', got {findings:?}"
        );
    }
}

#[test]
fn unrelated_work_cycle_is_detected() {
    let mut fixture = IndexedFixture::new();
    let root = add(&mut fixture, "ART-ONE", json!({}), "research", Vec::new());
    journal(
        &mut fixture,
        vec![
            work(&root, "WRK-A", vec!["WRK-B".to_string()]),
            work(&root, "WRK-B", vec!["WRK-A".to_string()]),
        ],
    );
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(&pointer(&root), &[], Some(&context));
    assert!(
        findings
            .iter()
            .any(|row| row.status == Status::Fail && row.message.contains("cycle")),
        "{findings:?}"
    );
}

#[test]
fn unrelated_work_depth_is_measured() {
    let mut fixture = IndexedFixture::new();
    let root = add(&mut fixture, "ART-ONE", json!({}), "research", Vec::new());
    let items = (0..66)
        .map(|index| {
            let identity = format!("WRK-{index}");
            let depends = if index == 0 {
                Vec::new()
            } else {
                vec![format!("WRK-{}", index - 1)]
            };
            work(&root, &identity, depends)
        })
        .collect();
    journal(&mut fixture, items);
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(&pointer(&root), &[], Some(&context));
    assert!(
        findings
            .iter()
            .any(|row| row.status == Status::Fail && row.message.contains("depth")),
        "{findings:?}"
    );
}

#[test]
fn partial_graph_blocks() {
    let mut fixture = IndexedFixture::new();
    let root = add(&mut fixture, "ART-ONE", json!({}), "research", Vec::new());
    let context = load(&fixture, false).unwrap();
    assert_eq!(
        verdict(&check_graph_dependencies(
            &pointer(&root),
            &[],
            Some(&context)
        )),
        "BLOCKED"
    );
}

#[test]
fn audit_history_does_not_create_a_derivation_gate() {
    let mut fixture = IndexedFixture::new();
    let old = add(&mut fixture, "ART-OLD", json!({}), "research", Vec::new());
    let child = add(
        &mut fixture,
        "ART-HISTORY",
        json!({}),
        "research",
        vec![edge(&old, "RESPONDS_TO")],
    );
    let context = fixture.load(true).unwrap();
    assert_eq!(
        verdict(&check_graph_dependencies(
            &pointer(&child),
            child["dependencies"].as_array().unwrap(),
            Some(&context)
        )),
        "PASS"
    );
}

#[test]
fn whole_revision_graph_depth_boundary_is_64_edges() {
    for (depth, expected) in [(64, "PASS"), (65, "FAIL")] {
        let mut fixture = IndexedFixture::new();
        let candidate = add(
            &mut fixture,
            "ART-CANDIDATE",
            json!({}),
            "research",
            Vec::new(),
        );
        let mut root = add(
            &mut fixture,
            "ART-CHAIN-0",
            json!({}),
            "research",
            Vec::new(),
        );
        root["lifecycle_state"] = json!("STALE");
        replace(&mut fixture, "ART-CHAIN-0.json", root.clone());
        let mut previous = root;
        for index in 1..=depth {
            previous = add(
                &mut fixture,
                &format!("ART-CHAIN-{index}"),
                json!({}),
                "research",
                vec![edge(&previous, "DERIVES_FROM")],
            );
        }
        let context = fixture.load(true).unwrap();
        let findings = check_graph_dependencies(&pointer(&candidate), &[], Some(&context));
        assert_eq!(verdict(&findings), expected, "depth {depth}: {findings:?}");
        if expected == "FAIL" {
            assert!(findings.iter().any(|row| row.message.contains("depth")));
        }
    }
}

#[test]
fn dag_depth_boundary_is_64_edges() {
    for (depth, expected) in [(64, Status::Pass), (65, Status::Fail)] {
        let graph: BTreeMap<String, BTreeSet<String>> = (0..=depth)
            .map(|index| {
                let targets = if index == 0 {
                    BTreeSet::new()
                } else {
                    BTreeSet::from([(index - 1).to_string()])
                };
                (index.to_string(), targets)
            })
            .collect();
        let findings = check_dag(&graph, 64, "I-03");
        let actual = if findings.is_empty() {
            Status::Pass
        } else {
            findings[0].status
        };
        assert_eq!(actual, expected);
    }
}

#[test]
fn stale_predecessor_final_manifest_is_rejected() {
    let mut fixture = IndexedFixture::new();
    let input = add(&mut fixture, "ART-INPUT", json!({}), "research", Vec::new());
    let (prev, event, manifest, _report) = succeeded_work(&mut fixture, &input, "WRK-PREV");
    let mut next_manifest = manifest.clone();
    next_manifest["revision_id"] = json!("REV-MAN-NEXT");
    next_manifest["dependencies"] = json!([edge(&manifest, "SUPERSEDES")]);
    next_manifest["dependency_manifest_sha256"] =
        json!(sha256_canonical(&next_manifest["dependencies"]).unwrap());
    fixture.add("ART-MAN-PREV-V2.json", next_manifest, false);
    let consumer = work(&input, "WRK-NEXT", vec!["WRK-PREV".to_string()]);
    journal_full(&mut fixture, vec![prev, consumer], vec![event], Vec::new());
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(&pointer(&input), &[], Some(&context));
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(
        has_finding(
            &findings,
            "Predecessor final manifest is currently stale, superseded or revoked"
        ),
        "{findings:?}"
    );
}

#[test]
fn stale_predecessor_validator_report_is_rejected() {
    let mut fixture = IndexedFixture::new();
    let input = add(&mut fixture, "ART-INPUT", json!({}), "research", Vec::new());
    let (prev, event, _manifest, report) = succeeded_work(&mut fixture, &input, "WRK-PREV");
    let mut next_report = report.clone();
    next_report["revision_id"] = json!("REV-RPT-NEXT");
    next_report["dependencies"] = json!([edge(&report, "SUPERSEDES")]);
    next_report["dependency_manifest_sha256"] =
        json!(sha256_canonical(&next_report["dependencies"]).unwrap());
    fixture.add("ART-RPT-PREV-V2.json", next_report, false);
    let consumer = work(&input, "WRK-NEXT", vec!["WRK-PREV".to_string()]);
    journal_full(&mut fixture, vec![prev, consumer], vec![event], Vec::new());
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(&pointer(&input), &[], Some(&context));
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(
        has_finding(
            &findings,
            "Validation report revision is currently stale, superseded or revoked"
        ),
        "{findings:?}"
    );
}

#[test]
fn stale_parent_validation_report_ref_is_rejected() {
    let mut fixture = IndexedFixture::new();
    let parent = locked_parent(&mut fixture);
    let old_report = fixture
        .load(true)
        .unwrap()
        .resolve_revision(&parent["validation_report_ref"])
        .unwrap();
    let mut next_report = old_report.clone();
    next_report["revision_id"] = json!("REV-PREFLIGHT-V2");
    next_report["dependencies"] = json!([edge(&old_report, "SUPERSEDES")]);
    next_report["dependency_manifest_sha256"] =
        json!(sha256_canonical(&next_report["dependencies"]).unwrap());
    fixture.add("ART-PREFLIGHT-V2.json", next_report, false);
    let child = add(
        &mut fixture,
        "ART-CHILD",
        json!({}),
        "research",
        vec![edge(&parent, "DERIVES_FROM")],
    );
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(
        &pointer(&child),
        child["dependencies"].as_array().unwrap(),
        Some(&context),
    );
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(
        has_finding(
            &findings,
            "Validation report revision is currently stale, superseded or revoked"
        ),
        "{findings:?}"
    );
}

#[test]
fn invalidation_report_stale_revisions_propagates_transitively() {
    let mut fixture = IndexedFixture::new();
    let unrelated = add(&mut fixture, "ART-OTHER", json!({}), "research", Vec::new());
    let listed = add(&mut fixture, "ART-LISTED", json!({}), "research", Vec::new());
    let derived = add(
        &mut fixture,
        "ART-DERIVED",
        json!({}),
        "research",
        vec![edge(&listed, "DERIVES_FROM")],
    );
    let mut inv = invalidation_entry("IMP-01", &unrelated, "APPROVAL_EXPIRY");
    inv["stale_revisions"] = json!([pointer(&listed)]);
    journal_full(&mut fixture, Vec::new(), Vec::new(), vec![inv]);
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(
        &pointer(&derived),
        derived["dependencies"].as_array().unwrap(),
        Some(&context),
    );
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(has_finding(&findings, "requires revalidation"), "{findings:?}");
}

#[test]
fn invalidation_report_suspended_approval_ids_rejects_active_approval() {
    let mut fixture = IndexedFixture::new();
    let parent = locked_parent(&mut fixture);
    let child = add(
        &mut fixture,
        "ART-CHILD",
        json!({}),
        "research",
        vec![edge(&parent, "DERIVES_FROM")],
    );
    let other = add(&mut fixture, "ART-OTHER", json!({}), "research", Vec::new());
    let mut inv = invalidation_entry("IMP-01", &other, "APPROVAL_EXPIRY");
    inv["suspended_approval_ids"] = json!(["APR-01"]);
    journal_full(&mut fixture, Vec::new(), Vec::new(), vec![inv]);
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(
        &pointer(&child),
        child["dependencies"].as_array().unwrap(),
        Some(&context),
    );
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(
        has_finding(
            &findings,
            "Parent approval is suspended by an effective invalidation report"
        ),
        "{findings:?}"
    );
}

#[test]
fn invalidation_report_blocked_work_item_ids_fails_active_and_predecessor() {
    let mut fixture = IndexedFixture::new();
    let input = add(&mut fixture, "ART-INPUT", json!({}), "research", Vec::new());
    let other = add(&mut fixture, "ART-OTHER", json!({}), "research", Vec::new());
    let (prev, event, _manifest, _report) = succeeded_work(&mut fixture, &input, "WRK-PREV");
    let active = work(&input, "WRK-ACTIVE", vec!["WRK-PREV".to_string()]);
    let mut inv = invalidation_entry("IMP-01", &other, "APPROVAL_EXPIRY");
    inv["blocked_work_item_ids"] = json!(["WRK-ACTIVE", "WRK-PREV"]);
    journal_full(&mut fixture, vec![prev, active], vec![event], vec![inv]);
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(&pointer(&input), &[], Some(&context));
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(
        has_finding(
            &findings,
            "Work item is blocked by an effective invalidation report"
        ),
        "{findings:?}"
    );
    assert!(
        has_finding(
            &findings,
            "Predecessor work item is blocked by an effective invalidation report"
        ),
        "{findings:?}"
    );
}

#[test]
fn invalidation_report_blocked_export_ids_fails_candidate_and_admitted_export() {
    let mut fixture = IndexedFixture::new();
    let export_art = add(
        &mut fixture,
        "ART-EXPORT",
        json!({}),
        "export_manifest",
        Vec::new(),
    );
    let other = add(&mut fixture, "ART-OTHER", json!({}), "research", Vec::new());
    let changed = add(&mut fixture, "ART-CHG", json!({}), "research", Vec::new());
    let mut inv = invalidation_entry("IMP-01", &changed, "APPROVAL_EXPIRY");
    inv["blocked_export_ids"] = json!(["ART-EXPORT"]);
    journal_full(&mut fixture, Vec::new(), Vec::new(), vec![inv]);
    let context = fixture.load(true).unwrap();

    let candidate_findings = check_graph_dependencies(&pointer(&export_art), &[], Some(&context));
    assert_eq!(verdict(&candidate_findings), "FAIL", "{candidate_findings:?}");
    assert!(
        has_finding(
            &candidate_findings,
            "Export artifact is blocked by an effective invalidation report"
        ),
        "{candidate_findings:?}"
    );

    let other_findings = check_graph_dependencies(&pointer(&other), &[], Some(&context));
    assert_eq!(verdict(&other_findings), "FAIL", "{other_findings:?}");
    assert!(
        has_finding(
            &other_findings,
            "Export artifact is blocked by an effective invalidation report"
        ),
        "{other_findings:?}"
    );
}

#[test]
fn invalidation_report_rights_tombstone_and_revalidation_required() {
    let mut missing_fixture = IndexedFixture::new();
    let changed = add(&mut missing_fixture, "ART-CHG", json!({}), "research", Vec::new());
    let mut inv_missing = invalidation_entry("IMP-01", &changed, "RIGHTS_REVOCATION");
    inv_missing["rights_tombstone_id"] = json!("TMB-MISSING");
    journal_full(&mut missing_fixture, Vec::new(), Vec::new(), vec![inv_missing]);
    let ctx_missing = missing_fixture.load(true).unwrap();
    let findings_missing =
        check_graph_dependencies(&pointer(&changed), &[], Some(&ctx_missing));
    assert_eq!(verdict(&findings_missing), "FAIL", "{findings_missing:?}");
    assert!(
        has_finding(&findings_missing, "missing rights tombstone"),
        "{findings_missing:?}"
    );

    let mut present_fixture = IndexedFixture::new();
    let target = add(&mut present_fixture, "ART-TARGET", json!({}), "research", Vec::new());
    let changed2 = add(&mut present_fixture, "ART-CHG2", json!({}), "research", Vec::new());
    present_fixture.add(
        "tombstone.json",
        tombstone_record("TMB-01", &pointer(&target), LATER),
        false,
    );
    let mut inv_present = invalidation_entry("IMP-02", &changed2, "RIGHTS_REVOCATION");
    inv_present["rights_tombstone_id"] = json!("TMB-01");
    journal_full(&mut present_fixture, Vec::new(), Vec::new(), vec![inv_present]);
    let ctx_present = present_fixture.load(true).unwrap();
    let findings_present =
        check_graph_dependencies(&pointer(&target), &[], Some(&ctx_present));
    assert_eq!(verdict(&findings_present), "FAIL", "{findings_present:?}");
    assert!(
        has_finding(&findings_present, "requires revalidation"),
        "{findings_present:?}"
    );
}

#[test]
fn caller_edges_mismatch_missing_extra_and_altered_are_rejected() {
    let mut fixture = IndexedFixture::new();
    let parent = locked_parent(&mut fixture);
    let other = add(&mut fixture, "ART-OTHER", json!({}), "research", Vec::new());
    let child = add(
        &mut fixture,
        "ART-CHILD",
        json!({}),
        "research",
        vec![edge(&parent, "DERIVES_FROM")],
    );
    let context = fixture.load(true).unwrap();
    let cases = [
        ("missing", Vec::new()),
        (
            "extra",
            vec![edge(&parent, "DERIVES_FROM"), edge(&other, "REFERENCES")],
        ),
        ("altered", vec![edge(&other, "DERIVES_FROM")]),
    ];
    for (label, supplied) in cases {
        let findings = check_graph_dependencies(&pointer(&child), &supplied, Some(&context));
        assert_eq!(verdict(&findings), "FAIL", "{label}: {findings:?}");
        assert!(
            has_finding(&findings, "Supplied edges differ from the exact indexed revision"),
            "{label}: {findings:?}"
        );
    }
}

#[test]
fn contains_edge_propagates_stale_transitively() {
    let mut fixture = IndexedFixture::new();
    let mut part = add(&mut fixture, "ART-PART", json!({}), "research", Vec::new());
    part["lifecycle_state"] = json!("STALE");
    replace(&mut fixture, "ART-PART.json", part.clone());
    let container = add(
        &mut fixture,
        "ART-CONTAINER",
        json!({}),
        "research",
        vec![edge(&part, "CONTAINS")],
    );
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(
        &pointer(&container),
        container["dependencies"].as_array().unwrap(),
        Some(&context),
    );
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(
        has_finding(&findings, "Candidate is not a current fresh revision"),
        "{findings:?}"
    );
}

#[test]
fn approves_audit_only_edge_does_not_fail_derivation_gate() {
    let mut fixture = IndexedFixture::new();
    let mut target = add(&mut fixture, "ART-TARGET", json!({}), "research", Vec::new());
    target["lifecycle_state"] = json!("STALE");
    replace(&mut fixture, "ART-TARGET.json", target.clone());
    let record = add(
        &mut fixture,
        "ART-REVIEW",
        json!({}),
        "research",
        vec![edge(&target, "APPROVES")],
    );
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(
        &pointer(&record),
        record["dependencies"].as_array().unwrap(),
        Some(&context),
    );
    assert_eq!(verdict(&findings), "PASS", "{findings:?}");
}

#[test]
fn valid_supersedes_history_allows_fresh_successor() {
    let mut fixture = IndexedFixture::new();
    let old = add(&mut fixture, "ART-HIST", json!({}), "research", Vec::new());
    let mut successor = old.clone();
    successor["revision_id"] = json!("REV-HIST-V2");
    successor["dependencies"] = json!([edge(&old, "SUPERSEDES")]);
    successor["dependency_manifest_sha256"] =
        json!(sha256_canonical(&successor["dependencies"]).unwrap());
    fixture.add("ART-HIST-V2.json", successor.clone(), false);
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(
        &pointer(&successor),
        successor["dependencies"].as_array().unwrap(),
        Some(&context),
    );
    assert_eq!(verdict(&findings), "PASS", "{findings:?}");
}

#[test]
fn effective_vs_future_dated_tombstone() {
    let mut future_fixture = IndexedFixture::new();
    let target_future = add(&mut future_fixture, "ART-T", json!({}), "research", Vec::new());
    future_fixture.add(
        "tombstone.json",
        tombstone_record("TMB-01", &pointer(&target_future), LATER),
        false,
    );
    let ctx_future = future_fixture.load(true).unwrap();
    assert_eq!(
        verdict(&check_graph_dependencies(
            &pointer(&target_future),
            &[],
            Some(&ctx_future)
        )),
        "PASS"
    );

    let mut effective_fixture = IndexedFixture::new();
    let target_eff = add(&mut effective_fixture, "ART-T", json!({}), "research", Vec::new());
    effective_fixture.add(
        "tombstone.json",
        tombstone_record("TMB-01", &pointer(&target_eff), WHEN),
        false,
    );
    let ctx_eff = effective_fixture.load(true).unwrap();
    let findings = check_graph_dependencies(&pointer(&target_eff), &[], Some(&ctx_eff));
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(
        has_finding(&findings, "Candidate is not a current fresh revision"),
        "{findings:?}"
    );
}

#[test]
fn multi_level_changed_revision_propagates_through_chain() {
    let mut fixture = IndexedFixture::new();
    let a = add(&mut fixture, "ART-A", json!({}), "research", Vec::new());
    let b = add(
        &mut fixture,
        "ART-B",
        json!({}),
        "research",
        vec![edge(&a, "DERIVES_FROM")],
    );
    let c = add(
        &mut fixture,
        "ART-C",
        json!({}),
        "research",
        vec![edge(&b, "DERIVES_FROM")],
    );
    let inv = invalidation_entry("IMP-01", &a, "REFERENCE_CHANGED");
    journal_full(&mut fixture, Vec::new(), Vec::new(), vec![inv]);
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(
        &pointer(&c),
        c["dependencies"].as_array().unwrap(),
        Some(&context),
    );
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(has_finding(&findings, "requires revalidation"), "{findings:?}");
}

#[test]
fn repeated_dag_node_id_across_work_items_is_allowed() {
    let mut fixture = IndexedFixture::new();
    let root = add(&mut fixture, "ART-ONE", json!({}), "research", Vec::new());
    let mut first = work(&root, "WRK-A", Vec::new());
    let mut second = work(&root, "WRK-B", Vec::new());
    first["dag_node_id"] = json!("DAG-SHARED");
    second["dag_node_id"] = json!("DAG-SHARED");
    journal(&mut fixture, vec![first, second]);
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(&pointer(&root), &[], Some(&context));
    assert_eq!(verdict(&findings), "PASS", "{findings:?}");
}

#[test]
fn revalidation_propagates_through_child_already_marked_stale() {
    let mut fixture = IndexedFixture::new();
    let mut plain_stale = add(&mut fixture, "ART-A", json!({}), "research", Vec::new());
    plain_stale["lifecycle_state"] = json!("STALE");
    replace(&mut fixture, "ART-A.json", plain_stale.clone());
    let reval_seed = add(&mut fixture, "ART-X", json!({}), "research", Vec::new());
    let middle = add(
        &mut fixture,
        "ART-B",
        json!({}),
        "research",
        vec![
            edge(&plain_stale, "DERIVES_FROM"),
            edge(&reval_seed, "DERIVES_FROM"),
        ],
    );
    let leaf = add(
        &mut fixture,
        "ART-C",
        json!({}),
        "research",
        vec![edge(&middle, "DERIVES_FROM")],
    );
    let inv = invalidation_entry("IMP-REVAL", &reval_seed, "REFERENCE_CHANGED");
    journal_full(&mut fixture, Vec::new(), Vec::new(), vec![inv]);
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(
        &pointer(&leaf),
        leaf["dependencies"].as_array().unwrap(),
        Some(&context),
    );
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(
        has_finding(&findings, "requires revalidation"),
        "{findings:?}"
    );
}

#[test]
fn superseded_blocked_export_does_not_fail_fresh_successor_graph() {
    let mut fixture = IndexedFixture::new();
    let old_export = add(
        &mut fixture,
        "ART-EXPORT",
        json!({}),
        "export_manifest",
        Vec::new(),
    );
    let mut new_export = old_export.clone();
    new_export["revision_id"] = json!("REV-EXPORT-V2");
    new_export["dependencies"] = json!([edge(&old_export, "SUPERSEDES")]);
    new_export["dependency_manifest_sha256"] =
        json!(sha256_canonical(&new_export["dependencies"]).unwrap());
    fixture.add("ART-EXPORT-V2.json", new_export.clone(), false);
    let changed = add(&mut fixture, "ART-CHG", json!({}), "research", Vec::new());
    let mut inv = invalidation_entry("IMP-EXP", &changed, "APPROVAL_EXPIRY");
    inv["blocked_export_ids"] = json!([old_export["revision_id"]]);
    journal_full(&mut fixture, Vec::new(), Vec::new(), vec![inv]);
    let context = fixture.load(true).unwrap();

    let successor_findings = check_graph_dependencies(
        &pointer(&new_export),
        new_export["dependencies"].as_array().unwrap(),
        Some(&context),
    );
    assert_eq!(
        verdict(&successor_findings),
        "PASS",
        "{successor_findings:?}"
    );

    let old_findings = check_graph_dependencies(&pointer(&old_export), &[], Some(&context));
    assert_eq!(verdict(&old_findings), "FAIL", "{old_findings:?}");
    assert!(
        has_finding(
            &old_findings,
            "Export artifact is blocked by an effective invalidation report"
        ),
        "{old_findings:?}"
    );
}

#[test]
fn standalone_locked_candidate_with_revoked_report_fails() {
    let mut fixture = IndexedFixture::new();
    let candidate = locked_parent(&mut fixture);
    let mut report = fixture
        .load(true)
        .unwrap()
        .resolve_revision(&candidate["validation_report_ref"])
        .unwrap();
    report["lifecycle_state"] = json!("REVOKED");
    replace(&mut fixture, "ART-PREFLIGHT.json", report);
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(&pointer(&candidate), &[], Some(&context));
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(
        has_finding(
            &findings,
            "Validation report revision is currently stale, superseded or revoked"
        ),
        "{findings:?}"
    );
}

#[test]
fn standalone_approved_candidate_with_superseded_report_fails() {
    let mut fixture = IndexedFixture::new();
    let mut candidate = locked_parent(&mut fixture);
    candidate["lifecycle_state"] = json!("APPROVED");
    replace(&mut fixture, "ART-PARENT.json", candidate.clone());
    let old_report = fixture
        .load(true)
        .unwrap()
        .resolve_revision(&candidate["validation_report_ref"])
        .unwrap();
    let mut next_report = old_report.clone();
    next_report["revision_id"] = json!("REV-PREFLIGHT-V2");
    next_report["dependencies"] = json!([edge(&old_report, "SUPERSEDES")]);
    next_report["dependency_manifest_sha256"] =
        json!(sha256_canonical(&next_report["dependencies"]).unwrap());
    fixture.add("ART-PREFLIGHT-V2.json", next_report, false);
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(&pointer(&candidate), &[], Some(&context));
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(
        has_finding(
            &findings,
            "Validation report revision is currently stale, superseded or revoked"
        ),
        "{findings:?}"
    );
}

#[test]
fn unrelated_active_locked_revision_with_revoked_report_fails() {
    let mut fixture = IndexedFixture::new();
    let _locked = locked_parent(&mut fixture);
    let mut report = fixture
        .load(true)
        .unwrap()
        .resolve_revision(&_locked["validation_report_ref"])
        .unwrap();
    report["lifecycle_state"] = json!("REVOKED");
    replace(&mut fixture, "ART-PREFLIGHT.json", report);
    let candidate = add(&mut fixture, "ART-OTHER", json!({}), "research", Vec::new());
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(&pointer(&candidate), &[], Some(&context));
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(
        has_finding(
            &findings,
            "Validation report revision is currently stale, superseded or revoked"
        ),
        "{findings:?}"
    );
}

#[test]
fn historical_superseded_revision_with_revoked_report_allows_fresh_successor() {
    let mut fixture = IndexedFixture::new();
    let mut old_rev = locked_parent(&mut fixture);
    let mut old_report = fixture
        .load(true)
        .unwrap()
        .resolve_revision(&old_rev["validation_report_ref"])
        .unwrap();
    old_report["lifecycle_state"] = json!("REVOKED");
    replace(&mut fixture, "ART-PREFLIGHT.json", old_report);
    old_rev["lifecycle_state"] = json!("SUPERSEDED");
    replace(&mut fixture, "ART-PARENT.json", old_rev.clone());

    let mut successor = add(
        &mut fixture,
        "ART-PARENT-V2",
        json!({}),
        "story_contract",
        vec![],
    );
    successor["artifact_id"] = json!("ART-PARENT");
    successor["revision_id"] = json!("REV-PARENT-V2");
    successor["dependencies"] = json!([edge(&old_rev, "SUPERSEDES")]);
    successor["dependency_manifest_sha256"] =
        json!(sha256_canonical(&successor["dependencies"]).unwrap());
    let fresh_report = pass_report(&mut fixture, &successor, "ART-PREFLIGHT-FRESH");
    successor["approval_refs"] = json!(["APR-02"]);
    successor["validation_report_ref"] = pointer(&fresh_report);
    successor["lifecycle_state"] = json!("LOCKED");
    replace(&mut fixture, "ART-PARENT-V2.json", successor.clone());
    let subject = pointer(&successor);
    fixture.add(
        "authentication-v2.json",
        evidence(
            "EVD-AUTH-V2",
            "human_authentication",
            Some(subject.clone()),
            json!({"human_id": "HUM-01", "authority": "founder",
                   "authentication_method": "Independent operator fixture pin"}),
        ),
        true,
    );
    let mut approval = approval_record("APR-02", "story_contract_lock", &subject, &["lock"]);
    approval["evidence_refs"] = json!(["EVD-AUTH-V2"]);
    fixture.add("approval-v2.json", approval, false);

    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(
        &pointer(&successor),
        successor["dependencies"].as_array().unwrap(),
        Some(&context),
    );
    assert_eq!(verdict(&findings), "PASS", "{findings:?}");
}

#[test]
fn standalone_locked_candidate_with_suspended_approval_fails() {
    let mut fixture = IndexedFixture::new();
    let candidate = locked_parent(&mut fixture);
    let other = add(&mut fixture, "ART-OTHER", json!({}), "research", Vec::new());
    let mut inv = invalidation_entry("IMP-SUSP", &other, "APPROVAL_EXPIRY");
    inv["suspended_approval_ids"] = json!(["APR-01"]);
    journal_full(&mut fixture, Vec::new(), Vec::new(), vec![inv]);
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(&pointer(&candidate), &[], Some(&context));
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(
        has_finding(
            &findings,
            "Parent approval is suspended by an effective invalidation report"
        ),
        "{findings:?}"
    );
}

#[test]
fn active_work_item_with_suspended_cost_approval_fails_and_inactive_is_exempt() {
    let reservation = |approval_id: &str| {
        json!({
            "reservation_id": "RSV-01",
            "cost_approval_id": approval_id,
            "currency": "USD",
            "maximum_exposure": "10.00",
            "provider": "local_open_weights",
            "coverage_evidence_ids": ["EVD-COV"],
            "expires_at": LATER,
            "paid_fallback": false,
        })
    };

    let mut active_fixture = IndexedFixture::new();
    let root = add(&mut active_fixture, "ART-ONE", json!({}), "research", Vec::new());
    let other = add(&mut active_fixture, "ART-OTHER", json!({}), "research", Vec::new());
    let mut active_item = work(&root, "WRK-COST", Vec::new());
    active_item["cost_reservation"] = reservation("APR-COST");
    let mut inv = invalidation_entry("IMP-COST", &other, "APPROVAL_EXPIRY");
    inv["suspended_approval_ids"] = json!(["APR-COST"]);
    journal_full(&mut active_fixture, vec![active_item], Vec::new(), vec![inv]);
    let active_ctx = active_fixture.load(true).unwrap();
    let active_findings = check_graph_dependencies(&pointer(&root), &[], Some(&active_ctx));
    assert_eq!(verdict(&active_findings), "FAIL", "{active_findings:?}");
    assert!(
        has_finding(
            &active_findings,
            "Work item cost approval is suspended by an effective invalidation report"
        ),
        "{active_findings:?}"
    );

    let mut exempt_fixture = IndexedFixture::new();
    let root2 = add(&mut exempt_fixture, "ART-ONE", json!({}), "research", Vec::new());
    let other2 = add(&mut exempt_fixture, "ART-OTHER", json!({}), "research", Vec::new());
    let mut cancelled_item = work(&root2, "WRK-CANCELLED", Vec::new());
    cancelled_item["state"] = json!("CANCELLED");
    cancelled_item["block_reason"] = json!("Cancelled before spend");
    cancelled_item["cost_reservation"] = reservation("APR-COST");
    let mut inv2 = invalidation_entry("IMP-COST-2", &other2, "APPROVAL_EXPIRY");
    inv2["suspended_approval_ids"] = json!(["APR-COST"]);
    let mut old_journal = json!({
        "schema_version": "1.1.0", "project_id": "PRJ-TEST", "journal_id": "JRN-01",
        "sequence": 1, "previous_event_sha256": null, "event_sha256": "a".repeat(64),
        "workflow_state": "INTAKE", "workflow_transitions": [],
        "work_items": [work(&root2, "WRK-OLD", Vec::new())],
        "transitions": [], "invalidation_reports": [],
    });
    old_journal["work_items"][0]["cost_reservation"] = reservation("APR-COST");
    let mut old_body = old_journal.as_object().unwrap().clone();
    old_body.remove("event_sha256");
    let old_hash = sha256_canonical(&Value::Object(old_body)).unwrap();
    old_journal["event_sha256"] = json!(old_hash);
    exempt_fixture.add("journal-v1.json", old_journal, false);

    let mut head_journal = json!({
        "schema_version": "1.1.0", "project_id": "PRJ-TEST", "journal_id": "JRN-02",
        "sequence": 2, "previous_event_sha256": old_hash, "event_sha256": "a".repeat(64),
        "workflow_state": "INTAKE", "workflow_transitions": [],
        "work_items": [cancelled_item],
        "transitions": [], "invalidation_reports": [inv2],
    });
    let mut head_body = head_journal.as_object().unwrap().clone();
    head_body.remove("event_sha256");
    head_journal["event_sha256"] = json!(sha256_canonical(&Value::Object(head_body)).unwrap());
    exempt_fixture.add("journal-v2.json", head_journal, false);
    let exempt_ctx = exempt_fixture.load(true).unwrap();
    let exempt_findings = check_graph_dependencies(&pointer(&root2), &[], Some(&exempt_ctx));
    assert_eq!(verdict(&exempt_findings), "PASS", "{exempt_findings:?}");
}

#[test]
fn historical_superseded_revision_with_suspended_approval_allows_fresh_successor() {
    let mut fixture = IndexedFixture::new();
    let mut old_rev = locked_parent(&mut fixture);
    old_rev["lifecycle_state"] = json!("SUPERSEDED");
    replace(&mut fixture, "ART-PARENT.json", old_rev.clone());

    let mut successor = add(
        &mut fixture,
        "ART-PARENT-V2",
        json!({}),
        "story_contract",
        vec![],
    );
    successor["artifact_id"] = json!("ART-PARENT");
    successor["revision_id"] = json!("REV-PARENT-V2");
    successor["dependencies"] = json!([edge(&old_rev, "SUPERSEDES")]);
    successor["dependency_manifest_sha256"] =
        json!(sha256_canonical(&successor["dependencies"]).unwrap());
    let fresh_report = pass_report(&mut fixture, &successor, "ART-PREFLIGHT-FRESH");
    successor["approval_refs"] = json!(["APR-02"]);
    successor["validation_report_ref"] = pointer(&fresh_report);
    successor["lifecycle_state"] = json!("LOCKED");
    replace(&mut fixture, "ART-PARENT-V2.json", successor.clone());
    let subject = pointer(&successor);
    fixture.add(
        "authentication-v2.json",
        evidence(
            "EVD-AUTH-V2",
            "human_authentication",
            Some(subject.clone()),
            json!({"human_id": "HUM-01", "authority": "founder",
                   "authentication_method": "Independent operator fixture pin"}),
        ),
        true,
    );
    let mut approval = approval_record("APR-02", "story_contract_lock", &subject, &["lock"]);
    approval["evidence_refs"] = json!(["EVD-AUTH-V2"]);
    fixture.add("approval-v2.json", approval, false);

    let other = add(&mut fixture, "ART-OTHER", json!({}), "research", Vec::new());
    let mut inv = invalidation_entry("IMP-OLD-APR", &other, "APPROVAL_EXPIRY");
    inv["suspended_approval_ids"] = json!(["APR-01"]);
    journal_full(&mut fixture, Vec::new(), Vec::new(), vec![inv]);

    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(
        &pointer(&successor),
        successor["dependencies"].as_array().unwrap(),
        Some(&context),
    );
    assert_eq!(verdict(&findings), "PASS", "{findings:?}");
}

fn locked_input(fixture: &mut IndexedFixture, name: &str, approval_id: &str) -> Value {
    let mut parent = add(fixture, name, json!({}), "story_contract", Vec::new());
    parent["approval_refs"] = json!([approval_id]);
    let report = pass_report(fixture, &parent, &format!("{name}-RPT"));
    parent["validation_report_ref"] = pointer(&report);
    parent["lifecycle_state"] = json!("LOCKED");
    replace(fixture, &format!("{name}.json"), parent.clone());
    let subject = pointer(&parent);
    let evd_id = format!("EVD-{approval_id}");
    fixture.add(
        &format!("{evd_id}.json"),
        evidence(
            &evd_id,
            "human_authentication",
            Some(subject.clone()),
            json!({"human_id": "HUM-01", "authority": "founder",
                   "authentication_method": "Independent operator fixture pin"}),
        ),
        true,
    );
    let mut approval = approval_record(approval_id, "story_contract_lock", &subject, &["lock"]);
    approval["evidence_refs"] = json!([evd_id]);
    fixture.add(&format!("{approval_id}.json"), approval, false);
    parent
}

#[test]
fn shared_predecessor_with_repeated_inputs_and_targets_passes_bounded() {
    let mut fixture = IndexedFixture::new();
    let inputs: Vec<Value> = (0..40)
        .map(|i| locked_input(&mut fixture, &format!("ART-IN-{i}"), &format!("APR-IN-{i}")))
        .collect();
    let input_refs: Vec<Value> = inputs.iter().map(pointer).collect();
    let mut deps: Vec<Value> = inputs.iter().map(|r| edge(r, "DERIVES_FROM")).collect();
    deps.sort_by_cached_key(|entry| canonicalize(entry).unwrap());
    let manifest = add(&mut fixture, "ART-MAN-SHARED", json!({}), "handoff_manifest", deps);
    let report = pass_report(&mut fixture, &manifest, "ART-RPT-SHARED");

    let mut predecessor = work(&inputs[0], "WRK-PREV", Vec::new());
    predecessor["input_revisions"] = json!(input_refs);
    predecessor["input_manifest_sha256"] = json!(sha256_canonical(&predecessor["input_revisions"]).unwrap());
    predecessor["state"] = json!("SUCCEEDED");
    predecessor["attempt"] = json!(1);
    predecessor["completion"] = json!({
        "final_manifest": pointer(&manifest),
        "validator_report": pointer(&report),
        "handoff": "manifest:WRK-PREV",
        "handoff_token_count": 4,
        "tokenizer_id": "host.v1",
    });
    let event = json!({
        "transition_id": "TRN-PREV",
        "work_item_id": "WRK-PREV",
        "from": "RUNNING",
        "to": "SUCCEEDED",
        "fencing_token": 1,
        "at": WHEN,
        "reason": "Completed fixture work",
        "evidence_ref": pointer(&report),
    });

    let mut items = vec![predecessor];
    for idx in 0..40 {
        items.push(work(
            &inputs[0],
            &format!("WRK-C-{idx}"),
            vec!["WRK-PREV".to_string()],
        ));
    }
    journal_full(&mut fixture, items, vec![event], Vec::new());
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(&pointer(&inputs[0]), &[], Some(&context));
    assert_eq!(verdict(&findings), "PASS", "{findings:?}");
}

#[test]
fn excess_nested_graph_work_blocks_with_exit_code_3() {
    let mut fixture = IndexedFixture::new();
    let input = locked_parent(&mut fixture);
    let manifest = add(
        &mut fixture,
        "ART-MAN-SHARED",
        json!({}),
        "handoff_manifest",
        vec![edge(&input, "DERIVES_FROM")],
    );
    let report = pass_report(&mut fixture, &manifest, "ART-RPT-SHARED");

    let mut items = Vec::with_capacity(460);
    let mut transitions = Vec::with_capacity(240);
    let mut pred_ids = Vec::with_capacity(240);
    for idx in 0..240 {
        let id = format!("WRK-P-{idx}");
        let mut pred = work(&input, &id, Vec::new());
        pred["state"] = json!("SUCCEEDED");
        pred["attempt"] = json!(1);
        pred["completion"] = json!({
            "final_manifest": pointer(&manifest),
            "validator_report": pointer(&report),
            "handoff": format!("manifest:{id}"),
            "handoff_token_count": 4,
            "tokenizer_id": "host.v1",
        });
        items.push(pred);
        transitions.push(json!({
            "transition_id": format!("TRN-P-{idx}"),
            "work_item_id": id,
            "from": "RUNNING",
            "to": "SUCCEEDED",
            "fencing_token": 1,
            "at": WHEN,
            "reason": "Completed fixture work",
            "evidence_ref": pointer(&report),
        }));
        pred_ids.push(id);
    }
    for idx in 0..220 {
        items.push(work(&input, &format!("WRK-C-{idx}"), pred_ids.clone()));
    }
    journal_full(&mut fixture, items, transitions, Vec::new());
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(&pointer(&input), &[], Some(&context));
    assert_eq!(verdict(&findings), "BLOCKED", "{findings:?}");
    assert!(
        findings.iter().any(|row| row.status == Status::Blocked
            && row
                .message
                .contains("Graph verification exceeded its aggregate step budget")),
        "{findings:?}"
    );
    let built = build_report(&ReportRequest {
        project_id: "PRJ-TEST".to_string(),
        subcommand: "envelope".to_string(),
        started_at: WHEN.to_string(),
        finished_at: WHEN.to_string(),
        candidate: None,
        checks: findings,
        strict: false,
    })
    .unwrap();
    assert_eq!(built["result"], json!("BLOCKED"));
    assert_eq!(built["exit_code"], json!(3));
}

#[test]
fn excess_nested_report_evidence_blocks_with_exit_code_3() {
    let mut fixture = IndexedFixture::new();
    let mut candidate = add(
        &mut fixture,
        "ART-LOCK",
        json!({}),
        "story_contract",
        Vec::new(),
    );
    let mut oversized_evidence = vec![candidate["content_sha256"].as_str().unwrap().to_string()];
    oversized_evidence.extend((0..50_005).map(|i| format!("ev-{i}")));
    let checks = ["SCHEMA", "I-01", "I-02", "I-03", "I-06", "I-04"]
        .into_iter()
        .enumerate()
        .map(|(index, rule)| Finding {
            rule: rule.to_string(),
            status: Status::Pass,
            evidence: if index == 0 {
                oversized_evidence.clone()
            } else {
                vec![candidate["content_sha256"].as_str().unwrap().to_string()]
            },
            message: "Exact independently recorded check in this fixture".to_string(),
        })
        .collect();
    let report_body = build_report(&ReportRequest {
        project_id: "PRJ-TEST".to_string(),
        subcommand: "envelope".to_string(),
        started_at: WHEN.to_string(),
        finished_at: WHEN.to_string(),
        candidate: Some(CandidatePin {
            artifact_id: candidate["artifact_id"].as_str().unwrap().to_string(),
            revision_id: candidate["revision_id"].as_str().unwrap().to_string(),
            content_sha256: candidate["content_sha256"].as_str().unwrap().to_string(),
            dependency_manifest_sha256: candidate["dependency_manifest_sha256"]
                .as_str()
                .unwrap()
                .to_string(),
        }),
        checks,
        strict: false,
    })
    .unwrap();
    let report = add(
        &mut fixture,
        "ART-BIG-RPT",
        report_body,
        "validation_report",
        Vec::new(),
    );
    candidate["approval_refs"] = json!(["APR-01"]);
    candidate["validation_report_ref"] = pointer(&report);
    candidate["lifecycle_state"] = json!("LOCKED");
    replace(&mut fixture, "ART-LOCK.json", candidate.clone());
    let subject = pointer(&candidate);
    fixture.add(
        "authentication.json",
        evidence(
            "EVD-AUTH",
            "human_authentication",
            Some(subject.clone()),
            json!({"human_id": "HUM-01", "authority": "founder",
                   "authentication_method": "Independent operator fixture pin"}),
        ),
        true,
    );
    fixture.add(
        "approval.json",
        approval_record("APR-01", "story_contract_lock", &subject, &["lock"]),
        false,
    );
    let context = fixture.load(true).unwrap();
    let findings = check_graph_dependencies(&pointer(&candidate), &[], Some(&context));
    assert_eq!(verdict(&findings), "BLOCKED", "{findings:?}");
    assert!(
        findings.iter().any(|row| row.status == Status::Blocked
            && row.message == "Graph verification exceeded its aggregate step budget"),
        "{findings:?}"
    );
    let built = build_report(&ReportRequest {
        project_id: "PRJ-TEST".to_string(),
        subcommand: "envelope".to_string(),
        started_at: WHEN.to_string(),
        finished_at: WHEN.to_string(),
        candidate: None,
        checks: findings,
        strict: false,
    })
    .unwrap();
    assert_eq!(built["result"], json!("BLOCKED"));
    assert_eq!(built["exit_code"], json!(3));
}

#[test]
fn malformed_report_exhausts_raw_evidence_budget_before_integrity() {
    let run = |size| {
        let mut fixture = IndexedFixture::new();
        let mut parent = locked_parent(&mut fixture);
        let mut body = pass_report_body(&parent);
        // The report stores the result of decision_hash in report_sha256.
        assert!(body
            .as_object_mut()
            .unwrap()
            .remove("report_sha256")
            .is_some());
        body["checks"][0]["evidence"] = Value::Array(vec![Value::Null; size]);
        let report = add(
            &mut fixture,
            "ART-CORRUPT",
            body,
            "validation_report",
            Vec::new(),
        );
        parent["validation_report_ref"] = pointer(&report);
        replace(&mut fixture, "ART-PARENT.json", parent.clone());
        let context = fixture.load(true).unwrap();
        let rows = check_graph_dependencies(&pointer(&parent), &[], Some(&context));
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].rule, "I-03");
        rows
    };
    let small = run(1);
    assert_eq!(small[0].status, Status::Fail);
    assert_eq!(small[0].message, "Actual validation report lacks intact exact subject PASS, applicable coverage, captured evidence or valid clock");
    let rows = run(50_001);
    assert_eq!(rows[0].status, Status::Blocked);
    assert_eq!(
        rows[0].message,
        "Graph verification exceeded its aggregate step budget"
    );
    assert_eq!(rows[0].evidence, ["steps=50001"]);
    let report = build_report(&ReportRequest {
        project_id: "PRJ-TEST".into(),
        subcommand: "envelope".into(),
        started_at: WHEN.into(),
        finished_at: WHEN.into(),
        candidate: None,
        checks: rows,
        strict: false,
    })
    .unwrap();
    assert_eq!(report["result"], "BLOCKED");
    assert_eq!(report["exit_code"], 3);
}
