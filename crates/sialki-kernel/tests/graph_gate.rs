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

fn pass_report(fixture: &mut IndexedFixture, target: &Value, identity: &str) -> Value {
    let checks = ["SCHEMA", "I-01", "I-02", "I-03", "I-06", "I-04"]
        .into_iter()
        .map(|rule| Finding {
            rule: rule.to_string(),
            status: Status::Pass,
            evidence: vec![target["content_sha256"].as_str().unwrap().to_string()],
            message: "Exact independently recorded check in this fixture".to_string(),
        })
        .collect();
    let report = build_report(&ReportRequest {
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
    .unwrap();
    add(fixture, identity, report, "validation_report", Vec::new())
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
