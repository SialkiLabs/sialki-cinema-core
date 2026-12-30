//! Declaration aware identity resolution against admitted project evidence.

mod common;

use common::{envelope, pointer, IndexedFixture, WHEN};
use serde_json::{json, Value};
use sialki_kernel::canonical::{canonicalize, sha256_canonical};
use sialki_kernel::gates::context::{load_decision_context, DecisionContext};
use sialki_kernel::gates::identity::{check_identity, walk_nodes};
use sialki_kernel::gates::report::{build_report, Finding, ReportRequest, Status};

fn add(fixture: &mut IndexedFixture, name: &str, payload: Value, kind: &str) -> Value {
    let raw = canonicalize(&payload).unwrap();
    let path = format!("{name}-content.json");
    fixture.content(&path, raw.as_bytes());
    let record = envelope(name, &path, raw.as_bytes(), kind);
    fixture.add(&format!("{name}.json"), record.clone(), false);
    record
}

fn load(fixture: &IndexedFixture, authenticated: bool, complete: bool) -> Option<DecisionContext> {
    fixture.write_context(authenticated, json!({"graph_complete": complete}));
    load_decision_context(&fixture.root, &fixture.installation, None).unwrap()
}

fn verdict(findings: &[sialki_kernel::gates::report::Finding]) -> &'static str {
    if findings.iter().any(|row| row.status == Status::Blocked) {
        "BLOCKED"
    } else if findings.iter().any(|row| row.status == Status::Fail) {
        "FAIL"
    } else {
        "PASS"
    }
}

#[test]
fn repeated_exact_references_are_not_duplicate_declarations() {
    let mut fixture = IndexedFixture::new();
    let source = add(&mut fixture, "ART-SOURCE", json!({}), "research");
    let candidate = add(
        &mut fixture,
        "ART-CHILD",
        json!({"input_revisions": [pointer(&source)], "subject": pointer(&source)}),
        "research",
    );
    let context = fixture.load(true).unwrap();
    assert_eq!(verdict(&check_identity(&candidate, Some(&context))), "PASS");
}

#[test]
fn independent_complete_index_is_required() {
    for (authenticated, complete) in [(false, true), (true, false)] {
        let mut fixture = IndexedFixture::new();
        let candidate = add(&mut fixture, "ART-ONE", json!({}), "research");
        let context = load(&fixture, authenticated, complete).unwrap();
        assert_eq!(
            verdict(&check_identity(&candidate, Some(&context))),
            "BLOCKED"
        );
    }
}

#[test]
fn incomplete_candidates_never_certify() {
    for candidate in [
        json!({}),
        json!({"artifact_id": "ART-ONE"}),
        json!({"model_id": "gemini"}),
    ] {
        assert_eq!(verdict(&check_identity(&candidate, None)), "BLOCKED");
    }
}

#[test]
fn exact_semantic_reference_failures_are_rejected() {
    for mutation in [
        "digest",
        "project",
        "dangling",
        "anchor",
        "prefix",
        "duplicate",
        "participant",
    ] {
        let mut fixture = IndexedFixture::new();
        let source = add(&mut fixture, "ART-SOURCE", json!({}), "research");
        let mut reference = pointer(&source);
        let mut payload = json!({"subject": reference.clone()});
        match mutation {
            "digest" => reference["dependency_manifest_sha256"] = json!("a".repeat(64)),
            "project" => reference["project_id"] = json!("PRJ-OTHER"),
            "dangling" => reference["artifact_id"] = json!("ART-MISSING"),
            _ => {}
        }
        match mutation {
            "digest" | "project" | "dangling" => payload["subject"] = reference,
            "anchor" => {
                add(&mut fixture, "ART-OTHER", json!({}), "research");
                let mut right = common::right_record("RGT-01", "original_authorship", &reference);
                right["holder_id"] = json!("PRT-01");
                fixture.add("RGT-01.json", right, false);
                fixture.add(
                    "EVD-AUTH.json",
                    common::auth_evidence("EVD-AUTH", &reference),
                    true,
                );
                add(
                    &mut fixture,
                    "ART-PARTICIPANTS",
                    json!({"participants": [{"participant_id": "PRT-01"}]}),
                    "research",
                );
                payload = json!({"anchors": [{
                    "anchor_id": "ART-OTHER", "role": "prop", "revision": reference,
                    "rights_record_id": "RGT-01",
                }]})
            }
            "prefix" => payload = json!({"scenes": [{"scene_id": "CHR-01"}]}),
            "duplicate" => {
                payload = json!({"scenes": [{"scene_id": "SCN-01"}, {"scene_id": "SCN-01"}]})
            }
            "participant" => payload = json!({"crew_ids": ["HUM-01"]}),
            _ => unreachable!(),
        }
        let candidate = add(&mut fixture, "ART-CHILD", payload, "research");
        let context = fixture.load(true).unwrap();
        let findings = check_identity(&candidate, Some(&context));
        assert_eq!(verdict(&findings), "FAIL", "{mutation}");
        if mutation == "anchor" {
            assert!(
                has_finding(
                    &findings,
                    "Anchor identity differs from its exact revision artifact"
                ),
                "expected anchor mismatch finding, got: {findings:?}"
            );
            assert!(
                !findings.iter().any(|row| row
                    .message
                    .contains("Dangling logical reference in the admitted project scope")),
                "unexpected undeclared identity finding, got: {findings:?}"
            );
            assert_eq!(findings.len(), 1, "{findings:?}");
            let mut control_fixture = IndexedFixture::new();
            let control_source = add(&mut control_fixture, "ART-SOURCE", json!({}), "research");
            let control_ref = pointer(&control_source);
            let mut control_right =
                common::right_record("RGT-01", "original_authorship", &control_ref);
            control_right["holder_id"] = json!("PRT-01");
            control_fixture.add("RGT-01.json", control_right, false);
            control_fixture.add(
                "EVD-AUTH.json",
                common::auth_evidence("EVD-AUTH", &control_ref),
                true,
            );
            add(
                &mut control_fixture,
                "ART-PARTICIPANTS",
                json!({"participants": [{"participant_id": "PRT-01"}]}),
                "research",
            );
            let control_candidate = add(
                &mut control_fixture,
                "ART-CHILD",
                json!({"anchors": [{
                    "anchor_id": "ART-SOURCE", "role": "prop", "revision": control_ref,
                    "rights_record_id": "RGT-01",
                }]}),
                "research",
            );
            let control_context = control_fixture.load(true).unwrap();
            let control_findings = check_identity(&control_candidate, Some(&control_context));
            assert_eq!(
                verdict(&control_findings),
                "PASS",
                "anchor control should pass, got: {control_findings:?}"
            );
        }
    }
}

#[test]
fn external_schema_strings_are_not_logical_identities() {
    let mut fixture = IndexedFixture::new();
    let candidate = add(
        &mut fixture,
        "ART-ONE",
        json!({
            "model_id": "gemini-3.8-flash",
            "provider_request_id": "vendor/request/42",
            "tokenizer_id": "host.v1",
        }),
        "research",
    );
    let context = fixture.load(true).unwrap();
    assert_eq!(verdict(&check_identity(&candidate, Some(&context))), "PASS");
}

#[test]
fn multiple_revisions_preserve_artifact_identity() {
    let mut fixture = IndexedFixture::new();
    let old = add(&mut fixture, "ART-ONE", json!({}), "research");
    let mut successor = old.clone();
    successor["revision_id"] = json!("REV-NEXT");
    fixture.add("next.json", successor, false);
    let context = fixture.load(true).unwrap();
    assert_eq!(verdict(&check_identity(&old, Some(&context))), "PASS");
}

#[test]
fn schema_alias_slots_retain_their_semantic_families() {
    for (slot, identity) in [
        ("story_day_id", "CHR-01"),
        ("factcheck_approval_id", "PRT-01"),
        ("participant_id", "HUM-01"),
    ] {
        let mut fixture = IndexedFixture::new();
        let candidate = add(&mut fixture, "ART-ONE", json!({slot: identity}), "research");
        let context = fixture.load(true).unwrap();
        assert_eq!(
            verdict(&check_identity(&candidate, Some(&context))),
            "FAIL",
            "{slot}"
        );
    }
}

#[test]
fn participant_references_must_resolve() {
    let mut fixture = IndexedFixture::new();
    let candidate = add(
        &mut fixture,
        "ART-ONE",
        json!({"crew_ids": ["PRT-MISSING"]}),
        "research",
    );
    let context = fixture.load(true).unwrap();
    assert_eq!(verdict(&check_identity(&candidate, Some(&context))), "FAIL");
}

#[test]
fn candidate_must_be_the_exact_unique_indexed_envelope() {
    let mut fixture = IndexedFixture::new();
    let candidate = add(&mut fixture, "ART-ONE", json!({}), "research");
    let context = fixture.load(true).unwrap();
    let mut changed = candidate;
    changed["revision_id"] = json!("REV-CHANGED");
    assert_eq!(verdict(&check_identity(&changed, Some(&context))), "FAIL");
}

#[test]
fn malformed_revision_pointers_are_rejected() {
    for reference in [
        json!({"project_id": "PRJ-TEST", "artifact_id": "ART-ONE", "revision_id": "REV-ONE"}),
        json!({
            "project_id": "PRJ-TEST", "artifact_id": "ART-ONE", "revision_id": "REV-ONE",
            "content_sha256": "a".repeat(64), "dependency_manifest_sha256": sha256_canonical(&json!([])).unwrap(),
            "extra": true,
        }),
    ] {
        let mut fixture = IndexedFixture::new();
        let candidate = add(
            &mut fixture,
            "ART-CHILD",
            json!({"subject": reference}),
            "research",
        );
        let context = fixture.load(true).unwrap();
        let findings = check_identity(&candidate, Some(&context));
        assert_eq!(verdict(&findings), "FAIL");
        assert!(
            has_finding(&findings, "Incomplete or extended revision pointer"),
            "expected malformed pointer finding, got: {findings:?}"
        );
    }
}

#[test]
fn defensive_malformed_pointer_in_non_pointer_slot_fails() {
    let mut fixture = IndexedFixture::new();
    let candidate = add(
        &mut fixture,
        "ART-CHILD",
        json!({
            "custom_slot": {
                "project_id": "PRJ-OTHER",
                "artifact_id": "ART-ONE",
                "revision_id": "REV-ONE",
                "kind": "script",
            }
        }),
        "research",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_identity(&candidate, Some(&context));
    assert_eq!(verdict(&findings), "FAIL");
    assert!(
        has_finding(&findings, "Incomplete or extended revision pointer"),
        "expected malformed pointer finding, got: {findings:?}"
    );
    assert!(
        has_finding(&findings, "identity belonging to another project"),
        "expected cross project finding, got: {findings:?}"
    );
}

fn has_finding(findings: &[sialki_kernel::gates::report::Finding], message_contains: &str) -> bool {
    findings
        .iter()
        .any(|row| row.status == Status::Fail && row.message.contains(message_contains))
}

#[test]
fn plural_aliases_use_singular_family_prefix() {
    for (slot, wrong_identity) in [
        ("scene_ids", "CHR-01"),
        ("character_ids", "SCN-01"),
        ("approval_ids", "SCN-01"),
        ("supporting_evidence_ids", "SCN-01"),
        ("blocked_work_item_ids", "SCN-01"),
    ] {
        let mut fixture = IndexedFixture::new();
        add(
            &mut fixture,
            "ART-DECLS",
            json!({
                "characters": [{"character_id": "CHR-01"}],
                "scenes": [{"scene_id": "SCN-01"}],
            }),
            "research",
        );
        let candidate = add(
            &mut fixture,
            "ART-ONE",
            json!({slot: [wrong_identity]}),
            "research",
        );
        let context = fixture.load(true).unwrap();
        let findings = check_identity(&candidate, Some(&context));
        assert_eq!(
            verdict(&findings),
            "FAIL",
            "{slot} with {wrong_identity} should fail"
        );
        assert!(
            has_finding(&findings, "wrong semantic family"),
            "{slot}: expected wrong semantic family finding, got: {findings:?}"
        );
    }
}

#[test]
fn compound_plural_alias_uses_correct_family() {
    let mut fixture = IndexedFixture::new();
    let candidate = add(
        &mut fixture,
        "ART-ONE",
        json!({"supporting_evidence_ids": ["SCN-01"]}),
        "research",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_identity(&candidate, Some(&context));
    assert_eq!(verdict(&findings), "FAIL");
    assert!(has_finding(&findings, "wrong semantic family"));
}

#[test]
fn singular_alias_wrong_family_is_detected() {
    let mut fixture = IndexedFixture::new();
    let candidate = add(
        &mut fixture,
        "ART-ONE",
        json!({"scene_id": "CHR-01"}),
        "research",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_identity(&candidate, Some(&context));
    assert_eq!(verdict(&findings), "FAIL");
    assert!(has_finding(&findings, "wrong semantic family"));
}

#[test]
fn revision_pointer_schema_missing_each_field_fails() {
    let all_five = [
        ("project_id", "PRJ-TEST"),
        ("artifact_id", "ART-ONE"),
        ("revision_id", "REV-ONE"),
        ("content_sha256", &"a".repeat(64)),
        ("dependency_manifest_sha256", &sha256_canonical(&json!([])).unwrap()),
    ];
    for skip_index in 0..5 {
        let mut partial = serde_json::Map::new();
        for (i, (key, val)) in all_five.iter().enumerate() {
            if i != skip_index {
                partial.insert(key.to_string(), json!(val));
            }
        }
        let mut fixture = IndexedFixture::new();
        let source = add(&mut fixture, "ART-ONE", json!({}), "research");
        let src_ptr = pointer(&source);
        let mut payload = serde_json::Map::new();
        payload.insert(
            "validation_report_ref".to_string(),
            Value::Object(partial),
        );
        payload.insert("subject".to_string(), src_ptr);
        let candidate = add(
            &mut fixture,
            "ART-CHILD",
            Value::Object(payload),
            "research",
        );
        let context = fixture.load(true).unwrap();
        let findings = check_identity(&candidate, Some(&context));
        assert_eq!(
            verdict(&findings),
            "FAIL",
            "missing {} should fail",
            all_five[skip_index].0
        );
        assert!(
            has_finding(&findings, "Incomplete or extended revision pointer"),
            "missing {}: expected malformed pointer finding, got: {findings:?}",
            all_five[skip_index].0
        );
    }
}

#[test]
fn revision_pointer_schema_extra_kind_field_fails() {
    let mut fixture = IndexedFixture::new();
    let source = add(&mut fixture, "ART-ONE", json!({}), "research");
    let mut ptr = pointer(&source);
    ptr["kind"] = json!("script");
    let candidate = add(
        &mut fixture,
        "ART-CHILD",
        json!({"validation_report_ref": ptr, "subject": pointer(&source)}),
        "research",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_identity(&candidate, Some(&context));
    assert_eq!(verdict(&findings), "FAIL");
    assert!(
        has_finding(&findings, "Incomplete or extended revision pointer"),
        "expected malformed pointer finding, got: {findings:?}"
    );
}

#[test]
fn revision_pointer_schema_extra_arbitrary_property_fails() {
    let mut fixture = IndexedFixture::new();
    let source = add(&mut fixture, "ART-ONE", json!({}), "research");
    let mut ptr = pointer(&source);
    ptr["extra"] = json!(true);
    let candidate = add(
        &mut fixture,
        "ART-CHILD",
        json!({"validation_report_ref": ptr, "subject": pointer(&source)}),
        "research",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_identity(&candidate, Some(&context));
    assert_eq!(verdict(&findings), "FAIL");
    assert!(
        has_finding(&findings, "Incomplete or extended revision pointer"),
        "expected malformed pointer finding, got: {findings:?}"
    );
}

#[test]
fn nested_partial_reference_in_pointer_slot_fails() {
    let mut fixture = IndexedFixture::new();
    let source = add(&mut fixture, "ART-ONE", json!({}), "research");
    let partial = json!({
        "project_id": "PRJ-TEST",
        "artifact_id": "ART-ONE",
    });
    let candidate = add(
        &mut fixture,
        "ART-CHILD",
        json!({"validation_report_ref": partial, "subject": pointer(&source)}),
        "research",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_identity(&candidate, Some(&context));
    assert_eq!(verdict(&findings), "FAIL");
    assert!(
        has_finding(&findings, "Incomplete or extended revision pointer"),
        "expected malformed pointer finding, got: {findings:?}"
    );
}

#[test]
fn depth_64_passes_but_depth_65_fails() {
    let mut at_64 = json!(0);
    for _ in 0..64 {
        at_64 = json!({"next": at_64});
    }
    assert!(walk_nodes(&at_64).is_ok());
    let mut at_65 = json!(0);
    for _ in 0..65 {
        at_65 = json!({"next": at_65});
    }
    assert!(walk_nodes(&at_65).is_err());
}

#[test]
fn wide_array_pre_push_limit_is_enforced() {
    let wide = Value::Array(vec![json!(0); 250_001]);
    assert!(walk_nodes(&wide).is_err());
    let ok_wide = Value::Array(vec![json!(0); 1000]);
    assert!(walk_nodes(&ok_wide).is_ok());
}

#[test]
fn multi_record_aggregate_traversal_budget_is_enforced() {
    let mut fixture = IndexedFixture::new();
    let payload_a = json!({"items": vec![json!(0); 130_000]});
    let payload_b = json!({"items": vec![json!(0); 130_000]});
    assert!(walk_nodes(&payload_a).is_ok());
    assert!(walk_nodes(&payload_b).is_ok());
    let art_a = add(&mut fixture, "ART-A", payload_a, "research");
    let _art_b = add(&mut fixture, "ART-B", payload_b, "research");
    let context = fixture.load(true).unwrap();
    let findings = check_identity(&art_a, Some(&context));
    assert_eq!(verdict(&findings), "FAIL");
    assert!(
        has_finding(
            &findings,
            "Malformed, cyclic or excessive structured identity input"
        ),
        "expected traversal budget finding, got: {findings:?}"
    );
}

#[test]
fn narrative_ledger_local_ids_are_not_kernel_enforced() {
    let mut fixture = IndexedFixture::new();
    let raw = b"INT ROOM\nA enters\nA leaves\nEnd\n";
    fixture.content("script.txt", raw);
    let mut script = envelope("ART-SCRIPT", "script.txt", raw, "script");
    script["media_type"] = json!("text/plain");
    fixture.add("script-envelope.json", script.clone(), false);

    let ledger_body = json!({
        "v": 1, "project_id": "PRJ-TEST",
        "script": pointer(&script),
        "contract": pointer(&script),
        "bible": pointer(&script),
        "scenes": [{"id": "S1", "presentation": 1, "timeline": "T1",
                    "span": {"script": pointer(&script), "first_line": 1, "last_line": 2,
                             "element_id": "L1-L2@1:2"}}],
        "events": [
            {"id": "Open", "scene_id": "S1", "timeline": "T1",
             "story_tick": 0, "within_tick": 0, "world": "W1",
             "span": {"script": pointer(&script), "first_line": 1, "last_line": 1,
                      "element_id": "L1-L1@1:1"}},
            {"id": "Learn", "scene_id": "S1", "timeline": "T1",
             "story_tick": 1, "within_tick": 0, "world": "W1",
             "span": {"script": pointer(&script), "first_line": 2, "last_line": 2,
                      "element_id": "L2-L2@2:2"}}
        ],
        "edges": [], "states": [], "beats": [], "lines": [], "exceptions": [],
    });
    let ledger_raw = canonicalize(&ledger_body).unwrap();
    fixture.content("ledger.json", ledger_raw.as_bytes());
    let ledger_env = envelope("ART-LEDGER", "ledger.json", ledger_raw.as_bytes(), "research");
    fixture.add("ledger-envelope.json", ledger_env.clone(), false);

    let context = fixture.load(true).unwrap();
    assert!(context.content_record(&pointer(&ledger_env)).is_some());
    assert_eq!(verdict(&check_identity(&script, Some(&context))), "PASS");

    add(
        &mut fixture,
        "ART-KERNEL-BAD",
        json!({"scenes": [{"scene_id": "CHR-01"}]}),
        "research",
    );
    let context_with_bad = fixture.load(true).unwrap();
    assert!(context_with_bad.content_record(&pointer(&ledger_env)).is_some());
    let findings = check_identity(&script, Some(&context_with_bad));
    assert_eq!(verdict(&findings), "FAIL");
    assert!(
        has_finding(&findings, "wrong semantic family"),
        "expected wrong semantic family finding, got: {findings:?}"
    );
}

#[test]
fn tightened_mutation_findings_assert_specific_reasons() {
    let mut fixture = IndexedFixture::new();
    let source = add(&mut fixture, "ART-SOURCE", json!({}), "research");
    let mut reference = pointer(&source);
    reference["dependency_manifest_sha256"] = json!("a".repeat(64));
    let candidate = add(
        &mut fixture,
        "ART-CHILD",
        json!({"subject": reference}),
        "research",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_identity(&candidate, Some(&context));
    assert_eq!(verdict(&findings), "FAIL");
    assert!(has_finding(
        &findings,
        "Dangling, ambiguous or digest-mismatched"
    ));
}

#[test]
fn story_contract_narrative_scoping_preserves_kernel_checks_outside_and_when_invalid() {
    let valid_narrative = json!({
        "required_beats": [{"id": "Payoff", "prerequisites": [], "outcome_event": "Open", "scene_id": "S1"}],
        "optional_beats": [{"id": "Seed", "prerequisites": [], "outcome_event": "Learn", "scene_id": "S3"}],
        "initial_states": [],
        "voice": null,
        "motivated_goal_changes": [],
    });

    // Valid LockedNarrative inside story_contract passes I-01.
    let mut ok_fixture = IndexedFixture::new();
    let ok_contract = add(
        &mut ok_fixture,
        "ART-CONTRACT",
        json!({"narrative": valid_narrative}),
        "story_contract",
    );
    let ok_context = ok_fixture.load(true).unwrap();
    let ok_findings = check_identity(&ok_contract, Some(&ok_context));
    assert_eq!(verdict(&ok_findings), "PASS", "{ok_findings:?}");

    // Wrong family kernel ID outside /narrative still fails I-01.
    let mut outside_fixture = IndexedFixture::new();
    let outside_contract = add(
        &mut outside_fixture,
        "ART-CONTRACT",
        json!({"narrative": valid_narrative, "scene_id": "CHR-01"}),
        "story_contract",
    );
    let outside_context = outside_fixture.load(true).unwrap();
    let outside_findings = check_identity(&outside_contract, Some(&outside_context));
    assert_eq!(verdict(&outside_findings), "FAIL", "{outside_findings:?}");
    assert!(
        has_finding(&outside_findings, "wrong semantic family"),
        "{outside_findings:?}"
    );

    // Invalid (non conforming) narrative object still fails I-01.
    let mut invalid_fixture = IndexedFixture::new();
    let invalid_contract = add(
        &mut invalid_fixture,
        "ART-CONTRACT",
        json!({"narrative": {"required_beats": [{"id": "Payoff", "scene_id": "S1"}], "extra": true}}),
        "story_contract",
    );
    let invalid_context = invalid_fixture.load(true).unwrap();
    let invalid_findings = check_identity(&invalid_contract, Some(&invalid_context));
    assert_eq!(verdict(&invalid_findings), "FAIL", "{invalid_findings:?}");
    assert!(
        has_finding(&invalid_findings, "wrong semantic family"),
        "{invalid_findings:?}"
    );
}

#[test]
fn tightened_prefix_mutation_asserts_wrong_family() {
    let mut fixture = IndexedFixture::new();
    add(&mut fixture, "ART-SOURCE", json!({}), "research");
    let candidate = add(
        &mut fixture,
        "ART-CHILD",
        json!({"scenes": [{"scene_id": "CHR-01"}]}),
        "research",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_identity(&candidate, Some(&context));
    assert_eq!(verdict(&findings), "FAIL");
    assert!(has_finding(&findings, "wrong semantic family"));
}

#[test]
fn nested_cross_project_identity_specific_finding() {
    let mut fixture = IndexedFixture::new();
    let source = add(&mut fixture, "ART-SOURCE", json!({}), "research");
    let candidate = add(
        &mut fixture,
        "ART-CHILD",
        json!({
            "subject": pointer(&source),
            "nested": {"project_id": "PRJ-OTHER", "scene_id": "SCN-01"}
        }),
        "research",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_identity(&candidate, Some(&context));
    assert_eq!(verdict(&findings), "FAIL");
    assert!(has_finding(
        &findings,
        "identity belonging to another project"
    ));
}

#[test]
fn contained_body_root_partial_pointer_fails() {
    let mut fixture = IndexedFixture::new();
    let candidate = add(
        &mut fixture,
        "ART-BODY",
        json!({"artifact_id": "ART-SOURCE", "revision_id": "REV-SOURCE"}),
        "research",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_identity(&candidate, Some(&context));
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(
        has_finding(&findings, "Incomplete or extended revision pointer"),
        "expected malformed root pointer finding, got: {findings:?}"
    );
}

#[test]
fn scalar_in_pointer_slot_fails() {
    for (slot, bad_value) in [
        ("subject", json!("ART-SOURCE")),
        ("subject", json!(42)),
        ("subject", json!(true)),
        ("validation_report_ref", json!("ART-REPORT")),
        ("validation_report_ref", json!(7)),
        ("final_manifest", json!(null)),
        ("input_revisions", json!("ART-SOURCE")),
    ] {
        let mut fixture = IndexedFixture::new();
        let candidate = add(&mut fixture, "ART-BODY", json!({slot: bad_value}), "research");
        let context = fixture.load(true).unwrap();
        let findings = check_identity(&candidate, Some(&context));
        assert_eq!(verdict(&findings), "FAIL", "{slot}: {findings:?}");
        assert!(
            has_finding(&findings, "Incomplete or extended revision pointer"),
            "{slot}: expected pointer shape finding, got: {findings:?}"
        );
    }
}

#[test]
fn pointer_array_with_malformed_or_scalar_element_fails() {
    let mut fixture = IndexedFixture::new();
    let source = add(&mut fixture, "ART-SOURCE", json!({}), "research");
    let valid_ref = pointer(&source);
    for bad_refs in [
        json!([valid_ref.clone(), "ART-SOURCE"]),
        json!([valid_ref.clone(), 9]),
        json!([valid_ref.clone(), null]),
        json!([valid_ref.clone(), {"project_id": "PRJ-TEST", "artifact_id": "ART-SOURCE"}]),
        valid_ref,
    ] {
        let mut case_fixture = IndexedFixture::new();
        let case_source = add(&mut case_fixture, "ART-SOURCE", json!({}), "research");
        let candidate = add(
            &mut case_fixture,
            "ART-CHILD",
            json!({"input_revisions": bad_refs, "subject": pointer(&case_source)}),
            "research",
        );
        let context = case_fixture.load(true).unwrap();
        let findings = check_identity(&candidate, Some(&context));
        assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
        assert!(
            has_finding(&findings, "Incomplete or extended revision pointer"),
            "expected malformed array element finding, got: {findings:?}"
        );
    }
}

#[test]
fn nullable_pointer_slot_set_to_null_passes() {
    let mut fixture = IndexedFixture::new();
    let candidate = add(
        &mut fixture,
        "ART-BODY",
        json!({"validation_report_ref": null, "script_revision": null}),
        "research",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_identity(&candidate, Some(&context));
    assert_eq!(verdict(&findings), "PASS", "{findings:?}");
}

#[test]
fn invalid_narrative_ledger_lookalike_keeps_kernel_checks_active() {
    let mut fixture = IndexedFixture::new();
    let candidate = add(
        &mut fixture,
        "ART-FAKE-LEDGER",
        json!({
            "v": 1,
            "scenes": [{"scene_id": "CHR-01"}],
            "events": [],
            "edges": [],
        }),
        "research",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_identity(&candidate, Some(&context));
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(
        has_finding(&findings, "wrong semantic family"),
        "expected wrong semantic family finding, got: {findings:?}"
    );
}

#[test]
fn story_contract_sibling_narrative_slash_property_keeps_kernel_checks_active() {
    let valid_narrative = json!({
        "required_beats": [{"id": "Payoff", "prerequisites": [], "outcome_event": "Open", "scene_id": "S1"}],
        "optional_beats": [{"id": "Seed", "prerequisites": [], "outcome_event": "Learn", "scene_id": "S3"}],
        "initial_states": [],
        "voice": null,
        "motivated_goal_changes": [],
    });
    let mut fixture = IndexedFixture::new();
    let candidate = add(
        &mut fixture,
        "ART-CONTRACT",
        json!({
            "narrative": valid_narrative,
            "narrative/spoof": {"scene_id": "CHR-01"},
        }),
        "story_contract",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_identity(&candidate, Some(&context));
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(
        findings.iter().any(|row| {
            row.status == Status::Fail
                && row.message.contains("wrong semantic family")
                && row.evidence.iter().any(|item| item == "/narrative~1spoof/scene_id")
        }),
        "expected escaped sibling path finding, got: {findings:?}"
    );
}

#[test]
fn oversized_logical_id_array_exceeds_shared_traversal_budget() {
    let mut fixture = IndexedFixture::new();
    let payload = json!({"scene_ids": vec![json!("SCN-01"); 250_001]});
    let candidate = add(&mut fixture, "ART-HUGE", payload, "research");
    let context = fixture.load(true).unwrap();
    let findings = check_identity(&candidate, Some(&context));
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(
        has_finding(
            &findings,
            "Malformed, cyclic or excessive structured identity input"
        ),
        "expected traversal budget finding, got: {findings:?}"
    );
}

#[test]
fn unvalidated_journal_lookalike_keeps_all_pointer_slots_active() {
    let mut fixture = IndexedFixture::new();
    let candidate = add(
        &mut fixture,
        "ART-FAKE-JOURNAL",
        json!({
            "journal_id": "JRN-FAKE",
            "validation_report_ref": "not-a-pointer",
        }),
        "research",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_identity(&candidate, Some(&context));
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert!(
        has_finding(&findings, "Incomplete or extended revision pointer"),
        "expected pointer validation finding, got: {findings:?}"
    );
}

#[test]
fn unvalidated_approval_lookalike_keeps_all_pointer_slots_active() {
    let mut fixture = IndexedFixture::new();
    let candidate = add(
        &mut fixture,
        "ART-FAKE-APPROVAL",
        json!({
            "approval_type": "script_lock",
            "validation_report_ref": 42,
        }),
        "research",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_identity(&candidate, Some(&context));
    assert_eq!(verdict(&findings), "FAIL", "{findings:?}");
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].rule, "I-01");
    assert_eq!(
        findings[0].message,
        "Incomplete or extended revision pointer"
    );
    assert_eq!(findings[0].evidence, ["/validation_report_ref"]);
}

#[test]
fn oversized_authority_evidence_refs_exceeds_shared_traversal_budget() {
    let mut fixture = IndexedFixture::new();
    let source = add(&mut fixture, "ART-SOURCE", json!({}), "research");
    let payload = json!({
        "subject": pointer(&source),
        "approver": {
            "approver_type": "human",
            "human_id": "HUM-01",
            "authority": "founder",
        },
        "evidence_refs": vec![json!("EVD-MISS"); 130_000],
    });
    assert!(walk_nodes(&payload).is_ok());
    let candidate = add(&mut fixture, "ART-AUTH-HUGE", payload, "research");
    let context = fixture.load(true).unwrap();
    let findings = check_identity(&candidate, Some(&context));
    assert_authority_budget_blocked(findings);
}

fn assert_authority_budget_blocked(findings: Vec<Finding>) {
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].rule, "I-01");
    assert_eq!(findings[0].status, Status::Blocked);
    assert_eq!(
        findings[0].message,
        "Authority authentication exceeded the identity traversal budget"
    );
    assert_eq!(findings[0].evidence, ["IdentityTraversal"]);
    let report = build_report(&ReportRequest {
        project_id: "PRJ-TEST".into(),
        subcommand: "envelope".into(),
        started_at: WHEN.into(),
        finished_at: WHEN.into(),
        candidate: None,
        checks: findings,
        strict: false,
    })
    .unwrap();
    assert_eq!(report["result"], "BLOCKED");
    assert_eq!(report["exit_code"], 3);
}

#[test]
fn nonstring_authority_evidence_exhausts_the_shared_budget() {
    let run = |size| {
        let mut fixture = IndexedFixture::new();
        let source = add(&mut fixture, "ART-SOURCE", json!({}), "research");
        let human = json!({"approver_type": "human", "human_id": "HUM-01", "authority": "founder"});
        let body = json!({
            "subject": pointer(&source),
            "approver": human, "issued_by": human, "verified_by": human,
            "evidence_refs": vec![Value::Null; size],
        });
        assert!(walk_nodes(&body).is_ok());
        let candidate = add(&mut fixture, "ART-AUTH", body, "research");
        let context = fixture.load(true).unwrap();
        check_identity(&candidate, Some(&context))
    };
    let small = run(3);
    assert_eq!(small.len(), 3, "{small:?}");
    for row in small {
        assert_eq!(row.status, Status::Blocked);
        assert_eq!(
            row.message,
            "No independently admitted current authentication for this exact human and subject"
        );
        assert!(row.evidence.is_empty());
    }
    // Three authority checks share one array that fits the structural walk on its own.
    assert_authority_budget_blocked(run(90_000));
}
