//! Clean room NAR/BEAT/VOICE narrative ledger gate behavior.
//!
//! Builds a contained project with a locked script, a locked story contract and
//! a ready locked production Bible, mirroring the oracle synthetic scenario, then
//! proves real FAIL/BLOCKED rows plus a valid PASS path and VOICE-01 UNTESTED.

mod common;

use common::{
    approval_record, bible, envelope, evidence, pointer, IndexedFixture, WHEN,
};
use serde_json::{json, Value};
use sialki_kernel::canonical::{canonicalize, sha256_canonical};
use sialki_kernel::gates::fountain::parse_fountain;
use sialki_kernel::gates::narrative::{check_narrative, input_caps};
use sialki_kernel::gates::sidecar::{Finding, Status};

const SCRIPT: &[u8] = b"INT. LOCKER ROOM - NIGHT

Isha opens the locker.

She takes the photograph.

INT. FOYER - DAY

Isha tests the keypad.

The display goes black.

INT. OFFICE - DAY

Isha reads the code.

She buries the paper.
";

fn source_span(reference: &Value, element: &sialki_kernel::gates::fountain::SpannedElement) -> Value {
    json!({
        "script": reference,
        "first_line": element.line_start,
        "last_line": element.line_end,
        "element_id": element.span_id(),
    })
}

/// Write content, index a LOCKED envelope with one effective human lock and its
/// independently admitted authentication evidence, and return its revision pointer.
#[allow(clippy::too_many_arguments)]
fn locked_envelope(
    fixture: &mut IndexedFixture,
    artifact_id: &str,
    content_path: &str,
    raw: &[u8],
    kind: &str,
    media: &str,
    approval_id: &str,
    approval_type: &str,
    operation: &str,
) -> Value {
    fixture.content(content_path, raw);
    let mut env = envelope(artifact_id, content_path, raw, kind);
    env["media_type"] = json!(media);
    env["lifecycle_state"] = json!("LOCKED");
    env["approval_refs"] = json!([approval_id]);
    env["validation_report_ref"] = pointer(&env);
    let subject = pointer(&env);
    fixture.add(&format!("{artifact_id}.json"), env, false);
    let auth_id = format!("EVD-{approval_id}");
    let mut approval = approval_record(approval_id, approval_type, &subject, &[operation]);
    approval["evidence_refs"] = json!([auth_id.clone()]);
    fixture.add(&format!("{approval_id}.json"), approval, false);
    fixture.add(
        &format!("{auth_id}.json"),
        evidence(
            &auth_id,
            "human_authentication",
            Some(subject.clone()),
            json!({"human_id": "HUM-01", "authority": "founder",
                   "authentication_method": "Independent fixture pin"}),
        ),
        true,
    );
    subject
}

fn state(event: &Value, op: &str, goal_id: Value) -> Value {
    json!({
        "event_id": event["id"], "actor": "Isha", "fact": "LockerCode",
        "op": op, "goal_id": goal_id, "span": event["span"],
    })
}

/// Oracle synthetic scenario: three scenes, three objective events, one required
/// beat (Payoff/Open), one optional beat (Seed/Learn), a use+learn state pair and
/// a reveals_to_audience edge. Voice is disabled so VOICE-01 stays UNTESTED.
fn scenario() -> (IndexedFixture, Value) {
    let mut fixture = IndexedFixture::new();
    let script = locked_envelope(
        &mut fixture, "ART-SCRIPT", "script.fountain", SCRIPT, "script", "text/plain",
        "APR-SCRIPT", "script_lock", "lock",
    );
    let parsed = parse_fountain(SCRIPT).unwrap();
    let headings: Vec<_> = parsed.elements.iter().filter(|e| e.kind.as_str() == "scene_heading").collect();
    let acts: Vec<_> = parsed.elements.iter().filter(|e| e.kind.as_str() == "action").collect();

    // Ready locked Bible bound to the exact script, with visual canon and safety
    // locks plus independent department reviews.
    let mut candidate = bible("1.1.0", false);
    candidate["status"] = json!("LOCKED");
    candidate["script_revision"] = script.clone();
    candidate["approval_ids"] = json!(["APR-SCRIPT", "APR-VISUAL", "APR-SAFETY"]);
    for (index, scene) in candidate["scenes"].as_array_mut().unwrap().iter_mut().enumerate() {
        scene["script_span"]["path"] = json!("script.fountain");
        scene["script_span"]["start_line"] = json!(headings[index].line_start);
        scene["script_span"]["end_line"] = json!(acts[2 * index + 1].line_end);
    }
    let bible_raw = canonicalize(&candidate).unwrap();
    fixture.content("ART-BIBLE.json", bible_raw.as_bytes());
    let visual = locked_envelope(
        &mut fixture, "ART-VISUAL", "ART-VISUAL-content.json", b"{}", "canon_asset",
        "application/json", "APR-VISUAL", "visual_canon_lock", "lock",
    );
    let dependencies = json!([{
        "edge": "REFERENCES", "target": visual, "invalidation_policy": "REVALIDATE_REFERENCE",
    }]);
    let mut bible_env = envelope("ART-BIBLE", "ART-BIBLE.json", bible_raw.as_bytes(), "production_bible");
    bible_env["approval_refs"] = json!(["APR-SAFETY"]);
    bible_env["dependencies"] = dependencies.clone();
    bible_env["dependency_manifest_sha256"] = json!(sha256_canonical(&dependencies).unwrap());
    let bible_subject = pointer(&bible_env);
    fixture.add("ART-BIBLE-envelope.json", bible_env, false);
    let safety_auth = "EVD-APR-SAFETY";
    let mut safety = approval_record("APR-SAFETY", "physical_safety_legal_clearance", &bible_subject, &["physical_production"]);
    safety["evidence_refs"] = json!([safety_auth]);
    fixture.add("APR-SAFETY.json", safety, false);
    fixture.add(
        &format!("{safety_auth}.json"),
        evidence(safety_auth, "human_authentication", Some(bible_subject.clone()),
                 json!({"human_id": "HUM-01", "authority": "founder", "authentication_method": "Independent fixture pin"})),
        true,
    );
    for department in ["production", "script", "camera", "lighting", "sound", "art", "costume", "safety", "legal"] {
        let identity = format!("EVD-{department}");
        fixture.add(
            &format!("{identity}.json"),
            evidence(&identity, "department_review", Some(bible_subject.clone()),
                     json!({"department": department, "status": "APPROVED"})),
            true,
        );
    }
    let bible_ref = bible_subject;

    // Locked story contract carrying the v1 narrative projection.
    let payoff = json!({"id": "Payoff", "prerequisites": [], "outcome_event": "Open", "scene_id": "S1"});
    let seed = json!({"id": "Seed", "prerequisites": [], "outcome_event": "Learn", "scene_id": "S3"});
    let locked_body = json!({
        "required_beats": [payoff], "optional_beats": [seed],
        "initial_states": [], "voice": null, "motivated_goal_changes": [],
    });
    let contract_raw = canonicalize(&json!({ "narrative": locked_body })).unwrap();
    let contract = locked_envelope(
        &mut fixture, "ART-CONTRACT", "ART-CONTRACT-content.json", contract_raw.as_bytes(),
        "story_contract", "application/json", "APR-CONTRACT", "story_contract_lock", "lock",
    );

    let scenes: Vec<Value> = headings.iter().enumerate().map(|(index, element)| {
        json!({"id": format!("S{}", index + 1), "presentation": index + 1,
               "timeline": "Main", "span": source_span(&script, element)})
    }).collect();
    let event = |identity: &str, scene: &str, tick: i64, act: usize| -> Value {
        json!({"id": identity, "scene_id": scene, "timeline": "Main", "story_tick": tick,
               "within_tick": 0, "world": "objective", "span": source_span(&script, acts[act])})
    };
    let open = event("Open", "S1", 30, 0);
    let reveal = event("Reveal", "S2", 10, 2);
    let learn = event("Learn", "S3", 20, 4);
    let ledger = json!({
        "v": 1, "project_id": "PRJ-TEST", "script": script, "contract": contract, "bible": bible_ref,
        "scenes": scenes, "events": [open.clone(), reveal, learn.clone()],
        "edges": [{"from_event": "Open", "to_event": "Reveal", "kind": "reveals_to_audience"}],
        "states": [state(&open, "use", Value::Null), state(&learn, "learn", Value::Null)],
        "beats": [{"id": "Payoff", "prerequisites": [], "outcome_event": "Open", "scene_id": "S1",
                   "contract_ref": contract, "required": true, "span": open["span"]}],
        "lines": [], "exceptions": [],
    });
    (fixture, ledger)
}

fn rule_rows<'a>(findings: &'a [Finding], rule: &str) -> Vec<&'a Finding> {
    findings.iter().filter(|f| f.rule == rule).collect()
}

fn statuses(findings: &[Finding], rule: &str) -> Vec<&'static str> {
    rule_rows(findings, rule).iter().map(|f| f.status.as_str()).collect()
}

#[test]
fn caps_are_checked_before_evidence() {
    let findings = check_narrative(&json!({"scenes": vec![Value::Null; 2001]}), None);
    assert_eq!(findings[0].rule, "NAR-01");
    assert_eq!(findings[0].status, Status::Fail);
    assert_eq!(findings[0].expected, json!({"scenes": 2000}));
    let spans = input_caps(&json!({"lines": vec![Value::Null; 100_000], "beats": [Value::Null]}));
    assert_eq!(spans[0].expected, json!({"spans": 100_000}));
}

#[test]
fn schema_rejection_fails_closed() {
    let findings = check_narrative(&json!({"v": 1}), None);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, "NAR-01");
    assert_eq!(findings[0].status, Status::Fail);
    assert_eq!(findings[0].expected, json!("Closed narrative ledger v1"));
    assert!(findings[0].observed["invalid_fields"].as_u64().unwrap() > 0);
}

#[test]
fn missing_context_blocks_evidence() {
    let (_fixture, ledger) = scenario();
    let findings = check_narrative(&ledger, None);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, "NAR-01");
    assert_eq!(findings[0].status, Status::Blocked);
    assert_eq!(findings[0].observed, json!("Complete authenticated project evidence is unavailable"));
}

#[test]
fn valid_minimal_ledger_passes_with_voice_untested() {
    let (fixture, ledger) = scenario();
    let context = fixture.load(true).expect("admitted context");
    let findings = check_narrative(&ledger, Some(&context));
    assert!(
        !findings.iter().any(|f| matches!(f.status, Status::Fail | Status::Blocked)),
        "unexpected failure: {findings:?}"
    );
    for rule in ["NAR-01", "NAR-02", "NAR-03", "BEAT-01"] {
        assert!(statuses(&findings, rule).contains(&"PASS"), "{rule} missing PASS: {findings:?}");
    }
    assert_eq!(statuses(&findings, "VOICE-01"), vec!["UNTESTED"]);
}

#[test]
fn voice_rule_is_untested_with_oracle_shape() {
    let (fixture, ledger) = scenario();
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    let voice = rule_rows(&findings, "VOICE-01");
    assert_eq!(voice.len(), 1);
    assert_eq!(voice[0].status, Status::Untested);
    assert_eq!(voice[0].expected, json!({"overall": 16, "per_principal": 6, "sample_size": 20}));
    assert_eq!(voice[0].observed, json!("Fewer than ten usable lines or no locked profiles"));
}

#[test]
fn nar01_invalid_presentation_ranks_fail() {
    let (fixture, mut ledger) = scenario();
    ledger["scenes"][0]["presentation"] = json!(5);
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    let rows = rule_rows(&findings, "NAR-01");
    assert!(rows.iter().any(|f| f.status == Status::Fail
        && f.observed == json!("Invalid scene presentation ranks")), "{findings:?}");
}

#[test]
fn nar01_duplicate_event_id_fails() {
    let (fixture, mut ledger) = scenario();
    let duplicate = ledger["events"][0].clone();
    ledger["events"].as_array_mut().unwrap().push(duplicate);
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    assert!(rule_rows(&findings, "NAR-01").iter().any(|f| f.status == Status::Fail
        && f.observed == json!("Duplicate ID")), "{findings:?}");
}

#[test]
fn nar02_cross_world_hard_edge_fails() {
    let (fixture, mut ledger) = scenario();
    ledger["events"][1]["world"] = json!("Dream");
    ledger["edges"].as_array_mut().unwrap().push(
        json!({"from_event": "Open", "to_event": "Reveal", "kind": "requires"}));
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    let rows = rule_rows(&findings, "NAR-02");
    assert!(rows.iter().any(|f| f.status == Status::Fail
        && f.observed == json!("Cross-world factual dependency")
        && f.subject_ids == vec!["Open".to_string(), "Reveal".to_string()]), "{findings:?}");
}

#[test]
fn nar02_chronology_reversal_fails() {
    let (fixture, mut ledger) = scenario();
    ledger["edges"].as_array_mut().unwrap().push(
        json!({"from_event": "Open", "to_event": "Learn", "kind": "requires"}));
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    assert!(rule_rows(&findings, "NAR-02").iter().any(|f| f.status == Status::Fail
        && f.expected == json!("Compatible story chronology")
        && f.subject_ids == vec!["Learn".to_string(), "Open".to_string()]), "{findings:?}");
}

#[test]
fn nar02_directed_cycle_fails() {
    let (fixture, mut ledger) = scenario();
    ledger["events"][1]["story_tick"] = json!(30);
    let edges = ledger["edges"].as_array_mut().unwrap();
    edges.push(json!({"from_event": "Open", "to_event": "Reveal", "kind": "causes"}));
    edges.push(json!({"from_event": "Reveal", "to_event": "Open", "kind": "causes"}));
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    assert!(rule_rows(&findings, "NAR-02").iter().any(|f| f.status == Status::Fail
        && f.observed == json!("Directed dependency cycle")), "{findings:?}");
}

#[test]
fn nar03_duplicate_state_transition_fails() {
    let (fixture, mut ledger) = scenario();
    let duplicate = ledger["states"][1].clone();
    ledger["states"].as_array_mut().unwrap().push(duplicate);
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    assert!(rule_rows(&findings, "NAR-03").iter().any(|f| f.status == Status::Fail
        && f.observed == json!("learn")
        && f.subject_ids == vec!["Learn".to_string()]), "{findings:?}");
}

#[test]
fn nar03_belief_in_objective_world_fails() {
    let (fixture, mut ledger) = scenario();
    ledger["states"][1]["op"] = json!("believe");
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    assert!(rule_rows(&findings, "NAR-03").iter().any(|f| f.status == Status::Fail
        && f.observed == json!("believe")
        && f.subject_ids == vec!["Learn".to_string()]), "{findings:?}");
}

#[test]
fn beat01_missing_beat_fails() {
    let (fixture, mut ledger) = scenario();
    ledger["beats"] = json!([]);
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    assert!(rule_rows(&findings, "BEAT-01").iter().any(|f| f.status == Status::Fail
        && f.observed == json!("Missing beat")
        && f.subject_ids == vec!["Payoff".to_string()]), "{findings:?}");
}

#[test]
fn beat01_orphan_beat_fails() {
    let (fixture, mut ledger) = scenario();
    ledger["beats"][0]["id"] = json!("Unknown");
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    assert!(rule_rows(&findings, "BEAT-01").iter().any(|f| f.status == Status::Fail
        && f.observed == json!("Orphan beat or required flag mismatch")), "{findings:?}");
}

#[test]
fn locked_envelope_helper_uses_pinned_decision_time() {
    // Guards the fixture clock constant against accidental drift.
    assert_eq!(WHEN, "2026-11-22T00:00:00Z");
}