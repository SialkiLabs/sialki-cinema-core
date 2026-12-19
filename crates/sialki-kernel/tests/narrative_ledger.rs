//! Clean room NAR/BEAT/VOICE narrative ledger gate behavior.
//!
//! Builds a contained project with a locked script, a locked story contract and
//! a ready locked production Bible, mirroring the oracle synthetic scenario, then
//! proves real FAIL/BLOCKED rows plus a valid PASS path and VOICE-01 UNTESTED.

mod common;

use common::{approval_record, bible, envelope, evidence, pointer, IndexedFixture, WHEN};
use serde_json::{json, Value};
use sialki_kernel::canonical::{canonicalize, sha256_canonical};
use sialki_kernel::gates::fountain::{parse_fountain, Kind};
use sialki_kernel::gates::narrative::{check_narrative, input_caps, sample_voice, VoiceSample};
use sialki_kernel::gates::sidecar::{Finding, Status};
use std::collections::{BTreeMap, BTreeSet};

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

fn voice_dialogue(index: usize) -> String {
    if index % 2 == 1 {
        format!("Isha offers clue {index:02} to Ravi.")
    } else {
        format!("Ravi answers clue {index:02} to Isha.")
    }
}

fn voice_script() -> Vec<u8> {
    let headings = [
        "INT. LOCKER ROOM - NIGHT",
        "INT. FOYER - DAY",
        "INT. OFFICE - DAY",
    ];
    let actions = [
        ("Isha opens the locker.", "She takes the photograph."),
        ("Isha tests the keypad.", "The display goes black."),
        ("Isha reads the code.", "She buries the paper."),
    ];
    let mut source = String::new();
    for scene in 0..3 {
        source.push_str(headings[scene]);
        source.push_str("\n\n");
        source.push_str(actions[scene].0);
        source.push_str("\n\n");
        let start = scene * 6 + 1;
        let end = if scene == 2 { 8 } else { 6 };
        for index in start..=start + end - 1 {
            source.push_str(if index % 2 == 1 { "ISHA" } else { "RAVI" });
            source.push('\n');
            source.push_str(&voice_dialogue(index));
            source.push_str("\n\n");
        }
        source.push_str(actions[scene].1);
        source.push_str("\n\n");
    }
    source.into_bytes()
}

fn voice_spec() -> Value {
    json!({
        "seed": 42,
        "principals": [
            {"speaker": "Isha", "profile": "Isha measures each promise before acting."},
            {"speaker": "Ravi", "profile": "Ravi answers with a precise challenge."},
        ],
        "answer_key_custodian": {"human_id": "HUM-CUSTODIAN", "signer_key_id": "KEY-CUSTODIAN"},
    })
}

fn source_span(
    reference: &Value,
    element: &sialki_kernel::gates::fountain::SpannedElement,
) -> Value {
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
                   "signer_key_id": format!("KEY-{approval_id}"),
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
    scenario_with_voice(false)
}

fn scenario_with_voice(with_voice: bool) -> (IndexedFixture, Value) {
    let mut fixture = IndexedFixture::new();
    let generated = with_voice.then(voice_script);
    let source = generated.as_deref().unwrap_or(SCRIPT);
    let script = locked_envelope(
        &mut fixture,
        "ART-SCRIPT",
        "script.fountain",
        source,
        "script",
        "text/plain",
        "APR-SCRIPT",
        "script_lock",
        "lock",
    );
    let parsed = parse_fountain(source).unwrap();
    let headings: Vec<_> = parsed
        .elements
        .iter()
        .filter(|e| e.kind.as_str() == "scene_heading")
        .collect();
    let acts: Vec<_> = parsed
        .elements
        .iter()
        .filter(|e| e.kind.as_str() == "action")
        .collect();

    // Ready locked Bible bound to the exact script, with visual canon and safety
    // locks plus independent department reviews.
    let mut candidate = bible("1.1.0", false);
    candidate["status"] = json!("LOCKED");
    candidate["script_revision"] = script.clone();
    candidate["approval_ids"] = json!(["APR-SCRIPT", "APR-VISUAL", "APR-SAFETY"]);
    for (index, scene) in candidate["scenes"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .enumerate()
    {
        scene["script_span"]["path"] = json!("script.fountain");
        scene["script_span"]["start_line"] = json!(headings[index].line_start);
        scene["script_span"]["end_line"] = json!(acts[2 * index + 1].line_end);
    }
    let bible_raw = canonicalize(&candidate).unwrap();
    fixture.content("ART-BIBLE.json", bible_raw.as_bytes());
    let visual = locked_envelope(
        &mut fixture,
        "ART-VISUAL",
        "ART-VISUAL-content.json",
        b"{}",
        "canon_asset",
        "application/json",
        "APR-VISUAL",
        "visual_canon_lock",
        "lock",
    );
    let dependencies = json!([{
        "edge": "REFERENCES", "target": visual, "invalidation_policy": "REVALIDATE_REFERENCE",
    }]);
    let mut bible_env = envelope(
        "ART-BIBLE",
        "ART-BIBLE.json",
        bible_raw.as_bytes(),
        "production_bible",
    );
    bible_env["approval_refs"] = json!(["APR-SAFETY"]);
    bible_env["dependencies"] = dependencies.clone();
    bible_env["dependency_manifest_sha256"] = json!(sha256_canonical(&dependencies).unwrap());
    let bible_subject = pointer(&bible_env);
    fixture.add("ART-BIBLE-envelope.json", bible_env, false);
    let safety_auth = "EVD-APR-SAFETY";
    let mut safety = approval_record(
        "APR-SAFETY",
        "physical_safety_legal_clearance",
        &bible_subject,
        &["physical_production"],
    );
    safety["evidence_refs"] = json!([safety_auth]);
    fixture.add("APR-SAFETY.json", safety, false);
    fixture.add(
        &format!("{safety_auth}.json"),
        evidence(safety_auth, "human_authentication", Some(bible_subject.clone()),
                 json!({"human_id": "HUM-01", "authority": "founder", "authentication_method": "Independent fixture pin"})),
        true,
    );
    for department in [
        "production",
        "script",
        "camera",
        "lighting",
        "sound",
        "art",
        "costume",
        "safety",
        "legal",
    ] {
        let identity = format!("EVD-{department}");
        fixture.add(
            &format!("{identity}.json"),
            evidence(
                &identity,
                "department_review",
                Some(bible_subject.clone()),
                json!({"department": department, "status": "APPROVED"}),
            ),
            true,
        );
    }
    let bible_ref = bible_subject;

    // Locked story contract carrying the v1 narrative projection.
    let payoff =
        json!({"id": "Payoff", "prerequisites": [], "outcome_event": "Open", "scene_id": "S1"});
    let seed =
        json!({"id": "Seed", "prerequisites": [], "outcome_event": "Learn", "scene_id": "S3"});
    let locked_body = json!({
        "required_beats": [payoff], "optional_beats": [seed],
        "initial_states": [], "voice": if with_voice { voice_spec() } else { Value::Null },
                "motivated_goal_changes": [],
    });
    let contract_raw = canonicalize(&json!({ "narrative": locked_body })).unwrap();
    let contract = locked_envelope(
        &mut fixture,
        "ART-CONTRACT",
        "ART-CONTRACT-content.json",
        contract_raw.as_bytes(),
        "story_contract",
        "application/json",
        "APR-CONTRACT",
        "story_contract_lock",
        "lock",
    );

    if with_voice {
        fixture.add(
            "EVD-CUSTODY.json",
            evidence(
                "EVD-CUSTODY",
                "human_authentication",
                Some(contract.clone()),
                json!({"human_id": "HUM-CUSTODIAN", "authority": "founder",
                       "signer_key_id": "KEY-CUSTODIAN",
                       "authentication_method": "Independent custody fixture pin"}),
            ),
            true,
        );
    }

    let scenes: Vec<Value> = headings
        .iter()
        .enumerate()
        .map(|(index, element)| {
            json!({"id": format!("S{}", index + 1), "presentation": index + 1,
               "timeline": "Main", "span": source_span(&script, element)})
        })
        .collect();
    let event = |identity: &str, scene: &str, tick: i64, act: usize| -> Value {
        json!({"id": identity, "scene_id": scene, "timeline": "Main", "story_tick": tick,
               "within_tick": 0, "world": "objective", "span": source_span(&script, acts[act])})
    };
    let open = event("Open", "S1", 30, 0);
    let reveal = event("Reveal", "S2", 10, 2);
    let learn = event("Learn", "S3", 20, 4);
    let mut lines = Vec::new();
    if with_voice {
        let mut scene = 0usize;
        for element in &parsed.elements {
            if element.kind == Kind::SceneHeading {
                scene += 1;
            } else if element.kind == Kind::Dialogue {
                let index = lines.len() + 1;
                let speaker = if index % 2 == 1 { "Isha" } else { "Ravi" };
                let recipient = if index % 2 == 1 { "Ravi" } else { "Isha" };
                lines.push(json!({
                    "id": format!("D{index:02}"), "speaker": speaker, "recipient": recipient,
                    "scene_id": format!("S{scene}"), "span": source_span(&script, element),
                    "tactic": "Press", "stated_goal": "Goal", "hidden_goal": null,
                }));
            }
        }
    }
    let ledger = json!({
        "v": 1, "project_id": "PRJ-TEST", "script": script, "contract": contract, "bible": bible_ref,
        "scenes": scenes, "events": [open.clone(), reveal, learn.clone()],
        "edges": [{"from_event": "Open", "to_event": "Reveal", "kind": "reveals_to_audience"}],
        "states": [state(&open, "use", Value::Null), state(&learn, "learn", Value::Null)],
        "beats": [{"id": "Payoff", "prerequisites": [], "outcome_event": "Open", "scene_id": "S1",
                   "contract_ref": contract, "required": true, "span": open["span"]}],
        "lines": lines, "exceptions": [],
    });
    (fixture, ledger)
}

fn rule_rows<'a>(findings: &'a [Finding], rule: &str) -> Vec<&'a Finding> {
    findings.iter().filter(|f| f.rule == rule).collect()
}

fn statuses(findings: &[Finding], rule: &str) -> Vec<&'static str> {
    rule_rows(findings, rule)
        .iter()
        .map(|f| f.status.as_str())
        .collect()
}

fn voice_sample(ledger: &Value) -> VoiceSample {
    let dialogue: BTreeMap<String, String> = (1..=20)
        .map(|index| (format!("D{index:02}"), voice_dialogue(index)))
        .collect();
    sample_voice(
        ledger["lines"].as_array().unwrap(),
        &dialogue,
        &voice_spec(),
        &BTreeSet::from(["Isha".to_string(), "Ravi".to_string()]),
    )
    .expect("twenty usable principal lines")
}

fn add_voice_review(
    fixture: &mut IndexedFixture,
    ledger: &Value,
    wrong_a: usize,
    wrong_b: usize,
    reader: &str,
    key: &str,
    suffix: &str,
) {
    let sample = voice_sample(ledger);
    let mut guesses: Vec<Value> = sample
        .key
        .iter()
        .map(|(alias, _, _)| json!(alias))
        .collect();
    let mut remaining_a = wrong_a;
    let mut remaining_b = wrong_b;
    for (guess, (actual, _, _)) in guesses.iter_mut().zip(&sample.key) {
        let wrong = if actual == "A" && remaining_a > 0 {
            remaining_a -= 1;
            true
        } else if actual == "B" && remaining_b > 0 {
            remaining_b -= 1;
            true
        } else {
            false
        };
        if wrong {
            *guess = json!(if actual == "A" { "B" } else { "A" });
        }
    }
    let review = json!({
        "v": 1, "script": ledger["script"], "contract": ledger["contract"],
        "sample_sha256": sha256_canonical(&sample.packet).unwrap(), "guesses": guesses,
        "reader": {"approver_type": "human", "human_id": reader, "authority": "founder"},
        "reader_key_id": key, "authentication_evidence_id": format!("EVD-READER-{suffix}"),
    });
    let raw = canonicalize(&review).unwrap();
    let content_path = format!("review-{suffix}-content.json");
    fixture.content(&content_path, raw.as_bytes());
    let mut review_envelope = envelope(
        &format!("ART-REVIEW-{suffix}"),
        &content_path,
        raw.as_bytes(),
        "review",
    );
    review_envelope["media_type"] = json!("application/json");
    fixture.add(
        &format!("review-{suffix}.json"),
        review_envelope.clone(),
        false,
    );
    let subject = pointer(&review_envelope);
    fixture.add(
        &format!("EVD-READER-{suffix}.json"),
        evidence(
            &format!("EVD-READER-{suffix}"),
            "human_authentication",
            Some(subject),
            json!({"human_id": reader, "authority": "founder", "signer_key_id": key,
                   "authentication_method": "Independent reader fixture pin"}),
        ),
        true,
    );
}

#[test]
fn voice_sampling_is_replayable_and_masks_every_identity() {
    let (_fixture, ledger) = scenario_with_voice(true);
    let sample = voice_sample(&ledger);
    assert_eq!(sample.key.len(), 20);
    assert_eq!(sample.packet["lines"].as_array().unwrap().len(), 20);
    assert_eq!(
        sample.packet["selection_sha256"],
        json!(sha256_canonical(&json!(sample.key)).unwrap()),
    );
    let packet = sample.packet.to_string().to_lowercase();
    assert!(
        !packet.contains("isha") && !packet.contains("ravi"),
        "{packet}"
    );

    let mut reversed = ledger.clone();
    reversed["lines"].as_array_mut().unwrap().reverse();
    let mut spec = voice_spec();
    spec["principals"].as_array_mut().unwrap().reverse();
    let dialogue: BTreeMap<String, String> = (1..=20)
        .map(|index| (format!("D{index:02}"), voice_dialogue(index)))
        .collect();
    let replay = sample_voice(
        reversed["lines"].as_array().unwrap(),
        &dialogue,
        &spec,
        &BTreeSet::from(["Ravi".to_string(), "Isha".to_string()]),
    )
    .unwrap();
    assert_eq!(replay.packet, sample.packet);
    let short = &ledger["lines"].as_array().unwrap()[..18];
    assert!(sample_voice(short, &dialogue, &voice_spec(), &BTreeSet::new()).is_none());
}

#[test]
fn voice_reader_review_enforces_both_score_thresholds() {
    for (wrong_a, wrong_b, expected) in [
        (2, 2, Status::Pass),
        (5, 0, Status::Fail),
        (0, 0, Status::Pass),
    ] {
        let (mut fixture, ledger) = scenario_with_voice(true);
        add_voice_review(
            &mut fixture,
            &ledger,
            wrong_a,
            wrong_b,
            "HUM-READER",
            "KEY-READER",
            "ONE",
        );
        let context = fixture.load(true).unwrap();
        let findings = check_narrative(&ledger, Some(&context));
        let voice = rule_rows(&findings, "VOICE-01");
        assert_eq!(voice.len(), 1, "{findings:?}");
        assert_eq!(voice[0].status, expected, "{voice:?}");
        assert_eq!(voice[0].observed["overall"], json!(20 - wrong_a - wrong_b));
        let report = voice[0].to_value().to_string().to_lowercase();
        assert!(
            !report.contains("isha") && !report.contains("ravi") && !report.contains("answer_key")
        );
    }
}

#[test]
fn voice_review_requires_unique_independent_reader_and_custody() {
    let (mut fixture, ledger) = scenario_with_voice(true);
    add_voice_review(
        &mut fixture,
        &ledger,
        0,
        0,
        "HUM-01",
        "KEY-SIGNER-ALIAS",
        "SIGNER",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    let voice = rule_rows(&findings, "VOICE-01");
    assert_eq!(voice[0].status, Status::Untested);
    assert_eq!(
        voice[0].observed["reason"],
        json!("Unique independent reader evidence unavailable")
    );

    let (mut fixture, ledger) = scenario_with_voice(true);
    add_voice_review(
        &mut fixture,
        &ledger,
        0,
        0,
        "HUM-READER-ONE",
        "KEY-READER-ONE",
        "ONE",
    );
    add_voice_review(
        &mut fixture,
        &ledger,
        0,
        0,
        "HUM-READER-TWO",
        "KEY-READER-TWO",
        "TWO",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    assert_eq!(rule_rows(&findings, "VOICE-01")[0].status, Status::Untested);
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
    assert_eq!(
        findings[0].observed,
        json!("Complete authenticated project evidence is unavailable")
    );
}

#[test]
fn valid_minimal_ledger_passes_with_voice_untested() {
    let (fixture, ledger) = scenario();
    let context = fixture.load(true).expect("admitted context");
    let findings = check_narrative(&ledger, Some(&context));
    assert!(
        !findings
            .iter()
            .any(|f| matches!(f.status, Status::Fail | Status::Blocked)),
        "unexpected failure: {findings:?}"
    );
    for rule in ["NAR-01", "NAR-02", "NAR-03", "BEAT-01"] {
        assert!(
            statuses(&findings, rule).contains(&"PASS"),
            "{rule} missing PASS: {findings:?}"
        );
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
    assert_eq!(
        voice[0].expected,
        json!({"overall": 16, "per_principal": 6, "sample_size": 20})
    );
    assert_eq!(
        voice[0].observed,
        json!("Fewer than ten usable lines or no locked profiles")
    );
}

#[test]
fn nar01_invalid_presentation_ranks_fail() {
    let (fixture, mut ledger) = scenario();
    ledger["scenes"][0]["presentation"] = json!(5);
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    let rows = rule_rows(&findings, "NAR-01");
    assert!(
        rows.iter()
            .any(|f| f.status == Status::Fail
                && f.observed == json!("Invalid scene presentation ranks")),
        "{findings:?}"
    );
}

#[test]
fn nar01_duplicate_event_id_fails() {
    let (fixture, mut ledger) = scenario();
    let duplicate = ledger["events"][0].clone();
    ledger["events"].as_array_mut().unwrap().push(duplicate);
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    assert!(
        rule_rows(&findings, "NAR-01")
            .iter()
            .any(|f| f.status == Status::Fail && f.observed == json!("Duplicate ID")),
        "{findings:?}"
    );
}

#[test]
fn nar02_cross_world_hard_edge_fails() {
    let (fixture, mut ledger) = scenario();
    ledger["events"][1]["world"] = json!("Dream");
    ledger["edges"]
        .as_array_mut()
        .unwrap()
        .push(json!({"from_event": "Open", "to_event": "Reveal", "kind": "requires"}));
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    let rows = rule_rows(&findings, "NAR-02");
    assert!(
        rows.iter().any(|f| f.status == Status::Fail
            && f.observed == json!("Cross-world factual dependency")
            && f.subject_ids == vec!["Open".to_string(), "Reveal".to_string()]),
        "{findings:?}"
    );
}

#[test]
fn nar02_chronology_reversal_fails() {
    let (fixture, mut ledger) = scenario();
    ledger["edges"]
        .as_array_mut()
        .unwrap()
        .push(json!({"from_event": "Open", "to_event": "Learn", "kind": "requires"}));
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    assert!(
        rule_rows(&findings, "NAR-02")
            .iter()
            .any(|f| f.status == Status::Fail
                && f.expected == json!("Compatible story chronology")
                && f.subject_ids == vec!["Learn".to_string(), "Open".to_string()]),
        "{findings:?}"
    );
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
    assert!(
        rule_rows(&findings, "NAR-02")
            .iter()
            .any(|f| f.status == Status::Fail && f.observed == json!("Directed dependency cycle")),
        "{findings:?}"
    );
}

#[test]
fn nar03_duplicate_state_transition_fails() {
    let (fixture, mut ledger) = scenario();
    let duplicate = ledger["states"][1].clone();
    ledger["states"].as_array_mut().unwrap().push(duplicate);
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    assert!(
        rule_rows(&findings, "NAR-03")
            .iter()
            .any(|f| f.status == Status::Fail
                && f.observed == json!("learn")
                && f.subject_ids == vec!["Learn".to_string()]),
        "{findings:?}"
    );
}

#[test]
fn nar03_belief_in_objective_world_fails() {
    let (fixture, mut ledger) = scenario();
    ledger["states"][1]["op"] = json!("believe");
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    assert!(
        rule_rows(&findings, "NAR-03")
            .iter()
            .any(|f| f.status == Status::Fail
                && f.observed == json!("believe")
                && f.subject_ids == vec!["Learn".to_string()]),
        "{findings:?}"
    );
}

#[test]
fn beat01_missing_beat_fails() {
    let (fixture, mut ledger) = scenario();
    ledger["beats"] = json!([]);
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    assert!(
        rule_rows(&findings, "BEAT-01")
            .iter()
            .any(|f| f.status == Status::Fail
                && f.observed == json!("Missing beat")
                && f.subject_ids == vec!["Payoff".to_string()]),
        "{findings:?}"
    );
}

#[test]
fn beat01_orphan_beat_fails() {
    let (fixture, mut ledger) = scenario();
    ledger["beats"][0]["id"] = json!("Unknown");
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    assert!(
        rule_rows(&findings, "BEAT-01")
            .iter()
            .any(|f| f.status == Status::Fail
                && f.observed == json!("Orphan beat or required flag mismatch")),
        "{findings:?}"
    );
}

#[test]
fn locked_envelope_helper_uses_pinned_decision_time() {
    // Guards the fixture clock constant against accidental drift.
    assert_eq!(WHEN, "2026-11-22T00:00:00Z");
}
