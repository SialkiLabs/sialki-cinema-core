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

const FROZEN_SCRIPT_SHA256: &str =
    "ab63bca93e1075c05d0e9d184d10fb74362fb7071aa41bb1d895bd703c103dd2";
const FROZEN_SELECTION_SHA256: &str =
    "c859ae63a38664ce4530b7a990447a56ab1d13bb1bebd91347f68f8f69203f47";
const FROZEN_PACKET_SHA256: &str =
    "54ebc1a0229bcca540971b3f1e7ba56bcd12e6916692d537a7f44841c4398b2f";

// Independently computed with CPython 3.12 (random.Random(42), NFKC, casefold).
const FROZEN_SAMPLE: [(&str, &str, &str, &str, &str); 20] = [
    ("V01", "B", "D15", "L60-L60@687:715", "[…] offers clue 15 to […]."),
    ("V02", "B", "D05", "L18-L18@197:225", "[…] offers clue 05 to […]."),
    ("V03", "B", "D13", "L54-L54@616:644", "[…] offers clue 13 to […]."),
    ("V04", "B", "D01", "L6-L6@55:83", "[…] offers clue 01 to […]."),
    ("V05", "B", "D17", "L66-L66@758:786", "[…] offers clue 17 to […]."),
    ("V06", "A", "D16", "L63-L63@722:751", "[…] answers clue 16 to […]."),
    ("V07", "B", "D19", "L72-L72@829:857", "[…] offers clue 19 to […]."),
    ("V08", "A", "D10", "L39-L39@443:472", "[…] answers clue 10 to […]."),
    ("V09", "B", "D07", "L30-L30@337:365", "[…] offers clue 07 to […]."),
    ("V10", "A", "D04", "L15-L15@161:190", "[…] answers clue 04 to […]."),
    ("V11", "A", "D08", "L33-L33@372:401", "[…] answers clue 08 to […]."),
    ("V12", "A", "D14", "L57-L57@651:680", "[…] answers clue 14 to […]."),
    ("V13", "B", "D11", "L42-L42@479:507", "[…] offers clue 11 to […]."),
    ("V14", "A", "D18", "L69-L69@793:822", "[…] answers clue 18 to […]."),
    ("V15", "B", "D03", "L12-L12@126:154", "[…] offers clue 03 to […]."),
    ("V16", "A", "D20", "L75-L75@864:893", "[…] answers clue 20 to […]."),
    ("V17", "A", "D02", "L9-L9@90:119", "[…] answers clue 02 to […]."),
    ("V18", "A", "D12", "L45-L45@514:543", "[…] answers clue 12 to […]."),
    ("V19", "B", "D09", "L36-L36@408:436", "[…] offers clue 09 to […]."),
    ("V20", "A", "D06", "L21-L21@232:261", "[…] answers clue 06 to […]."),
];

fn scenario_with_voice(with_voice: bool) -> (IndexedFixture, Value) {
    scenario_with_voice_and_custody(with_voice, with_voice)
}

fn scenario_with_voice_and_custody(with_voice: bool, with_custody: bool) -> (IndexedFixture, Value) {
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

    if with_voice && with_custody {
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

fn assert_no_voice_leakage(finding: &Finding) {
    let serialized = finding.to_value().to_string().to_lowercase();
    for forbidden in [
        "isha",
        "ravi",
        "answer_key",
        "scoring_key",
        "isha offers clue",
        "ravi answers clue",
        "hum-custodian",
        "key-custodian",
        "key-apr-contract",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "unexpected leakage of {forbidden:?} in {serialized}"
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn add_voice_review_with_evidence(
    fixture: &mut IndexedFixture,
    ledger: &Value,
    wrong_a: usize,
    wrong_b: usize,
    reader: &str,
    key: &str,
    evidence_reader: &str,
    evidence_key: &str,
    suffix: &str,
) {
    let mut guesses: Vec<Value> = FROZEN_SAMPLE
        .iter()
        .map(|(_, alias, _, _, _)| json!(alias))
        .collect();
    let mut remaining_a = wrong_a;
    let mut remaining_b = wrong_b;
    for (guess, (_, actual, _, _, _)) in guesses.iter_mut().zip(&FROZEN_SAMPLE) {
        let wrong = if *actual == "A" && remaining_a > 0 {
            remaining_a -= 1;
            true
        } else if *actual == "B" && remaining_b > 0 {
            remaining_b -= 1;
            true
        } else {
            false
        };
        if wrong {
            *guess = json!(if *actual == "A" { "B" } else { "A" });
        }
    }
    let review = json!({
        "v": 1, "script": ledger["script"], "contract": ledger["contract"],
        "sample_sha256": FROZEN_PACKET_SHA256, "guesses": guesses,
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
            json!({"human_id": evidence_reader, "authority": "founder",
                   "signer_key_id": evidence_key,
                   "authentication_method": "Independent reader fixture pin"}),
        ),
        true,
    );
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
    add_voice_review_with_evidence(
        fixture, ledger, wrong_a, wrong_b, reader, key, reader, key, suffix,
    );
}

fn mask_profile_with_aliases(text: &str, aliases: &[&str]) -> Option<String> {
    let lines: Vec<Value> = (1..=20)
        .map(|index| {
            let speaker = if index % 2 == 1 { "Alpha" } else { "Beta" };
            let recipient = if index % 2 == 1 { "Beta" } else { "Alpha" };
            json!({
                "id": format!("D{index:02}"),
                "speaker": speaker,
                "recipient": recipient,
                "span": {"script": {"artifact_id": "ART-SCRIPT"}, "first_line": index, "last_line": index, "element_id": format!("L{index}")},
            })
        })
        .collect();
    let dialogue: BTreeMap<String, String> = (1..=20)
        .map(|index| (format!("D{index:02}"), format!("Neutral line {index:02}.")))
        .collect();
    let spec = json!({
        "seed": 42,
        "principals": [
            {"speaker": "Alpha", "profile": text},
            {"speaker": "Beta", "profile": "Neutral profile."},
        ],
    });
    let names: BTreeSet<String> = aliases.iter().map(|alias| (*alias).to_string()).collect();
    let sample = sample_voice(&lines, &dialogue, &spec, &names)?;
    let profiles = sample.packet["profiles"].as_object()?;
    profiles
        .values()
        .filter_map(Value::as_str)
        .find(|value| *value != "Neutral profile.")
        .map(str::to_string)
}

#[test]
fn voice_sampling_is_replayable_and_masks_every_identity() {
    let (_fixture, ledger) = scenario_with_voice(true);
    let sample = voice_sample(&ledger);
    assert_eq!(ledger["script"]["content_sha256"], json!(FROZEN_SCRIPT_SHA256));
    assert_eq!(sample.scoring_key().len(), 20);
    assert_eq!(sample.packet["lines"].as_array().unwrap().len(), 20);
    assert_eq!(sample.packet["selection_sha256"], json!(FROZEN_SELECTION_SHA256));
    assert_eq!(sha256_canonical(&sample.packet).unwrap(), FROZEN_PACKET_SHA256);
    assert_eq!(
        sample.packet["profiles"],
        json!({
            "A": "[…] answers with a precise challenge.",
            "B": "[…] measures each promise before acting.",
        })
    );
    let packet_lines = sample.packet["lines"].as_array().unwrap();
    for (index, (sample_id, alias, line_id, element_id, expected_dialogue)) in
        FROZEN_SAMPLE.iter().enumerate()
    {
        let (actual_alias, actual_line_id, actual_span) = &sample.scoring_key()[index];
        assert_eq!(actual_alias, alias, "slot {sample_id}");
        assert_eq!(actual_line_id, line_id, "slot {sample_id}");
        assert_eq!(actual_span["element_id"], json!(element_id), "slot {sample_id}");
        assert_eq!(packet_lines[index]["sample_id"], json!(sample_id));
        assert_eq!(packet_lines[index]["dialogue"], json!(expected_dialogue));
    }

    let packet = sample.packet.to_string().to_lowercase();
    assert!(
        !packet.contains("isha") && !packet.contains("ravi"),
        "{packet}"
    );
    let debug_text = format!("{sample:?}");
    assert!(debug_text.contains("[redacted]"), "{debug_text}");
    let debug_lower = debug_text.to_lowercase();
    for forbidden in [
        "isha",
        "ravi",
        "d01",
        "d15",
        "l60-l60",
        "l6-l6",
        "isha offers clue",
        "ravi answers clue",
    ] {
        assert!(
            !debug_lower.contains(forbidden),
            "unexpected leakage of {forbidden:?} in {debug_text}"
        );
    }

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
        (0, 4, Status::Pass), // 10/6 PASS
        (4, 0, Status::Pass), // 6/10 PASS
        (2, 2, Status::Pass), // 8/8 PASS
        (0, 5, Status::Fail), // 10/5 FAIL
        (3, 2, Status::Fail), // 7/8 FAIL
        (5, 0, Status::Fail), // 5/10 FAIL
        (0, 0, Status::Pass), // 10/10 PASS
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
        assert_eq!(voice[0].status, expected, "case {}/{}", 10 - wrong_a, 10 - wrong_b);
        assert_eq!(voice[0].observed["overall"], json!(20 - wrong_a - wrong_b));
        assert_eq!(
            voice[0].observed["per_principal"],
            json!({"A": 10 - wrong_a, "B": 10 - wrong_b})
        );
        assert_eq!(voice[0].observed["sample_sha256"], json!(FROZEN_PACKET_SHA256));
        assert_no_voice_leakage(voice[0]);
    }
}

#[test]
fn voice_review_requires_unique_independent_reader_and_custody() {
    // Lock signer person collision.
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
    assert_no_voice_leakage(voice[0]);

    // Missing custody proof.
    let (mut fixture, ledger) = scenario_with_voice_and_custody(true, false);
    add_voice_review(
        &mut fixture,
        &ledger,
        0,
        0,
        "HUM-READER",
        "KEY-READER",
        "NOCUST",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    let voice = rule_rows(&findings, "VOICE-01");
    assert_eq!(voice[0].status, Status::Untested);
    assert_eq!(
        voice[0].observed,
        json!("Lock signer or custodian of the answer key is unproven")
    );
    assert_no_voice_leakage(voice[0]);

    // Custodian person collision.
    let (mut fixture, ledger) = scenario_with_voice(true);
    add_voice_review(
        &mut fixture,
        &ledger,
        0,
        0,
        "HUM-CUSTODIAN",
        "KEY-FRESH",
        "CUSTP",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    let voice = rule_rows(&findings, "VOICE-01");
    assert_eq!(voice[0].status, Status::Untested);
    assert_eq!(
        voice[0].observed["reason"],
        json!("Unique independent reader evidence unavailable")
    );
    assert_no_voice_leakage(voice[0]);

    // Custodian key collision.
    let (mut fixture, ledger) = scenario_with_voice(true);
    add_voice_review(
        &mut fixture,
        &ledger,
        0,
        0,
        "HUM-FRESH",
        "KEY-CUSTODIAN",
        "CUSTK",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    let voice = rule_rows(&findings, "VOICE-01");
    assert_eq!(voice[0].status, Status::Untested);
    assert_eq!(
        voice[0].observed["reason"],
        json!("Unique independent reader evidence unavailable")
    );
    assert_no_voice_leakage(voice[0]);

    // Lock signer key collision.
    let (mut fixture, ledger) = scenario_with_voice(true);
    add_voice_review(
        &mut fixture,
        &ledger,
        0,
        0,
        "HUM-FRESH",
        "KEY-APR-CONTRACT",
        "LOCKK",
    );
    let context = fixture.load(true).unwrap();
    let findings = check_narrative(&ledger, Some(&context));
    let voice = rule_rows(&findings, "VOICE-01");
    assert_eq!(voice[0].status, Status::Untested);
    assert_eq!(
        voice[0].observed["reason"],
        json!("Unique independent reader evidence unavailable")
    );
    assert_no_voice_leakage(voice[0]);

    // Mismatched authentication evidence (key mismatch and person mismatch).
    for (ev_reader, ev_key, suffix) in [
        ("HUM-READER", "KEY-OTHER", "KEYMIS"),
        ("HUM-OTHER", "KEY-READER", "HUMMIS"),
    ] {
        let (mut fixture, ledger) = scenario_with_voice(true);
        add_voice_review_with_evidence(
            &mut fixture,
            &ledger,
            0,
            0,
            "HUM-READER",
            "KEY-READER",
            ev_reader,
            ev_key,
            suffix,
        );
        let context = fixture.load(true).unwrap();
        let findings = check_narrative(&ledger, Some(&context));
        let voice = rule_rows(&findings, "VOICE-01");
        assert_eq!(voice[0].status, Status::Untested, "{suffix}");
        assert_eq!(
            voice[0].observed["reason"],
            json!("Unique independent reader evidence unavailable")
        );
        assert_no_voice_leakage(voice[0]);
    }

    // Ambiguous multiple independent readers.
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
    let voice = rule_rows(&findings, "VOICE-01");
    assert_eq!(voice[0].status, Status::Untested);
    assert_no_voice_leakage(voice[0]);
}

#[test]
fn voice_mask_handles_overlaps_boundaries_and_unicode() {
    // Overlapping rejected match does not skip a later valid match.
    assert_eq!(
        mask_profile_with_aliases("XAnn Ann Ann", &["Ann Ann"]).as_deref(),
        Some("XAnn […]")
    );
    // Multi alias overlap trap: rejecting first alias match does not jump over Bob.
    assert_eq!(
        mask_profile_with_aliases("XAnn Ann Ann Bob", &["Ann Ann", "Bob"]).as_deref(),
        Some("XAnn […] […]")
    );
    // Accepted overlapping match shadowed by another alias still allows later match.
    assert_eq!(
        mask_profile_with_aliases("Say AnnX Ann Ann Ann.", &["AnnX Ann", "Ann Ann"]).as_deref(),
        Some("Say […] […].")
    );
    // Overlapping prefix aliases prefer leftmost longest.
    assert_eq!(
        mask_profile_with_aliases("Ann Marie met Ann.", &["Ann", "Ann Marie"]).as_deref(),
        Some("[…] met […].")
    );
    // Repeated words mask every standalone hit or leftmost non overlapping pair.
    assert_eq!(
        mask_profile_with_aliases("Say Ann Ann Ann.", &["Ann"]).as_deref(),
        Some("Say […] […] […].")
    );
    assert_eq!(
        mask_profile_with_aliases("Ann Ann Ann", &["Ann Ann"]).as_deref(),
        Some("[…] Ann")
    );
    // NFKC compatibility characters: fullwidth letters and ligatures.
    assert_eq!(
        mask_profile_with_aliases("Say \u{ff29}\u{ff53}\u{ff48}\u{ff41} now.", &["Isha"]).as_deref(),
        Some("Say […] now.")
    );
    assert_eq!(
        mask_profile_with_aliases("Say \u{fb01}ona now.", &["Fiona"]).as_deref(),
        Some("Say […] now.")
    );
    // Dotted and dotless I remain distinct under full Unicode casefold.
    assert_eq!(
        mask_profile_with_aliases("Say İ and I\u{0307} and i and I and ı.", &["İ"]).as_deref(),
        Some("Say […] and […] and i and I and ı.")
    );
    assert_eq!(
        mask_profile_with_aliases("Say ı and i and I and İ.", &["ı"]).as_deref(),
        Some("Say […] and i and I and İ.")
    );
    assert_eq!(
        mask_profile_with_aliases("Say i and I and ı and İ.", &["i"]).as_deref(),
        Some("Say […] and […] and ı and İ.")
    );
    // Sharp s and SS fold identically in both directions; embedded stays unmasked.
    assert_eq!(
        mask_profile_with_aliases("Say ß and SS and ẞ.", &["SS"]).as_deref(),
        Some("Say […] and […] and […].")
    );
    assert_eq!(
        mask_profile_with_aliases("Say SS and ß.", &["ß"]).as_deref(),
        Some("Say […] and […].")
    );
    assert_eq!(
        mask_profile_with_aliases("Say Straße now.", &["SS"]).as_deref(),
        Some("Say Straße now.")
    );
    // Underscores, hyphens, and embedded substrings.
    assert_eq!(
        mask_profile_with_aliases("Say _Ann and Ann_ and Joanna.", &["Ann"]).as_deref(),
        Some("Say _Ann and Ann_ and Joanna.")
    );
    assert_eq!(
        mask_profile_with_aliases("Say Ann-Marie and ex-Ann.", &["Ann"]).as_deref(),
        Some("Say […]-Marie and ex-[…].")
    );
    assert_eq!(
        mask_profile_with_aliases("Say Ann-Marie and Ann_Marie.", &["Ann", "Ann Marie"]).as_deref(),
        Some("Say […] and […].")
    );
}

#[test]
fn voice_mask_rejects_excessive_alias_budgets_without_panicking() {
    let lines: Vec<Value> = (1..=20)
        .map(|index| {
            let speaker = if index % 2 == 1 { "Alpha" } else { "Beta" };
            let recipient = if index % 2 == 1 { "Beta" } else { "Alpha" };
            json!({
                "id": format!("D{index:02}"),
                "speaker": speaker,
                "recipient": recipient,
                "span": {"script": {"artifact_id": "ART-SCRIPT"}, "first_line": index, "last_line": index, "element_id": format!("L{index}")},
            })
        })
        .collect();
    let dialogue: BTreeMap<String, String> = (1..=20)
        .map(|index| (format!("D{index:02}"), format!("Neutral line {index:02}.")))
        .collect();
    let spec = json!({
        "seed": 42,
        "principals": [
            {"speaker": "Alpha", "profile": "Alpha speaks evenly."},
            {"speaker": "Beta", "profile": "Beta speaks briskly."},
        ],
    });
    let too_many: BTreeSet<String> = (0..501).map(|index| format!("Name{index:03}")).collect();
    assert!(sample_voice(&lines, &dialogue, &spec, &too_many).is_none());
    let too_long = BTreeSet::from(["x".repeat(50_001)]);
    assert!(sample_voice(&lines, &dialogue, &spec, &too_long).is_none());
}

#[test]
fn voice_mask_reconciles_dotted_i_cedilla_across_profiles_and_packets() {
    let alias = "\u{0130}\u{0327}la";
    let forms = ["\u{0130}\u{0327}la", "i\u{0327}\u{0307}la", "i\u{0307}\u{0327}la"];
    for form in forms {
        assert_eq!(
            mask_profile_with_aliases(&format!("Meet {form} here."), &[alias]).as_deref(),
            Some("Meet […] here."),
            "alias {alias:?} failed on profile {form:?}"
        );
        assert_eq!(
            mask_profile_with_aliases(&format!("Meet {alias} here."), &[form]).as_deref(),
            Some("Meet […] here."),
            "alias {form:?} failed on profile {alias:?}"
        );
    }

    let lines: Vec<Value> = (1..=20)
        .map(|index| {
            let speaker = if index % 2 == 1 { alias } else { "Beta" };
            let recipient = if index % 2 == 1 { "Beta" } else { alias };
            json!({
                "id": format!("D{index:02}"),
                "speaker": speaker,
                "recipient": recipient,
                "span": {"script": {"artifact_id": "ART-SCRIPT"}, "first_line": index, "last_line": index, "element_id": format!("L{index}")},
            })
        })
        .collect();
    let dialogue: BTreeMap<String, String> = (1..=20)
        .map(|index| {
            let form = forms[(index - 1) % forms.len()];
            (format!("D{index:02}"), format!("Tell {form} clue {index:02}."))
        })
        .collect();
    let spec = json!({
        "seed": 42,
        "principals": [
            {"speaker": alias, "profile": "Profile mentions \u{0130}\u{0327}la, i\u{0327}\u{0307}la, and i\u{0307}\u{0327}la."},
            {"speaker": "Beta", "profile": "Beta replies about i\u{0307}\u{0327}la."},
        ],
    });
    let sample = sample_voice(&lines, &dialogue, &spec, &BTreeSet::from([alias.to_string()]))
        .expect("all canonically equivalent forms mask cleanly");
    let packet_text = sample.packet.to_string();
    for forbidden in [
        "\u{0130}\u{0327}la",
        "i\u{0327}\u{0307}la",
        "i\u{0307}\u{0327}la",
        "beta",
        "Beta",
    ] {
        assert!(
            !packet_text.contains(forbidden),
            "leaked {forbidden:?} in {packet_text}"
        );
    }
    let profile_values: Vec<&str> = sample.packet["profiles"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(Value::as_str)
        .collect();
    assert!(profile_values.contains(&"Profile mentions […], […], and […]."));
    assert!(profile_values.contains(&"[…] replies about […]."));
    for row in sample.packet["lines"].as_array().unwrap() {
        let text = row["dialogue"].as_str().unwrap();
        assert!(text.starts_with("Tell […] clue "), "unmasked line: {text}");
    }
}

#[test]
fn sample_voice_enforces_cumulative_mask_step_budget() {
    let make_case = |line_count: usize| {
        let lines: Vec<Value> = (1..=line_count)
            .map(|index| {
                let speaker = if index % 2 == 1 { "Alpha" } else { "Beta" };
                let recipient = if index % 2 == 1 { "Beta" } else { "Alpha" };
                json!({
                    "id": format!("D{index:03}"),
                    "speaker": speaker,
                    "recipient": recipient,
                    "span": {"script": {"artifact_id": "ART-SCRIPT"}, "first_line": index, "last_line": index, "element_id": format!("L{index}")},
                })
            })
            .collect();
        let dialogue: BTreeMap<String, String> = (1..=line_count)
            .map(|index| (format!("D{index:03}"), format!("Neutral line {index:03}.")))
            .collect();
        let spec = json!({
            "seed": 42,
            "principals": [
                {"speaker": "Alpha", "profile": "Calm voice."},
                {"speaker": "Beta", "profile": "Crisp voice."},
            ],
        });
        let names: BTreeSet<String> = (0..498).map(|index| format!("x{index:03}")).collect();
        sample_voice(&lines, &dialogue, &spec, &names)
    };
    // 2 profiles plus 248 dialogue lines with 500 aliases consumes exactly 250_000 steps.
    assert!(make_case(248).is_some());
    // One additional line pushes the whole sample total to 251_000 steps and fails closed.
    assert!(make_case(249).is_none());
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
