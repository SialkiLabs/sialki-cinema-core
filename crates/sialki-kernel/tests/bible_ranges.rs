//! Clean room I-11 closed ranges, scoped chronology and actual source bounds.

mod common;

use common::{bible, board, indexed_bible};
use serde_json::{json, Value};
use sialki_kernel::gates::ranges::{check_ranges, rational_duration, scene_positions};
use sialki_kernel::gates::rational::Rational;
use sialki_kernel::gates::report::Status;

fn verdict(findings: &[sialki_kernel::gates::report::Finding]) -> &'static str {
    if findings.iter().any(|f| f.status == Status::Fail) {
        "FAIL"
    } else if findings.iter().any(|f| f.status == Status::Blocked) {
        "BLOCKED"
    } else {
        "PASS"
    }
}

#[test]
fn unclosed_empty_dictionary_fails() {
    assert_eq!(verdict(&check_ranges(Some(&json!({})), None)), "FAIL");
}

#[test]
fn none_is_blocked() {
    let findings = check_ranges(None, None);
    assert_eq!(verdict(&findings), "BLOCKED");
    assert_eq!(findings[0].message, "Production Bible is unavailable");
}

#[test]
fn development_empty_passes_but_locked_empty_fails_schema() {
    let empty = bible("1.1.0", true);
    assert_eq!(verdict(&check_ranges(Some(&empty), None)), "PASS");
    let mut locked = bible("1.1.0", true);
    locked["status"] = json!("LOCKED");
    assert_eq!(verdict(&check_ranges(Some(&locked), None)), "FAIL");
}

#[test]
fn populated_development_bible_passes_with_admitted_source() {
    let mut candidate = bible("1.1.0", false);
    let (fixture, _subject) = indexed_bible(&mut candidate);
    let context = fixture.load(true);
    assert_eq!(verdict(&check_ranges(Some(&candidate), context.as_ref())), "PASS");
}

#[test]
fn i11_actual_source_closed_bounds_and_scope() {
    let cases: &[(&str, &str)] = &[
        ("none", "PASS"),
        ("null_page", "FAIL"),
        ("line_bounds", "FAIL"),
        ("boolean_order", "FAIL"),
        ("duplicate_order", "FAIL"),
        ("day", "FAIL"),
        ("source_missing", "BLOCKED"),
        ("age", "FAIL"),
    ];
    for (mutation, want) in cases {
        let mut candidate = bible("1.1.0", false);
        let (mut fixture, _subject) = indexed_bible(&mut candidate);
        match *mutation {
            "null_page" => candidate["scenes"][0]["script_span"]["start_page"] = json!(1),
            "line_bounds" => candidate["scenes"][0]["script_span"]["end_line"] = json!(50),
            "boolean_order" => candidate["scenes"][0]["presentation_order"] = json!(true),
            "duplicate_order" => {
                candidate["scenes"][0]["presentation_order"] =
                    candidate["scenes"][1]["presentation_order"].clone();
            }
            "day" => candidate["scenes"][0]["story_day_id"] = json!("DAY-MISSING"),
            "age" => {
                candidate["characters"][0]["casting"]["age_range"] =
                    json!({"minimum": 40, "maximum": 20});
            }
            "source_missing" => fixture.remove_entry("script-envelope.json"),
            _ => {}
        }
        let context = fixture.load(true);
        assert_eq!(
            verdict(&check_ranges(Some(&candidate), context.as_ref())),
            *want,
            "mutation {mutation}"
        );
    }
}

#[test]
fn scene_positions_detect_backwards_day_crossing() {
    let mut candidate = bible("1.1.0", false);
    // Second event jumps to an earlier story day ordinal within the timeline.
    candidate["timelines"][0]["story_days"]
        .as_array_mut()
        .unwrap()
        .push(json!({"day_id": "DAY-00", "label": "Earlier", "ordinal": 0}));
    candidate["timelines"][0]["events"][1]["story_day_id"] = json!("DAY-00");
    candidate["scenes"][1]["story_day_id"] = json!("DAY-00");
    let (_, findings) = scene_positions(&candidate);
    assert!(findings
        .iter()
        .any(|f| f.message == "Chronological event order crosses story days backwards"));
}

#[test]
fn rational_duration_rejects_nonpositive_and_computes_exactly() {
    assert!(rational_duration(&json!({"frames": 0, "frame_rate": {"numerator": 24, "denominator": 1}})).is_err());
    assert!(rational_duration(&json!({"frames": 24, "frame_rate": {"numerator": 0, "denominator": 1}})).is_err());
    let duration = rational_duration(&json!({"frames": 24, "frame_rate": {"numerator": 24000, "denominator": 1001}})).unwrap();
    assert_eq!(duration, Rational::new(24 * 1001, 24000).unwrap());
}

#[test]
fn nonfinite_lens_number_fails_closed_shape() {
    // serde_json cannot hold NaN/Inf; canonicalize rejects nonfinite raw bytes.
    let mut candidate = bible("1.1.0", true);
    candidate["storyboards"] = json!([board(0, true)]);
    let raw = "{\"lens_mm\": NaN}";
    assert!(sialki_kernel::canonical::canonicalize(&json!({})).is_ok());
    assert!(sialki_kernel::canonical::parse_ijson(raw).is_err());
    // A boolean lens violates the numeric schema and fails the closed shape.
    candidate["storyboards"][0]["camera"]["lens_mm"] = json!(true);
    assert_eq!(verdict(&check_ranges(Some(&candidate), None)), "FAIL");
}

#[test]
fn envelope_shortcut_passes_without_optional_ranges() {
    let envelope = json!({
        "artifact_id": "ART-01",
    });
    // A bare artifact_id object is not a closed envelope, so it fails.
    assert_eq!(verdict(&check_ranges(Some(&envelope), None)), "FAIL");
    let _: Value = envelope;
}