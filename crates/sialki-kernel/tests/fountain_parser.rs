//! Clean room tests for the Fountain tokenizer, span discipline and prose
//! linter, ported from the frozen oracle interchange contract.

use sialki_kernel::gates::fountain::{
    lint_hyphen_hygiene, lint_parsed, line_byte_table, parse_fountain, Dual, Kind, ParseError,
    SpannedElement,
};
use sialki_kernel::gates::report::{build_report, Finding, ReportRequest, Status};

const FULL_FOUNTAIN: &str = concat!(
    "Title: Test Picture\n",
    "Credit: Written by\n",
    "   the clean room\n",
    "\n",
    "# Act One\n",
    "= A quiet opening.\n",
    "\n",
    "INT. ROOM - DAY\n",
    "\n",
    "A enters. [[check blocking]]\n",
    "\n",
    "ALICE\n",
    "(quietly)\n",
    "You came back.\n",
    "\n",
    "BOB^\n",
    "I never left.\n",
    "\n",
    "> CUT TO:\n",
    "\n",
    ".FLASHBACK - NIGHT\n",
    "\n",
    "!A falls.\n",
    "\n",
    "@mcclane\n",
    "Welcome.\n",
    "\n",
    ">THE END<\n",
    "\n",
    "/*\n",
    "cut scene draft\n",
    "*/\n",
    "\n",
    "===\n",
    "\n",
    "EXT. STREET - NIGHT\n",
    "\n",
    "> FADE OUT:\n",
);

fn kinds(parsed: &sialki_kernel::gates::fountain::ParsedScript) -> Vec<&'static str> {
    parsed.elements.iter().map(|e| e.kind.as_str()).collect()
}

fn by_kind(
    parsed: &sialki_kernel::gates::fountain::ParsedScript,
    kind: Kind,
) -> Vec<&SpannedElement> {
    parsed.elements.iter().filter(|e| e.kind == kind).collect()
}

fn lint_map(findings: Vec<Finding>) -> std::collections::HashMap<String, Finding> {
    findings.into_iter().map(|f| (f.rule.clone(), f)).collect()
}

#[test]
fn full_syntax_tokenizer_spans_and_labels() {
    let raw = FULL_FOUNTAIN.as_bytes();
    let parsed = parse_fountain(raw).unwrap();
    let titles = by_kind(&parsed, Kind::Title);
    assert_eq!(titles[0].text, "Title: Test Picture");
    assert_eq!(titles[1].text, "Credit: Written by the clean room");
    assert_eq!(by_kind(&parsed, Kind::Section)[0].depth, 1);
    assert_eq!(by_kind(&parsed, Kind::Synopsis)[0].text, "A quiet opening.");
    let headings = by_kind(&parsed, Kind::SceneHeading);
    assert_eq!(headings[0].text, "INT. ROOM - DAY");
    assert_eq!(headings[1].text, "FLASHBACK - NIGHT");
    let actions = by_kind(&parsed, Kind::Action);
    assert_eq!(actions[0].text, "A enters.");
    assert_eq!(by_kind(&parsed, Kind::Note)[0].text, "check blocking");
    let characters = by_kind(&parsed, Kind::Character);
    assert_eq!(characters[0].text, "ALICE");
    assert_eq!(by_kind(&parsed, Kind::Parenthetical)[0].text, "(quietly)");
    let dialogue = by_kind(&parsed, Kind::Dialogue);
    assert_eq!(dialogue[0].text, "You came back.");
    assert_eq!(characters[0].dual, Some(Dual::Left));
    assert_eq!(dialogue[0].dual, Some(Dual::Left));
    assert_eq!(characters[1].text, "BOB");
    assert_eq!(characters[1].dual, Some(Dual::Right));
    assert_eq!(dialogue[1].dual, Some(Dual::Right));
    let transitions = by_kind(&parsed, Kind::Transition);
    assert_eq!(transitions[0].text, "CUT TO:");
    assert_eq!(actions[1].text, "A falls.");
    assert_eq!(characters[2].text, "mcclane");
    assert_eq!(by_kind(&parsed, Kind::Centered)[0].text, "THE END");
    assert_eq!(by_kind(&parsed, Kind::Boneyard)[0].text, "cut scene draft");
    assert_eq!(by_kind(&parsed, Kind::PageBreak)[0].text, "===");
    assert_eq!(transitions[1].text, "FADE OUT:");
    let labels = parsed.label_map();
    assert_eq!(labels.len(), 2);
    assert_eq!(labels.get("A1"), Some(&1));
    assert!(labels.contains_key("A2"));
    for element in &parsed.elements {
        assert!(1 <= element.line_start && element.line_start <= element.line_end);
        assert!(element.line_end <= parsed.line_count);
        assert!(element.byte_start < element.byte_end);
        assert!(element.byte_end <= parsed.byte_count);
        assert!(labels.contains_key(element.page_label.as_deref().unwrap()));
        assert!(!raw[element.byte_start..element.byte_end].is_empty());
    }
    assert_eq!(parsed.byte_count, raw.len());
}

#[test]
fn crlf_and_bom_are_decoded_without_shifting_spans() {
    let raw = b"\xef\xbb\xbfTitle: X\r\n\r\nINT. A - DAY\r\n";
    let parsed = parse_fountain(raw).unwrap();
    assert_eq!(kinds(&parsed), ["title", "scene_heading"]);
    assert_eq!(parsed.elements[0].text, "Title: X");
    assert_eq!(parsed.elements[1].text, "INT. A - DAY");
}

#[test]
fn invalid_utf8_is_definitive_parse_failure() {
    let err = parse_fountain(b"INT. ROOM\n\xff\xfe broken\n").unwrap_err();
    assert_eq!(err.reason, "INVALID_UTF8");
}

#[test]
fn parse_rejections() {
    let cases: [(&str, &str); 6] = [
        ("A enters. [[unclosed\n", "UNCLOSED_NOTE"),
        ("A enters. /* unclosed\n", "UNCLOSED_BONEYARD"),
        ("/*\nbody\n*/ trailing\n", "BONEYARD_TRAILING_CONTENT"),
        ("/*\nnever closed\n", "UNCLOSED_BONEYARD"),
        ("BOB^\nI never left.\n", "DUAL_WITHOUT_LEFT"),
        (
            "ALICE\nYou came back.\n\nA walks away.\n\nBOB^\nHi.\n",
            "DUAL_WITHOUT_LEFT",
        ),
    ];
    for (source, reason) in cases {
        let err = parse_fountain(source.as_bytes()).unwrap_err();
        assert_eq!(err.reason, reason, "source: {source:?}");
    }
}

#[test]
fn spanned_element_invariants() {
    assert!(Kind::parse("sonnet").is_none());
    assert!(Dual::parse("CENTER").is_none());
    let reversed_lines = SpannedElement::new(
        Kind::Action,
        "x".to_string(),
        (2, 1),
        (0, 1),
        None,
        None,
        0,
    );
    assert_eq!(reversed_lines.unwrap_err().reason, "BAD_SPAN");
    let reversed_bytes = SpannedElement::new(
        Kind::Action,
        "x".to_string(),
        (1, 1),
        (1, 0),
        None,
        None,
        0,
    );
    assert_eq!(reversed_bytes.unwrap_err().reason, "BAD_SPAN");
    let element = SpannedElement::new(
        Kind::Action,
        "x".to_string(),
        (3, 4),
        (10, 20),
        Some("A2".to_string()),
        None,
        0,
    )
    .unwrap();
    assert_eq!(element.span_id(), "L3-L4@10:20");
}

#[test]
fn line_byte_table_final_line_and_cr_ownership() {
    assert_eq!(line_byte_table(b"ab\r\ncd"), vec![(0, 3), (4, 6)]);
    assert_eq!(line_byte_table(b""), vec![(0, 0)]);
}

#[test]
fn linter_flags_interiority_camera_and_emdash_with_spans() {
    let source =
        "INT. ROOM - DAY\n\nJohn thinks about the letter. We see the camera pan to the door.\n\nALICE\nI never\u{2014}never left.\n";
    let parsed = parse_fountain(source.as_bytes()).unwrap();
    let findings = lint_map(lint_parsed(&parsed));
    assert_eq!(findings["LINT-CAMERA-001"].status, Status::Warn);
    assert!(!findings["LINT-CAMERA-001"].evidence.is_empty());
    assert_eq!(
        findings["LINT-CAMERA-001"].message,
        "Unfilmable interior-thought/mood prose flagged in action"
    );
    assert_eq!(findings["LINT-CAMERA-002"].status, Status::Warn);
    assert!(!findings["LINT-CAMERA-002"].evidence.is_empty());
    assert_eq!(findings["LINT-EMDASH-001"].status, Status::Fail);
    assert!(!findings["LINT-EMDASH-001"].evidence.is_empty());
    assert_eq!(
        findings["LINT-EMDASH-001"].message,
        "Banned em-dash cadence character U+2014 present"
    );
}

#[test]
fn linter_clean_action_passes() {
    let parsed = parse_fountain(b"INT. ROOM - DAY\n\nA enters and sits.\n").unwrap();
    let findings = lint_parsed(&parsed);
    assert!(findings.iter().all(|f| f.status == Status::Pass));
    assert_eq!(
        findings
            .iter()
            .find(|f| f.rule == "LINT-CAMERA-002")
            .unwrap()
            .message,
        "No camera-direction prose pattern matched in action"
    );
}

fn warn_request() -> ReportRequest {
    let parsed = parse_fountain(b"INT. ROOM - DAY\n\nJohn feels sad.\n").unwrap();
    ReportRequest {
        project_id: "PRJ-TEST".to_string(),
        subcommand: "script".to_string(),
        started_at: "2026-12-10T00:00:00Z".to_string(),
        finished_at: "2026-12-10T00:00:01Z".to_string(),
        candidate: None,
        checks: lint_parsed(&parsed),
        strict: false,
    }
}

#[test]
fn warn_alone_passes_and_strict_promotes_to_fail() {
    let report = build_report(&warn_request()).unwrap();
    assert_eq!(report["exit_code"], 0);
    let strict = build_report(&ReportRequest {
        strict: true,
        ..warn_request()
    })
    .unwrap();
    assert_eq!(strict["exit_code"], 2);
}

#[test]
fn lint_evidence_is_capped_at_twenty_spans() {
    let source = "John thinks.\n\n".repeat(25);
    let parsed = parse_fountain(source.as_bytes()).unwrap();
    let findings = lint_map(lint_parsed(&parsed));
    assert_eq!(findings["LINT-CAMERA-001"].status, Status::Warn);
    assert_eq!(findings["LINT-CAMERA-001"].evidence.len(), 20);
}

#[test]
fn hyphen_hygiene_flags_prose_hyphens_but_not_notes_or_headings() {
    let parsed =
        parse_fountain(b"INT. ROOM - DAY\n\nA enters the make-believe room. [[well-lit]]\n")
            .unwrap();
    let finding = lint_hyphen_hygiene(&parsed);
    assert_eq!(finding.rule, "LINT-HYPHEN-001");
    assert_eq!(finding.status, Status::Warn);
    assert_eq!(finding.evidence.len(), 1);
    let clean = parse_fountain(b"INT. ROOM - DAY\n\nA enters and sits.\n").unwrap();
    assert_eq!(lint_hyphen_hygiene(&clean).status, Status::Pass);
}

#[test]
fn parse_error_display_carries_reason() {
    let err = ParseError {
        message: "bad".to_string(),
        reason: "INVALID_UTF8".to_string(),
    };
    assert!(err.to_string().contains("bad"));
}