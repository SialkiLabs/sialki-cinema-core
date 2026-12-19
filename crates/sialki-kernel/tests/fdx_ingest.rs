//! Clean room tests for hardened FDX ingestion: security gate, bounded
//! shapes, closed supported subset and line granular spans.

use sialki_kernel::gates::fdx::ingest_fdx;
use sialki_kernel::gates::fountain::{Dual, ParsedScript};

const MINIMAL_FDX: &[u8] = concat!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
    "<FinalDraft Type=\"Screenplay\" Version=\"5\">\n<Content>\n",
    "<Paragraph Type=\"Scene Heading\"><Text>INT. ROOM - DAY</Text></Paragraph>\n",
    "<Paragraph Type=\"Action\"><Text>A enters.</Text></Paragraph>\n",
    "<Paragraph Type=\"Transition\"><Text>CUT TO:</Text></Paragraph>\n",
    "</Content>\n</FinalDraft>\n",
)
.as_bytes();

fn kinds(parsed: &ParsedScript) -> Vec<&'static str> {
    parsed.elements.iter().map(|e| e.kind.as_str()).collect()
}

fn security_probe(body: &str) -> Vec<u8> {
    let doctype = concat!("<!", "DOCTYPE");
    let entity = concat!("<!", "ENTITY");
    format!(
        "<?xml version=\"1.0\"?>\n{doctype} FinalDraft [{entity} x \"{body}\"]>\n<FinalDraft Type=\"Screenplay\"><Content>&x;</Content></FinalDraft>\n"
    )
    .into_bytes()
}

#[test]
fn minimal_fdx_parses_three_spanned_elements() {
    let parsed = ingest_fdx(MINIMAL_FDX).unwrap();
    assert_eq!(parsed.source_format, "fdx");
    assert_eq!(kinds(&parsed), ["scene_heading", "action", "transition"]);
    assert_eq!(parsed.elements[0].text, "INT. ROOM - DAY");
    assert_eq!(parsed.elements[1].text, "A enters.");
    assert_eq!(parsed.elements[2].text, "CUT TO:");
    assert!(parsed.elements.iter().all(|e| e.page_label.is_none()));
    assert!(parsed.label_map().is_empty());
    for element in &parsed.elements {
        assert!(!MINIMAL_FDX[element.byte_start..element.byte_end].is_empty());
    }
}

#[test]
fn supported_subset_maps_kinds_dual_and_center() {
    let raw = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
        "<FinalDraft Type=\"Screenplay\" Version=\"5\">\n",
        "<TitlePage><Paragraph><Text>Test</Text><Text> Picture</Text></Paragraph></TitlePage>\n",
        "<Content>\n",
        "<Paragraph Type=\"Scene Heading\"><Text>INT. ROOM - DAY</Text></Paragraph>\n",
        "<Paragraph Type=\"Action\" Alignment=\"Center\"><Text>THE END</Text></Paragraph>\n",
        "<Paragraph Type=\"Character\" DualDialogue=\"Left\"><Text>ALICE</Text></Paragraph>\n",
        "<Paragraph Type=\"Dialogue\" DualDialogue=\"Left\"><Text>You came back.</Text></Paragraph>\n",
        "<Paragraph Type=\"Character\" DualDialogue=\"Right\"><Text>BOB</Text></Paragraph>\n",
        "<Paragraph Type=\"Dialogue\" DualDialogue=\"Right\"><Text>I never left.</Text></Paragraph>\n",
        "<Paragraph Type=\"Parenthetical\"><Text>(quietly)</Text></Paragraph>\n",
        "<Paragraph Type=\"Transition\"><Text>CUT TO:</Text></Paragraph>\n",
        "<Paragraph Type=\"General\"><Text>Layout text.</Text></Paragraph>\n",
        "<Paragraph Type=\"Action\"><Text>   </Text></Paragraph>\n",
        "</Content>\n</FinalDraft>\n",
    )
    .as_bytes();
    let parsed = ingest_fdx(raw).unwrap();
    assert_eq!(
        kinds(&parsed),
        [
            "title",
            "scene_heading",
            "centered",
            "character",
            "dialogue",
            "character",
            "dialogue",
            "parenthetical",
            "transition",
            "action"
        ]
    );
    assert_eq!(parsed.elements[0].text, "Test Picture");
    assert_eq!(parsed.elements[3].dual, Some(Dual::Left));
    assert_eq!(parsed.elements[5].dual, Some(Dual::Right));
    assert!(parsed.elements.iter().all(|e| e.page_label.is_none()));
    assert!(parsed.label_map().is_empty());
    for element in &parsed.elements {
        assert!(!raw[element.byte_start..element.byte_end].is_empty());
    }
}

#[test]
fn entity_and_dtd_probes_rejected_at_security_gate() {
    for body in [
        "SYSTEM \"file:///c:/windows/win.ini\"",
        "SYSTEM \"https://example.invalid/evil.dtd\"",
        "boom",
    ] {
        let err = ingest_fdx(&security_probe(body)).unwrap_err();
        assert_eq!(err.reason, "FDX_SECURITY", "body: {body}");
    }
}

#[test]
fn plain_doctype_rejected() {
    let doctype = concat!("<!", "DOCTYPE");
    let raw = format!(
        "<?xml version=\"1.0\"?>\n{doctype} FinalDraft>\n<FinalDraft Type=\"Screenplay\"><Content/></FinalDraft>\n"
    );
    let err = ingest_fdx(raw.as_bytes()).unwrap_err();
    assert_eq!(err.reason, "FDX_SECURITY");
}

#[test]
fn depth_bomb_rejected() {
    let raw = [b"<a>".repeat(40), b"</a>".repeat(40)].concat();
    let err = ingest_fdx(&raw).unwrap_err();
    assert_eq!(err.reason, "FDX_DEPTH_LIMIT");
}

#[test]
fn byte_bound_rejected() {
    let raw = [
        b"<FinalDraft>".to_vec(),
        vec![b' '; 16 * 1024 * 1024],
        b"</FinalDraft>".to_vec(),
    ]
    .concat();
    let err = ingest_fdx(&raw).unwrap_err();
    assert_eq!(err.reason, "FDX_BYTE_LIMIT");
}

#[test]
fn element_bound_rejected() {
    let paragraph = "<Paragraph Type=\"Action\"><Text>x</Text></Paragraph>";
    let raw = format!(
        "<FinalDraft Type=\"Screenplay\"><Content>{}</Content></FinalDraft>",
        paragraph.repeat(100_001)
    );
    let err = ingest_fdx(raw.as_bytes()).unwrap_err();
    assert_eq!(err.reason, "FDX_ELEMENT_LIMIT");
}

#[test]
fn unknown_constructs_are_explicitly_unsupported() {
    let cases: [&[u8]; 11] = [
        b"<NotFinalDraft Type=\"Screenplay\"/>",
        b"<FinalDraft Type=\"StagePlay\"/>",
        b"<FinalDraft Type=\"Screenplay\" Unknown=\"1\"/>",
        b"<FinalDraft Type=\"Screenplay\"><Unknown/></FinalDraft>",
        b"<FinalDraft Type=\"Screenplay\"><Content><NotParagraph/></Content></FinalDraft>",
        b"<FinalDraft Type=\"Screenplay\"><Content><Paragraph Type=\"Shot\"><Text>x</Text></Paragraph></Content></FinalDraft>",
        b"<FinalDraft Type=\"Screenplay\"><Content><Paragraph Type=\"Action\" Bogus=\"1\"><Text>x</Text></Paragraph></Content></FinalDraft>",
        b"<FinalDraft Type=\"Screenplay\"><Content><Paragraph Type=\"Action\"><Text Style=\"Bold\">x</Text></Paragraph></Content></FinalDraft>",
        b"<FinalDraft Type=\"Screenplay\"><Content><Paragraph Type=\"Action\"><SceneNumber>1</SceneNumber></Paragraph></Content></FinalDraft>",
        b"<FinalDraft Type=\"Screenplay\"><Content><Paragraph Type=\"Action\" Alignment=\"Right\"><Text>x</Text></Paragraph></Content></FinalDraft>",
        b"<FinalDraft Type=\"Screenplay\"><Content><Paragraph Type=\"Action\" DualDialogue=\"Left\"><Text>x</Text></Paragraph></Content></FinalDraft>",
    ];
    for raw in cases {
        let err = ingest_fdx(raw).unwrap_err();
        assert_eq!(err.reason, "UNSUPPORTED_FDX", "raw: {}", String::from_utf8_lossy(raw));
    }
}

#[test]
fn malformed_xml_rejected() {
    let err = ingest_fdx(b"<FinalDraft><Content>").unwrap_err();
    assert_eq!(err.reason, "FDX_MALFORMED");
}

#[test]
fn predefined_entity_reference_outside_document_element_is_malformed() {
    for raw in [
        concat!(
            "&amp;",
            r#"<FinalDraft Type="Screenplay"><Content/></FinalDraft>"#
        ),
        concat!(
            r#"<FinalDraft Type="Screenplay"><Content/></FinalDraft>"#,
            "&amp;"
        ),
        concat!(r#"<FinalDraft Type="Screenplay"/>"#, "&amp;"),
    ] {
        assert_eq!(
            ingest_fdx(raw.as_bytes()).unwrap_err().reason,
            "FDX_MALFORMED"
        );
    }
}

#[test]
fn multiline_paragraph_spans_cover_text_lines() {
    let raw = concat!(
        "<?xml version=\"1.0\"?>\n",
        "<FinalDraft Type=\"Screenplay\">\n",
        "<Content>\n",
        "<Paragraph Type=\"Dialogue\"><Text>\n",
        "Hello\n",
        "</Text></Paragraph>\n",
        "<Paragraph Type=\"Action\">\n",
        "<Text>one</Text>\n",
        "<Text>two</Text>\n",
        "</Paragraph>\n",
        "</Content>\n",
        "</FinalDraft>\n",
    )
    .as_bytes();
    let parsed = ingest_fdx(raw).unwrap();
    assert_eq!(parsed.elements[0].text, "Hello");
    assert_eq!(parsed.elements[0].line_start, 4);
    assert_eq!(parsed.elements[0].line_end, 4);
    assert_eq!(parsed.elements[1].text, "onetwo");
    assert_eq!(parsed.elements[1].line_start, 7);
    assert_eq!(parsed.elements[1].line_end, 9);
}

#[test]
fn dialogue_strips_only_newlines_while_action_strips_whitespace() {
    let raw = concat!(
        "<FinalDraft Type=\"Screenplay\"><Content>\n",
        "<Paragraph Type=\"Dialogue\"><Text>  Hi  </Text></Paragraph>\n",
        "<Paragraph Type=\"Action\"><Text>  Ho  </Text></Paragraph>\n",
        "</Content></FinalDraft>\n",
    )
    .as_bytes();
    let parsed = ingest_fdx(raw).unwrap();
    assert_eq!(parsed.elements[0].text, "  Hi  ");
    assert_eq!(parsed.elements[1].text, "Ho");
}
