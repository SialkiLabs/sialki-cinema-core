use super::operations::MAX_DRAFT_BYTES;
use super::{problem, Outcome};
use crate::gates::fdx::ingest_fdx;
use crate::gates::fountain::{parse_fountain, Dual, Kind, ParsedScript, SpannedElement};
use crate::gates::report::Status;
use crate::gates::runner::{run_interchange_bytes, run_script_bytes};
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use sialki_pdf::{DualSide, ElementKind};
use std::fmt::Write;
use std::sync::OnceLock;

mod otio;

pub(super) fn convert(raw: &[u8], source: &str, target: &str) -> Outcome<Vec<u8>> {
    if raw.len() > MAX_DRAFT_BYTES {
        return Err(capacity());
    }
    if target == "otio" {
        return otio::render(raw, source);
    }
    if target == "pdf" {
        return render_pdf(raw, source).map(|(bytes, _)| bytes);
    }
    let parsed = parse(raw, source)?;
    let artifact = if source == target {
        raw.to_vec()
    } else {
        if source == "fdx" {
            check_fdx_metadata(raw)?;
        }
        if parsed
            .elements
            .iter()
            .any(|element| fountain_markup(&element.text))
        {
            return Err(problem(
                "I-16",
                "Inline Fountain formatting cannot be preserved",
            ));
        }
        let rendered = match target {
            "fdx" => render_fdx(&parsed.elements)?,
            "fountain" => render_fountain(&parsed.elements),
            _ => return Err(problem("I-16", "Unknown interchange target format")),
        };
        if rendered.len() > MAX_DRAFT_BYTES {
            return Err(capacity());
        }
        let output = parse(rendered.as_bytes(), target)?;
        if parsed.elements.len() != output.elements.len()
            || !parsed.elements.iter().zip(&output.elements).all(|(a, b)| {
                (a.kind, &a.text, a.dual, a.depth) == (b.kind, &b.text, b.dual, b.depth)
            })
        {
            return Err(problem(
                "I-16",
                "The target format changes the screenplay structure or text",
            ));
        }
        rendered.into_bytes()
    };
    if artifact.len() > MAX_DRAFT_BYTES {
        return Err(capacity());
    }
    let result = run_interchange_bytes(raw, source, &artifact, target)
        .map_err(|_| problem("I-16", "The interchange report could not be evaluated"))?;
    if result.checks.is_empty()
        || result
            .checks
            .iter()
            .any(|check| check.status != Status::Pass)
    {
        return Err(problem("I-16", "The interchange report did not pass"));
    }
    Ok(artifact)
}

fn capacity() -> sialki_proto::v1::KernelError {
    problem(
        "CAPACITY_EXCEEDED",
        "The interchange export exceeds the IPC response limit",
    )
}

/// Renders the print artifact. PDF is a terminal render rather than an
/// interchange target, so it admits the printable kinds plus the title page
/// and explicit breaks, and it bounds the artifact at the PDF capacity instead
/// of the draft capacity. Warn findings stay admissible because a stored draft
/// may carry advisory camera notes.
pub(super) fn render_pdf(raw: &[u8], source: &str) -> Outcome<(Vec<u8>, usize)> {
    if raw.len() > MAX_DRAFT_BYTES {
        return Err(capacity());
    }
    let parsed = parse(raw, source)?;
    if parsed
        .elements
        .iter()
        .any(|element| fountain_markup(&element.text))
    {
        return Err(problem(
            "I-16",
            "Inline Fountain formatting cannot be preserved",
        ));
    }
    let screenplay = print_screenplay(&parsed.elements)?;
    admit_report(raw, source)?;
    sialki_pdf::render_inspected(&screenplay)
        .map(|r| (r.pdf, r.page_count))
        .map_err(|error| problem(error.code(), &error.to_string()))
}

fn admit_report(raw: &[u8], source: &str) -> Outcome<()> {
    let report = run_script_bytes(raw, source)
        .map_err(|_| problem("I-16", "The screenplay report could not be evaluated"))?;
    if report.checks.is_empty()
        || report
            .checks
            .iter()
            .any(|check| !matches!(check.status, Status::Pass | Status::Warn))
    {
        return Err(problem("I-16", "The screenplay report did not pass"));
    }
    Ok(())
}

fn print_screenplay(elements: &[SpannedElement]) -> Outcome<sialki_pdf::Screenplay> {
    let title_count = elements
        .iter()
        .take_while(|element| element.kind == Kind::Title)
        .count();
    let mut body = Vec::with_capacity(elements.len() - title_count);
    for element in &elements[title_count..] {
        let kind = match element.kind {
            Kind::SceneHeading => ElementKind::SceneHeading,
            Kind::Action => ElementKind::Action,
            Kind::Character => ElementKind::Character,
            Kind::Dialogue => ElementKind::Dialogue,
            Kind::Parenthetical => ElementKind::Parenthetical,
            Kind::Transition => ElementKind::Transition,
            Kind::Centered => ElementKind::Centered,
            Kind::PageBreak => ElementKind::PageBreak,
            _ => {
                return Err(problem(
                    "I-16",
                    "The source includes structure that the print layout cannot represent",
                ))
            }
        };
        body.push(sialki_pdf::Element {
            kind,
            text: element.text.clone(),
            dual: element.dual.map(|dual| match dual {
                Dual::Left => DualSide::Left,
                Dual::Right => DualSide::Right,
            }),
        });
    }
    Ok(sialki_pdf::Screenplay {
        title_page: elements[..title_count]
            .iter()
            .map(|element| element.text.clone())
            .collect(),
        elements: body,
    })
}

fn parse(raw: &[u8], format: &str) -> Outcome<ParsedScript> {
    let invalid = || {
        problem(
            "I-16",
            "The screenplay is outside the admitted interchange format",
        )
    };
    match format {
        "fountain" => parse_fountain(raw),
        "fdx" => {
            let xml = std::str::from_utf8(raw).map_err(|_| invalid())?;
            if !xml.chars().all(xml_character) {
                return Err(invalid());
            }
            ingest_fdx(raw)
        }
        _ => return Err(problem("I-16", "Unknown interchange source format")),
    }
    .map_err(|_| invalid())
}

fn fountain_markup(text: &str) -> bool {
    static MARKUP: OnceLock<regex::Regex> = OnceLock::new();
    MARKUP
        .get_or_init(|| {
            regex::Regex::new(r"\*[^*\s](?:[^*\n]*[^*\s])?\*|_[^_\s](?:[^_\n]*[^_\s])?_|\\[\*_]")
                .expect("static Fountain formatting pattern")
        })
        .is_match(text)
}

fn check_fdx_metadata(raw: &[u8]) -> Outcome<()> {
    let mut reader = Reader::from_reader(raw);
    let mut text = false;
    let loss = || {
        problem(
            "I-16",
            "The source includes FDX metadata that Fountain cannot preserve",
        )
    };
    loop {
        match reader.read_event().map_err(|_| loss())? {
            Event::Eof => return Ok(()),
            Event::Start(ref element) | Event::Empty(ref element)
                if fdx_metadata(element, reader.decoder()) =>
            {
                return Err(loss())
            }
            Event::Start(element) if element.name().as_ref() == b"Text" => text = true,
            Event::End(element) if element.name().as_ref() == b"Text" => text = false,
            Event::Text(value) if !text && !value.iter().all(u8::is_ascii_whitespace) => {
                return Err(loss())
            }
            Event::CData(_) | Event::GeneralRef(_) if !text => return Err(loss()),
            Event::Comment(_) | Event::PI(_) => return Err(loss()),
            _ => {}
        }
    }
}

fn fdx_metadata(element: &BytesStart<'_>, decoder: quick_xml::encoding::Decoder) -> bool {
    match element.name().as_ref() {
        b"Content" | b"TitlePage" => element.attributes().next().is_some(),
        b"Paragraph" => element.attributes().flatten().any(|attr| {
            attr.key.as_ref() == b"Type"
                && crate::gates::fdx::decode_attribute(decoder, &attr)
                    .is_ok_and(|value| value == "General")
        }),
        _ => false,
    }
}

fn render_fdx(elements: &[SpannedElement]) -> Outcome<String> {
    let mut output = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<FinalDraft Type=\"Screenplay\" Version=\"5\">\n");
    let title_count = elements
        .iter()
        .take_while(|element| element.kind == Kind::Title)
        .count();
    if title_count != 0 {
        output.push_str("<TitlePage>\n");
        for element in &elements[..title_count] {
            writeln!(
                output,
                "<Paragraph><Text>{}</Text></Paragraph>",
                xml_text(element)?
            )
            .expect("writing to a String succeeds");
        }
        output.push_str("</TitlePage>\n");
    }
    output.push_str("<Content>\n");
    for element in &elements[title_count..] {
        let (kind, alignment) = match element.kind {
            Kind::SceneHeading => {
                if element.text.ends_with('#')
                    && element.text[..element.text.len() - 1].contains('#')
                {
                    return Err(problem(
                        "I-16",
                        "Explicit Fountain scene numbers cannot be preserved",
                    ));
                }
                ("Scene Heading", "")
            }
            Kind::Action => ("Action", ""),
            Kind::Character => ("Character", ""),
            Kind::Dialogue => ("Dialogue", ""),
            Kind::Parenthetical => ("Parenthetical", ""),
            Kind::Transition => ("Transition", ""),
            Kind::Centered => ("Action", " Alignment=\"Center\""),
            _ => {
                return Err(problem(
                    "I-16",
                    "The source includes Fountain structure that FDX cannot preserve",
                ))
            }
        };
        let dual = match element.dual {
            Some(Dual::Left) => " DualDialogue=\"Left\"",
            Some(Dual::Right) => " DualDialogue=\"Right\"",
            None => "",
        };
        writeln!(
            output,
            "<Paragraph Type=\"{kind}\"{alignment}{dual}><Text>{}</Text></Paragraph>",
            xml_text(element)?
        )
        .expect("writing to a String succeeds");
        if output.len() > MAX_DRAFT_BYTES {
            return Err(capacity());
        }
    }
    output.push_str("</Content>\n</FinalDraft>\n");
    Ok(output)
}

fn xml_text(element: &SpannedElement) -> Outcome<std::borrow::Cow<'_, str>> {
    if !element
        .text
        .chars()
        .all(|ch| ch != '\r' && xml_character(ch))
    {
        return Err(problem(
            "I-16",
            "Text contains characters that cannot be preserved in XML",
        ));
    }
    Ok(quick_xml::escape::escape(&element.text))
}

fn xml_character(ch: char) -> bool {
    matches!(ch, '\u{09}' | '\u{0a}' | '\u{0d}' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
}

fn render_fountain(elements: &[SpannedElement]) -> String {
    let mut output = String::new();
    let mut previous = None;
    for element in elements {
        if !output.is_empty()
            && !matches!(element.kind, Kind::Dialogue | Kind::Parenthetical)
            && !(element.kind == Kind::Title && previous == Some(Kind::Title))
        {
            output.push('\n');
        }
        let (prefix, suffix) = match element.kind {
            Kind::SceneHeading => (". ", ""),
            Kind::Character if element.dual == Some(Dual::Right) => ("@ ", " ^"),
            Kind::Character => ("@ ", ""),
            Kind::Transition => ("> ", ""),
            Kind::Centered => ("> ", " <"),
            _ => ("", ""),
        };
        if element.kind == Kind::Action {
            for line in element.text.split('\n') {
                writeln!(output, "! {line}").expect("writing to a String succeeds");
            }
        } else {
            writeln!(output, "{prefix}{}{suffix}", element.text)
                .expect("writing to a String succeeds");
        }
        previous = Some(element.kind);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &[u8] = b"Title: Lake House\n\nINT. ROOM - DAY\n\nSam opens the door.\nRain fills the room.\n\nALICE\n(quietly)\nStay & watch.\n\nBOB^\nOpen the door.\n\n> CUT TO:\n\n> THE END <\n";

    #[test]
    fn otio_is_canonical_and_independent_of_source_layout() {
        use crate::canonical::{canonicalize, parse_ijson, sha256_bytes};
        let fdx = convert(SAMPLE, "fountain", "fdx").unwrap();
        let pretty = String::from_utf8(fdx)
            .unwrap()
            .replace("><Text>", ">\n    <Text>");
        let bytes = convert(SAMPLE, "fountain", "otio").unwrap();
        assert_eq!(bytes, convert(SAMPLE, "fountain", "otio").unwrap());
        assert_eq!(bytes, convert(pretty.as_bytes(), "fdx", "otio").unwrap());
        let tree = parse_ijson(std::str::from_utf8(&bytes).unwrap()).unwrap();
        assert_eq!(canonicalize(&tree).unwrap().as_bytes(), bytes);
        assert_eq!(tree["metadata"]["sialki"]["titles"][0], "Title: Lake House");
        let clips = tree["tracks"]["children"][0]["children"]
            .as_array()
            .unwrap();
        assert_eq!(clips.len(), 5);
        assert_eq!(bytes.len(), 3_054);
        let dual = &clips[2]["metadata"]["sialki"];
        assert_eq!(dual["kind"], "dual");
        assert_eq!(dual["parts"][0]["side"], "LEFT");
        assert_eq!(dual["parts"][3]["side"], "RIGHT");
        // Weights 1, 3, 6, 2, 2. The longer speech has five lines with separators.
        assert_eq!(clips[2]["source_range"]["duration"]["value"], 617);
        assert_eq!(
            sha256_bytes(&bytes),
            "5acad4b1f0f9ebbe95988537856793627335da8c373ac1ff77cc38e4758161ff"
        );
    }

    #[test]
    fn otio_rejects_loss_and_empty_sections() {
        for source in [
            "",
            "Title: Empty\n\n",
            "A *marked* word.",
            "A [[note]] here.",
            "/* hidden */\n\nVisible.",
            "# Section\n\nBody.",
            "===\n\nBody.",
            "Body.\n\n===",
            "Body.\n\n===\n\n===\n\nEnd.",
            "BOB^\nSpeak.",
            "A \u{2014} B.",
            "Noncharacter \u{fdd0}.",
            "Noncharacter \u{10ffff}.",
        ] {
            assert_eq!(
                convert(source.as_bytes(), "fountain", "otio")
                    .unwrap_err()
                    .code,
                "I-16",
                "{source:?}"
            );
        }
        assert_eq!(
            convert(&vec![b'a'; MAX_DRAFT_BYTES + 1], "fountain", "otio")
                .unwrap_err()
                .code,
            "CAPACITY_EXCEEDED"
        );
    }

    #[test]
    fn otio_text_admission_is_uniform() {
        for (format, template) in [
            ("fountain", "Title: Lake House @\n\nSam opens the door."),
            ("fountain", "Title: Lake House\n   Second @\n\nSam opens the door."),
            ("fountain", "Sam @ opens the door."),
            ("fdx", r#"<FinalDraft Type="Screenplay"><TitlePage><Paragraph><Text>Title: Lake House @</Text></Paragraph></TitlePage><Content><Paragraph Type="Action"><Text>Sam opens the door.</Text></Paragraph></Content></FinalDraft>"#),
            ("fdx", r#"<FinalDraft Type="Screenplay"><Content><Paragraph Type="Action"><Text>Sam @ opens the door.</Text></Paragraph></Content></FinalDraft>"#),
        ] {
            let export = |text: &str| convert(template.replace('@', text).as_bytes(), format, "otio");
            export("by\tJoe").unwrap();
            for text in ["[[editorial note]]", "/* hidden */", "[[", "]]", "/*", "*/",
                "a\0b", "a\u{1}b", "a\u{7f}b", "a\u{85}b", "\u{85}", "a\u{fdd0}b", "a\u{10ffff}b"] {
                assert_eq!(export(text).unwrap_err().code, "I-16", "{template} {text:?}");
            }
        }
    }

    #[test]
    fn otio_rejects_each_fdx_metadata_change() {
        let valid = r#"<FinalDraft Type="Screenplay"><TitlePage><Paragraph><Text>Title: Lake House</Text></Paragraph></TitlePage><Content><Paragraph Type="Action"><Text>Sam opens the door.</Text></Paragraph></Content></FinalDraft>"#;
        convert(valid.as_bytes(), "fdx", "otio").unwrap();
        for (from, to) in [
            ("<Content>", "<Content><!--note-->"),
            ("<Content>", "<Content><?edit now?>"),
            ("Action", "General"),
            ("<Content>", r#"<Content Extra="1">"#),
            ("<TitlePage>", r#"<TitlePage Extra="1">"#),
        ] {
            let changed = valid.replace(from, to);
            assert_eq!(convert(changed.as_bytes(), "fdx", "otio").unwrap_err().code, "I-16", "{to}");
        }
    }

    #[test]
    fn otio_rejects_excess_structure_and_escaped_output() {
        for source in [
            "Sam enters.\n\n".repeat(20_001),
            format!("{}\nSam enters.", "Title: Lake House\n".repeat(33)),
            format!("ALICE\n{}", "(softly)\nStay.\n".repeat(2_048)),
            format!("Sam says {}.", "\"".repeat(MAX_DRAFT_BYTES / 2)),
        ] {
            assert!(source.len() < MAX_DRAFT_BYTES);
            assert_eq!(convert(source.as_bytes(), "fountain", "otio").unwrap_err().code,
                "CAPACITY_EXCEEDED", "{}", &source[..16]);
        }
    }

    #[test]
    fn otio_sections_close_at_exact_page_boundaries() {
        let text = "He says \"Hello\" \\ café 東京.";
        let source = format!("{}\n===\n\n{text}\n", "Rain falls.\n".repeat(56));
        let bytes = convert(source.as_bytes(), "fountain", "otio").unwrap();
        let tree = crate::canonical::parse_ijson(std::str::from_utf8(&bytes).unwrap()).unwrap();
        let info = &tree["metadata"]["sialki"];
        assert_eq!(info["section_start_frames"], serde_json::json!([0, 2880]));
        assert_eq!(info["total_frames"], 4320);
        let clips = &tree["tracks"]["children"][0]["children"];
        assert_eq!(clips[0]["source_range"]["duration"]["value"], 2880);
        assert_eq!(clips[1]["metadata"]["sialki"]["start_frame"], 2880);
        assert_eq!(clips[1]["source_range"]["duration"]["value"], 1440);
        assert_eq!(clips[1]["name"], text);
    }

    #[test]
    fn both_formats_keep_title_dual_dialogue_and_action() {
        let fdx = convert(SAMPLE, "fountain", "fdx").unwrap();
        let xml = std::str::from_utf8(&fdx).unwrap();
        assert!(xml.contains("Stay &amp; watch."));
        assert!(xml.contains("DualDialogue=\"Right\""));
        let fountain = convert(&fdx, "fdx", "fountain").unwrap();
        let checked = run_interchange_bytes(SAMPLE, "fountain", &fountain, "fountain").unwrap();
        assert!(checked
            .checks
            .iter()
            .all(|finding| finding.status == Status::Pass));
    }

    #[test]
    fn exact_export_preserves_metadata_in_its_own_format() {
        let fountain = b"Title: Story\r\n\r\n# Hidden structure\r\n\r\nSomething happens.\r\n";
        assert_eq!(convert(fountain, "fountain", "fountain").unwrap(), fountain);
        assert_eq!(
            convert(fountain, "fountain", "fdx").unwrap_err().code,
            "I-16"
        );
        let fdx = b"<FinalDraft Type=\"Screenplay\"><Content><!-- Work note --><Paragraph Type=\"Action\"><Text>Something happens.</Text></Paragraph></Content></FinalDraft>";
        assert_eq!(convert(fdx, "fdx", "fdx").unwrap(), fdx);
        assert_eq!(convert(fdx, "fdx", "fountain").unwrap_err().code, "I-16");
    }

    #[test]
    fn conversion_blocks_metadata_and_unrepresentable_text() {
        let styled = b"INT. ROOM - DAY\n\nSam opens the *door*.\n";
        assert_eq!(convert(styled, "fountain", "fdx").unwrap_err().code, "I-16");
        let numbered = b"INT. ROOM - DAY #2#\n\nSam opens the door.\n";
        assert_eq!(
            convert(numbered, "fountain", "fdx").unwrap_err().code,
            "I-16"
        );
        let fdx = b"<FinalDraft Type=\"Screenplay\"><Content><Paragraph Type=\"Action\"><Text>Sam opens the [[door]].</Text></Paragraph></Content></FinalDraft>";
        assert_eq!(convert(fdx, "fdx", "fountain").unwrap_err().code, "I-16");
        let empty_xml = b"<FinalDraft";
        assert_eq!(convert(empty_xml, "fdx", "fdx").unwrap_err().code, "I-16");
    }

    #[test]
    fn pdf_export_is_a_valid_pdf_and_repeats_byte_for_byte() {
        let first = convert(SAMPLE, "fountain", "pdf").unwrap();
        let second = convert(SAMPLE, "fountain", "pdf").unwrap();
        assert!(first.starts_with(b"%PDF-"));
        assert_eq!(first, second);
    }

    #[test]
    fn pdf_export_depends_on_the_ast_not_the_source_format() {
        let fdx = convert(SAMPLE, "fountain", "fdx").unwrap();
        assert_eq!(
            convert(SAMPLE, "fountain", "pdf").unwrap(),
            convert(&fdx, "fdx", "pdf").unwrap()
        );
    }

    #[test]
    fn pdf_export_keeps_the_title_page_dual_dialogue_and_centered_text() {
        let parsed = parse(SAMPLE, "fountain").unwrap();
        let screenplay = print_screenplay(&parsed.elements).unwrap();
        let rendered = sialki_pdf::render_inspected(&screenplay).unwrap();
        assert_eq!(rendered.page_count, 2);
        assert!(rendered.page_text[0].contains("Lake House"));
        assert!(!rendered.page_text[0].contains("Title:"));
        assert!(rendered.page_text[1].contains("INT. ROOM - DAY"));
        assert!(rendered.page_text[1].contains("Stay & watch."));
        assert!(rendered.page_text[1].contains("Open the door."));
        assert!(rendered.page_text[1].contains("THE END"));
        assert!(rendered.page_text[1].contains("2."));
    }

    #[test]
    fn pdf_export_honours_explicit_breaks_and_the_line_capacity() {
        let broken = b"First page.\n\n===\n\nSecond page.\n";
        let parsed = parse(broken, "fountain").unwrap();
        let rendered =
            sialki_pdf::render_inspected(&print_screenplay(&parsed.elements).unwrap()).unwrap();
        assert_eq!(rendered.page_count, 2);
        assert!(rendered.page_text[0].contains("First page."));
        assert!(rendered.page_text[1].contains("Second page."));

        let long = vec!["Line of screenplay text."; 60].join("\n");
        let parsed = parse(long.as_bytes(), "fountain").unwrap();
        let rendered =
            sialki_pdf::render_inspected(&print_screenplay(&parsed.elements).unwrap()).unwrap();
        assert_eq!(rendered.page_count, 2);
    }

    #[test]
    fn pdf_export_stays_literal_for_hostile_typst_syntax() {
        let hostile = b"INT. ROOM - DAY\n\nSam types #read(\"/etc/passwd\") and #eval(\"1+1\").\n";
        let parsed = parse(hostile, "fountain").unwrap();
        let rendered =
            sialki_pdf::render_inspected(&print_screenplay(&parsed.elements).unwrap()).unwrap();
        assert!(rendered.page_text[0].contains("#read(\"/etc/passwd\")"));
        assert!(rendered.page_text[0].contains("#eval(\"1+1\")"));
    }

    #[test]
    fn pdf_export_fails_closed_on_markup_notes_and_oversized_input() {
        let styled = b"INT. ROOM - DAY\n\nSam opens the *door*.\n";
        assert_eq!(convert(styled, "fountain", "pdf").unwrap_err().code, "I-16");
        let noted = b"INT. ROOM - DAY\n\n[[a work note]]\n\nSam opens the door.\n";
        assert_eq!(convert(noted, "fountain", "pdf").unwrap_err().code, "I-16");
        let oversized = vec![b'x'; MAX_DRAFT_BYTES + 1];
        assert_eq!(
            convert(&oversized, "fountain", "pdf").unwrap_err().code,
            "CAPACITY_EXCEEDED"
        );
    }

    #[test]
    fn pdf_export_renders_multi_page_fdx_from_a_fountain_source() {
        let text = vec!["Line of screenplay text."; 60].join("\n");
        let fountain = format!("INT. ROOM - DAY\n\n{text}\n").into_bytes();
        let fdx = convert(&fountain, "fountain", "fdx").unwrap();
        let pdf = convert(&fdx, "fdx", "pdf").unwrap();
        assert!(pdf.starts_with(b"%PDF-"));
        let parsed = parse(&fdx, "fdx").unwrap();
        let rendered =
            sialki_pdf::render_inspected(&print_screenplay(&parsed.elements).unwrap()).unwrap();
        assert_eq!(rendered.page_count, 2);
        assert!(rendered.page_text[1].contains("Line of screenplay text."));
    }

    #[test]
    fn pdf_export_refuses_a_screenplay_over_the_page_ceiling() {
        let count = sialki_pdf::MAX_PAGES * sialki_pdf::LINES_PER_PAGE + 1;
        let text = vec!["Line of screenplay text."; count].join("\n");
        let script = format!("INT. ROOM - DAY\n\n{text}\n").into_bytes();
        assert_eq!(
            convert(&script, "fountain", "pdf").unwrap_err().code,
            "CAPACITY_EXCEEDED"
        );
    }
}
