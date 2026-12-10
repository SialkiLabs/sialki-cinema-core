use super::operations::MAX_DRAFT_BYTES;
use super::{problem, Outcome};
use crate::gates::fdx::ingest_fdx;
use crate::gates::fountain::{parse_fountain, Dual, Kind, ParsedScript, SpannedElement};
use crate::gates::report::Status;
use crate::gates::runner::run_interchange_bytes;
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use std::fmt::Write;
use std::sync::OnceLock;

pub(super) fn convert(raw: &[u8], source: &str, target: &str) -> Outcome<Vec<u8>> {
    if raw.len() > MAX_DRAFT_BYTES {
        return Err(capacity());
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
                && attr
                    .decode_and_unescape_value(decoder)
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
}
