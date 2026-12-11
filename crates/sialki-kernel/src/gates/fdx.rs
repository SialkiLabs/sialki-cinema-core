//! Hardened clean room FDX ingestion with a closed supported subset.
//!
//! Pass one admits exact bytes: DTD and non-predefined entity references are
//! rejected at the security gate, byte/element/depth bounds reject XML DoS
//! shapes, and ill-formed markup is definitive. Pass two walks the admitted
//! tree and maps the documented Final Draft subset onto shared spanned
//! elements. Unknown constructs are explicitly unsupported, never dropped.
//! Nested elements inside Text are rejected (stricter than the oracle, which
//! ignores them) so nothing is silently lost.

use crate::gates::fountain::{
    line_byte_table, Dual, Kind, ParseError, ParsedScript, SpannedElement,
};
use quick_xml::events::Event;
use quick_xml::Reader;

pub const MAX_FDX_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_FDX_ELEMENTS: usize = 100_000;
pub const MAX_FDX_DEPTH: usize = 32;

fn unsupported(detail: String) -> ParseError {
    ParseError {
        message: format!("Unsupported FDX construct: {detail}"),
        reason: "UNSUPPORTED_FDX".to_string(),
    }
}

fn security(detail: &str) -> ParseError {
    ParseError {
        message: format!("FDX rejected by XML security gate: {detail}"),
        reason: "FDX_SECURITY".to_string(),
    }
}

fn malformed() -> ParseError {
    ParseError {
        message: "FDX is not well-formed XML".to_string(),
        reason: "FDX_MALFORMED".to_string(),
    }
}

fn predefined_entity(name: &[u8]) -> Option<char> {
    match name {
        b"amp" => Some('&'),
        b"lt" => Some('<'),
        b"gt" => Some('>'),
        b"quot" => Some('"'),
        b"apos" => Some('\''),
        _ => None,
    }
}

fn admit(raw: &[u8]) -> Result<(), ParseError> {
    let mut reader = Reader::from_reader(raw);
    // Security scan runs before well-formedness checks so DTD and entity
    // probes are rejected at the security gate even when also ill-formed.
    let mut depth = 0usize;
    let mut count = 0usize;
    let mut root_seen = false;
    let mut root_closed = false;
    loop {
        match reader.read_event() {
            Err(e) => {
                let pos = reader.error_position() as usize;
                let doctype_start = raw
                    .get(pos..pos + 9)
                    .is_some_and(|slice| slice == b"<!DOCTYPE");
                if matches!(
                    e,
                    quick_xml::Error::Syntax(quick_xml::errors::SyntaxError::UnclosedDoctype)
                ) || doctype_start
                {
                    return Err(security("DTD forbidden"));
                }
                return Err(malformed());
            }
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => return Err(security("DTD forbidden")),
            Ok(Event::GeneralRef(r)) => {
                if predefined_entity(r.as_ref()).is_none() {
                    return Err(security("entity reference forbidden"));
                }
                if depth == 0 {
                    return Err(malformed());
                }
            }
            Ok(Event::Start(_)) => {
                if root_closed {
                    return Err(malformed());
                }
                root_seen = true;
                count += 1;
                depth += 1;
                if count > MAX_FDX_ELEMENTS {
                    return Err(ParseError {
                        message: format!("FDX exceeds {MAX_FDX_ELEMENTS} element bound"),
                        reason: "FDX_ELEMENT_LIMIT".to_string(),
                    });
                }
                if depth > MAX_FDX_DEPTH {
                    return Err(ParseError {
                        message: format!("FDX exceeds depth bound {MAX_FDX_DEPTH}"),
                        reason: "FDX_DEPTH_LIMIT".to_string(),
                    });
                }
            }
            Ok(Event::Empty(_)) => {
                if root_closed {
                    return Err(malformed());
                }
                root_seen = true;
                count += 1;
                if count > MAX_FDX_ELEMENTS {
                    return Err(ParseError {
                        message: format!("FDX exceeds {MAX_FDX_ELEMENTS} element bound"),
                        reason: "FDX_ELEMENT_LIMIT".to_string(),
                    });
                }
                if depth == 0 {
                    root_closed = true;
                }
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return Err(malformed());
                }
                depth -= 1;
                if depth == 0 {
                    root_closed = true;
                }
            }
            Ok(Event::Text(t)) => {
                if depth == 0 && !t.decode().map_err(|_| malformed())?.trim().is_empty() {
                    return Err(malformed());
                }
            }
            Ok(_) => {}
        }
    }
    if !root_seen || depth != 0 {
        return Err(malformed());
    }
    Ok(())
}

struct Node {
    name: String,
    attrs: Vec<(String, String)>,
    line: usize,
    children: Vec<Node>,
    text: String,
}

fn attr<'a>(node: &'a Node, key: &str) -> Option<&'a str> {
    node.attrs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

pub(crate) fn decode_attribute(
    decoder: quick_xml::encoding::Decoder,
    attribute: &quick_xml::events::attributes::Attribute<'_>,
) -> Result<String, quick_xml::Error> {
    let decoded = decoder.decode(&attribute.value)?;
    Ok(quick_xml::escape::unescape(&decoded)?.into_owned())
}

fn node_from_start(
    e: &quick_xml::events::BytesStart<'_>,
    reader: &Reader<&[u8]>,
    line: usize,
) -> Result<Node, ParseError> {
    let name = String::from_utf8(e.name().as_ref().to_vec()).map_err(|_| malformed())?;
    let mut attrs = Vec::new();
    for attr in e.attributes() {
        let attr = attr.map_err(|_| malformed())?;
        let key = String::from_utf8(attr.key.as_ref().to_vec()).map_err(|_| malformed())?;
        let value = decode_attribute(reader.decoder(), &attr).map_err(|_| malformed())?;
        attrs.push((key, value));
    }
    Ok(Node {
        name,
        attrs,
        line,
        children: Vec::new(),
        text: String::new(),
    })
}

fn build_tree(raw: &[u8], offsets: &[(usize, usize)]) -> Result<Node, ParseError> {
    let starts: Vec<usize> = offsets.iter().map(|(s, _)| *s).collect();
    let line_of = |pos: usize| starts.partition_point(|s| *s <= pos);
    let mut reader = Reader::from_reader(raw);
    reader.config_mut().enable_all_checks(true);
    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<Node> = None;
    let attach = |node: Node, stack: &mut Vec<Node>, root: &mut Option<Node>| {
        match stack.last_mut() {
            Some(parent) => parent.children.push(node),
            None => *root = Some(node),
        }
    };
    loop {
        let line = line_of(reader.buffer_position() as usize);
        match reader.read_event() {
            Err(_) => return Err(malformed()),
            Ok(Event::Eof) => break,
            Ok(Event::Start(e)) => {
                stack.push(node_from_start(&e, &reader, line)?);
            }
            Ok(Event::Empty(e)) => {
                let node = node_from_start(&e, &reader, line)?;
                attach(node, &mut stack, &mut root);
            }
            Ok(Event::End(_)) => {
                let node = stack.pop().ok_or_else(malformed)?;
                attach(node, &mut stack, &mut root);
            }
            Ok(Event::Text(t)) => {
                let decoded = t.decode().map_err(|_| malformed())?;
                let unescaped = quick_xml::escape::unescape(&decoded).map_err(|_| malformed())?;
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&unescaped);
                }
            }
            Ok(Event::CData(c)) => {
                let decoded = c.decode().map_err(|_| malformed())?;
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&decoded);
                }
            }
            Ok(Event::GeneralRef(r)) => {
                let ch = predefined_entity(r.as_ref()).ok_or_else(malformed)?;
                stack.last_mut().ok_or_else(malformed)?.text.push(ch);
            }
            Ok(_) => {}
        }
    }
    root.ok_or_else(malformed)
}

pub fn ingest_fdx(raw: &[u8]) -> Result<ParsedScript, ParseError> {
    if raw.len() > MAX_FDX_BYTES {
        return Err(ParseError {
            message: format!("FDX exceeds {MAX_FDX_BYTES} byte bound"),
            reason: "FDX_BYTE_LIMIT".to_string(),
        });
    }
    admit(raw)?;
    let offsets = line_byte_table(raw);
    let line_count = offsets.len();
    let root = build_tree(raw, &offsets)?;

    if root.name != "FinalDraft" {
        return Err(unsupported(format!("root element {:?}", root.name)));
    }
    for (key, _) in &root.attrs {
        if key != "Type" && key != "Version" {
            return Err(unsupported(format!("FinalDraft attribute {key:?}")));
        }
    }
    let root_type = attr(&root, "Type");
    if root_type != Some("Screenplay") {
        return Err(unsupported(format!("FinalDraft Type {root_type:?}")));
    }

    let mut elements: Vec<SpannedElement> = Vec::new();
    for section in &root.children {
        if section.name != "TitlePage" && section.name != "Content" {
            return Err(unsupported(format!("FinalDraft child {:?}", section.name)));
        }
        for paragraph in &section.children {
            if paragraph.name != "Paragraph" {
                return Err(unsupported(format!(
                    "{} child {:?}",
                    section.name, paragraph.name
                )));
            }
            let (kind, dual) = if section.name == "TitlePage" {
                if let Some((key, _)) = paragraph.attrs.first() {
                    return Err(unsupported(format!(
                        "TitlePage Paragraph attribute {key:?}"
                    )));
                }
                (Kind::Title, None)
            } else {
                for (key, _) in &paragraph.attrs {
                    if key != "Type" && key != "Alignment" && key != "DualDialogue" {
                        return Err(unsupported(format!("Paragraph attribute {key:?}")));
                    }
                }
                let paragraph_type = attr(paragraph, "Type");
                let mut mapped = match paragraph_type {
                    Some("Scene Heading") => Kind::SceneHeading,
                    Some("Action") => Kind::Action,
                    Some("Character") => Kind::Character,
                    Some("Dialogue") => Kind::Dialogue,
                    Some("Parenthetical") => Kind::Parenthetical,
                    Some("Transition") => Kind::Transition,
                    Some("General") => Kind::Action,
                    _ => {
                        return Err(unsupported(format!(
                            "Paragraph Type {paragraph_type:?}"
                        )))
                    }
                };
                if let Some(alignment) = attr(paragraph, "Alignment") {
                    if alignment != "Center" || mapped != Kind::Action {
                        return Err(unsupported(format!(
                            "Paragraph Alignment {alignment:?} on {paragraph_type:?}"
                        )));
                    }
                    mapped = Kind::Centered;
                }
                let mapped_dual = match attr(paragraph, "DualDialogue") {
                    None => None,
                    Some(raw_dual) => {
                        let side = match raw_dual {
                            "Left" => Dual::Left,
                            "Right" => Dual::Right,
                            _ => {
                                return Err(unsupported(format!(
                                    "Paragraph DualDialogue {raw_dual:?} on {paragraph_type:?}"
                                )))
                            }
                        };
                        if !matches!(
                            mapped,
                            Kind::Character | Kind::Dialogue | Kind::Parenthetical
                        ) {
                            return Err(unsupported(format!(
                                "Paragraph DualDialogue {raw_dual:?} on {paragraph_type:?}"
                            )));
                        }
                        Some(side)
                    }
                };
                (mapped, mapped_dual)
            };
            let mut parts = String::new();
            let mut last_line = paragraph.line;
            for text_node in &paragraph.children {
                if text_node.name != "Text" {
                    return Err(unsupported(format!(
                        "Paragraph child {:?}",
                        text_node.name
                    )));
                }
                if let Some((key, _)) = text_node.attrs.first() {
                    return Err(unsupported(format!(
                        "Text attribute {key:?} (styling is not representable in plain Fountain)"
                    )));
                }
                if let Some(child) = text_node.children.first() {
                    return Err(unsupported(format!("Text child {:?}", child.name)));
                }
                parts.push_str(&text_node.text);
                last_line = last_line.max(text_node.line);
            }
            if parts.trim().is_empty() {
                continue;
            }
            let first_line = paragraph.line;
            if last_line > line_count {
                return Err(ParseError {
                    message: "FDX source line exceeds actual byte line count".to_string(),
                    reason: "FDX_MALFORMED".to_string(),
                });
            }
            let text = if kind == Kind::Dialogue {
                parts.trim_matches('\n').to_string()
            } else {
                parts.trim().to_string()
            };
            elements.push(SpannedElement::new(
                kind,
                text,
                (first_line, last_line),
                (offsets[first_line - 1].0, offsets[last_line - 1].1),
                None,
                dual,
                0,
            )?);
        }
    }
    Ok(ParsedScript {
        source_format: "fdx".to_string(),
        elements,
        page_labels: Vec::new(),
        line_count,
        byte_count: raw.len(),
    })
}
