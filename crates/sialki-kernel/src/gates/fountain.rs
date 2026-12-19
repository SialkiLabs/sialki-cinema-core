//! Clean room Fountain tokenizer, source spans and deterministic prose lint.
//!
//! Behavior ported from the frozen oracle interchange contract: forced
//! markers, inline note/boneyard extraction, dual dialogue pairing, text
//! revision page labels and exact byte source spans. LINT-HYPHEN-001 is a kernel
//! advisory addition beyond the oracle rule set.

use crate::gates::report::{Finding, Status};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::OnceLock;

macro_rules! cached_regex {
    ($name:ident, $pattern:expr) => {
        fn $name() -> &'static Regex {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| Regex::new($pattern).expect("static pattern compiles"))
        }
    };
}

cached_regex!(title_key, r"^([A-Za-z][A-Za-z0-9 _-]*):[ \t]*(.*)$");
cached_regex!(scene, r"(?i)^(?:INT\.?/EXT\.?|I/E|INT|EXT|EST)(?:\.|[ \t])");
cached_regex!(page_break, r"^={3,}$");
cached_regex!(section, r"^(#{1,6})(?:[ \t]+(.*))?$");
cached_regex!(synopsis, r"^=[ \t]+(.*)$");
cached_regex!(centered, r"^>(.*)<$");
cached_regex!(character, r"^[A-Z0-9][A-Z0-9 .'\-()]*$");
cached_regex!(letter, r"[A-Z]");
cached_regex!(inline_note, r"\[\[(.*?)\]\]");
cached_regex!(inline_boneyard, r"/\*(.*?)\*/");
cached_regex!(ws_collapse, r"[ \t]{2,}");
cached_regex!(prose_hyphen, r"\b[a-z]+-[a-z]+\b");
cached_regex!(
    interiority,
    r"(?i)\b(?:think|thinks|thinking|thought|feel|feels|feeling|felt|wonder|wonders|wondered|realize|realizes|realized|remember|remembers|remembered|know|knows|knew|decide|decides|decided|hope|hopes|hoped|want|wants|wanted|believe|believes|believed|understand|understands|understood)\b|\b(?:is|are|was|were|seems|looks)[ \t]+(?:sad|happy|angry|afraid|nervous|calm|jealous|proud|ashamed|lonely|anxious)\b"
);
cached_regex!(
    camera_prose,
    r"(?i)\b(?:we[ \t]+see|we[ \t]+hear|we[ \t]+watch|camera|close[ \t]+on|angle[ \t]+on|cut[ \t]+to|pan[ \t]+to|zoom[ \t]+in|zoom[ \t]+out|tracking[ \t]+shot)\b"
);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Title,
    SceneHeading,
    Action,
    Character,
    Dialogue,
    Parenthetical,
    Transition,
    Centered,
    Note,
    Boneyard,
    Section,
    Synopsis,
    PageBreak,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Title => "title",
            Kind::SceneHeading => "scene_heading",
            Kind::Action => "action",
            Kind::Character => "character",
            Kind::Dialogue => "dialogue",
            Kind::Parenthetical => "parenthetical",
            Kind::Transition => "transition",
            Kind::Centered => "centered",
            Kind::Note => "note",
            Kind::Boneyard => "boneyard",
            Kind::Section => "section",
            Kind::Synopsis => "synopsis",
            Kind::PageBreak => "page_break",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        Some(match s {
            "title" => Kind::Title,
            "scene_heading" => Kind::SceneHeading,
            "action" => Kind::Action,
            "character" => Kind::Character,
            "dialogue" => Kind::Dialogue,
            "parenthetical" => Kind::Parenthetical,
            "transition" => Kind::Transition,
            "centered" => Kind::Centered,
            "note" => Kind::Note,
            "boneyard" => Kind::Boneyard,
            "section" => Kind::Section,
            "synopsis" => Kind::Synopsis,
            "page_break" => Kind::PageBreak,
            _ => return None,
        })
    }

    pub fn is_printable(self) -> bool {
        matches!(
            self,
            Kind::SceneHeading
                | Kind::Action
                | Kind::Character
                | Kind::Dialogue
                | Kind::Parenthetical
                | Kind::Transition
                | Kind::Centered
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dual {
    Left,
    Right,
}

impl Dual {
    pub fn as_str(self) -> &'static str {
        match self {
            Dual::Left => "LEFT",
            Dual::Right => "RIGHT",
        }
    }

    pub fn parse(s: &str) -> Option<Dual> {
        match s {
            "LEFT" => Some(Dual::Left),
            "RIGHT" => Some(Dual::Right),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub message: String,
    pub reason: String,
}

impl ParseError {
    fn new(message: impl Into<String>, reason: &str) -> Self {
        ParseError {
            message: message.into(),
            reason: reason.to_string(),
        }
    }
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ParseError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpannedElement {
    pub kind: Kind,
    pub text: String,
    pub line_start: usize,
    pub line_end: usize,
    pub page_label: Option<String>,
    pub byte_start: usize,
    pub byte_end: usize,
    pub dual: Option<Dual>,
    pub depth: u32,
}

impl SpannedElement {
    pub fn new(
        kind: Kind,
        text: String,
        lines: (usize, usize),
        bytes: (usize, usize),
        page_label: Option<String>,
        dual: Option<Dual>,
        depth: u32,
    ) -> Result<Self, ParseError> {
        if lines.0 < 1 || lines.1 < lines.0 {
            return Err(ParseError::new(
                "Reversed or nonpositive source line span",
                "BAD_SPAN",
            ));
        }
        if bytes.1 < bytes.0 {
            return Err(ParseError::new("Reversed or negative byte span", "BAD_SPAN"));
        }
        Ok(SpannedElement {
            kind,
            text,
            line_start: lines.0,
            line_end: lines.1,
            page_label,
            byte_start: bytes.0,
            byte_end: bytes.1,
            dual,
            depth,
        })
    }

    pub fn span_id(&self) -> String {
        format!(
            "L{}-L{}@{}:{}",
            self.line_start, self.line_end, self.byte_start, self.byte_end
        )
    }
}

#[derive(Debug, Clone)]
pub struct ParsedScript {
    pub source_format: String,
    pub elements: Vec<SpannedElement>,
    pub page_labels: Vec<(String, usize)>,
    pub line_count: usize,
    pub byte_count: usize,
}

impl ParsedScript {
    pub fn label_map(&self) -> BTreeMap<String, usize> {
        self.page_labels.iter().cloned().collect()
    }
}

/// Per line (start, end) UTF-8 byte offsets, end exclusive of the LF.
/// A trailing CR belongs to its line. The final line may lack a terminator.
pub fn line_byte_table(raw: &[u8]) -> Vec<(usize, usize)> {
    let mut table = Vec::new();
    let mut offset = 0;
    for chunk in raw.split(|b| *b == b'\n') {
        let end = offset + chunk.len();
        table.push((offset, end));
        offset = end + 1;
    }
    table
}

fn decode_lines(raw: &[u8]) -> Result<Vec<String>, ParseError> {
    let mut lines = Vec::new();
    for (index, chunk) in raw.split(|b| *b == b'\n').enumerate() {
        let text = std::str::from_utf8(chunk).map_err(|_| {
            ParseError::new(
                format!("Source line {} is not valid UTF-8", index + 1),
                "INVALID_UTF8",
            )
        })?;
        let text = if index == 0 {
            text.trim_start_matches('\u{feff}')
        } else {
            text
        };
        lines.push(text.trim_end_matches('\r').to_string());
    }
    Ok(lines)
}

struct Sink<'a> {
    elements: &'a mut Vec<SpannedElement>,
    offsets: &'a [(usize, usize)],
}

impl Sink<'_> {
    fn emit(
        &mut self,
        kind: Kind,
        text: String,
        lines: (usize, usize),
        label: &str,
        dual: Option<Dual>,
        depth: u32,
    ) -> Result<(), ParseError> {
        let bytes = (self.offsets[lines.0 - 1].0, self.offsets[lines.1 - 1].1);
        let element = SpannedElement::new(
            kind,
            text,
            lines,
            bytes,
            Some(label.to_string()),
            dual,
            depth,
        )?;
        self.elements.push(element);
        Ok(())
    }
}

#[derive(Default)]
struct Block {
    kind: Option<Kind>,
    lines: Vec<(usize, String)>,
    dual: Option<Dual>,
}

impl Block {
    fn flush(&mut self, sink: &mut Sink<'_>, label: &str) -> Result<(), ParseError> {
        if let Some(kind) = self.kind {
            if !self.lines.is_empty() {
                let text = self
                    .lines
                    .iter()
                    .map(|(_, part)| part.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                let first = self.lines[0].0;
                let last = self.lines[self.lines.len() - 1].0;
                sink.emit(kind, text, (first, last), label, self.dual, 0)?;
            }
        }
        self.kind = None;
        self.lines.clear();
        self.dual = None;
        Ok(())
    }
}

fn extract_inline(
    text: &str,
    line_no: usize,
    page_label: &str,
    offsets: &[(usize, usize)],
    extras: &mut Vec<SpannedElement>,
) -> Result<String, ParseError> {
    if text.contains("[[") && !text.contains("]]") {
        return Err(ParseError::new(
            format!("Unclosed note on line {line_no}"),
            "UNCLOSED_NOTE",
        ));
    }
    if text.contains("/*") && !text.contains("*/") {
        return Err(ParseError::new(
            format!("Unclosed inline boneyard on line {line_no}"),
            "UNCLOSED_BONEYARD",
        ));
    }
    let (start, end) = offsets[line_no - 1];
    let mut text = text.to_string();
    let mut removed = false;
    for (pattern, kind) in [(inline_note(), Kind::Note), (inline_boneyard(), Kind::Boneyard)] {
        for caps in pattern.captures_iter(&text) {
            extras.push(SpannedElement::new(
                kind,
                caps[1].trim().to_string(),
                (line_no, line_no),
                (start, end),
                Some(page_label.to_string()),
                None,
                0,
            )?);
            removed = true;
        }
        text = pattern.replace_all(&text, " ").into_owned();
    }
    if removed {
        text = ws_collapse().replace_all(&text, " ").into_owned();
    }
    Ok(text.trim_end().to_string())
}

pub fn parse_fountain(raw: &[u8]) -> Result<ParsedScript, ParseError> {
    let lines = decode_lines(raw)?;
    let offsets = line_byte_table(raw);
    let mut elements: Vec<SpannedElement> = Vec::new();
    let mut labels: Vec<(String, usize)> = vec![("A1".to_string(), 1)];
    let mut page_index = 1usize;
    let mut page_label = "A1".to_string();
    let count = lines.len();
    let mut index = 0usize;

    while index < count && lines[index].trim().is_empty() {
        index += 1;
    }
    {
        let mut sink = Sink {
            elements: &mut elements,
            offsets: &offsets,
        };
        if index < count && title_key().is_match(&lines[index]) {
            while index < count {
                let Some(caps) = title_key().captures(&lines[index]) else {
                    break;
                };
                let key = caps[1].to_string();
                let mut value = caps[2].trim().to_string();
                let first = index + 1;
                index += 1;
                while index < count
                    && !lines[index].trim().is_empty()
                    && (lines[index].starts_with("   ") || lines[index].starts_with('\t'))
                {
                    value = format!("{value} {}", lines[index].trim())
                        .trim()
                        .to_string();
                    index += 1;
                }
                sink.emit(
                    Kind::Title,
                    format!("{key}: {value}"),
                    (first, index),
                    &page_label,
                    None,
                    0,
                )?;
            }
            while index < count && lines[index].trim().is_empty() {
                index += 1;
            }
        }

        let mut block = Block::default();
        let mut in_dialogue = false;
        let mut current_dual: Option<Dual> = None;
        let mut last_character_end: isize = -1;

        while index < count {
            let line_no = index + 1;
            let raw_line = lines[index].clone();
            index += 1;
            let stripped = raw_line.trim();
            if stripped.starts_with("/*") && !stripped[2..].contains("*/") {
                block.flush(&mut sink, &page_label)?;
                in_dialogue = false;
                let first = line_no;
                let mut body: Vec<String> = vec![stripped[2..].to_string()];
                let mut closed = false;
                while index < count {
                    let follow = lines[index].clone();
                    index += 1;
                    if let Some(pos) = follow.find("*/") {
                        body.push(follow[..pos].to_string());
                        if !follow[pos + 2..].trim().is_empty() {
                            return Err(ParseError::new(
                                format!("Trailing content after boneyard close on line {index}"),
                                "BONEYARD_TRAILING_CONTENT",
                            ));
                        }
                        closed = true;
                        break;
                    }
                    body.push(follow);
                }
                if !closed {
                    return Err(ParseError::new(
                        format!("Unclosed boneyard opened on line {first}"),
                        "UNCLOSED_BONEYARD",
                    ));
                }
                sink.emit(
                    Kind::Boneyard,
                    body.join("\n").trim().to_string(),
                    (first, index),
                    &page_label,
                    None,
                    0,
                )?;
                continue;
            }
            let mut extras: Vec<SpannedElement> = Vec::new();
            let text = extract_inline(&raw_line, line_no, &page_label, &offsets, &mut extras)?;
            let stripped = text.trim();
            if stripped.is_empty() {
                block.flush(&mut sink, &page_label)?;
                in_dialogue = false;
                current_dual = None;
                sink.elements.extend(extras);
                continue;
            }
            if page_break().is_match(stripped) {
                block.flush(&mut sink, &page_label)?;
                in_dialogue = false;
                sink.emit(
                    Kind::PageBreak,
                    "===".to_string(),
                    (line_no, line_no),
                    &page_label,
                    None,
                    0,
                )?;
                page_index += 1;
                page_label = format!("A{page_index}");
                labels.push((page_label.clone(), line_no + 1));
                sink.elements.extend(extras);
                continue;
            }
            if let Some(caps) = section().captures(stripped) {
                block.flush(&mut sink, &page_label)?;
                in_dialogue = false;
                let depth = caps[1].len() as u32;
                let text = caps.get(2).map_or("", |m| m.as_str()).trim().to_string();
                sink.emit(
                    Kind::Section,
                    text,
                    (line_no, line_no),
                    &page_label,
                    None,
                    depth,
                )?;
                sink.elements.extend(extras);
                continue;
            }
            if let Some(caps) = synopsis().captures(stripped) {
                block.flush(&mut sink, &page_label)?;
                in_dialogue = false;
                sink.emit(
                    Kind::Synopsis,
                    caps[1].trim().to_string(),
                    (line_no, line_no),
                    &page_label,
                    None,
                    0,
                )?;
                sink.elements.extend(extras);
                continue;
            }
            let forced_heading = stripped.starts_with('.') && !stripped.starts_with("..");
            if forced_heading || scene().is_match(stripped) {
                block.flush(&mut sink, &page_label)?;
                in_dialogue = false;
                let text = if forced_heading {
                    stripped[1..].trim().to_string()
                } else {
                    stripped.to_string()
                };
                sink.emit(
                    Kind::SceneHeading,
                    text,
                    (line_no, line_no),
                    &page_label,
                    None,
                    0,
                )?;
                sink.elements.extend(extras);
                continue;
            }
            if let Some(caps) = centered().captures(stripped) {
                block.flush(&mut sink, &page_label)?;
                in_dialogue = false;
                sink.emit(
                    Kind::Centered,
                    caps[1].trim().to_string(),
                    (line_no, line_no),
                    &page_label,
                    None,
                    0,
                )?;
                sink.elements.extend(extras);
                continue;
            }
            if let Some(rest) = stripped.strip_prefix('>') {
                block.flush(&mut sink, &page_label)?;
                in_dialogue = false;
                sink.emit(
                    Kind::Transition,
                    rest.trim().to_string(),
                    (line_no, line_no),
                    &page_label,
                    None,
                    0,
                )?;
                sink.elements.extend(extras);
                continue;
            }
            let next_nonblank = index < count && !lines[index].trim().is_empty();
            let prev_blank = line_no == 1 || lines[line_no - 2].trim().is_empty();
            if stripped.ends_with("TO:")
                && stripped == stripped.to_uppercase()
                && prev_blank
                && !next_nonblank
            {
                block.flush(&mut sink, &page_label)?;
                in_dialogue = false;
                sink.emit(
                    Kind::Transition,
                    stripped.to_string(),
                    (line_no, line_no),
                    &page_label,
                    None,
                    0,
                )?;
                sink.elements.extend(extras);
                continue;
            }
            let mut dual: Option<Dual> = None;
            let mut cue = stripped.to_string();
            if let Some(rest) = cue.strip_suffix('^') {
                dual = Some(Dual::Right);
                cue = rest.trim_end().to_string();
            }
            let forced_character = cue.starts_with('@');
            if forced_character {
                cue = cue[1..].trim().to_string();
            }
            let is_character = forced_character
                || (next_nonblank
                    && character().is_match(&cue)
                    && letter().is_match(&cue)
                    && cue == cue.to_uppercase()
                    && !cue.ends_with("TO:"));
            if is_character && !cue.is_empty() {
                block.flush(&mut sink, &page_label)?;
                if dual == Some(Dual::Right) {
                    let mut cursor = sink.elements.len() as isize - 1;
                    if last_character_end < 0
                        || sink.elements[last_character_end as usize].kind != Kind::Character
                    {
                        return Err(ParseError::new(
                            format!("Dual dialogue on line {line_no} has no left partner"),
                            "DUAL_WITHOUT_LEFT",
                        ));
                    }
                    while cursor > last_character_end {
                        let element = &mut sink.elements[cursor as usize];
                        if !matches!(
                            element.kind,
                            Kind::Dialogue | Kind::Parenthetical | Kind::Note | Kind::Boneyard
                        ) {
                            return Err(ParseError::new(
                                format!(
                                    "Dual dialogue on line {line_no} has no adjacent left partner block"
                                ),
                                "DUAL_WITHOUT_LEFT",
                            ));
                        }
                        element.dual = Some(Dual::Left);
                        cursor -= 1;
                    }
                    sink.elements[last_character_end as usize].dual = Some(Dual::Left);
                }
                sink.emit(
                    Kind::Character,
                    cue,
                    (line_no, line_no),
                    &page_label,
                    dual,
                    0,
                )?;
                last_character_end = sink.elements.len() as isize - 1;
                current_dual = dual;
                in_dialogue = true;
                sink.elements.extend(extras);
                continue;
            }
            if in_dialogue {
                let kind = if stripped.starts_with('(') && stripped.ends_with(')') {
                    Kind::Parenthetical
                } else {
                    Kind::Dialogue
                };
                if block.kind == Some(kind) {
                    block.lines.push((line_no, stripped.to_string()));
                } else {
                    block.flush(&mut sink, &page_label)?;
                    block.kind = Some(kind);
                    block.lines = vec![(line_no, stripped.to_string())];
                    block.dual = current_dual;
                }
                sink.elements.extend(extras);
                continue;
            }
            let action_text = if let Some(rest) = stripped.strip_prefix('!') {
                rest.trim().to_string()
            } else {
                stripped.to_string()
            };
            if block.kind == Some(Kind::Action) {
                block.lines.push((line_no, action_text));
            } else {
                block.flush(&mut sink, &page_label)?;
                block.kind = Some(Kind::Action);
                block.lines = vec![(line_no, action_text)];
            }
            sink.elements.extend(extras);
        }
        block.flush(&mut sink, &page_label)?;
    }
    Ok(ParsedScript {
        source_format: "fountain".to_string(),
        elements,
        page_labels: labels,
        line_count: count,
        byte_count: raw.len(),
    })
}

fn cap20(spans: Vec<String>) -> Vec<String> {
    spans.into_iter().take(20).collect()
}

pub fn lint_parsed(parsed: &ParsedScript) -> Vec<Finding> {
    let mut interiority_spans = Vec::new();
    let mut camera_spans = Vec::new();
    let mut emdash_spans = Vec::new();
    for element in &parsed.elements {
        if element.kind == Kind::Action {
            if interiority().is_match(&element.text) {
                interiority_spans.push(element.span_id());
            }
            if camera_prose().is_match(&element.text) {
                camera_spans.push(element.span_id());
            }
        }
        if element.kind.is_printable() && element.text.contains('\u{2014}') {
            emdash_spans.push(element.span_id());
        }
    }
    vec![
        Finding {
            rule: "LINT-CAMERA-001".to_string(),
            status: if interiority_spans.is_empty() {
                Status::Pass
            } else {
                Status::Warn
            },
            evidence: cap20(interiority_spans.clone()),
            message: if interiority_spans.is_empty() {
                "No unfilmable interior-thought/mood pattern matched in action".to_string()
            } else {
                "Unfilmable interior-thought/mood prose flagged in action".to_string()
            },
        },
        Finding {
            rule: "LINT-CAMERA-002".to_string(),
            status: if camera_spans.is_empty() {
                Status::Pass
            } else {
                Status::Warn
            },
            evidence: cap20(camera_spans.clone()),
            message: if camera_spans.is_empty() {
                "No camera-direction prose pattern matched in action".to_string()
            } else {
                "Camera-direction prose flagged inside action lines".to_string()
            },
        },
        Finding {
            rule: "LINT-EMDASH-001".to_string(),
            status: if emdash_spans.is_empty() {
                Status::Pass
            } else {
                Status::Fail
            },
            evidence: cap20(emdash_spans.clone()),
            message: if emdash_spans.is_empty() {
                "No banned em-dash cadence character present".to_string()
            } else {
                "Banned em-dash cadence character U+2014 present".to_string()
            },
        },
    ]
}

/// Kernel advisory addition beyond the oracle rule set: unnecessary hyphens
/// between lowercase prose words. Notes, boneyards and nonprose kinds are
/// exempt; WARN only, FAIL under strict.
pub fn lint_hyphen_hygiene(parsed: &ParsedScript) -> Finding {
    let mut spans = Vec::new();
    for element in &parsed.elements {
        if matches!(
            element.kind,
            Kind::Action | Kind::Dialogue | Kind::Parenthetical | Kind::Centered
        ) && prose_hyphen().is_match(&element.text)
        {
            spans.push(element.span_id());
        }
    }
    Finding {
        rule: "LINT-HYPHEN-001".to_string(),
        status: if spans.is_empty() {
            Status::Pass
        } else {
            Status::Warn
        },
        evidence: cap20(spans.clone()),
        message: if spans.is_empty() {
            "No unnecessary prose hyphen pattern matched".to_string()
        } else {
            "Hyphen between prose words flagged; keep only when omission changes meaning"
                .to_string()
        },
    }
}

pub fn fountain_lint_profile() -> Value {
    json!({
        "profile_id": "SIALKI-FOUNTAIN-LINT",
        "profile_version": "1.0.0",
        "rules": {
            "LINT-CAMERA-001": "Unfilmable interior-thought or mood prose in action",
            "LINT-CAMERA-002": "Camera-direction prose inside action lines",
            "LINT-EMDASH-001": "Banned em-dash cadence character U+2014",
        },
    })
}