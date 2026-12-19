//! Deterministic editorial estimates. Only semantic lines contribute to layout.
use super::{
    admit_report, capacity, check_fdx_metadata, fountain_markup, parse, problem, Dual, Kind,
    Outcome, SpannedElement, MAX_DRAFT_BYTES,
};
use crate::gates::{paginator::LINES_PER_PAGE, rational::Rational};
use sialki_pdf::MAX_ELEMENTS;

use sialki_proto::v1::KernelError;
use std::io::{self, Write};

const MAX_TITLE_FIELDS: usize = 32;
const MAX_SPEECH_PARTS: usize = 4_096;
const RATE: i128 = 24;
const PAGE_FRAMES: i128 = 60 * RATE;

fn invalid() -> KernelError {
    problem(
        "I-16",
        "The screenplay cannot be represented as an exact editorial timeline",
    )
}

fn add(a: i128, b: i128) -> Outcome<i128> {
    a.checked_add(b).ok_or_else(invalid)
}

fn boundary(frames: i128, cumulative: i128, weight: i128) -> Outcome<i128> {
    if frames <= 0 || cumulative < 0 || cumulative > weight || weight <= 0 {
        return Err(invalid());
    }
    Rational::new(cumulative, weight)
        .and_then(|fraction| fraction.checked_mul(Rational::from_int(frames)))
        .map_err(|_| invalid())?
        .checked_floor()
        .ok_or_else(invalid)
}

struct Item<'a> {
    elements: &'a [SpannedElement],
    weight: i128,
    start: i128,
    duration: i128,
}

// Count the same separators as the paginator, independent of XML line positions.
fn lines(elements: &[SpannedElement]) -> Outcome<i128> {
    elements.iter().try_fold(-1, |sum, e| {
        if !e.kind.is_printable() || e.text.trim().is_empty() {
            return Err(invalid());
        }
        add(add(sum, 1)?, e.text.split('\n').count() as i128)
    })
}

fn speech(elements: &[SpannedElement], side: Option<Dual>) -> Outcome<usize> {
    let cue = elements.first().ok_or_else(invalid)?;
    if cue.kind != Kind::Character || cue.dual != side {
        return Err(invalid());
    }
    let mut end = 1;
    let mut spoken = false;
    for e in &elements[1..] {
        if !matches!(e.kind, Kind::Dialogue | Kind::Parenthetical) {
            break;
        }
        if e.dual != side {
            return Err(invalid());
        }
        spoken |= e.kind == Kind::Dialogue;
        end += 1;
    }
    spoken.then_some(end).ok_or_else(invalid)
}

fn group(elements: &[SpannedElement]) -> Outcome<(usize, i128)> {
    let first = &elements[0];
    match (first.kind, first.dual) {
        (Kind::Character, Some(Dual::Left)) => {
            let left = speech(elements, Some(Dual::Left))?;
            let end = left + speech(&elements[left..], Some(Dual::Right))?;
            Ok((
                end,
                lines(&elements[..left])?.max(lines(&elements[left..end])?),
            ))
        }
        (Kind::Character, None) => {
            let end = speech(elements, None)?;
            Ok((end, lines(&elements[..end])?))
        }
        (Kind::SceneHeading | Kind::Action | Kind::Centered | Kind::Transition, None) => {
            Ok((1, lines(&elements[..1])?))
        }
        _ => Err(invalid()),
    }
}

#[derive(Default)]
struct Timeline<'a> {
    items: Vec<Item<'a>>,
    sections: Vec<i128>,
    frames: i128,
}

impl<'a> Timeline<'a> {
    fn section(&mut self, mut elements: &'a [SpannedElement]) -> Outcome<()> {
        if elements.is_empty() {
            return Err(invalid());
        }
        let pages = add(lines(elements)?, LINES_PER_PAGE as i128 - 1)? / LINES_PER_PAGE as i128;
        let frames = pages.checked_mul(PAGE_FRAMES).ok_or_else(invalid)?;
        self.sections.push(self.frames);
        let first = self.items.len();
        let mut total = 0;
        while !elements.is_empty() {
            let (count, mut weight) = group(elements)?;
            if total != 0 {
                weight = add(weight, 1)?;
            }
            total = add(total, weight)?;
            self.items.push(Item {
                elements: &elements[..count],
                weight,
                start: 0,
                duration: 0,
            });
            elements = &elements[count..];
        }
        let mut cumulative = 0;
        let mut previous = 0;
        let mut seconds = Rational::zero();
        for item in &mut self.items[first..] {
            cumulative = add(cumulative, item.weight)?;
            let end = boundary(frames, cumulative, total)?;
            item.start = add(self.frames, previous)?;
            item.duration = end
                .checked_sub(previous)
                .filter(|d| *d > 0)
                .ok_or_else(invalid)?;
            seconds = Rational::new(item.duration, RATE)
                .and_then(|d| seconds.checked_add(d))
                .map_err(|_| invalid())?;
            previous = end;
        }
        if previous != frames
            || seconds.checked_mul(Rational::from_int(RATE)) != Ok(Rational::from_int(frames))
        {
            return Err(invalid());
        }
        self.frames = add(self.frames, frames)?;
        if self.frames > 9_007_199_254_740_991 {
            return Err(invalid());
        }
        Ok(())
    }
}

impl Item<'_> {
    fn clip(&self, out: &mut Output, ordinal: usize) -> Outcome<()> {
        let first = &self.elements[0];
        let kind = match (first.kind, first.dual) {
            (Kind::Character, Some(_)) => "dual",
            (Kind::Character, None) => "dialogue",
            _ => first.kind.as_str(),
        };
        out.literal(r#"{"OTIO_SCHEMA":"Clip.1","effects":[],"markers":[],"media_reference":{"OTIO_SCHEMA":"MissingReference.1","available_range":null,"metadata":{},"name":""},"metadata":{"sialki":{"kind":"#)?;
        out.string(kind)?;
        out.literal(r#","ordinal":"#)?;
        out.integer(ordinal as i128)?;
        if first.kind == Kind::Character {
            out.literal(r#","parts":["#)?;
            for (index, part) in self.elements.iter().enumerate() {
                out.separator(index)?;
                out.literal(r#"{"kind":"#)?;
                out.string(part.kind.as_str())?;
                out.literal(r#","side":"#)?;
                match part.dual {
                    Some(side) => out.string(side.as_str())?,
                    None => out.literal("null")?,
                }
                out.literal(r#","text":"#)?;
                out.string(&part.text)?;
                out.literal("}")?;
            }
            out.literal("]")?;
        }
        out.literal(r#","start_frame":"#)?;
        out.integer(self.start)?;
        out.literal(r#"}},"name":"#)?;
        out.string(&first.text)?;
        out.literal(r#","source_range":{"OTIO_SCHEMA":"TimeRange.1","duration":"#)?;
        out.time(self.duration)?;
        out.literal(r#","start_time":"#)?;
        out.time(0)?;
        out.literal("}}")
    }
}

#[derive(Default)]
struct Output(Vec<u8>);

impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_DRAFT_BYTES - self.0.len() {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Output {
    fn literal(&mut self, text: &str) -> Outcome<()> {
        self.write_all(text.as_bytes()).map_err(|_| capacity())
    }

    fn separator(&mut self, index: usize) -> Outcome<()> {
        if index != 0 {
            self.literal(",")?;
        }
        Ok(())
    }

    fn integer(&mut self, value: i128) -> Outcome<()> {
        write!(self, "{value}").map_err(|_| capacity())
    }

    fn time(&mut self, value: i128) -> Outcome<()> {
        self.literal(r#"{"OTIO_SCHEMA":"RationalTime.1","rate":"#)?;
        self.integer(RATE)?;
        self.literal(r#","value":"#)?;
        self.integer(value)?;
        self.literal("}")
    }

    fn string(&mut self, text: &str) -> Outcome<()> {
        serde_json::to_writer(self, text).map_err(|_| capacity())
    }
}

fn forbidden(text: &str) -> bool {
    ["[[", "]]", "/*", "*/"]
        .iter()
        .any(|delimiter| text.contains(delimiter))
        || text.chars().any(|ch| {
            (ch.is_control() && !matches!(ch, '\n' | '\t'))
                || matches!(ch as u32, 0xfdd0..=0xfdef)
                || (ch as u32 & 0xffff) >= 0xfffe
        })
}

// Count a dual pair as one clip, including both cues.
fn check_structure(elements: &[SpannedElement]) -> Outcome<()> {
    if elements.len() > MAX_ELEMENTS {
        return Err(capacity());
    }
    let mut titles = 0;
    let mut parts = 0;
    for e in elements {
        if e.kind == Kind::Title {
            titles += 1;
        }
        parts = match e.kind {
            Kind::Character if e.dual != Some(Dual::Right) => 1,
            Kind::Character | Kind::Dialogue | Kind::Parenthetical => parts + 1,
            _ => 0,
        };
        if titles > MAX_TITLE_FIELDS || parts > MAX_SPEECH_PARTS {
            return Err(capacity());
        }
    }
    Ok(())
}

pub(super) fn render(raw: &[u8], source: &str) -> Outcome<Vec<u8>> {
    // Fountain parsing can strip notes and whitespace before projection.
    if source == "fountain" {
        let text = std::str::from_utf8(raw).map_err(|_| invalid())?;
        if forbidden(&text.replace("\r\n", "\n")) {
            return Err(invalid());
        }
    }
    // The shared FDX parser trims whitespace, including the NEL control.
    if source == "fdx" && raw.windows(2).any(|pair| pair == b"\xc2\x85") {
        return Err(invalid());
    }
    let mut parsed = parse(raw, source)?;
    check_structure(&parsed.elements)?;
    if source == "fdx" {
        check_fdx_metadata(raw)?;
    }
    for e in &mut parsed.elements {
        if source == "fdx" && e.text.contains('\r') {
            e.text = e.text.replace("\r\n", "\n").replace('\r', "\n");
        }
        if forbidden(&e.text) || fountain_markup(&e.text) {
            return Err(invalid());
        }
    }
    let title_count = parsed
        .elements
        .iter()
        .take_while(|e| e.kind == Kind::Title)
        .count();
    let (titles, body) = parsed.elements.split_at(title_count);
    let mut timeline = Timeline::default();
    for section in body.split(|e| e.kind == Kind::PageBreak) {
        timeline.section(section)?;
    }
    admit_report(raw, source)?;

    // Stream one clip at a time so the size check precedes every buffer extension.
    let mut out = Output::default();
    out.literal(r#"{"OTIO_SCHEMA":"Timeline.1","global_start_time":"#)?;
    out.time(0)?;
    out.literal(r#","metadata":{"sialki":{"estimated_pages":"#)?;
    out.integer(timeline.frames / PAGE_FRAMES)?;
    out.literal(r#","frame_rate_denominator":1,"frame_rate_numerator":"#)?;
    out.integer(RATE)?;
    out.literal(
        r#","profile":"SIALKI-OTIO-SCREENPLAY","profile_version":"1.0.0","section_start_frames":["#,
    )?;
    for (index, frame) in timeline.sections.iter().enumerate() {
        out.separator(index)?;
        out.integer(*frame)?;
    }
    out.literal(r#"],"timing":"ESTIMATE","titles":["#)?;
    for (index, title) in titles.iter().enumerate() {
        out.separator(index)?;
        out.string(&title.text)?;
    }
    out.literal(r#"],"total_frames":"#)?;
    out.integer(timeline.frames)?;
    out.literal("}}")?;
    out.literal(r#","name":"Screenplay","tracks":{"OTIO_SCHEMA":"Stack.1","children":[{"OTIO_SCHEMA":"Track.1","children":["#)?;
    for (index, item) in timeline.items.iter().enumerate() {
        out.separator(index)?;
        item.clip(&mut out, index + 1)?;
    }
    out.literal(r#"],"effects":[],"kind":"Video","markers":[],"metadata":{},"name":"Screenplay","source_range":null}],"effects":[],"markers":[],"metadata":{},"name":"Tracks","source_range":null}}"#)?;
    Ok(out.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn otio_exact_fractional_boundaries_and_overflow() {
        let mut sum = Rational::zero();
        for i in 1..=53 {
            let frames = boundary(1440, i, 53).unwrap() - boundary(1440, i - 1, 53).unwrap();
            assert!(frames > 0);
            sum = sum
                .checked_add(Rational::new(frames, RATE).unwrap())
                .unwrap();
        }
        assert_eq!(sum, Rational::from_int(60));
        assert_eq!(boundary(i128::MAX, 2, 3).unwrap_err().code, "I-16");
        assert_eq!(boundary(1440, 0, 0).unwrap_err().code, "I-16");
        assert_eq!(add(i128::MAX, 1).unwrap_err().code, "I-16");
    }

    #[test]
    fn otio_writer_stops_before_exceeding_capacity() {
        let mut out = Output::default();
        out.string(&"a".repeat(MAX_DRAFT_BYTES - 2)).unwrap();
        assert_eq!(out.0.len(), MAX_DRAFT_BYTES);
        assert_eq!(out.literal("x").unwrap_err().code, "CAPACITY_EXCEEDED");
        assert_eq!(out.0.len(), MAX_DRAFT_BYTES);
        let mut out = Output::default();
        assert_eq!(
            out.string(&"\"".repeat(MAX_DRAFT_BYTES / 2))
                .unwrap_err()
                .code,
            "CAPACITY_EXCEEDED"
        );
        assert!(out.0.len() <= MAX_DRAFT_BYTES);
    }
}
