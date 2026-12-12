//! Typst source generation for the declared US Letter screenplay layout.
//!
//! Every screenplay character reaches Typst inside an escaped string literal,
//! so markup and code injection are structurally impossible. Geometry uses
//! block insets and collapsing block spacing, which keeps exactly one
//! separator line between elements and none inside a dialogue unit.
//!
//! The title page suppresses numbering and the body restores it after the
//! break, because the page counter still advances across an unnumbered page.

use std::fmt::Write;

use crate::escape::string_literal;
use crate::world::FONT_FAMILY;
use crate::{
    DualSide, Element, ElementKind, PdfError, Screenplay, LINES_PER_PAGE, MAX_ELEMENTS, MAX_PAGES,
    MAX_TEXT_BYTES, MAX_TITLE_LINES,
};

/// Baseline distance that lets 55 lines fill the 9in text column.
const LINE: &str = "11.78pt";
const TOP_EDGE: &str = "9.4pt";
const BOTTOM_EDGE: &str = "-2.38pt";
const TITLE_OFFSET: &str = "2.6in";
const DUAL_GUTTER: &str = "0.5in";
const ZERO: &str = "0pt";
const FLUSH: &str = "0in";
/// Characters that fit the 6in text column at 12pt monospace.
pub(crate) const CHARS_PER_LINE: usize = 60;

pub(crate) fn document_source(screenplay: &Screenplay) -> Result<String, PdfError> {
    validate(screenplay)?;
    let mut out = String::new();
    let numbering = if screenplay.title_page.is_empty() {
        "\"1.\""
    } else {
        "none"
    };
    push_line(
        &mut out,
        &format!(
            "#set page(paper: \"us-letter\", margin: (top: 1in, bottom: 1in, left: 1.5in, right: 1in), numbering: {numbering}, number-align: right + top, header-ascent: 0.5in)"
        ),
    );
    push_line(
        &mut out,
        &format!(
            "#set text(font: \"{FONT_FAMILY}\", size: 12pt, top-edge: {TOP_EDGE}, bottom-edge: {BOTTOM_EDGE}, lang: \"en\", region: \"US\", fallback: false, hyphenate: false, ligatures: false, kerning: false, overhang: false, cjk-latin-spacing: none)"
        ),
    );
    push_line(&mut out, "#set par(leading: 0pt, spacing: 0pt, justify: false)");
    push_line(&mut out, "#set block(above: 0pt, below: 0pt)");
    if let Some(title) = document_title(screenplay) {
        let mut literal = String::new();
        string_literal(&mut literal, title);
        push_line(&mut out, &format!("#set document(title: {literal})"));
    }
    if !screenplay.title_page.is_empty() {
        push_line(&mut out, &format!("#v({TITLE_OFFSET})"));
        for (index, line) in screenplay.title_page.iter().enumerate() {
            if index != 0 {
                push_line(&mut out, &format!("#v({LINE})"));
            }
            let mut literal = String::new();
            string_literal(&mut literal, title_value(line));
            push_line(&mut out, &format!("#align(center, {literal})"));
        }
        push_line(&mut out, "#pagebreak()");
        push_line(&mut out, "#set page(numbering: \"1.\")");
    }
    for group in groups(&screenplay.elements) {
        match group {
            Group::Single(element) if element.kind == ElementKind::PageBreak => {
                push_line(&mut out, "#pagebreak()");
            }
            Group::Single(element) => {
                let block = block_expression(element, layout(element.kind));
                push_line(&mut out, &format!("#{block}"));
            }
            Group::Dual { left, right } => {
                let left_cell = cell_expression(&left)?;
                let right_cell = cell_expression(&right)?;
                push_line(
                    &mut out,
                    &format!(
                        "#block(above: {LINE}, below: {LINE})[#grid(columns: (1fr, 1fr), gutter: {DUAL_GUTTER}, {left_cell}, {right_cell})]"
                    ),
                );
            }
        }
    }
    Ok(out)
}

fn validate(screenplay: &Screenplay) -> Result<(), PdfError> {
    if screenplay.elements.is_empty() {
        return Err(PdfError::Empty);
    }
    if screenplay.elements.len() > MAX_ELEMENTS {
        return Err(PdfError::TooManyElements);
    }
    if screenplay.title_page.len() > MAX_TITLE_LINES {
        return Err(PdfError::TooManyTitleLines);
    }
    let mut bytes = 0usize;
    let mut lines = 0usize;
    for line in &screenplay.title_page {
        bytes += line.len();
    }
    for element in &screenplay.elements {
        bytes += element.text.len();
        if element.kind == ElementKind::PageBreak {
            continue;
        }
        lines += 1;
        for line in element.text.split('\n') {
            lines += 1 + line.len() / CHARS_PER_LINE;
        }
    }
    if bytes > MAX_TEXT_BYTES {
        return Err(PdfError::TextTooLong);
    }
    if lines > MAX_PAGES * LINES_PER_PAGE {
        return Err(PdfError::TooManyPages);
    }
    Ok(())
}

fn title_value(line: &str) -> &str {
    match line.split_once(':') {
        Some((_, value)) => value.trim(),
        None => line.trim(),
    }
}

fn document_title(screenplay: &Screenplay) -> Option<&str> {
    screenplay.title_page.iter().find_map(|line| {
        let (key, _) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case("title")
            .then(|| title_value(line))
    })
}

enum Group<'a> {
    Single(&'a Element),
    Dual {
        left: Vec<&'a Element>,
        right: Vec<&'a Element>,
    },
}

/// Splits the body into single elements and maximal dual dialogue runs. A run
/// with an empty side falls back to single elements so a lone cue still
/// renders at the normal indent.
fn groups(elements: &[Element]) -> Vec<Group<'_>> {
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < elements.len() {
        if elements[index].dual.is_none() {
            out.push(Group::Single(&elements[index]));
            index += 1;
            continue;
        }
        let start = index;
        while index < elements.len() && elements[index].dual.is_some() {
            index += 1;
        }
        let run = &elements[start..index];
        let left: Vec<&Element> = run
            .iter()
            .filter(|element| element.dual == Some(DualSide::Left))
            .collect();
        let right: Vec<&Element> = run
            .iter()
            .filter(|element| element.dual == Some(DualSide::Right))
            .collect();
        if left.is_empty() || right.is_empty() {
            out.extend(run.iter().map(Group::Single));
        } else {
            out.push(Group::Dual { left, right });
        }
    }
    out
}

fn cell_expression(elements: &[&Element]) -> Result<String, PdfError> {
    let mut parts = Vec::new();
    for element in elements {
        parts.push(block_expression(element, dual_layout(element.kind)?));
    }
    Ok(parts.join(" + "))
}

fn block_expression(element: &Element, layout: Layout) -> String {
    let mut out = String::from("block(");
    write!(
        out,
        "above: {}, below: {}, inset: (left: {}, right: {})",
        layout.above, layout.below, layout.left, layout.right
    )
    .expect("writing to a String succeeds");
    if layout.sticky {
        out.push_str(", sticky: true");
    }
    out.push_str(")[#(");
    out.push_str(&content_expression(element, layout.align));
    out.push_str(")]");
    out
}

fn content_expression(element: &Element, align: Option<&str>) -> String {
    let mut body = String::new();
    for (index, line) in element.text.split('\n').enumerate() {
        if index != 0 {
            body.push_str(" + linebreak() + ");
        }
        string_literal(&mut body, line);
    }
    match align {
        Some(align) => format!("align({align}, {body})"),
        None => body,
    }
}

struct Layout {
    left: &'static str,
    right: &'static str,
    above: &'static str,
    below: &'static str,
    align: Option<&'static str>,
    sticky: bool,
}

fn layout(kind: ElementKind) -> Layout {
    match kind {
        ElementKind::SceneHeading => Layout {
            left: FLUSH,
            right: FLUSH,
            above: LINE,
            below: LINE,
            align: None,
            sticky: true,
        },
        ElementKind::Action => Layout {
            left: FLUSH,
            right: FLUSH,
            above: LINE,
            below: LINE,
            align: None,
            sticky: false,
        },
        ElementKind::Character => Layout {
            left: "2.2in",
            right: FLUSH,
            above: LINE,
            below: ZERO,
            align: None,
            sticky: false,
        },
        ElementKind::Parenthetical => Layout {
            left: "1.6in",
            right: "2.0in",
            above: ZERO,
            below: ZERO,
            align: None,
            sticky: false,
        },
        ElementKind::Dialogue => Layout {
            left: "1.0in",
            right: "1.5in",
            above: ZERO,
            below: LINE,
            align: None,
            sticky: false,
        },
        ElementKind::Transition => Layout {
            left: FLUSH,
            right: FLUSH,
            above: LINE,
            below: LINE,
            align: Some("right"),
            sticky: false,
        },
        ElementKind::Centered => Layout {
            left: FLUSH,
            right: FLUSH,
            above: LINE,
            below: LINE,
            align: Some("center"),
            sticky: false,
        },
        ElementKind::PageBreak => Layout {
            left: FLUSH,
            right: FLUSH,
            above: ZERO,
            below: ZERO,
            align: None,
            sticky: false,
        },
    }
}

fn dual_layout(kind: ElementKind) -> Result<Layout, PdfError> {
    Ok(match kind {
        ElementKind::Character => Layout {
            left: "0.3in",
            right: FLUSH,
            above: ZERO,
            below: ZERO,
            align: None,
            sticky: false,
        },
        ElementKind::Parenthetical => Layout {
            left: "0.2in",
            right: "0.3in",
            above: ZERO,
            below: ZERO,
            align: None,
            sticky: false,
        },
        ElementKind::Dialogue => Layout {
            left: FLUSH,
            right: "0.2in",
            above: ZERO,
            below: ZERO,
            align: None,
            sticky: false,
        },
        other => return Err(PdfError::UnsupportedDualElement(other)),
    })
}

fn push_line(out: &mut String, text: &str) {
    out.push_str(text);
    out.push('\n');
}
