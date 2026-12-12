//! Deterministic offline screenplay PDF rendering.
//!
//! Typst 0.15.1 and one monospace font are embedded in the binary. The world
//! denies every file, package and font lookup outside the generated document
//! and freezes the document clock, so the same screenplay produces byte
//! identical PDF output on every platform without any runtime dependency.

mod escape;
mod source;
mod world;

use sha2::{Digest, Sha256};
use typst::foundations::Smart;
use typst::layout::{Frame, FrameItem};
use typst_layout::PagedDocument;
use typst_pdf::{PdfOptions, Timestamp};
use world::{frozen_datetime, OfflineWorld};

/// Maximum number of body elements admitted into one render.
pub const MAX_ELEMENTS: usize = 20_000;
/// Maximum total bytes of screenplay text admitted into one render.
pub const MAX_TEXT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of title page lines admitted into one render.
pub const MAX_TITLE_LINES: usize = 32;
/// Maximum number of rendered pages admitted into one render.
pub const MAX_PAGES: usize = 500;
/// Maximum size of the exported PDF artifact. It leaves room for the base64
/// form of the artifact inside the 6 MiB MCP transport line.
pub const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// Printable lines per page declared by the kernel pagination profile.
pub const LINES_PER_PAGE: usize = 55;

/// A printable screenplay element kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ElementKind {
    SceneHeading,
    Action,
    Character,
    Dialogue,
    Parenthetical,
    Transition,
    Centered,
    PageBreak,
}

/// The side of a dual dialogue pair an element belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DualSide {
    Left,
    Right,
}

/// One screenplay element with its verbatim text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element {
    pub kind: ElementKind,
    pub text: String,
    pub dual: Option<DualSide>,
}

/// A screenplay ready for rendering.
///
/// `title_page` holds the verbatim title page lines in source order. An empty
/// vector means the document has no title page and page numbering starts at
/// the first body page.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Screenplay {
    pub title_page: Vec<String>,
    pub elements: Vec<Element>,
}

/// A fail closed rendering rejection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PdfError {
    Empty,
    TooManyElements,
    TooManyTitleLines,
    TooManySegments,
    SourceTooLong,
    TextTooLong,
    TooManyPages,
    OutputTooLarge,
    UnsupportedDualElement(ElementKind),
    Font,
    Compile(String),
    Export(String),
}

impl PdfError {
    /// The kernel error code this rejection maps to.
    pub fn code(&self) -> &'static str {
        match self {
            PdfError::Empty => "INVALID_ARGUMENT",
            PdfError::TooManyElements
            | PdfError::TooManyTitleLines
            | PdfError::TooManySegments
            | PdfError::SourceTooLong
            | PdfError::TextTooLong
            | PdfError::TooManyPages
            | PdfError::OutputTooLarge => "CAPACITY_EXCEEDED",
            PdfError::UnsupportedDualElement(_) => "I-16",
            PdfError::Font | PdfError::Compile(_) | PdfError::Export(_) => "RENDER_FAILED",
        }
    }
}

impl std::fmt::Display for PdfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PdfError::Empty => write!(f, "The screenplay has no printable elements"),
            PdfError::TooManyElements => {
                write!(f, "The screenplay exceeds {MAX_ELEMENTS} elements")
            }
            PdfError::TooManyTitleLines => {
                write!(
                    f,
                    "The title exceeds {MAX_TITLE_LINES} fields or one title page"
                )
            }
            PdfError::TooManySegments => write!(
                f,
                "A block or dual run exceeds {} segments",
                source::MAX_SEGMENTS
            ),
            PdfError::SourceTooLong => {
                write!(f, "The generated Typst source exceeds its byte budget")
            }
            PdfError::TextTooLong => {
                write!(f, "The screenplay text exceeds {MAX_TEXT_BYTES} bytes")
            }
            PdfError::TooManyPages => write!(f, "The screenplay exceeds {MAX_PAGES} pages"),
            PdfError::OutputTooLarge => {
                write!(f, "The PDF artifact exceeds {MAX_OUTPUT_BYTES} bytes")
            }
            PdfError::UnsupportedDualElement(kind) => {
                write!(f, "Dual dialogue cannot carry a {kind:?} element")
            }
            PdfError::Font => write!(f, "The embedded monospace font is unavailable"),
            PdfError::Compile(detail) => write!(f, "The document failed to compile: {detail}"),
            PdfError::Export(detail) => write!(f, "The PDF failed to export: {detail}"),
        }
    }
}

impl std::error::Error for PdfError {}

/// A rendered PDF together with the evidence used to verify it.
pub struct Rendered {
    pub pdf: Vec<u8>,
    pub page_count: usize,
    pub page_text: Vec<String>,
}

/// Renders a screenplay into deterministic PDF bytes.
pub fn render(screenplay: &Screenplay) -> Result<Vec<u8>, PdfError> {
    Ok(render_inspected(screenplay)?.pdf)
}

// Typst caches evaluated content globally. Serialize exports so eviction cannot
// overlap another document, including when compilation or export fails.
static RENDER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct EvictOnDrop;

impl Drop for EvictOnDrop {
    fn drop(&mut self) {
        typst::comemo::evict(0);
    }
}

/// Renders a screenplay and also reports the page count and the text of every
/// page, so callers can verify layout and escaping without a PDF parser.
pub fn render_inspected(screenplay: &Screenplay) -> Result<Rendered, PdfError> {
    let _lock = RENDER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _evict = EvictOnDrop;
    let markup = source::document_source(screenplay)?;
    let options = pdf_options(&markup);
    let world = OfflineWorld::new(markup).ok_or(PdfError::Font)?;
    let compiled = typst::compile::<PagedDocument>(&world);
    let document = compiled.output.map_err(|errors| {
        PdfError::Compile(
            errors
                .first()
                .map(|error| error.message.to_string())
                .unwrap_or_else(|| "unknown compilation failure".to_string()),
        )
    })?;
    if let Some(warning) = compiled.warnings.first() {
        return Err(PdfError::Compile(warning.message.to_string()));
    }
    let page_count = document.pages().len();
    if page_count > MAX_PAGES {
        return Err(PdfError::TooManyPages);
    }
    let page_text = document
        .pages()
        .iter()
        .map(|page| {
            let mut text = String::new();
            frame_text(&page.frame, &mut text);
            text
        })
        .collect();
    let pdf = typst_pdf::pdf(&document, &options).map_err(|errors| {
        PdfError::Export(
            errors
                .first()
                .map(|error| error.message.to_string())
                .unwrap_or_else(|| "unknown export failure".to_string()),
        )
    })?;
    if pdf.len() > MAX_OUTPUT_BYTES {
        return Err(PdfError::OutputTooLarge);
    }
    Ok(Rendered {
        pdf,
        page_count,
        page_text,
    })
}

fn pdf_options(markup: &str) -> PdfOptions {
    let ident = hex(&Sha256::digest(markup.as_bytes()));
    PdfOptions {
        ident: Smart::Custom(format!("sialki-pdf:{ident}")),
        creator: Smart::Custom(Some("SIALKI Cinema Core".to_string())),
        timestamp: frozen_datetime().map(Timestamp::new_utc),
        ..PdfOptions::default()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn frame_text(frame: &Frame, out: &mut String) {
    for (_, item) in frame.items() {
        match item {
            FrameItem::Group(group) => frame_text(&group.frame, out),
            FrameItem::Text(text) => out.push_str(&text.text),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pinned digest of `sample()`. Repeated renders on one machine only prove
    /// local repeatability; this pin is what catches a platform dependent byte
    /// anywhere in the artifact.
    const GOLDEN_SHA256: &str = "f7c252b77a63177cfea0eafdfb687c2f9321afcae292379ef2bf6c1f06e710b8";

    fn element(kind: ElementKind, text: &str) -> Element {
        Element {
            kind,
            text: text.to_string(),
            dual: None,
        }
    }

    fn sample() -> Screenplay {
        Screenplay {
            title_page: vec![
                "Title: Lake House".to_string(),
                "Credit: written by".to_string(),
                "Author: Jane Doe".to_string(),
            ],
            elements: vec![
                element(ElementKind::SceneHeading, "INT. ROOM - DAY"),
                element(
                    ElementKind::Action,
                    "Sam opens the door.\nRain fills the room.",
                ),
                element(ElementKind::Character, "ALICE"),
                element(ElementKind::Parenthetical, "(quietly)"),
                element(ElementKind::Dialogue, "Stay and watch."),
                element(ElementKind::Transition, "CUT TO:"),
                element(ElementKind::Centered, "THE END"),
            ],
        }
    }

    #[test]
    fn title_page_is_unnumbered_and_the_body_starts_at_page_two() {
        let rendered = render_inspected(&sample()).unwrap();
        assert!(rendered.pdf.starts_with(b"%PDF-"));
        assert_eq!(rendered.page_count, 2);
        assert!(rendered.page_text[0].contains("Lake House"));
        assert!(rendered.page_text[0].contains("Jane Doe"));
        assert!(!rendered.page_text[0].contains("Title:"));
        assert!(rendered.page_text[1].contains("INT. ROOM - DAY"));
        assert!(rendered.page_text[1].contains("2."));
        assert!(!rendered.page_text[1].contains("1."));
    }

    #[test]
    fn repeated_renders_are_byte_identical_and_match_the_pinned_digest() {
        let first = render(&sample()).unwrap();
        let second = render(&sample()).unwrap();
        assert_eq!(first, second);
        assert_eq!(hex(&Sha256::digest(&first)), GOLDEN_SHA256);
    }

    #[test]
    fn hostile_typst_syntax_stays_literal_text() {
        let hostile =
            "#import \"@preview/x:1\": *\n#read(\"/etc/passwd\")\n#eval(\"1+1\")\n#panic(\"boom\")";
        let screenplay = Screenplay {
            title_page: vec![format!("Title: {hostile}")],
            elements: vec![
                element(ElementKind::Action, hostile),
                element(ElementKind::Dialogue, hostile),
            ],
        };
        let rendered = render_inspected(&screenplay).unwrap();
        assert!(rendered.page_text[1].contains("#panic(\"boom\")"));
        assert!(rendered.page_text[1].contains("#read(\"/etc/passwd\")"));
        assert!(!rendered.page_text[1].contains("boompanicked"));
    }

    #[test]
    fn dual_dialogue_renders_both_columns() {
        let screenplay = Screenplay {
            title_page: Vec::new(),
            elements: vec![
                Element {
                    kind: ElementKind::Character,
                    text: "ALICE".to_string(),
                    dual: Some(DualSide::Left),
                },
                Element {
                    kind: ElementKind::Dialogue,
                    text: "Left line.".to_string(),
                    dual: Some(DualSide::Left),
                },
                Element {
                    kind: ElementKind::Character,
                    text: "BOB".to_string(),
                    dual: Some(DualSide::Right),
                },
                Element {
                    kind: ElementKind::Dialogue,
                    text: "Right line.".to_string(),
                    dual: Some(DualSide::Right),
                },
            ],
        };
        let rendered = render_inspected(&screenplay).unwrap();
        assert_eq!(rendered.page_count, 1);
        assert!(rendered.page_text[0].contains("Left line."));
        assert!(rendered.page_text[0].contains("Right line."));
        assert!(rendered.page_text[0].contains("1."));
    }

    #[test]
    fn line_capacity_matches_the_declared_pagination_profile() {
        for (lines, pages) in [(LINES_PER_PAGE, 1), (LINES_PER_PAGE + 1, 2)] {
            let text = vec!["Line of screenplay text."; lines].join("\n");
            let screenplay = Screenplay {
                title_page: Vec::new(),
                elements: vec![element(ElementKind::Action, &text)],
            };
            let rendered = render_inspected(&screenplay).unwrap();
            assert_eq!(rendered.page_count, pages, "lines = {lines}");
        }
    }

    #[test]
    fn explicit_page_breaks_start_a_new_page() {
        let screenplay = Screenplay {
            title_page: Vec::new(),
            elements: vec![
                element(ElementKind::Action, "First page."),
                element(ElementKind::PageBreak, "==="),
                element(ElementKind::Action, "Second page."),
            ],
        };
        let rendered = render_inspected(&screenplay).unwrap();
        assert_eq!(rendered.page_count, 2);
        assert!(rendered.page_text[0].contains("First page."));
        assert!(!rendered.page_text[0].contains("Second page."));
        assert!(rendered.page_text[1].contains("Second page."));
    }

    #[test]
    fn preflight_charges_breaks_title_layout_and_generated_bytes() {
        let mut script = Screenplay {
            elements: vec![element(ElementKind::PageBreak, "==="); MAX_PAGES],
            ..Default::default()
        };
        assert_eq!(
            source::document_source(&script),
            Err(PdfError::TooManyPages)
        );
        script.elements.pop();
        script
            .elements
            .push(element(ElementKind::Action, "Last page."));
        assert!(source::document_source(&script).is_ok());
        script.title_page.push("Title: Adds a page".into());
        assert_eq!(
            source::document_source(&script),
            Err(PdfError::TooManyPages)
        );

        script.elements = vec![element(ElementKind::Action, "Body")];
        for title in ["x\n".repeat(55), "x".repeat(60 * 55)] {
            script.title_page = vec![format!("Title: {title}")];
            assert_eq!(
                source::document_source(&script),
                Err(PdfError::TooManyTitleLines)
            );
        }
        script.title_page.clear();
        script.elements[0].text = "\u{1f}".repeat(1_500_000);
        assert_eq!(
            source::document_source(&script),
            Err(PdfError::SourceTooLong)
        );
    }

    #[test]
    fn flat_multiline_and_dual_content_has_bounded_depth() {
        let mut script = Screenplay {
            elements: vec![element(ElementKind::Action, &"line\n".repeat(1024))],
            ..Default::default()
        };
        let mut left = element(ElementKind::Dialogue, "Left.");
        left.dual = Some(DualSide::Left);
        let mut right = element(ElementKind::Dialogue, "Right.");
        right.dual = Some(DualSide::Right);
        script.elements.extend(vec![left.clone(); 256]);
        script.elements.push(right);
        let markup = source::document_source(&script).unwrap();
        assert_eq!(markup.matches("#linebreak()").count(), 1024);
        assert!(!markup.contains(" + block(") && !markup.contains(" + linebreak("));
        let rendered = render_inspected(&script).unwrap();
        let text = rendered.page_text.concat();
        assert_eq!(text.matches("line").count(), 1024);
        assert_eq!(text.matches("Left.").count(), 256);
        assert!(text.contains("Right."));
        script.elements[0].text = "x\n".repeat(source::MAX_SEGMENTS);
        assert_eq!(render(&script).unwrap_err(), PdfError::TooManySegments);
        script.elements[0].text.clear();
        script.elements.extend(vec![left; source::MAX_SEGMENTS]);
        assert_eq!(render(&script).unwrap_err(), PdfError::TooManySegments);
    }

    #[test]
    fn bounds_fail_closed_before_rendering() {
        let empty = Screenplay::default();
        assert_eq!(render(&empty).unwrap_err(), PdfError::Empty);

        let too_many = Screenplay {
            title_page: Vec::new(),
            elements: vec![element(ElementKind::Action, "x"); MAX_ELEMENTS + 1],
        };
        assert_eq!(render(&too_many).unwrap_err(), PdfError::TooManyElements);

        let mut long_title = sample();
        long_title.title_page = vec!["Title: x".to_string(); MAX_TITLE_LINES + 1];
        assert_eq!(
            render(&long_title).unwrap_err(),
            PdfError::TooManyTitleLines
        );

        let mut long_text = sample();
        long_text.elements = vec![element(
            ElementKind::Action,
            &"x".repeat(MAX_TEXT_BYTES + 1),
        )];
        assert_eq!(render(&long_text).unwrap_err(), PdfError::TextTooLong);

        let mut long_script = sample();
        long_script.elements = vec![element(
            ElementKind::Action,
            &"x".repeat(MAX_PAGES * LINES_PER_PAGE * source::CHARS_PER_LINE),
        )];
        assert_eq!(render(&long_script).unwrap_err(), PdfError::TooManyPages);

        let mut bad_dual = sample();
        bad_dual.elements = vec![
            Element {
                kind: ElementKind::Action,
                text: "x".to_string(),
                dual: Some(DualSide::Left),
            },
            Element {
                kind: ElementKind::Dialogue,
                text: "y".to_string(),
                dual: Some(DualSide::Right),
            },
        ];
        assert_eq!(
            render(&bad_dual).unwrap_err(),
            PdfError::UnsupportedDualElement(ElementKind::Action)
        );
    }
}
