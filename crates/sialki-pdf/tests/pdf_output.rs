//! Public API checks for the offline screenplay renderer.
//!
//! These exercise the published render functions from outside the crate, so a
//! change to the public surface cannot silently weaken the render guarantees.

use sialki_pdf::{
    render, render_inspected, DualSide, Element, ElementKind, PdfError, Screenplay, LINES_PER_PAGE,
    MAX_ELEMENTS, MAX_PAGES, MAX_TEXT_BYTES, MAX_TITLE_LINES,
};

fn element(kind: ElementKind, text: &str) -> Element {
    Element {
        kind,
        text: text.to_string(),
        dual: None,
    }
}

fn lines(count: usize) -> String {
    vec!["A line of screenplay text."; count].join("\n")
}

fn body(count: usize) -> Screenplay {
    Screenplay {
        title_page: Vec::new(),
        elements: vec![element(ElementKind::Action, &lines(count))],
    }
}

#[test]
fn a_valid_screenplay_prints_a_pdf_with_a_title_page_and_numbered_body() {
    let screenplay = Screenplay {
        title_page: vec![
            "Title: Lake House".to_string(),
            "Author: Jane Doe".to_string(),
        ],
        elements: vec![
            element(ElementKind::SceneHeading, "INT. ROOM - DAY"),
            element(ElementKind::Action, &lines(LINES_PER_PAGE + 1)),
        ],
    };
    let rendered = render_inspected(&screenplay).unwrap();
    assert!(rendered.pdf.starts_with(b"%PDF-"));
    assert_eq!(rendered.page_count, 3);
    assert!(rendered.page_text[0].contains("Lake House"));
    assert!(rendered.page_text[1].contains("2."));
    assert!(rendered.page_text[2].contains("3."));
    assert!(rendered.page_text.iter().skip(1).all(|page| page.contains("A line of screenplay text.")));
}

#[test]
fn two_renders_of_one_screenplay_are_byte_identical() {
    let screenplay = body(LINES_PER_PAGE);
    assert_eq!(render(&screenplay).unwrap(), render(&screenplay).unwrap());
}

#[test]
fn hostile_typst_markup_is_rendered_as_plain_text() {
    let hostile = "#import \"@preview/x:1\": *\n#read(\"/etc/passwd\")\n#eval(\"1+1\")\n brackets [and] braces {and} $math$ <label> \"quoted\"";
    let screenplay = Screenplay {
        title_page: vec![format!("Title: {hostile}")],
        elements: vec![element(ElementKind::Action, hostile)],
    };
    let rendered = render_inspected(&screenplay).unwrap();
    let body = &rendered.page_text[1];
    for fragment in [
        "#import",
        "#read(",
        "#eval(",
        "[and]",
        "{and}",
        "$math$",
        "<label>",
        "\"quoted\"",
    ] {
        assert!(body.contains(fragment), "missing literal {fragment:?}");
    }
    assert!(!rendered.page_text.iter().any(|page| page.contains("panicked")));
}

#[test]
fn dual_dialogue_keeps_both_columns_and_a_single_page() {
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
}

#[test]
fn input_and_output_bounds_fail_closed() {
    assert_eq!(render(&Screenplay::default()).unwrap_err(), PdfError::Empty);

    let mut too_many = body(1);
    too_many.elements = vec![element(ElementKind::Action, "x"); MAX_ELEMENTS + 1];
    assert_eq!(render(&too_many).unwrap_err(), PdfError::TooManyElements);

    let mut long_title = body(1);
    long_title.title_page = vec!["Title: x".to_string(); MAX_TITLE_LINES + 1];
    assert_eq!(render(&long_title).unwrap_err(), PdfError::TooManyTitleLines);

    let mut long_text = body(1);
    long_text.elements = vec![element(ElementKind::Action, &"x".repeat(MAX_TEXT_BYTES + 1))];
    assert_eq!(render(&long_text).unwrap_err(), PdfError::TextTooLong);

    let mut long_script = body(1);
    long_script.elements = vec![element(
        ElementKind::Action,
        &"x".repeat(MAX_PAGES * LINES_PER_PAGE * 60 + 1),
    )];
    assert_eq!(render(&long_script).unwrap_err(), PdfError::TooManyPages);
}
