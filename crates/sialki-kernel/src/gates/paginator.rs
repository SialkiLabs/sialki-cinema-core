//! Declared, versioned pagination profile emitting explicit ESTIMATEs.
//!
//! The one-page-approximately-one-minute rule is an ESTIMATE with its
//! measurement basis attached, never a measured runtime claim. Explicit
//! Fountain page breaks count as declared layout, not measured timing.

use crate::gates::fountain::ParsedScript;
use crate::gates::report::{Finding, Status};
use serde_json::{json, Value};

pub const PROFILE_ID: &str = "SIALKI-FEATURE-US-LETTER";
pub const PROFILE_VERSION: &str = "1.0.0";
pub const LINES_PER_PAGE: usize = 55;
pub const BASIS: &str = "Declared US-letter feature layout: 55 printable lines per page, one separator line between elements";

pub fn pagination_profile() -> Value {
    json!({
        "profile_id": PROFILE_ID,
        "profile_version": PROFILE_VERSION,
        "lines_per_page": LINES_PER_PAGE,
        "page_label_prefix": "A",
        "basis": BASIS,
    })
}

pub fn estimate_pages(parsed: &ParsedScript) -> (usize, String) {
    if parsed.page_labels.len() > 1 {
        return (
            parsed.page_labels.len(),
            "Explicit Fountain page breaks counted as declared A-label layout".to_string(),
        );
    }
    let mut printable = 0usize;
    let mut previous_end: Option<usize> = None;
    for element in &parsed.elements {
        if !element.kind.is_printable() {
            continue;
        }
        if previous_end.is_some() {
            printable += 1;
        }
        printable += element.line_end - element.line_start + 1;
        previous_end = Some(element.line_end);
    }
    let pages = printable.div_ceil(LINES_PER_PAGE).max(1);
    (pages, BASIS.to_string())
}

pub fn check_pagination(parsed: &ParsedScript) -> Vec<Finding> {
    let (pages, basis) = estimate_pages(parsed);
    let profile_id = format!("{PROFILE_ID}@{PROFILE_VERSION}");
    vec![
        Finding {
            rule: "I-16".to_string(),
            status: Status::Pass,
            evidence: vec![profile_id.clone()],
            message: format!("Pagination profile declared and versioned: {profile_id}"),
        },
        Finding {
            rule: "I-16".to_string(),
            status: Status::Pass,
            evidence: vec![profile_id, format!("pages={pages}")],
            message: format!(
                "ESTIMATE pages={pages} runtime_minutes={pages} basis={basis}; one-page-approx-one-minute is an estimate, not measured table-read or media timing"
            ),
        },
    ]
}