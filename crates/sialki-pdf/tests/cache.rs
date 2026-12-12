//! A separate test executable isolates the process global eviction observer.

use sialki_pdf::{render, Element, ElementKind, PdfError, Screenplay};
use std::sync::atomic::{AtomicUsize, Ordering};

static EVICTIONS: AtomicUsize = AtomicUsize::new(0);

#[test]
fn distinct_exports_and_rejections_clear_the_memoization_cache() {
    typst::comemo::internal::register_evictor(|max_age| {
        if max_age == 0 {
            EVICTIONS.fetch_add(1, Ordering::SeqCst);
        }
    });
    for i in 1..=8 {
        let script = Screenplay {
            title_page: Vec::new(),
            elements: vec![Element {
                kind: ElementKind::Action,
                text: format!("Distinct draft {i}"),
                dual: None,
            }],
        };
        assert!(render(&script).unwrap().starts_with(b"%PDF-"));
        assert_eq!(EVICTIONS.load(Ordering::SeqCst), i);
    }
    assert_eq!(render(&Screenplay::default()), Err(PdfError::Empty));
    assert_eq!(EVICTIONS.load(Ordering::SeqCst), 9);
}
