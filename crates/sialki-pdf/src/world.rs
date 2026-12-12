//! Deterministic offline Typst world.
//!
//! The world exposes exactly one embedded monospace font and one in memory
//! source file. Every other file, package and font lookup is denied, so a
//! rendered document can never read the host filesystem, download a package
//! or probe a system font. The clock is frozen as well, which keeps the
//! rendered bytes identical across runs and platforms.

use typst::diag::{FileError, FileResult};
use typst::foundations::{Bytes, Datetime, Duration};
use typst::syntax::{FileId, RootedPath, Source, VirtualPath, VirtualRoot};
use typst::text::{Font, FontBook, FontFlags, FontInfo, FontVariant};
use typst::utils::LazyHash;
use typst::{Library, LibraryExt, World};

/// The only font family the renderer exposes.
pub(crate) const FONT_FAMILY: &str = "DejaVu Sans Mono";

pub(crate) struct OfflineWorld {
    library: LazyHash<Library>,
    book: LazyHash<FontBook>,
    main: FileId,
    source: Source,
    font: Font,
}

impl OfflineWorld {
    /// Builds a world for `source`, or returns `None` when the embedded
    /// monospace font is unavailable or is not a monospace face.
    pub(crate) fn new(source: String) -> Option<Self> {
        let font = embedded_font()?;
        let info = font.info();
        if info.family != FONT_FAMILY
            || info.variant != FontVariant::default()
            || !info.flags.contains(FontFlags::MONOSPACE)
        {
            return None;
        }
        let book = FontBook::from_fonts([&font]);
        let main = RootedPath::new(VirtualRoot::Project, VirtualPath::new("main.typ").ok()?)
            .intern();
        Some(Self {
            library: LazyHash::new(Library::default()),
            book: LazyHash::new(book),
            main,
            source: Source::new(main, source),
            font,
        })
    }
}

fn embedded_font() -> Option<Font> {
    typst_assets::fonts().find_map(|data| {
        let info = FontInfo::new(data, 0)?;
        (info.family == FONT_FAMILY && info.variant == FontVariant::default())
            .then(|| Font::new(Bytes::new(data), 0))
            .flatten()
    })
}

impl World for OfflineWorld {
    fn library(&self) -> &LazyHash<Library> {
        &self.library
    }

    fn book(&self) -> &LazyHash<FontBook> {
        &self.book
    }

    fn main(&self) -> FileId {
        self.main
    }

    fn source(&self, id: FileId) -> FileResult<Source> {
        if id == self.main {
            Ok(self.source.clone())
        } else {
            Err(FileError::AccessDenied)
        }
    }

    fn file(&self, id: FileId) -> FileResult<Bytes> {
        if id == self.main {
            Ok(Bytes::from_string(self.source.clone()))
        } else {
            Err(FileError::AccessDenied)
        }
    }

    fn font(&self, index: usize) -> Option<Font> {
        (index == 0).then(|| self.font.clone())
    }

    fn today(&self, _offset: Option<Duration>) -> Option<Datetime> {
        frozen_datetime()
    }
}

/// The frozen document clock, also used for the PDF creation timestamp.
pub(crate) fn frozen_datetime() -> Option<Datetime> {
    Datetime::from_ymd_hms(2000, 1, 1, 0, 0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_lookup_other_than_the_main_source_is_denied() {
        let world = OfflineWorld::new("Hello".to_string()).unwrap();
        assert!(world.source(world.main).is_ok());
        assert!(world.file(world.main).is_ok());
        let other =
            RootedPath::new(VirtualRoot::Project, VirtualPath::new("other.typ").unwrap()).intern();
        assert!(matches!(world.source(other), Err(FileError::AccessDenied)));
        assert!(matches!(world.file(other), Err(FileError::AccessDenied)));
        assert!(world.font(0).is_some());
        assert!(world.font(1).is_none());
    }

    #[test]
    fn the_document_clock_is_frozen() {
        let world = OfflineWorld::new("Hello".to_string()).unwrap();
        assert_eq!(world.today(None), frozen_datetime());
        assert_eq!(
            frozen_datetime(),
            Datetime::from_ymd_hms(2000, 1, 1, 0, 0, 0)
        );
    }

    #[test]
    fn the_embedded_font_is_the_declared_monospace_family() {
        let world = OfflineWorld::new("Hello".to_string()).unwrap();
        let font = world.font(0).unwrap();
        let info = font.info();
        assert_eq!(info.family, FONT_FAMILY);
        assert!(info.flags.contains(FontFlags::MONOSPACE));
    }
}
