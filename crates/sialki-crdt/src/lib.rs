//! Offline screenplay collaboration.
#![forbid(unsafe_code)]

pub mod storage;

#[cfg(feature = "studio")]
pub mod studio;
#[cfg(test)]
mod tests;
mod wire;

use loro::{
    Container, ContainerTrait, ContainerType, EncodedBlobMode, ExportMode, LoroDoc, LoroText,
    LoroValue, TextDelta, ValueOrContainer,
};
pub use loro::{ContainerID, Frontiers, VersionVector, ID};
use std::panic::{catch_unwind, AssertUnwindSafe};
pub use wire::{decode_vector, encode_vector, MAX_BLOB};
use CrdtError::*;

pub const MAX_ELEMENTS: usize = 20_000;
pub const MAX_FIELD: usize = 64 * 1024;
const MAX_CHANGES: usize = 100_000;
const MAX_TITLES: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub enum CrdtError {
    BlobLimit,
    FieldLimit,
    ElementLimit,
    HistoryLimit,
    MemoryLimit,
    Envelope,
    Version,
    Integrity,
    InvalidVector,
    InvalidPeer,
    InvalidFrontiers,
    InvalidDocument,
    InvalidPosition,
    MissingDependencies,
    Codec,
    Worker,
    Busy,
    Validation,
    Render(String),
}
pub type Result<T> = std::result::Result<T, CrdtError>;

/// Positions in text count Unicode scalars. A block holds verbatim Fountain source.
/// Use an empty block for a blank line. A scene can also move as a multiline block.
#[derive(Clone, Debug)]
pub enum Edit<'a> {
    Title {
        key: &'a str,
        value: &'a str,
    },
    Insert {
        index: usize,
        source: &'a str,
    },
    Delete {
        id: ContainerID,
    },
    Move {
        id: ContainerID,
        to: usize,
    },
    Splice {
        id: ContainerID,
        at: usize,
        delete: usize,
        insert: &'a str,
    },
}

fn field(s: &str) -> Result<()> {
    if s.len() > MAX_FIELD {
        return Err(FieldLimit);
    }
    if s.contains(['\0', '\r']) {
        return Err(InvalidDocument);
    }
    Ok(())
}

fn fountain_key(key: &str) -> bool {
    key.starts_with(|c: char| c.is_ascii_alphabetic())
        && key
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b" _-".contains(&c))
}

fn title_key(key: &str) -> Result<()> {
    if key.len() > 64 || !fountain_key(key) {
        return Err(InvalidDocument);
    }
    Ok(())
}

fn text(value: Option<ValueOrContainer>) -> Result<LoroText> {
    match value {
        Some(ValueOrContainer::Container(Container::Text(t))) => Ok(t),
        _ => Err(InvalidDocument),
    }
}

fn plain(t: LoroText) -> Result<String> {
    if t.len_utf8() > MAX_FIELD {
        return Err(FieldLimit);
    }
    if t.to_delta().iter().any(|d| {
        !matches!(
            d,
            TextDelta::Insert {
                attributes: None,
                ..
            }
        )
    }) {
        return Err(InvalidDocument);
    }
    let s = t.to_string();
    field(&s)?;
    Ok(s)
}

fn project(doc: &LoroDoc) -> Result<String> {
    wire::check(&doc.oplog_vv())?;
    if doc.len_changes() > MAX_CHANGES {
        return Err(HistoryLimit);
    }
    let LoroValue::Map(roots) = doc.get_value() else {
        return Err(InvalidDocument);
    };
    for (name, value) in roots.iter() {
        let LoroValue::Container(ContainerID::Root { container_type, .. }) = value else {
            return Err(InvalidDocument);
        };
        if !matches!(
            (name.as_str(), container_type),
            ("title", ContainerType::Map) | ("blocks", ContainerType::MovableList)
        ) {
            return Err(InvalidDocument);
        }
    }
    let titles = doc.get_map("title");
    let blocks = doc.get_movable_list("blocks");
    if titles.len() > MAX_TITLES || blocks.len() > MAX_ELEMENTS {
        return Err(ElementLimit);
    }
    let mut keys: Vec<_> = titles.keys().map(|k| k.to_string()).collect();
    keys.sort_by(|a, b| (a != "Title", a).cmp(&(b != "Title", b)));
    let mut out = String::new();
    for key in keys {
        title_key(&key)?;
        let child = text(titles.get(&key))?;
        if child.id() != ContainerID::new_mergeable(&titles.id(), &key, ContainerType::Text) {
            return Err(InvalidDocument);
        }
        let value = plain(child)?;
        if value.contains('\n') || value.trim() != value {
            return Err(InvalidDocument);
        }
        out.push_str(&key);
        out.push_str(": ");
        out.push_str(&value);
        out.push('\n');
    }
    if !out.is_empty() {
        out.push('\n');
    }
    let body_start = out.len();
    for index in 0..blocks.len() {
        let source = plain(text(blocks.get(index))?)?;
        if out.len() + source.len() + 1 > MAX_BLOB {
            return Err(BlobLimit);
        }
        out.push_str(&source);
        out.push('\n');
    }
    if out.lines().count() > MAX_ELEMENTS + MAX_TITLES + 1 {
        return Err(ElementLimit);
    }
    // Fountain skips a leading BOM and blank lines before scanning for metadata.
    // Its key grammar has no length limit, even when the CRDT key limit is 64.
    if body_start == 0
        && out
            .trim_start_matches('\u{feff}')
            .lines()
            .find(|line| !line.trim().is_empty())
            .and_then(|line| line.split_once(':'))
            .is_some_and(|(key, _)| fountain_key(key))
    {
        return Err(InvalidDocument);
    }
    #[cfg(feature = "studio")]
    studio::verify_projection(&out, titles.len(), body_start)?;
    Ok(out)
}

fn apply(doc: &LoroDoc, edit: Edit<'_>) -> Result<()> {
    let blocks = doc.get_movable_list("blocks");
    let locate = |id: ContainerID| -> Result<usize> {
        let path = doc.get_path_to_container(&id).ok_or(InvalidPosition)?;
        let Some((_, loro::Index::Seq(i))) = path.last() else {
            return Err(InvalidPosition);
        };
        if *i >= blocks.len() || text(blocks.get(*i))?.id() != id {
            return Err(InvalidPosition);
        }
        Ok(*i)
    };
    match edit {
        Edit::Title { key, value } => {
            title_key(key)?;
            field(value)?;
            if value.contains('\n') {
                return Err(InvalidDocument);
            }
            let titles = doc.get_map("title");
            if titles.get(key).is_none() && titles.len() >= MAX_TITLES {
                return Err(ElementLimit);
            }
            let t = titles
                .ensure_mergeable_text(key)
                .map_err(|_| InvalidDocument)?;
            t.update(value, Default::default()).map_err(|_| Codec)?;
        }
        Edit::Insert { index, source } => {
            field(source)?;
            if blocks.len() >= MAX_ELEMENTS {
                return Err(ElementLimit);
            }
            if index > blocks.len() {
                return Err(InvalidPosition);
            }
            let t = blocks
                .insert_container(index, LoroText::new())
                .map_err(|_| Codec)?;
            t.insert(0, source).map_err(|_| Codec)?;
        }
        Edit::Delete { id } => blocks.delete(locate(id)?, 1).map_err(|_| Codec)?,
        Edit::Move { id, to } => {
            if to >= blocks.len() {
                return Err(InvalidPosition);
            }
            blocks.mov(locate(id)?, to).map_err(|_| Codec)?;
        }
        Edit::Splice {
            id,
            at,
            delete,
            insert,
        } => {
            field(insert)?;
            let t = text(blocks.get(locate(id)?))?;
            if at.saturating_add(delete) > t.len_unicode() {
                return Err(InvalidPosition);
            }
            if delete > 0 {
                t.delete(at, delete).map_err(|_| Codec)?;
            }
            t.insert(at, insert).map_err(|_| Codec)?;
            if t.len_utf8() > MAX_FIELD {
                return Err(FieldLimit);
            }
        }
    }
    Ok(())
}

/// Never expose a Loro handle. Cloning one would share mutable state across admission.
pub struct Document {
    doc: LoroDoc,
    fountain: String,
}

fn isolated<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    catch_unwind(AssertUnwindSafe(f)).map_err(|_| Codec)?
}

fn bounded_doc() -> LoroDoc {
    let doc = LoroDoc::new();
    doc.set_memory_budget(
        loro::MemoryBudget::new()
            .with_max_doc_bytes(64 * 1024 * 1024)
            .with_max_import_blob_bytes(MAX_BLOB)
            .with_max_pending_bytes(MAX_BLOB),
    );
    doc
}

fn codec_error(error: loro::LoroError) -> CrdtError {
    if error.is_memory_limit_exceeded() {
        MemoryLimit
    } else {
        Codec
    }
}

impl Document {
    pub fn new(peer: u64) -> Result<Self> {
        Self::admit(bounded_doc(), peer)
    }

    fn admit(doc: LoroDoc, peer: u64) -> Result<Self> {
        if peer == u64::MAX {
            return Err(InvalidPeer);
        }
        doc.set_peer_id(peer).map_err(|_| InvalidPeer)?;
        doc.set_record_timestamp(false);
        doc.set_change_merge_interval(0);
        let fountain = project(&doc)?;
        let result = Self { doc, fountain };
        result.snapshot()?;
        Ok(result)
    }

    pub fn fountain(&self) -> &str {
        &self.fountain
    }
    pub fn vector(&self) -> VersionVector {
        self.doc.oplog_vv()
    }
    pub fn frontiers(&self) -> Frontiers {
        self.doc.oplog_frontiers()
    }
    pub fn peer(&self) -> u64 {
        self.doc.peer_id()
    }

    pub fn blocks(&self) -> Result<Vec<(ContainerID, String)>> {
        let list = self.doc.get_movable_list("blocks");
        (0..list.len())
            .map(|i| {
                let t = text(list.get(i))?;
                Ok((t.id(), plain(t)?))
            })
            .collect()
    }

    pub fn titles(&self) -> Result<std::collections::HashMap<String, String>> {
        let map = self.doc.get_map("title");
        map.keys()
            .map(|key| {
                let key = key.to_string();
                let value = plain(text(map.get(&key))?)?;
                Ok((key, value))
            })
            .collect()
    }

    pub fn block_id(&self, index: usize) -> Result<ContainerID> {
        let list = self.doc.get_movable_list("blocks");
        if index >= list.len() {
            return Err(InvalidPosition);
        }
        Ok(text(list.get(index))?.id())
    }

    pub fn commit(&mut self, edits: &[Edit<'_>]) -> Result<()> {
        if edits.len() > MAX_ELEMENTS + MAX_TITLES {
            return Err(ElementLimit);
        }
        let peer = self.doc.peer_id();
        *self = isolated(|| {
            let stage = self.doc.fork();
            stage.set_peer_id(peer).map_err(|_| InvalidPeer)?;
            let mut budget = MAX_BLOB;
            for edit in edits {
                let size = match edit {
                    Edit::Title { value, .. } => value.len(),
                    Edit::Insert { source, .. } => source.len(),
                    Edit::Splice { insert, .. } => insert.len(),
                    Edit::Move { .. } | Edit::Delete { .. } => 0,
                };
                budget = budget.checked_sub(size).ok_or(BlobLimit)?;
                apply(&stage, edit.clone())?;
            }
            stage.try_commit().map_err(codec_error)?;
            Self::admit(stage, peer)
        })?;
        Ok(())
    }

    pub fn snapshot(&self) -> Result<Vec<u8>> {
        wire::seal(
            wire::SNAPSHOT,
            &self.doc.export(ExportMode::Snapshot).map_err(|_| Codec)?,
        )
    }

    pub fn updates(&self, from: &VersionVector) -> Result<Vec<u8>> {
        wire::check(from)?;
        wire::seal(
            wire::UPDATE,
            &self
                .doc
                .export(ExportMode::updates(from))
                .map_err(|_| Codec)?,
        )
    }

    pub fn restore(peer: u64, bytes: &[u8]) -> Result<Self> {
        Self::import(None, peer, bytes)
    }

    pub fn sync(&mut self, bytes: &[u8]) -> Result<()> {
        *self = Self::import(Some(self), self.doc.peer_id(), bytes)?;
        Ok(())
    }

    fn import(base: Option<&Self>, peer: u64, bytes: &[u8]) -> Result<Self> {
        let payload = wire::open(
            if base.is_some() {
                wire::UPDATE
            } else {
                wire::SNAPSHOT
            },
            bytes,
        )?;
        isolated(|| {
            let meta = LoroDoc::decode_import_blob_meta(payload, true).map_err(|_| Codec)?;
            if !matches!(
                (base.is_some(), meta.mode),
                (true, EncodedBlobMode::Updates) | (false, EncodedBlobMode::Snapshot)
            ) {
                return Err(Envelope);
            }
            if meta.change_num as usize > MAX_CHANGES {
                return Err(HistoryLimit);
            }
            wire::check(&meta.partial_end_vv)?;
            let stage = if let Some(local) = base {
                if meta.partial_end_vv.get(&peer) > local.vector().get(&peer) {
                    return Err(InvalidPeer);
                }
                local.doc.fork()
            } else {
                bounded_doc()
            };
            let status = stage.import(payload).map_err(codec_error)?;
            if status.pending.is_some() {
                return Err(MissingDependencies);
            }
            Self::admit(stage, peer)
        })
    }

    /// Validate raw IDs before Loro can coalesce repeated peers.
    pub fn checkout_ids(&self, ids: &[ID]) -> Result<String> {
        if ids.len() > self.vector().len() {
            return Err(InvalidFrontiers);
        }
        let mut at = Frontiers::default();
        for &id in ids {
            at.push(id);
        }
        if at.len() != ids.len() {
            return Err(InvalidFrontiers);
        }
        self.checkout(&at)
    }

    pub fn checkout(&self, at: &Frontiers) -> Result<String> {
        let vv = self.vector();
        if at.len() > vv.len()
            || at
                .iter()
                .any(|id| id.counter < 0 || id.counter >= vv.get(&id.peer).copied().unwrap_or(0))
        {
            return Err(InvalidFrontiers);
        }
        isolated(|| {
            let view = self.doc.fork();
            if view
                .try_minimize_frontiers(at)
                .map_err(|_| InvalidFrontiers)?
                != *at
            {
                return Err(InvalidFrontiers);
            }
            view.checkout(at).map_err(|_| InvalidFrontiers)?;
            project(&view)
        })
    }

    pub fn fork(&self, peer: u64) -> Result<Self> {
        if peer == self.doc.peer_id() || self.vector().contains_key(&peer) {
            return Err(InvalidPeer);
        }
        isolated(|| Self::admit(self.doc.fork(), peer))
    }

    pub fn merge(&mut self, branch: &Self) -> Result<()> {
        if self.doc.peer_id() == branch.doc.peer_id() {
            return Err(InvalidPeer);
        }
        self.sync(&branch.updates(&self.vector())?)
    }
}
