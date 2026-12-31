use sialki_crdt::{CrdtError, MAX_BLOB};
use sialki_kernel::gates::containment::publish_new;
use std::path::Path;

pub const FOLDER: &str = "Sialki Studio Exports";

fn nonce() -> Result<String, CrdtError> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| CrdtError::Worker)?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

pub fn save(home: &Path, name: &str, format: &str, bytes: &[u8]) -> Result<(), CrdtError> {
    let (stem, ext) = name.rsplit_once('.').ok_or(CrdtError::Validation)?;
    let id = stem
        .strip_prefix("screenplay-")
        .ok_or(CrdtError::Validation)?;
    if ext != format
        || !matches!(ext, "pdf" | "fdx" | "fountain")
        || id.len() != 32
        || !id.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(CrdtError::Validation);
    }
    if bytes.len() > MAX_BLOB {
        return Err(CrdtError::BlobLimit);
    }
    if (format == "pdf" && !bytes.starts_with(b"%PDF-"))
        || (format != "pdf" && std::str::from_utf8(bytes).is_err())
    {
        return Err(CrdtError::Validation);
    }
    publish_new(home, FOLDER, name, &format!(".{}.tmp", nonce()?), bytes)
        .map_err(|_| CrdtError::Worker)
}

pub(super) fn backup(
    home: &Path,
    studio: &sialki_crdt::studio::Studio,
) -> super::Result<super::Response> {
    let bytes = studio.snapshot()?;
    let saved_name = format!("screenplay-{}.sckd", nonce()?);
    let sha256 = super::hash(&bytes);
    publish_new(
        home,
        FOLDER,
        &saved_name,
        &format!(".{}.tmp", nonce()?),
        &bytes,
    )
    .map_err(|_| CrdtError::Worker)?;
    Ok(super::Response {
        saved_name,
        sha256,
        ..Default::default()
    })
}

pub(super) fn artifact(
    home: &Path,
    format: &str,
    bytes: Vec<u8>,
    pages: usize,
) -> super::Result<super::Response> {
    let saved_name = format!("screenplay-{}.{format}", nonce()?);
    let sha256 = super::hash(&bytes);
    save(home, &saved_name, format, &bytes)?;
    Ok(super::Response {
        saved_name,
        sha256,
        page_count: pages as u32,
        ..Default::default()
    })
}
