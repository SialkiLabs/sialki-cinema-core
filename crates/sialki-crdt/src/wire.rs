use super::{CrdtError::*, Result};
use loro::VersionVector;
use sha2::{Digest, Sha256};

pub const MAX_BLOB: usize = 4 * 1024 * 1024;
pub(crate) const SNAPSHOT: u8 = 1;
pub(crate) const UPDATE: u8 = 2;
const VECTOR: u8 = 3;
const HEADER: usize = 38;
const MAX_PEERS: usize = 256;
const MAX_OPS: i64 = 8 * 1024 * 1024;

pub(crate) fn seal(kind: u8, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_BLOB - HEADER {
        return Err(BlobLimit);
    }
    let mut bytes = Vec::with_capacity(HEADER + payload.len());
    bytes.extend_from_slice(b"SCKD\x01");
    bytes.push(kind);
    let digest = Sha256::new()
        .chain_update(&bytes)
        .chain_update(payload)
        .finalize();
    bytes.extend_from_slice(&digest);
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

pub(crate) fn open(kind: u8, bytes: &[u8]) -> Result<&[u8]> {
    if bytes.len() > MAX_BLOB {
        return Err(BlobLimit);
    }
    if bytes.len() < HEADER || &bytes[..4] != b"SCKD" || bytes[5] != kind {
        return Err(Envelope);
    }
    if bytes[4] != 1 {
        return Err(Version);
    }
    let payload = &bytes[HEADER..];
    let digest = Sha256::new()
        .chain_update(&bytes[..6])
        .chain_update(payload)
        .finalize();
    if digest[..] != bytes[6..HEADER] {
        return Err(Integrity);
    }
    Ok(payload)
}

pub(crate) fn check(vv: &VersionVector) -> Result<()> {
    if vv.len() > MAX_PEERS
        || vv.iter().any(|(&p, &n)| p == u64::MAX || n <= 0)
        || vv.values().map(|&n| i64::from(n)).sum::<i64>() > MAX_OPS
    {
        return Err(InvalidVector);
    }
    Ok(())
}

/// Sorted fixed width entries avoid accepting duplicate keys or allocating from wire counts.
pub fn encode_vector(vv: &VersionVector) -> Result<Vec<u8>> {
    check(vv)?;
    let mut pairs: Vec<_> = vv.iter().collect();
    pairs.sort_unstable();
    let mut body = Vec::with_capacity(pairs.len() * 12);
    for (peer, counter) in pairs {
        body.extend_from_slice(&peer.to_be_bytes());
        body.extend_from_slice(&counter.to_be_bytes());
    }
    seal(VECTOR, &body)
}

pub fn decode_vector(bytes: &[u8]) -> Result<VersionVector> {
    let body = open(VECTOR, bytes)?;
    if body.len() > MAX_PEERS * 12 || !body.len().is_multiple_of(12) {
        return Err(InvalidVector);
    }
    let mut vv = VersionVector::default();
    let mut last = None;
    for entry in body.as_chunks::<12>().0 {
        let peer = u64::from_be_bytes(entry[..8].try_into().map_err(|_| InvalidVector)?);
        let count = i32::from_be_bytes(entry[8..].try_into().map_err(|_| InvalidVector)?);
        if last.is_some_and(|p| peer <= p) {
            return Err(InvalidVector);
        }
        vv.insert(peer, count);
        last = Some(peer);
    }
    check(&vv)?;
    Ok(vv)
}
