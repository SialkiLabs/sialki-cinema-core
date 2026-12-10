//! Work journal primitives secured by a hash chain.

use sha2::{Digest, Sha256};

pub const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn entry_hash(
    prev: &str,
    project_id: &str,
    actor: &str,
    action: &str,
    payload_sha256: &str,
    created_at_unix: i64,
) -> String {
    let mut h = Sha256::new();
    for field in [prev, project_id, actor, action, payload_sha256] {
        h.update(field.as_bytes());
        h.update(b"\n");
    }
    h.update(created_at_unix.to_le_bytes());
    hex(&h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_hash_is_deterministic_and_field_sensitive() {
        let a = entry_hash(GENESIS_PREV, "p1", "seat-0", "draft.submit", "ab", 100);
        let b = entry_hash(GENESIS_PREV, "p1", "seat-0", "draft.submit", "ab", 100);
        let c = entry_hash(GENESIS_PREV, "p1", "seat-0", "draft.submit", "ac", 100);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
    }
}