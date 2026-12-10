//! Ed25519 SIALPHAW seat token signing and verification.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use prost::Message;
use sialki_proto::v1::SeatTokenClaims;

/// Domain separated Protobuf claims with the signature field omitted.
pub fn claims_signing_bytes(c: &SeatTokenClaims) -> Vec<u8> {
    let mut body = c.clone();
    body.signature_ed25519.clear();
    let mut bytes = b"sialphaw-seat-v1\0".to_vec();
    body.encode(&mut bytes).expect("Vec writes cannot fail");
    bytes
}

pub fn sign_claims(key: &SigningKey, c: &mut SeatTokenClaims) {
    c.signature_ed25519 = key.sign(&claims_signing_bytes(c)).to_bytes().to_vec();
}

pub fn verify_claims(key: &VerifyingKey, c: &SeatTokenClaims) -> bool {
    let bytes: [u8; 64] = match c.signature_ed25519.as_slice().try_into() {
        Ok(b) => b,
        Err(_) => return false,
    };
    let sig = Signature::from_bytes(&bytes);
    key.verify(&claims_signing_bytes(c), &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_claims() -> SeatTokenClaims {
        SeatTokenClaims {
            token_id: "t1".into(),
            project_id: "p1".into(),
            seat_role: 4,
            seat_id: "seat-3".into(),
            issued_at_unix: 100,
            expires_at_unix: 200,
            nonce: vec![1, 2, 3],
            draft_sha256: "ab".into(),
            privacy_mode: 1,
            signature_ed25519: vec![],
            session_id: "session".into(),
            packet_id: "packet".into(),
            packet_sha256: "hash".into(),
        }
    }

    #[test]
    fn sign_then_verify_roundtrip() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let mut claims = sample_claims();
        sign_claims(&key, &mut claims);
        assert!(verify_claims(&key.verifying_key(), &claims));
    }

    #[test]
    fn tampered_draft_hash_fails_verification() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let mut claims = sample_claims();
        sign_claims(&key, &mut claims);
        claims.draft_sha256 = "cd".into();
        assert!(!verify_claims(&key.verifying_key(), &claims));
    }

    #[test]
    fn malformed_signature_fails_closed() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let mut claims = sample_claims();
        claims.signature_ed25519 = vec![0u8; 10];
        assert!(!verify_claims(&key.verifying_key(), &claims));
    }
}
