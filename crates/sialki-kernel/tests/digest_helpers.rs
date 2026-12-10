//! Clean room tests for the shared digest helpers used by admission.

use serde_json::json;
use sialki_kernel::canonical::{sha256_bytes, sha256_canonical};

#[test]
fn sha256_bytes_empty_input_known_vector() {
    assert_eq!(
        sha256_bytes(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn sha256_bytes_abc_known_vector() {
    assert_eq!(
        sha256_bytes(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn sha256_canonical_empty_array_known_vector() {
    assert_eq!(
        sha256_canonical(&json!([])).unwrap(),
        "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
    );
}

#[test]
fn sha256_canonical_sorts_object_keys() {
    let a = sha256_canonical(&json!({"b": 1, "a": 2})).unwrap();
    let b = sha256_canonical(&json!({"a": 2, "b": 1})).unwrap();
    assert_eq!(a, b);
}