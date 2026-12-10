//! Clean room boundary tests for the stricter I-JSON admission rules the
//! oracle enforces: safe integer range, bounded nesting, duplicate keys.

use serde_json::json;
use sialki_kernel::canonical::{canonicalize, parse_ijson, CanonError};

#[test]
fn integers_outside_safe_range_are_rejected() {
    assert_eq!(
        canonicalize(&json!({ "n": 9007199254740992i64 })),
        Err(CanonError::UnsafeInteger)
    );
    assert_eq!(
        canonicalize(&json!({ "n": -9007199254740992i64 })),
        Err(CanonError::UnsafeInteger)
    );
    assert_eq!(
        canonicalize(&json!({ "n": 9007199254740991i64 })).unwrap(),
        "{\"n\":9007199254740991}"
    );
    assert_eq!(
        canonicalize(&json!({ "n": -9007199254740991i64 })).unwrap(),
        "{\"n\":-9007199254740991}"
    );
}

#[test]
fn nesting_beyond_256_is_rejected() {
    let mut ok = serde_json::Value::Null;
    for _ in 0..256 {
        ok = serde_json::Value::Array(vec![ok]);
    }
    assert!(canonicalize(&ok).is_ok());
    let too_deep = serde_json::Value::Array(vec![ok]);
    assert_eq!(canonicalize(&too_deep), Err(CanonError::NestingLimit));
}

#[test]
fn parse_ijson_rejects_duplicate_keys() {
    let err = parse_ijson(r#"{"a":1,"a":2}"#).unwrap_err();
    assert!(err.contains("Duplicate JSON key"), "got: {err}");
}

#[test]
fn parse_ijson_rejects_unsafe_integer_literals() {
    assert!(parse_ijson(r#"{"n":9007199254740992}"#).is_err());
    assert!(parse_ijson(r#"{"n":-9007199254740992}"#).is_err());
    assert!(parse_ijson(r#"{"n":9007199254740991}"#).is_ok());
}

#[test]
fn parse_ijson_rejects_non_finite_constants() {
    assert!(parse_ijson("NaN").is_err());
    assert!(parse_ijson("Infinity").is_err());
    assert!(parse_ijson("-Infinity").is_err());
}

#[test]
fn parse_ijson_accepts_and_canonicalizes_safe_documents() {
    let value = parse_ijson(r#"{"b":[1,2.5,true,null],"a":"x"}"#).unwrap();
    assert_eq!(canonicalize(&value).unwrap(), r#"{"a":"x","b":[1,2.5,true,null]}"#);
}