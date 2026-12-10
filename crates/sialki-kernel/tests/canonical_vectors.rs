//! RFC 8785 canonicalizer verified against the golden oracle vectors.

use serde_json::Value;
use sialki_kernel::canonical::{canonicalize, serialize_number, CanonError};
use sialki_kernel::journal::hex;
use sha2::{Digest, Sha256};

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/golden-083c784/03_DETERMINISTIC_HOOKS/tests/fixtures/rfc8785/vectors.json"
    );
    let text = std::fs::read_to_string(path).expect("golden vectors fixture must exist");
    serde_json::from_str(&text).expect("vectors fixture must parse")
}

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

#[test]
fn appendix_b_number_serialization_matches_ecmascript() {
    let v = vectors();
    for pair in v["appendix_b"].as_array().unwrap() {
        let bits = u64::from_str_radix(pair[0].as_str().unwrap(), 16).unwrap();
        let number = f64::from_bits(bits);
        match &pair[1] {
            Value::Null => {
                assert_eq!(
                    serialize_number(number),
                    Err(CanonError::NonFiniteNumber),
                    "bits {:016x} must be rejected",
                    bits
                );
            }
            Value::String(expected) => {
                assert_eq!(
                    serialize_number(number).unwrap(),
                    expected.as_str(),
                    "bits {:016x}",
                    bits
                );
            }
            _ => panic!("unexpected vector shape"),
        }
    }
}

#[test]
fn section_3_2_4_canonical_bytes_match_rfc_hex_dump() {
    let v = vectors();
    let input = r#"{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\u20ac$\u000F\nA'B\"\\\\\"/","literals":[null,true,false]}"#;
    let value: Value = serde_json::from_str(input).unwrap();
    let canonical = canonicalize(&value).unwrap();
    let expected = from_hex(v["section_3_2_4_hex"].as_str().unwrap());
    assert_eq!(canonical.as_bytes(), expected.as_slice());
}

#[test]
fn section_3_2_3_keys_sort_by_utf16_code_units() {
    let v = vectors();
    let value: Value = serde_json::from_str(v["section_3_2_3"]["input"].as_str().unwrap()).unwrap();
    let canonical = canonicalize(&value).unwrap();
    let reparsed: Value = serde_json::from_str(&canonical).unwrap();
    let order: Vec<&str> = reparsed
        .as_object()
        .unwrap()
        .values()
        .map(|x| x.as_str().unwrap())
        .collect();
    let expected: Vec<&str> = v["section_3_2_3"]["expected_value_order"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert_eq!(order, expected);
}

#[test]
fn cyberphone_testdata_vectors_roundtrip_with_hashes() {
    let v = vectors();
    for case in v["testdata"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let input = from_hex(case["input_hex"].as_str().unwrap());
        assert_eq!(
            sha256_hex(&input),
            case["input_sha256"].as_str().unwrap(),
            "{name}: input digest"
        );
        let value: Value = serde_json::from_slice(&input).unwrap();
        let canonical = canonicalize(&value).unwrap();
        let expected = from_hex(case["output_hex"].as_str().unwrap());
        assert_eq!(canonical.as_bytes(), expected.as_slice(), "{name}: bytes");
        assert_eq!(
            sha256_hex(canonical.as_bytes()),
            case["output_sha256"].as_str().unwrap(),
            "{name}: output digest"
        );
    }
}

#[test]
fn unicode_is_not_normalized() {
    let value: Value = serde_json::from_str(r#"{"k":"A\u030a"}"#).unwrap();
    let canonical = canonicalize(&value).unwrap();
    assert_eq!(canonical, "{\"k\":\"A\u{30a}\"}");
}