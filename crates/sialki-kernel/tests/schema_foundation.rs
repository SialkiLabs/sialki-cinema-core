//! Clean room tests for the offline kernel schema foundation.

mod common;

use serde_json::{json, Value};
use sialki_kernel::gates::schemas::{KernelSchemas, SCHEMA_NAMES};

fn valid_decision_context() -> Value {
    json!({
        "schema_version": "1.1.0",
        "project_id": "PRJ-TEST",
        "decision_at": "2026-11-22T00:00:00Z",
        "check_stage": "ADMISSION",
        "operation": "validate",
        "holder_run_id": null,
        "current_fencing_token": null,
        "records": [{"path": "records/a.json", "content_sha256": "0".repeat(64)}],
        "graph_complete": true,
        "requested_purpose": "local_authoring",
        "requested_medium": "text",
        "requested_provider": "local_only",
        "requested_territory": "WORLDWIDE",
        "retention_until": null,
        "model_id": null,
        "region": null,
        "meter": null,
    })
}

#[test]
fn loads_all_nine_frozen_schemas() {
    let schemas = KernelSchemas::load().unwrap();
    assert_eq!(SCHEMA_NAMES.len(), 9);
    for name in SCHEMA_NAMES {
        assert!(schemas.contains(name), "missing schema {name}");
    }
}

#[test]
fn valid_decision_context_passes_definition_validation() {
    let schemas = KernelSchemas::load().unwrap();
    let errors = schemas.validate(&valid_decision_context(), "work-journal", Some("decision_context"));
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn empty_records_list_rejected() {
    let schemas = KernelSchemas::load().unwrap();
    let mut data = valid_decision_context();
    data["records"] = json!([]);
    let errors = schemas.validate(&data, "work-journal", Some("decision_context"));
    assert!(!errors.is_empty());
}

#[test]
fn cross_schema_id_reference_enforced() {
    let schemas = KernelSchemas::load().unwrap();
    let mut data = valid_decision_context();
    data["project_id"] = json!("not-an-id");
    let errors = schemas.validate(&data, "work-journal", Some("decision_context"));
    assert!(!errors.is_empty());
}

#[test]
fn holder_and_fencing_nullability_coupled() {
    let schemas = KernelSchemas::load().unwrap();
    let mut data = valid_decision_context();
    data["holder_run_id"] = json!("RUN-01");
    let errors = schemas.validate(&data, "work-journal", Some("decision_context"));
    assert!(!errors.is_empty(), "holder without fencing token must fail");
    data["current_fencing_token"] = json!(1);
    let errors = schemas.validate(&data, "work-journal", Some("decision_context"));
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn whole_envelope_schema_validates_fixture() {
    let schemas = KernelSchemas::load().unwrap();
    let content = br#"{"hello":"world"}"#;
    let env = common::envelope("ART-01", "content/a.json", content, "research");
    let errors = schemas.validate(&env, "artifact-envelope", None);
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn broken_envelope_reports_errors() {
    let schemas = KernelSchemas::load().unwrap();
    let content = br#"{"hello":"world"}"#;
    let mut env = common::envelope("ART-01", "content/a.json", content, "research");
    env["content_sha256"] = json!("not-a-digest");
    let errors = schemas.validate(&env, "artifact-envelope", None);
    assert!(!errors.is_empty());
}

#[test]
fn unknown_schema_name_is_an_error() {
    let schemas = KernelSchemas::load().unwrap();
    let errors = schemas.validate(&json!({}), "no-such-schema", None);
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("no-such-schema"));
}

#[test]
fn remote_reference_retrieval_denied() {
    let schemas = KernelSchemas::load().unwrap();
    let schema = json!({"$ref": "https://evil.example/steal.schema.json"});
    let errors = schemas.validate_value(&json!({}), &schema);
    assert!(!errors.is_empty(), "unknown remote ref must fail closed");
}

#[test]
fn version_alias_resolves_offline() {
    let schemas = KernelSchemas::load().unwrap();
    let schema = json!({
        "$ref": "https://sialki.invalid/cinema/1.0.0/artifact-envelope.schema.json#/$defs/id"
    });
    let errors = schemas.validate_value(&json!("ART-01"), &schema);
    assert!(errors.is_empty(), "{errors:?}");
    let errors = schemas.validate_value(&json!("bad"), &schema);
    assert!(!errors.is_empty());
}

#[test]
fn error_strings_carry_instance_path_and_message() {
    let schemas = KernelSchemas::load().unwrap();
    let mut data = valid_decision_context();
    data["records"] = json!([{"path": "records/a.json", "content_sha256": "short"}]);
    let errors = schemas.validate(&data, "work-journal", Some("decision_context"));
    assert!(!errors.is_empty());
    assert!(errors[0].contains("/records/0/content_sha256"), "{errors:?}");
    assert!(errors[0].contains(": "), "{errors:?}");
}