mod common;
#[path = "common/physical.rs"]
mod physical;
use physical::*;
use serde_json::json;
use sialki_kernel::gates::report::Status;

#[test]
fn fixed_cap_precedes_invalid_plan_and_card_schema() {
    for key in ["plan", "card"] {
        let mut d = template();
        d[key]["requirements"] = json!(vec![serde_json::Value::Null; 50_001]);
        single_rule(&plan(d), "PROD-01", Status::Blocked, "budget");
    }
}
#[test]
fn fixed_cap_precedes_invalid_bible_schema() {
    let mut d = template();
    d["bible"]["storyboards"] = json!(vec![serde_json::Value::Null; 50_001]);
    single_rule(&timing(d), "I-16", Status::Blocked, "budget");
}

#[test]
fn schema_returns_only_the_first_invalid_array_pointer() {
    use sialki_kernel::gates::schemas::KernelSchemas;
    let errors = KernelSchemas::shared().validate_value(
        &json!(vec![false; 100_000]),
        &json!({"items":{"type":"integer"}}),
    );
    assert_eq!(errors.len(), 1);
    assert!(errors[0].starts_with("/0:"), "{errors:?}");
}

#[test]
fn structural_budget_precedes_even_a_malformed_schema() {
    use sialki_kernel::gates::schemas::KernelSchemas;
    let kernel = KernelSchemas::shared();
    let schema = json!({"type":false});
    assert!(kernel.validate_value(&json!([]), &schema)[0].contains("build failed"));
    assert_eq!(
        kernel.validate_value(&json!(vec![false; 250_000]), &schema),
        ["Schema input exceeds the structural budget"]
    );
}

#[test]
fn graph_and_identity_meter_unknown_arrays_before_schema_selection() {
    use sialki_kernel::gates::{graph::check_graph_dependencies, identity::check_identity};
    let mut env = template()["envelope"].clone();
    env["extra"] = json!(vec![false; 50_001]);
    single_rule(
        &check_identity(&env, None),
        "I-01",
        Status::Blocked,
        "work limit",
    );
    single_rule(
        &check_graph_dependencies(&json!({}), &[env], None),
        "I-03",
        Status::Blocked,
        "budget",
    );
}

#[test]
fn bible_helpers_block_before_converting_oversized_raw_ids() {
    use sialki_kernel::gates::{
        bible::check_bible_readiness, continuity::check_continuity, formats::check_format_truth,
    };
    let mut bible = template()["bible"].clone();
    bible["rights_record_ids"] = json!(vec![false; 50_001]);
    single_rule(
        &check_bible_readiness(Some(&bible), None),
        "I-14",
        Status::Blocked,
        "budget",
    );
    single_rule(
        &check_continuity(Some(&bible), None),
        "I-13",
        Status::Blocked,
        "budget",
    );
    single_rule(
        &check_format_truth(Some(&bible), None),
        "I-15",
        Status::Blocked,
        "budget",
    );
}

#[test]
fn candidate_arrays_cannot_restart_the_budget_between_carriers() {
    let mut d = template();
    d["plan"]["requirements"] = json!(vec![false; 30_000]);
    d["card"]["requirements"] = json!(vec![false; 30_000]);
    single_rule(&plan(d), "PROD-01", Status::Blocked, "budget");
}
