mod common;
#[path = "common/physical.rs"]
mod physical;
use physical::*;
use serde_json::json;
use sialki_kernel::gates::report::Status;

#[test]
fn exact_and_ceil_use_admitted_minutes() {
    let mut d = template();
    d["card"]["rates"][0]["unit_minutes"] = json!(61);
    assert_plan(d.clone(), Some(("COST-01", Status::Fail)));
    d["card"]["rates"][0]["rounding"] = json!("ceil");
    assert_plan(d, None);
}
#[test]
fn price_cap_and_coverage_fail_independently() {
    for (path, value) in [
        ("/plan/costs/0/total_minor", json!(12344)),
        ("/plan/costs/0/unit_price_minor", json!(12344)),
        ("/plan/cap_minor", json!(14999)),
        (
            "/records/coverage/details/remaining_amount",
            json!("149.99"),
        ),
        (
            "/records/cost/cost_terms/maximum_paid_amount",
            json!("149.99"),
        ),
        ("/card/rates/0/valid_to", json!("2026-11-22T00:49:00Z")),
    ] {
        let mut d = template();
        *d.pointer_mut(path).unwrap() = value;
        assert_plan(d, Some(("COST-01", Status::Fail)));
    }
}
#[test]
fn resource_mapping_requires_an_independent_match() {
    let mut d = template();
    for key in ["plan", "card"] {
        d[key]["requirements"][0]["element_id"] = json!("local.2");
    }
    assert_plan(d, Some(("COST-01", Status::Blocked)));
}
#[test]
fn only_current_approved_and_trusted_costs_certify() {
    for (path, value) in [
        ("/untrusted", json!("coverage")),
        (
            "/records/cost/cost_terms/valid_until",
            json!("2026-11-22T00:00:00Z"),
        ),
        ("/overrides/card/lifecycle_state", json!("DRAFT")),
    ] {
        let mut d = template();
        if path == "/untrusted" {
            d["untrusted"] = value
        } else if path.starts_with("/overrides") {
            d["overrides"]["card"]["lifecycle_state"] = value
        } else {
            *d.pointer_mut(path).unwrap() = value;
        }
        assert_plan(d, Some(("COST-01", Status::Blocked)));
    }
}

#[test]
fn rate_must_be_effective_at_decision_time() {
    for path in ["valid_from", "valid_to"] {
        let mut d = template();
        d["card"]["rates"][0][path] = json!("2026-11-22T00:00:00Z");
        assert_plan(d, Some(("COST-01", Status::Fail)));
    }
}
