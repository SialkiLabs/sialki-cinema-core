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
    for (field, time, start, end) in [
        ("valid_from", "2026-11-22T00:01:00Z", 1, 61),
        ("valid_to", "2026-11-22T00:00:00Z", -60, 0),
    ] {
        let mut d = template();
        for key in ["slots", "availability"] {
            d["plan"][key][0]["start_min"] = json!(start);
            d["plan"][key][0]["end_min"] = json!(end);
        }
        assert_plan(d.clone(), None);
        d["card"]["rates"][0][field] = json!(time);
        assert_plan(d, Some(("COST-01", Status::Fail)));
    }
}

#[test]
fn integral_prices_and_quantities_match_across_records() {
    for path in [
        "/plan/costs/0/quantity",
        "/plan/costs/0/unit_price_minor",
        "/plan/costs/0/total_minor",
        "/card/rates/0/price_minor",
        "/card/rates/0/unit_minutes",
        "/card/minor_per_major",
        "/plan/requirements/0/qty",
        "/card/cap_minor",
    ] {
        let mut d = template();
        let v = d.pointer_mut(path).unwrap();
        *v = json!(v.as_f64().unwrap());
        assert_plan(d, None);
    }
    for path in ["/plan/costs/0/quantity", "/card/rates/0/price_minor"] {
        let mut d = template();
        *d.pointer_mut(path).unwrap() = json!(1.5);
        if path.starts_with("/card") {
            assert_plan(d, Some(("COST-01", Status::Fail)));
        } else {
            single_rule(&plan(d), "PROD-01", Status::Blocked, "unique valid");
        }
    }
}

#[test]
fn cost_suspension_blocks_only_independent_pricing() {
    assert_plan(
        suspension("APR-COST", false),
        Some(("COST-01", Status::Blocked)),
    );
    assert_plan(suspension("APR-COST", true), None);
}

#[test]
fn stale_card_cannot_certify_a_current_plan() {
    let mut d = suspension("APR-OTHER", false);
    d["records"]["journal"]["invalidation_reports"][0]["stale_revisions"] = json!(["$card"]);
    assert_plan(d, Some(("COST-01", Status::Blocked)));
}

#[test]
fn safe_price_boundary_and_quantity_overflow_fail_only_cost() {
    for (price, minutes, qty) in [
        (9_007_199_254_740_991i64, 60, 1),
        (4_503_599_627_370_496i64, 30, 2),
    ] {
        let mut d = template();
        d["card"]["rates"][0]["price_minor"] = json!(price);
        d["card"]["rates"][0]["unit_minutes"] = json!(minutes);
        d["plan"]["costs"][0]["unit_price_minor"] = json!(price);
        d["plan"]["costs"][0]["quantity"] = json!(qty);
        d["plan"]["costs"][0]["total_minor"] = json!(9_007_199_254_740_991i64);
        let rows = plan(d);
        assert_eq!(rows.len(), 5);
        for (row, rule) in rows
            .iter()
            .zip(["PROD-01", "PROD-02", "PROD-03", "PROD-04"])
        {
            assert_eq!(
                (row.rule.as_str(), row.status),
                (rule, Status::Pass),
                "{rows:?}"
            );
        }
        single_rule(
            &rows[4..],
            "COST-01",
            Status::Fail,
            if qty == 1 {
                "budget cap"
            } else {
                "safe integer range"
            },
        );
    }
}
