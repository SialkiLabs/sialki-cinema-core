//! Exact cost reconciliation with an independently approved budget.
use super::context::{decision_time, exact_i64, DecisionContext};
use super::evaluation::Evaluation;
use super::production_plan::{rows, text, valid};
use super::ranges::finding;
use super::report::{Finding, Status};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const MAX: i128 = 9_007_199_254_740_991;
fn checked(n: Option<i128>) -> Option<i128> {
    n.filter(|v| (0..=MAX).contains(v))
}
fn quantity(minutes: i128, unit: i128, rounding: &str) -> Option<i128> {
    if unit <= 0 {
        return None;
    }
    let extra = minutes % unit != 0;
    if extra && rounding != "ceil" {
        return None;
    }
    checked((minutes / unit).checked_add(i128::from(extra)))
}
fn minor(amount: &str, scale: i128) -> Option<i128> {
    let (whole, fraction) = amount.split_once('.')?;
    if fraction.len() != 2 || !matches!(scale, 1 | 10 | 100 | 1000 | 10000) {
        return None;
    }
    let cents = whole
        .parse::<i128>()
        .ok()?
        .checked_mul(100)?
        .checked_add(fraction.parse().ok()?)?;
    let scaled = cents.checked_mul(scale)?;
    if scaled % 100 != 0 {
        return None;
    }
    checked(Some(scaled / 100))
}
fn blocked(message: &str) -> Finding {
    finding("COST-01", Status::Blocked, message, vec![])
}
fn failed(message: &str) -> Finding {
    finding("COST-01", Status::Fail, message, vec![])
}

pub(super) fn check(
    plan: &Value,
    pin: &Value,
    c: &DecisionContext,
    state: &mut Evaluation,
    baseline: &mut bool,
) -> Finding {
    let reference = &plan["rate_card"];
    let Some(env) = c.revision(reference) else {
        return blocked("Missing independent rate card");
    };
    if reference == pin
        || c.revision(pin).is_none_or(|p| p["format"] != env["format"])
        || env["kind"] != "budget"
        || env["media_type"] != "application/json"
        || !matches!(text(&env["lifecycle_state"]), "APPROVED" | "LOCKED")
    {
        return blocked("A separate approved budget is required");
    }
    let Some(card) = c.content_record_shared(reference) else {
        return blocked("Missing rate card data");
    };
    if !state.meter(&card) {
        return blocked("Rate card budget exceeded");
    }
    let (Some(scale), Some(cap)) = (
        exact_i64(&card["minor_per_major"]),
        exact_i64(&card["cap_minor"]),
    ) else {
        return failed("Invalid currency scale or cap");
    };
    if rows(&card, "rates").iter().any(|rate| {
        exact_i64(&rate["price_minor"]).is_none()
            || (!rate["unit_minutes"].is_null() && exact_i64(&rate["unit_minutes"]).is_none())
    }) || rows(&card, "requirements")
        .iter()
        .any(|req| exact_i64(&req["qty"]).is_none())
    {
        return failed("Rate card needs exact safe integers");
    }
    if !valid(&card, "RateCard")
        || rows(&card, "requirements").is_empty()
        || rows(&card, "rates").is_empty()
    {
        return blocked("Invalid or empty independent baseline");
    }
    if ["project_id", "script", "bible", "epoch_utc", "requirements"]
        .iter()
        .any(|k| card[*k] != plan[*k])
    {
        *baseline = false;
        return blocked("No matching independent baseline");
    }
    if plan["cap_minor"] != card["cap_minor"] || plan["currency"] != card["currency"] {
        return failed("Budget currency or cap disagrees");
    }
    if !state.current(c, reference) {
        return blocked("Missing current independent budget rights");
    }
    let Some(approval) = state.approval(c, reference, "cost_admission") else {
        return blocked("No effective cost approval");
    };
    let terms = &approval["cost_terms"];
    let Ok(at) = decision_time(text(&c.data_ref()["decision_at"])) else {
        return failed("Invalid decision time");
    };
    let Ok(epoch) = decision_time(text(&card["epoch_utc"])) else {
        return failed("Invalid budget epoch");
    };
    if !decision_time(text(&terms["valid_until"])).is_ok_and(|until| at < until)
        || terms["currency"] != card["currency"]
    {
        return blocked("Cost terms do not apply at this decision");
    }
    let (scale, cap) = (i128::from(scale), i128::from(cap));
    let limit = |value: &Value| minor(text(value), scale).is_some_and(|amount| amount >= cap);
    if !limit(&terms["maximum_paid_amount"]) {
        return failed("Unrepresentable or insufficient approval limit");
    }
    let mut covered = false;
    for id in rows(terms, "coverage_evidence_refs") {
        if state.charge().is_err() {
            return blocked("Coverage budget exceeded");
        }
        let Some(proof) = c.trusted_evidence_ref(text(id)) else {
            return blocked("Missing trusted coverage");
        };
        let proof = proof.record_ref();
        let details = &proof["details"];
        if proof["kind"] != "coverage"
            || proof["subject"] != *reference
            || details["currency"] != card["currency"]
            || details["provider"] != terms["provider"]
            || details["paid_fallback"] != false
            || !decision_time(text(&proof["checked_at"])).is_ok_and(|checked| checked <= at)
            || (!proof["expires_at"].is_null()
                && !decision_time(text(&proof["expires_at"])).is_ok_and(|expiry| expiry > at))
        {
            return blocked("Coverage is not current for this budget");
        }
        if !limit(&details["remaining_amount"]) || !limit(&details["maximum_exposure"]) {
            return failed("Unrepresentable or insufficient coverage");
        }
        covered = true;
    }
    if !covered {
        return blocked("No current coverage");
    }
    let mut rates = BTreeMap::new();
    for rate in rows(&card, "rates") {
        let (Ok(from), Ok(to)) = (
            decision_time(text(&rate["valid_from"])),
            decision_time(text(&rate["valid_to"])),
        ) else {
            return failed("Invalid rate timestamp");
        };
        if from >= to
            || from > at
            || to <= at
            || rate["currency"] != card["currency"]
            || rates
                .insert(text(&rate["rate_id"]), (rate, from, to))
                .is_some()
        {
            return failed("Duplicate or inconsistent rate");
        }
    }
    let requirements: BTreeMap<_, _> = rows(&card, "requirements")
        .iter()
        .map(|r| (text(&r["id"]), r))
        .collect();
    let shots: BTreeMap<_, _> = rows(plan, "shots")
        .iter()
        .map(|s| (text(&s["id"]), s))
        .collect();
    let mut slots = BTreeMap::new();
    let mut expected = BTreeSet::new();
    let mut bookings = BTreeSet::new();
    for slot in rows(plan, "slots") {
        let id = text(&slot["id"]);
        slots.insert(id, slot);
        for resource in rows(slot, "resource_ids") {
            bookings.insert((id, text(resource)));
        }
        for shot in rows(slot, "shot_ids") {
            if let Some(shot) = shots.get(text(shot)) {
                for req in rows(shot, "requirement_ids") {
                    if state.charge().is_err() {
                        return blocked("Allocation budget exceeded");
                    }
                    expected.insert((id, text(req)));
                }
            }
        }
    }
    let mut ids = BTreeSet::new();
    let mut total = 0i128;
    for line in rows(plan, "costs") {
        let Some(&(rate, from, to)) = rates.get(text(&line["rate_id"])) else {
            return blocked("Unresolved rate");
        };
        if !ids.insert(text(&line["id"]))
            || line["unit"] != rate["unit"]
            || line["unit_price_minor"] != rate["price_minor"]
        {
            return failed("Cost identity or unit price disagrees");
        }
        let resource = text(&rate["resource_id"]);
        let mut units = 0i128;
        for id in rows(line, "requirement_ids") {
            let Some(req) = requirements.get(text(id)) else {
                return blocked("Missing requirement");
            };
            if req["element_id"] != resource {
                return blocked("Unproven resource mapping");
            }
            let Some(sum) =
                checked(exact_i64(&req["qty"]).and_then(|qty| units.checked_add(qty.into())))
            else {
                return failed("Excess quantity");
            };
            units = sum;
        }
        let mut minutes = 0i128;
        for id in rows(line, "slot_ids") {
            let Some(slot) = slots.get(text(id)) else {
                return blocked("Missing slot");
            };
            if !bookings.remove(&(text(id), resource)) {
                return blocked("Unproven or repeated booking");
            }
            for req in rows(line, "requirement_ids") {
                if state.charge().is_err() || !expected.remove(&(text(id), text(req))) {
                    return blocked("Missing or repeated requirement allocation");
                }
            }
            let (Some(begin), Some(finish)) =
                (exact_i64(&slot["start_min"]), exact_i64(&slot["end_min"]))
            else {
                return failed("Invalid booking offsets");
            };
            let (Some(start), Some(end)) =
                (epoch.offset_minutes(begin), epoch.offset_minutes(finish))
            else {
                return failed("Invalid booking offsets");
            };
            if start < from || end > to || start >= end {
                return failed("Booking outside rate validity");
            }
            let Some(sum) = checked(minutes.checked_add(i128::from(finish - begin))) else {
                return failed("Excess minutes");
            };
            minutes = sum;
        }
        let expected_qty = if rate["unit_minutes"].is_null() {
            Some(units)
        } else {
            exact_i64(&rate["unit_minutes"])
                .and_then(|unit| quantity(minutes, unit.into(), text(&rate["rounding"])))
        };
        let (Some(qty), Some(price), Some(total_minor)) = (
            exact_i64(&line["quantity"]),
            exact_i64(&rate["price_minor"]),
            exact_i64(&line["total_minor"]),
        ) else {
            return failed("Invalid price or quantity");
        };
        if expected_qty != Some(qty.into()) {
            return failed("Inexact or incorrect quantity");
        }
        let Some(amount) = checked(i128::from(qty).checked_mul(price.into())) else {
            return failed("Cost exceeds safe integer range");
        };
        let Some(sum) = checked(total.checked_add(amount)) else {
            return failed("Aggregate exceeds safe integer range");
        };
        if amount != i128::from(total_minor) || sum > cap {
            return failed("Line total or budget cap disagrees");
        }
        total = sum;
    }
    if !expected.is_empty() || !bookings.is_empty() {
        return blocked("Unpriced production allocation");
    }
    finding(
        "COST-01",
        Status::Pass,
        "Independent budget and coverage verified",
        vec![],
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn currency_scales_are_exact() {
        for scale in [1, 10, 100, 1000, 10000] {
            assert_eq!(minor("12.00", scale), Some(12 * scale));
        }
        assert_eq!(minor("0.01", 10), None);
        assert_eq!(minor("0.01", 10000), Some(100));
    }
    #[test]
    fn checked_cost_and_timed_remainders() {
        assert_eq!(checked(MAX.checked_mul(2)), None);
        assert_eq!(checked(i128::MAX.checked_mul(2)), None);
        assert_eq!(quantity(61, 60, "ceil"), Some(2));
        assert_eq!(quantity(61, 60, "exact"), None);
        assert_eq!(quantity(60, 60, "exact"), Some(1));
    }
}
