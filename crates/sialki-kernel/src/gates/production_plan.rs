//! Physical planning against the exact screenplay, Bible and independent budget.
use super::context::{decision_time, exact_i64, DecisionContext, DecisionTime};
use super::evaluation::Evaluation;
use super::identity::{revision_pointer, validate_id_prefix};
use super::ranges::finding;
use super::report::{Finding, Status};
use super::schemas::KernelSchemas;
use super::sidecar::ScriptSpans;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub(super) fn rows<'a>(body: &'a Value, key: &str) -> &'a [Value] {
    body[key].as_array().map_or(&[], Vec::as_slice)
}
pub(super) fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}
pub(super) fn valid(value: &Value, def: &str) -> bool {
    KernelSchemas::shared().is_valid(value, "production-plan", Some(def))
}

// A malformed day can violate the generic schema ID before the schedule rule runs.
// Check the remaining shape for diagnostics only. Always evaluate the original ID.
fn invalid_day_only(plan: &Value, state: &mut Evaluation) -> bool {
    if !rows(plan, "slots")
        .iter()
        .any(|row| row["day_id"].is_string() && !valid_day(text(&row["day_id"])))
        || !state.meter(plan)
    {
        return false;
    }
    let mut diagnostic = plan.clone();
    if let Some(slots) = diagnostic["slots"].as_array_mut() {
        for row in slots {
            if row["day_id"].is_string() && !valid_day(text(&row["day_id"])) {
                row["day_id"] = Value::from("DAY-invalid");
            }
        }
    }
    valid(&diagnostic, "ProductionPlan")
}

fn valid_day(day: &str) -> bool {
    day.starts_with("DAY-") && validate_id_prefix(day)
}

fn invalid_numbers(plan: &Value) -> Option<&'static str> {
    for (array, fields, rule) in [
        ("shots", &["setup_min", "shoot_min"][..], "PROD-03"),
        ("slots", &["move_min", "start_min", "end_min"], "PROD-03"),
        ("availability", &["start_min", "end_min"], "PROD-04"),
        ("requirements", &["qty"], "COST-01"),
        (
            "costs",
            &["quantity", "unit_price_minor", "total_minor"],
            "COST-01",
        ),
    ] {
        if rows(plan, array).iter().any(|row| {
            fields
                .iter()
                .any(|k| row.get(*k).is_some_and(|v| exact_i64(v).is_none()))
        }) {
            return Some(rule);
        }
    }
    plan.get("cap_minor")
        .is_some_and(|n| exact_i64(n).is_none())
        .then_some("COST-01")
}
fn blocked(message: &str) -> Vec<Finding> {
    vec![finding("PROD-01", Status::Blocked, message, vec![])]
}
fn result(rule: &str, ok: bool, message: &str) -> Finding {
    if ok {
        finding(rule, Status::Pass, "Verified", vec![])
    } else {
        finding(rule, Status::Fail, message, vec![])
    }
}

fn candidate(
    c: &DecisionContext,
    script: &Value,
    state: &mut Evaluation,
) -> Option<(Value, Arc<Value>)> {
    let mut selected = None;
    for (_, env) in c.indexed_records_slice() {
        state.charge().ok()?;
        if !matches!(text(&env["kind"]), "breakdown" | "schedule" | "budget")
            || env["media_type"] != "application/json"
        {
            continue;
        }
        let pin = revision_pointer(env)?;
        let Some(body) = c.content_record_shared(&pin) else {
            continue;
        };
        if !state.meter(&body) {
            return None;
        }
        if c.revision(script)
            .is_none_or(|s| s["format"] != env["format"])
            || body["script"] != *script
            || body["project_id"] != script["project_id"]
            || !(valid(&body, "ProductionPlan")
                || invalid_day_only(&body, state)
                || (body.get("rate_card").is_some() && invalid_numbers(&body).is_some()))
        {
            continue;
        }
        if selected.is_some() {
            return None;
        }
        selected = Some((pin, body));
    }
    selected
}

pub fn check_production_plan(script: &Value, c: &DecisionContext) -> Vec<Finding> {
    production_bounded(script, c, &mut Evaluation::new())
}
pub(crate) fn production_bounded(
    script: &Value,
    c: &DecisionContext,
    state: &mut Evaluation,
) -> Vec<Finding> {
    let report = evaluate(script, c, state);
    if state.budget_exceeded {
        return blocked("Production evaluation exceeded its work budget");
    }
    report
}

fn evaluate(script: &Value, c: &DecisionContext, state: &mut Evaluation) -> Vec<Finding> {
    if !state.locked_script(c, script) {
        return blocked("An effective script lock is required");
    }
    let Some((pin, plan)) = candidate(c, script, state) else {
        return blocked("A unique valid production plan is required");
    };
    if let Some(rule) = invalid_numbers(&plan) {
        return vec![result(rule, false, "Expected an exact safe integer")];
    }
    let bible_pin = &plan["bible"];
    let Some(bible) = c.content_record_shared(bible_pin) else {
        return blocked("Missing Bible");
    };
    let env = c.revision(script).unwrap();
    if !state.meter(&bible)
        || !c
            .revision(bible_pin)
            .is_some_and(|b| b["kind"] == "production_bible" && b["format"] == env["format"])
        || !state.current(c, bible_pin)
        || !state.current(c, &pin)
        || bible["status"] != "LOCKED"
        || bible["script_revision"] != *script
        || bible["project_id"] != script["project_id"]
        || bible["format"] != env["format"]
        || bible["track_policy"]["physical"] != "IN_SCOPE"
        || !KernelSchemas::shared().is_valid(&bible, "production-bible", None)
    {
        return blocked("A current plan and locked physical Bible for the script are required");
    }
    if ["requirements", "shots", "slots", "costs", "availability"]
        .iter()
        .any(|key| rows(&plan, key).is_empty())
        || rows(&bible, "scenes").is_empty()
    {
        return blocked("Production baseline is empty");
    }
    let Some(source) = c.content_bytes(script) else {
        return blocked("Missing script bytes");
    };
    let Ok(spans) = ScriptSpans::parse(env, source, script) else {
        return blocked("Pinned screenplay cannot be parsed");
    };
    let mut scenes = BTreeMap::new();
    let mut owners = BTreeMap::new();
    let mut baseline = true;
    let mut coverage = true;
    for scene in rows(&bible, "scenes") {
        let id = text(&scene["scene_id"]);
        baseline &= scenes.insert(id, &scene["script_span"]).is_none();
        for shot in rows(scene, "shot_ids") {
            coverage &= owners.insert(text(shot), id).is_none();
        }
    }
    if owners.is_empty() {
        return blocked("Missing independent shot declarations");
    }
    let span_matches = |row: &Value| {
        let span = &row["span"];
        scenes.get(text(&row["scene_id"])).is_some_and(|source| {
            source["scene_id"] == row["scene_id"]
                && source["path"] == env["content_path"]
                && exact_i64(&source["start_line"])
                    .zip(exact_i64(&span["first_line"]))
                    .is_some_and(|(a, b)| a <= b)
                && exact_i64(&source["end_line"])
                    .zip(exact_i64(&span["last_line"]))
                    .is_some_and(|(a, b)| a >= b)
                && spans.resolve_ref(span).is_ok()
        })
    };
    let mut reqs = BTreeMap::new();
    for req in rows(&plan, "requirements") {
        baseline &= reqs.insert(text(&req["id"]), req).is_none() && span_matches(req);
    }
    let mut shots = BTreeMap::new();
    let mut used = BTreeSet::new();
    for shot in rows(&plan, "shots") {
        let id = text(&shot["id"]);
        coverage &= shots.insert(id, shot).is_none()
            && owners.get(id) == Some(&text(&shot["scene_id"]))
            && span_matches(shot);
        for req in rows(shot, "requirement_ids") {
            used.insert(text(req));
            coverage &= reqs
                .get(text(req))
                .is_some_and(|r| r["scene_id"] == shot["scene_id"]);
        }
    }
    coverage &= used.len() == reqs.len() && shots.len() == owners.len();
    let epoch = decision_time(text(&plan["epoch_utc"])).ok();
    let schedule = check_slots(&plan, &shots, epoch, state);
    let available = check_resources(&plan, epoch, state);
    let cost = super::cost::check(&plan, &pin, c, state, &mut baseline);
    vec![
        result("PROD-01", baseline, "Invalid baseline or requirement span"),
        result(
            "PROD-02",
            coverage,
            "Invalid shot ownership, span or coverage",
        ),
        result(
            "PROD-03",
            schedule,
            "Invalid allocation, chronology or capacity",
        ),
        result(
            "PROD-04",
            available,
            "Resource conflict or missing availability",
        ),
        cost,
    ]
}

fn interval(row: &Value, epoch: DecisionTime) -> Option<(i64, i64)> {
    let start = exact_i64(&row["start_min"])?;
    let end = exact_i64(&row["end_min"])?;
    epoch.offset_minutes(start)?;
    epoch.offset_minutes(end)?;
    (start < end).then_some((start, end))
}

fn check_slots(
    plan: &Value,
    shots: &BTreeMap<&str, &Value>,
    epoch: Option<DecisionTime>,
    state: &mut Evaluation,
) -> bool {
    let Some(epoch) = epoch else { return false };
    let mut allocated = BTreeSet::new();
    let mut ids = BTreeSet::new();
    let mut previous_end = None;
    let mut days = BTreeSet::new();
    let mut day = "";
    for slot in rows(plan, "slots") {
        if state.charge().is_err() {
            return false;
        }
        let Some((start, end)) = interval(slot, epoch) else {
            return false;
        };
        let slot_day = text(&slot["day_id"]);
        if !valid_day(slot_day) || !ids.insert(text(&slot["id"])) {
            return false;
        }
        if slot_day != day {
            if !days.insert(slot_day) {
                return false;
            }
            day = slot_day;
        }
        if previous_end.is_some_and(|finish| finish > start) {
            return false;
        }
        previous_end = Some(end);
        let Some(movement) = exact_i64(&slot["move_min"]) else {
            return false;
        };
        let mut needed = i128::from(movement);
        for shot in rows(slot, "shot_ids") {
            if state.charge().is_err() {
                return false;
            }
            let Some(row) = shots.get(text(shot)) else {
                return false;
            };
            if row["scene_id"] != slot["scene_id"] || !allocated.insert(text(shot)) {
                return false;
            }
            let (Some(setup), Some(shoot)) =
                (exact_i64(&row["setup_min"]), exact_i64(&row["shoot_min"]))
            else {
                return false;
            };
            needed += i128::from(setup) + i128::from(shoot);
        }
        if needed > i128::from(end - start) {
            return false;
        }
    }
    allocated.len() == shots.len()
}

fn sweep(windows: &mut [(i64, i64)], bookings: &mut [(i64, i64)]) -> bool {
    windows.sort_unstable();
    bookings.sort_unstable();
    let mut next = 0;
    let mut last = i64::MIN;
    bookings.iter().all(|&(start, end)| {
        if start < last {
            return false;
        }
        let mut covered = start;
        while covered < end {
            while next < windows.len() && windows[next].1 <= covered {
                next += 1;
            }
            let Some(window) = windows.get(next).copied() else {
                return false;
            };
            if window.0 > covered {
                return false;
            }
            covered = covered.max(window.1);
            if window.1 <= end {
                next += 1;
            }
        }
        last = end;
        true
    })
}

fn check_resources(plan: &Value, epoch: Option<DecisionTime>, state: &mut Evaluation) -> bool {
    let Some(epoch) = epoch else { return false };
    let mut windows = BTreeMap::new();
    let mut bookings = BTreeMap::new();
    for window in rows(plan, "availability") {
        if state.charge().is_err() {
            return false;
        }
        let Some(range) = interval(window, epoch) else {
            return false;
        };
        windows
            .entry(text(&window["resource_id"]))
            .or_insert_with(Vec::new)
            .push(range);
    }
    for slot in rows(plan, "slots") {
        if state.charge().is_err() {
            return false;
        }
        let Some(range) = interval(slot, epoch) else {
            continue;
        };
        for resource in rows(slot, "resource_ids") {
            if state.charge().is_err() {
                return false;
            }
            bookings
                .entry(text(resource))
                .or_insert_with(Vec::new)
                .push(range);
        }
    }
    bookings
        .iter_mut()
        .all(|(id, slots)| windows.get_mut(id).is_some_and(|w| sweep(w, slots)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adjacent_bookings_share_a_boundary() {
        assert!(sweep(&mut [(-10, 20)], &mut [(0, 20), (-10, 0)]));
        assert!(!sweep(&mut [(-10, 20)], &mut [(0, 20), (-10, 1)]));
    }

    #[test]
    fn availability_windows_cannot_bridge_a_gap() {
        assert!(sweep(&mut [(0, 5), (5, 10)], &mut [(0, 10)]));
        assert!(!sweep(&mut [(0, 5), (6, 10)], &mut [(0, 10)]));
        assert!(!sweep(&mut [(5, 10)], &mut [(0, 10)]));
    }

    #[test]
    fn days_group_without_lexicographic_order() {
        let epoch = decision_time("2026-11-22T00:00:00Z").ok();
        let mut plan = serde_json::json!({"slots": [
            {"id": "slot.1", "move_min": 0, "day_id": "DAY-10", "start_min": -10, "end_min": 0},
            {"id": "slot.2", "move_min": 0, "day_id": "DAY-2", "start_min": 0, "end_min": 10}
        ]});
        assert!(check_slots(
            &plan,
            &BTreeMap::new(),
            epoch,
            &mut Evaluation::new()
        ));
        plan["slots"][1]["day_id"] = serde_json::json!("DAY-2");
        plan["slots"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": "slot.3", "move_min": 0, "day_id": "DAY-10", "start_min": 10, "end_min": 20
            }));
        assert!(!check_slots(
            &plan,
            &BTreeMap::new(),
            epoch,
            &mut Evaluation::new()
        ));
    }
}
