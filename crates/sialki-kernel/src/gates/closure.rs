//! Standalone locked I-16 admission.
use super::context::DecisionContext;
use super::evaluation::Evaluation;
use super::identity::revision_pointer;
use super::production_plan::rows;
use super::ranges::finding;
use super::report::{Finding, Status};
use super::timing::timing_bounded;
use serde_json::Value;

fn blocked(reason: &str) -> Vec<Finding> {
    vec![finding("I-16", Status::Blocked, reason, vec![])]
}
pub fn check_closure(script: &Value, c: &DecisionContext) -> Vec<Finding> {
    closure_bounded(script, c, &mut Evaluation::new())
}
pub(crate) fn closure_bounded(
    script: &Value,
    c: &DecisionContext,
    state: &mut Evaluation,
) -> Vec<Finding> {
    let checks = evaluate(script, c, state);
    if state.budget_exceeded {
        blocked("Closure exceeded its work budget")
    } else {
        checks
    }
}
fn evaluate(script: &Value, c: &DecisionContext, state: &mut Evaluation) -> Vec<Finding> {
    if !state.locked_script(c, script) {
        return blocked("An effective script lock is required");
    }
    let mut bound = None;
    for (_, env) in c.indexed_records_slice() {
        if state.charge().is_err() {
            break;
        }
        if env["kind"] != "production_bible" || env["media_type"] != "application/json" {
            continue;
        }
        let Some(pin) = revision_pointer(env) else {
            continue;
        };
        let Some(body) = c.content_record_shared(&pin) else {
            continue;
        };
        if !state.meter(&body) {
            break;
        }
        if body["script_revision"] != *script {
            continue;
        }
        if bound.is_some() {
            return blocked("Ambiguous Bible");
        }
        bound = Some((pin, body, env));
    }
    let Some((pin, bible, env)) = bound else {
        return blocked("Missing bound Bible");
    };
    if bible["status"] != "LOCKED"
        || bible["project_id"] != script["project_id"]
        || bible["format"] != env["format"]
        || c.revision(script)
            .is_none_or(|s| s["format"] != env["format"])
        || !state.current(c, &pin)
    {
        return blocked("A current locked Bible is required");
    }
    if !super::schemas::KernelSchemas::shared().is_valid(&bible, "production-bible", None) {
        return vec![finding(
            "I-16",
            Status::Fail,
            "The locked Bible violates its closed schema",
            vec![],
        )];
    }
    if rows(&bible, "storyboards").is_empty()
        || (bible["track_policy"]["ai"] == "IN_SCOPE"
            && rows(&bible, "animatic_keyframes").is_empty())
    {
        return blocked("Required timing registers are missing");
    }
    let shot_ids: std::collections::BTreeSet<_> = rows(&bible, "scenes")
        .iter()
        .flat_map(|s| rows(s, "shot_ids"))
        .map(Value::as_str)
        .collect();
    let board_ids: std::collections::BTreeSet<_> = rows(&bible, "storyboards")
        .iter()
        .map(|s| s["shot_id"].as_str())
        .collect();
    if shot_ids != board_ids {
        return vec![finding(
            "I-16",
            Status::Fail,
            "Storyboard coverage differs from the scene register",
            vec![],
        )];
    }
    timing_bounded(Some(&bible), Some(c), state, Some(pin))
}
